package mesh

import (
	"log"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	lsaTTL                  = 90 * time.Second
	lsaHeartbeatInterval    = 35 * time.Second
	maxLSANodes             = 128
	maxLSAEdges             = 32
	multiHopCostMs          = 15
	relayNATPenaltyMs       = 250
	relayBreakerPenaltyMs   = 5000
	relayBreakerTTL         = 5 * time.Minute
	circuitBuildTTL         = 15 * time.Second
	maxPendingCircuitBuilds = 512
	inboundMultiHopTTL      = 90 * time.Second
	reverseCtrlHintTTL      = 90 * time.Second
	maxReverseCtrlHints     = 512
)

type storedLSAEdge struct {
	peerPub    crypto.Key
	rttMs      int64
	lossBP     uint16 // EWMA blended loss rate in basis points (0..10000 => 0.00%..100.00%)
	lossFastBP uint16 // Fast-window (15s) EWMA loss BP
	lossSlowBP uint16 // Slow-window (60s) EWMA loss BP
	bwFastBps  uint64 // Fast-window (15s) EWMA link bandwidth (bytes/sec)
	bwSlowBps  uint64 // Slow-window (60s) EWMA link bandwidth (bytes/sec)
	nat        bool
}

type storedLSA struct {
	originPub   crypto.Key
	seq         uint64
	allowRelay  bool
	multiHopCap bool
	behindNAT   bool
	edges       []storedLSAEdge
	receivedAt  time.Time
}

type pendingCircuitBuild struct {
	upstreamPub   crypto.Key // zero if we are the originator A
	upstreamReqID uint64
	origSrcPub    crypto.Key
	destPub       crypto.Key
	nextHopPub    crypto.Key
	createdAt     time.Time
}

type inboundPathEntry struct {
	relays   []crypto.Key // ordered [R_nearest, ..., R_farthest] to reach remote peer
	lastSeen time.Time
}

type reverseCtrlHintKey struct {
	origSrcPub crypto.Key
	destPub    crypto.Key
}

type reverseCtrlHint struct {
	returnRelays []crypto.Key // relays from this node back toward origSrcPub (excluding origSrcPub)
	lastSeen     time.Time
}

func cloneKeySlice(in []crypto.Key) []crypto.Key {
	if len(in) == 0 {
		return nil
	}
	out := make([]crypto.Key, len(in))
	copy(out, in)
	return out
}

func relayPathEqual(a, b []crypto.Key) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func formatRelayPathShort(path []crypto.Key) string {
	if len(path) == 0 {
		return ""
	}
	parts := make([]string, len(path))
	for i, k := range path {
		parts[i] = k.Short()
	}
	return strings.Join(parts, "->")
}

// isDirectNeighborRelayEligibleLocked reports whether our direct link to neighbor rps is
// healthy enough to carry relayed traffic (as our first-hop relay or as an advertised LSA edge).
// Excludes peers whose own linkMode has fallen back to "relay" (we don't even trust our direct
// link to reach rps itself), peers failing large-MTU probes, or peers whose active direct
// transport is currently in WG data-plane stall backoff.
func (e *Engine) isDirectNeighborRelayEligibleLocked(rps *peerState, now time.Time, pongGrace time.Duration) bool {
	if rps == nil || rps.directSession == nil || rps.directSession.sess == nil || rps.directSession.sess.IsExpired() {
		return false
	}
	if rps.linkMode == "relay" {
		return false
	}
	pongWin := e.peerDirectPongTimeoutLocked(rps) + pongGrace
	if now.Sub(rps.lastDirectPong) >= pongWin || rps.directFailStreak >= 4 {
		return false
	}
	if rps.directLargeFailStreak >= largeProbeFailThreshold {
		return false
	}
	if rps.directSession.tlsChannelID != "" && !rps.directTLSFailedUntil.IsZero() && now.Before(rps.directTLSFailedUntil) {
		return false
	}
	if rps.directSession.tlsChannelID == "" && !rps.directUDPFailedUntil.IsZero() && now.Before(rps.directUDPFailedUntil) {
		return false
	}
	return true
}

// refreshLocalLSALocked builds/updates this node's own Link-State Advertisement from
// currently healthy direct neighbors (with measured RTT).
func (e *Engine) refreshLocalLSALocked(now time.Time, bumpSeq bool) *storedLSA {
	selfPub := e.wgMgr.PublicKey()
	if bumpSeq || e.lsaSeq == 0 {
		// Seed from Unix seconds (strictly monotonic) so a restarted node's fresh LSA immediately
		// outranks any pre-restart LSA still circulating in the mesh.
		if ts := uint64(now.Unix()); ts > e.lsaSeq {
			e.lsaSeq = ts
		} else {
			e.lsaSeq++
		}
	}
	edges := make([]storedLSAEdge, 0, len(e.peers))
	if e.cfg.AllowRelay && !e.cfg.PowerSave {
		for pk, ps := range e.peers {
			if pk == selfPub || ps == nil {
				continue
			}
			if !e.isDirectNeighborRelayEligibleLocked(ps, now, 5*time.Second) || ps.directRTTMs <= 0 {
				continue
			}
			blendedLoss, fastLoss, slowLoss := e.peerDirectLossAllLocked(ps)
			edges = append(edges, storedLSAEdge{
				peerPub:    pk,
				rttMs:      ps.directRTTMs,
				lossBP:     lossFloatToBP(blendedLoss),
				lossFastBP: lossFloatToBP(fastLoss),
				lossSlowBP: lossFloatToBP(slowLoss),
				bwFastBps:  ps.linkBw.fastRateAt(now),
				bwSlowBps:  ps.linkBw.slowRateAt(now),
				nat:        e.isPeerBehindNATForRoutingLocked(pk, ps, now),
			})
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		ci := effectiveEdgeCostMs(edges[i].rttMs, lossBPToFloat(edges[i].lossBP))
		cj := effectiveEdgeCostMs(edges[j].rttMs, lossBPToFloat(edges[j].lossBP))
		if ci != cj {
			return ci < cj
		}
		return edges[i].peerPub.Base64() < edges[j].peerPub.Base64()
	})
	if len(edges) > maxLSAEdges {
		edges = edges[:maxLSAEdges]
	}
	lsa := &storedLSA{
		originPub:   selfPub,
		seq:         e.lsaSeq,
		allowRelay:  e.cfg.AllowRelay,
		multiHopCap: true,
		behindNAT:   e.isLocalBehindNATLocked(),
		edges:       edges,
		receivedAt:  now,
	}
	if e.lsas == nil {
		e.lsas = make(map[crypto.Key]*storedLSA)
	}
	e.lsas[selfPub] = lsa
	return lsa
}

// lsaChangedSignificantly reports whether our newly computed local LSA differs meaningfully
// from the previously published LSA (topology change, NAT/relay flag change, >=max(15ms,20%)
// RTT shift, or >=2% loss shift). Used to avoid gratuitous O(N^3) LSA re-flooding every 10s
// when the mesh is steady while still pushing real changes within one gossip tick.
func lsaChangedSignificantly(prev, next *storedLSA) bool {
	if prev == nil || next == nil {
		return true
	}
	if prev.allowRelay != next.allowRelay || prev.multiHopCap != next.multiHopCap || prev.behindNAT != next.behindNAT {
		return true
	}
	if len(prev.edges) != len(next.edges) {
		return true
	}
	prevMap := make(map[crypto.Key]storedLSAEdge, len(prev.edges))
	for _, ed := range prev.edges {
		prevMap[ed.peerPub] = ed
	}
	for _, ed := range next.edges {
		pe, ok := prevMap[ed.peerPub]
		if !ok || pe.nat != ed.nat {
			return true
		}
		rttDiff := ed.rttMs - pe.rttMs
		if rttDiff < 0 {
			rttDiff = -rttDiff
		}
		rttThresh := pe.rttMs / 5
		if rttThresh < 15 {
			rttThresh = 15
		}
		if rttDiff >= rttThresh {
			return true
		}
		lossDiff := int(ed.lossBP) - int(pe.lossBP)
		if lossDiff < 0 {
			lossDiff = -lossDiff
		}
		if lossDiff >= 200 { // >= 2.00%
			return true
		}
	}
	return false
}

// refreshLocalLSASmartLocked refreshes our local LSA and bumps e.lsaSeq ONLY when topology/metrics
// changed meaningfully or the heartbeat interval (35s, well inside lsaTTL=90s) has elapsed.
func (e *Engine) refreshLocalLSASmartLocked(now time.Time) *storedLSA {
	selfPub := e.wgMgr.PublicKey()
	var prev *storedLSA
	if e.lsas != nil {
		prev = e.lsas[selfPub]
	}
	if prev == nil || e.lsaSeq == 0 || now.Sub(prev.receivedAt) >= lsaHeartbeatInterval {
		return e.refreshLocalLSALocked(now, true)
	}
	// Compute candidate without bumping e.lsaSeq first.
	cand := e.refreshLocalLSALocked(now, false)
	if lsaChangedSignificantly(prev, cand) {
		return e.refreshLocalLSALocked(now, true)
	}
	// Keep previous published LSA (preserving its receivedAt so the 35s heartbeat timer stays accurate).
	e.lsas[selfPub] = prev
	return prev
}

// ingestLSAsLocked merges received LSAs from an authenticated peer into e.lsas (legacy wrapper without sender pubkey).
func (e *Engine) ingestLSAsLocked(incoming []NodeLSA, now time.Time) {
	e.ingestLSAsFromLocked(crypto.Key{}, incoming, now)
}

// ingestLSAsFromLocked merges received LSAs from authenticated sender `fromPub` into e.lsas.
// Anti-zombie-LSA rules:
//  1. Unchanged raw.Seq == existing.seq ONLY refreshes receivedAt when confirmed directly by the LSA's
//     actual author (fromPub == origin), preventing third-party gossip echo chambers from keeping dead/offline
//     nodes' LSAs alive forever.
//  2. Lower raw.Seq < existing.seq is accepted immediately (after 5s) when sent directly by the authenticated
//     origin (e.g. legacy peer that restarted with seq=1), and otherwise rejected until the existing LSA expires.
func (e *Engine) ingestLSAsFromLocked(fromPub crypto.Key, incoming []NodeLSA, now time.Time) {
	if len(incoming) == 0 {
		return
	}
	selfPub := e.wgMgr.PublicKey()
	if e.lsas == nil {
		e.lsas = make(map[crypto.Key]*storedLSA)
	}
	limit := len(incoming)
	if limit > 16 {
		limit = 16
	}
	for i := 0; i < limit; i++ {
		raw := incoming[i]
		origin, err := crypto.ParseKey(raw.OriginPub)
		if err != nil || origin.IsZero() || origin == selfPub {
			continue
		}
		isOrigin := !fromPub.IsZero() && fromPub == origin
		if existing, ok := e.lsas[origin]; ok {
			if raw.Seq < existing.seq {
				if isOrigin && now.Sub(existing.receivedAt) >= 5*time.Second {
					// Direct authoritative LSA from a restarted origin whose seq reset.
				} else if now.Sub(existing.receivedAt) < lsaTTL {
					continue
				}
			} else if raw.Seq == existing.seq {
				if !isOrigin || now.Sub(existing.receivedAt) < 8*time.Second {
					continue
				}
			}
		} else if len(e.lsas) >= maxLSANodes {
			// Evict oldest LSA to stay strictly bounded
			var oldestKey crypto.Key
			var oldestTS time.Time
			for k, v := range e.lsas {
				if k == selfPub {
					continue
				}
				if oldestTS.IsZero() || v.receivedAt.Before(oldestTS) {
					oldestTS = v.receivedAt
					oldestKey = k
				}
			}
			if !oldestKey.IsZero() {
				delete(e.lsas, oldestKey)
			} else {
				continue
			}
		}

		edgeLimit := len(raw.Edges)
		if edgeLimit > maxLSAEdges {
			edgeLimit = maxLSAEdges
		}
		edges := make([]storedLSAEdge, 0, edgeLimit)
		seenEdge := make(map[crypto.Key]struct{}, edgeLimit)
		for j := 0; j < edgeLimit; j++ {
			re := raw.Edges[j]
			epk, err := crypto.ParseKey(re.PeerPub)
			if err != nil || epk.IsZero() || epk == origin {
				continue
			}
			if _, dup := seenEdge[epk]; dup {
				continue
			}
			seenEdge[epk] = struct{}{}
			rtt := re.RTTMs
			if rtt <= 0 {
				rtt = 10
			}
			if rtt > 10000 {
				rtt = 10000
			}
			lossBP := clampLossBP(re.LossBP)
			lossFastBP := clampLossBP(re.LossFastBP)
			lossSlowBP := clampLossBP(re.LossSlowBP)
			if lossBP > 0 && lossFastBP == 0 && lossSlowBP == 0 {
				// Backward compatibility with peers that only send blended LossBP
				lossFastBP = lossBP
				lossSlowBP = lossBP
			}
			edges = append(edges, storedLSAEdge{
				peerPub:    epk,
				rttMs:      rtt,
				lossBP:     lossBP,
				lossFastBP: lossFastBP,
				lossSlowBP: lossSlowBP,
				bwFastBps:  re.BwFastBps,
				bwSlowBps:  re.BwSlowBps,
				nat:        re.NAT,
			})
		}

		e.lsas[origin] = &storedLSA{
			originPub:   origin,
			seq:         raw.Seq,
			allowRelay:  raw.AllowRelay,
			multiHopCap: raw.MultiHopCap,
			behindNAT:   raw.BehindNAT,
			edges:       edges,
			receivedAt:  now,
		}
		if ps, ok := e.peers[origin]; ok && raw.MultiHopCap {
			ps.multiHopCap = true
		}
	}
}

// buildLSABatchesLocked builds MTU-safe MsgPeerExchange packets carrying all fresh LSAs
// (each packet stays well below ~1000 bytes JSON). Used on initial peer handshake and tests.
func (e *Engine) buildLSABatchesLocked(now time.Time) []*ControlMsg {
	e.refreshLocalLSALocked(now, true)
	return e.buildLSABatchesFilteredLocked(crypto.Key{}, nil, now, true)
}

// buildLSABatchesForPeerLocked builds MTU-safe delta MsgPeerExchange packets for a specific peer:
//  - Split-horizon: never echoes peerPub's own LSA back to peerPub.
//  - Delta flooding: when fullSync==false, only includes LSAs whose Seq differs from ps.sentLSASeq[origin].
//  - Smart self-LSA refresh: only bumps local LSA seq on meaningful change or 35s heartbeat (< lsaTTL/2).
func (e *Engine) buildLSABatchesForPeerLocked(peerPub crypto.Key, ps *peerState, now time.Time, fullSync bool) []*ControlMsg {
	e.refreshLocalLSASmartLocked(now)
	return e.buildLSABatchesFilteredLocked(peerPub, ps, now, fullSync)
}

func (e *Engine) buildLSABatchesFilteredLocked(peerPub crypto.Key, ps *peerState, now time.Time, fullSync bool) []*ControlMsg {
	if ps != nil && ps.sentLSASeq == nil {
		ps.sentLSASeq = make(map[crypto.Key]uint64, len(e.lsas))
	}
	wireLSAs := make([]NodeLSA, 0, len(e.lsas))
	for _, lsa := range e.lsas {
		if lsa == nil || now.Sub(lsa.receivedAt) > lsaTTL {
			continue
		}
		// Split-horizon: never echo a peer's own LSA right back to it.
		if !peerPub.IsZero() && lsa.originPub == peerPub {
			continue
		}
		if !fullSync && ps != nil && ps.sentLSASeq != nil {
			if lastSeq, ok := ps.sentLSASeq[lsa.originPub]; ok && lastSeq == lsa.seq {
				continue
			}
		}
		if ps != nil && ps.sentLSASeq != nil {
			ps.sentLSASeq[lsa.originPub] = lsa.seq
		}
		wEdges := make([]LSAEdge, 0, len(lsa.edges))
		for _, ed := range lsa.edges {
			wEdges = append(wEdges, LSAEdge{
				PeerPub:    ed.peerPub.Base64(),
				RTTMs:      ed.rttMs,
				LossBP:     ed.lossBP,
				LossFastBP: ed.lossFastBP,
				LossSlowBP: ed.lossSlowBP,
				BwFastBps:  ed.bwFastBps,
				BwSlowBps:  ed.bwSlowBps,
				NAT:        ed.nat,
			})
		}
		wireLSAs = append(wireLSAs, NodeLSA{
			OriginPub:   lsa.originPub.Base64(),
			Seq:         lsa.seq,
			AllowRelay:  lsa.allowRelay,
			MultiHopCap: lsa.multiHopCap,
			BehindNAT:   lsa.behindNAT,
			Edges:       wEdges,
		})
	}
	// Prune stale origins from ps.sentLSASeq so memory stays bounded.
	if ps != nil && len(ps.sentLSASeq) > len(e.lsas)+8 {
		for origin := range ps.sentLSASeq {
			if _, ok := e.lsas[origin]; !ok {
				delete(ps.sentLSASeq, origin)
			}
		}
	}
	if len(wireLSAs) == 0 {
		return nil
	}
	// Put self LSA first, then deterministic order by OriginPub.
	selfB64 := e.wgMgr.PublicKey().Base64()
	sort.Slice(wireLSAs, func(i, j int) bool {
		if wireLSAs[i].OriginPub == selfB64 {
			return true
		}
		if wireLSAs[j].OriginPub == selfB64 {
			return false
		}
		return wireLSAs[i].OriginPub < wireLSAs[j].OriginPub
	})

	var batches []*ControlMsg
	var cur []NodeLSA
	curBudget := 0
	for _, lsa := range wireLSAs {
		// Approximate JSON size: ~120B header + per-edge base ~70B plus optional loss/bw fields.
		est := 120
		for _, ed := range lsa.Edges {
			est += 72
			if ed.LossBP > 0 {
				est += 9
			}
			if ed.LossFastBP > 0 {
				est += 10
			}
			if ed.LossSlowBP > 0 {
				est += 10
			}
			if ed.BwFastBps > 0 {
				est += 16
			}
			if ed.BwSlowBps > 0 {
				est += 16
			}
		}
		if len(cur) > 0 && (curBudget+est > 920 || len(cur) >= 2) {
			batches = append(batches, &ControlMsg{
				Type: MsgPeerExchange,
				LSAs: cur,
			})
			cur = nil
			curBudget = 0
		}
		cur = append(cur, lsa)
		curBudget += est
	}
	if len(cur) > 0 {
		batches = append(batches, &ControlMsg{
			Type: MsgPeerExchange,
			LSAs: cur,
		})
	}
	return batches
}

func (e *Engine) clearExpiredRelayPenaltiesLocked(ps *peerState, now time.Time) {
	if ps == nil || len(ps.relayPenalties) == 0 {
		return
	}
	for k, until := range ps.relayPenalties {
		if !now.Before(until) {
			delete(ps.relayPenalties, k)
		}
	}
}

func (e *Engine) isRelayPenalizedLocked(ps *peerState, relayPub crypto.Key, now time.Time) bool {
	if ps == nil || len(ps.relayPenalties) == 0 {
		return false
	}
	until, ok := ps.relayPenalties[relayPub]
	return ok && now.Before(until)
}

func (e *Engine) penalizeRelayPathLocked(ps *peerState, path []crypto.Key, now time.Time) {
	if ps == nil || len(path) == 0 {
		return
	}
	if ps.relayPenalties == nil {
		ps.relayPenalties = make(map[crypto.Key]time.Time)
	}
	until := now.Add(relayBreakerTTL)
	for _, r := range path {
		if !r.IsZero() {
			ps.relayPenalties[r] = until
		}
	}
}

// isOutboundPublicTLSChan reports whether tlsChanID represents an outbound TLS-REALITY channel
// dialed directly to a public (non-LAN, non-loopback) IP address (e.g. "out:59.110.138.44:443"
// or "out:59.110.138.44:443#a0a6dcf2"). Such peers are publicly reachable servers, not behind NAT.
func (e *Engine) isOutboundPublicTLSChan(tlsChanID string) bool {
	if !strings.HasPrefix(tlsChanID, "out:") {
		return false
	}
	ep := strings.TrimPrefix(tlsChanID, "out:")
	if idx := strings.IndexByte(ep, '#'); idx >= 0 {
		ep = ep[:idx]
	}
	host, _, err := net.SplitHostPort(ep)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || e.isPrivateLANIP(ip) {
		return false
	}
	return true
}

// isPeerBehindNATForRoutingLocked determines whether a directly connected neighbor should incur
// the relay NAT penalty (+relayNATPenaltyMs) in LSA/Dijkstra routing.
// Crucially, once a peer is reached over an outbound public TLS-REALITY channel (out:<publicIP>:443),
// a stale/evicted SNATted UDP packet's peerBehindNAT=true must NEVER keep penalizing it with +250ms
// and forcing domestic traffic to detour via a 2-hop overseas relay (e.g. s500->tokyo->ali).
func (e *Engine) isPeerBehindNATForRoutingLocked(pk crypto.Key, ps *peerState, now time.Time) bool {
	if ps == nil {
		return false
	}
	if ps.directSession != nil {
		if e.isPrivateLANAddr(ps.directSession.remoteAddr) {
			return true
		}
		if e.isOutboundPublicTLSChan(ps.directSession.tlsChannelID) {
			return false
		}
		if ps.directSession.tlsChannelID != "" {
			if lsa, ok := e.lsas[pk]; ok && lsa != nil && now.Sub(lsa.receivedAt) <= lsaTTL {
				return lsa.behindNAT
			}
		}
	}
	return ps.peerBehindNAT
}

// selectBestRelayPath computes the optimal 1..MaxMultiHopRelays relay path from self to targetPub
// using Dijkstra over local direct neighbors + LSA graph + legacy 1-hop relayCandidates.
// Returns (relayPath, compositeScoreMs, rawRTTMs). relayPath excludes self and targetPub.
func (e *Engine) selectBestRelayPath(targetPub crypto.Key) ([]crypto.Key, int64, int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.selectBestRelayPathLocked(targetPub, time.Now())
}

// selectBestRelayPathLocked wraps selectBestRelayPathWithLossLocked for callers that only need
// (relayPath, compositeScoreMs, rawRTTMs).
func (e *Engine) selectBestRelayPathLocked(targetPub crypto.Key, now time.Time) ([]crypto.Key, int64, int64) {
	path, score, rawRTT, _ := e.selectBestRelayPathWithLossLocked(targetPub, now)
	return path, score, rawRTT
}

// selectBestRelayPathWithLossLocked runs loss-aware Dijkstra over local direct neighbors,
// received LSAs, and legacy 1-hop relayCandidates.
// Edge weights use effectiveEdgeCostMs(rttMs, lossRate) + relay/hop penalties so high-loss edges
// are naturally avoided even when their raw RTT appears low.
// Returns (relayPath, compositeScoreMs, rawRTTMs, endToEndLossRate).
func (e *Engine) selectBestRelayPathWithLossLocked(targetPub crypto.Key, now time.Time) ([]crypto.Key, int64, int64, float64) {
	return e.selectBestRelayPathWithExclusionsLocked(targetPub, nil, now)
}

// selectBestRelayPathWithExclusionsLocked is the core loss-aware Dijkstra relay path finder,
// optionally excluding relay nodes in `excluded` so selectAggregateRelayPathsLocked can discover
// strictly node-disjoint parallel relay paths for bandwidth aggregation.
func (e *Engine) selectBestRelayPathWithExclusionsLocked(targetPub crypto.Key, excluded map[crypto.Key]struct{}, now time.Time) ([]crypto.Key, int64, int64, float64) {
	selfPub := e.wgMgr.PublicKey()
	if targetPub.IsZero() || targetPub == selfPub {
		return nil, 0, 0, 0
	}
	isExcluded := func(k crypto.Key) bool {
		if len(excluded) == 0 {
			return false
		}
		_, ok := excluded[k]
		return ok
	}
	ps := e.peers[targetPub]
	e.clearExpiredRelayPenaltiesLocked(ps, now)

	type graphEdge struct {
		to        crypto.Key
		scoreCost int64
		rttCost   int64
		lossRate  float64
	}

	// Determine whether a relay node can act as an intermediate hop in a >=2-hop relay chain.
	canMultiHopRelay := func(k crypto.Key) bool {
		if lsa, ok := e.lsas[k]; ok && now.Sub(lsa.receivedAt) <= lsaTTL {
			if !lsa.allowRelay || !lsa.multiHopCap {
				return false
			}
			return true
		}
		if rps, ok := e.peers[k]; ok && rps != nil && rps.multiHopCap {
			return true
		}
		return false
	}

	// Helper: penalty for traversing intermediate relay node `relayPub`.
	relayNodePenalty := func(relayPub crypto.Key, behindNAT bool) int64 {
		var p int64
		if behindNAT {
			p += relayNATPenaltyMs
		}
		if e.isRelayPenalizedLocked(ps, relayPub, now) {
			p += relayBreakerPenaltyMs
		}
		return p
	}

	// Build adjacency list from selfPub (1st hop) and fresh LSAs + legacy relayCandidates.
	// Nodes in Dijkstra state are (nodeKey, relaysUsed), where relaysUsed in [0..MaxMultiHopRelays].
	// For selfPub -> R1 (first relay), relaysUsed becomes 1.
	// For R_i -> R_{i+1} (intermediate relay), requires relaysUsed < MaxMultiHopRelays AND both canMultiHopRelay.
	// For R_k -> targetPub (final delivery), does NOT increment relaysUsed past MaxMultiHopRelays; works for ANY k >= 1!
	adj := make(map[crypto.Key][]graphEdge)
	firstHopSet := make(map[crypto.Key]struct{})

	// 1. Direct neighbors of selfPub (potential first relay R1).
	for rPub, rps := range e.peers {
		if rPub == selfPub || rPub == targetPub || rps == nil || isExcluded(rPub) {
			continue
		}
		if !e.isDirectNeighborRelayEligibleLocked(rps, now, 5*time.Second) {
			continue
		}
		hop1 := rps.directRTTMs
		if hop1 <= 0 {
			hop1 = 10
		}
		hop1Loss := e.peerDirectLossRateLocked(rps)
		behindNAT := e.isPeerBehindNATForRoutingLocked(rPub, rps, now)
		if rps.peerPowerSave {
			continue
		}
		// If we have a fresh LSA for rPub that explicitly disabled AllowRelay, skip it.
		if lsa, ok := e.lsas[rPub]; ok && now.Sub(lsa.receivedAt) <= lsaTTL && !lsa.allowRelay {
			continue
		}
		score := effectiveEdgeCostMs(hop1, hop1Loss) + relayNodePenalty(rPub, behindNAT)
		adj[selfPub] = append(adj[selfPub], graphEdge{to: rPub, scoreCost: score, rttCost: hop1, lossRate: hop1Loss})
		firstHopSet[rPub] = struct{}{}
	}

	// 2. Legacy 1-hop relayCandidates (supports relays that do not yet emit LSAs).
	addedEdge := make(map[relayCircuitKey]int64) // (from, to) -> best effective edge cost already added
	if ps != nil {
		for rPub, rc := range ps.relayCandidates {
			if now.Sub(rc.lastSeen) > lsaTTL {
				continue
			}
			if rps := e.peers[rPub]; rps != nil && rps.peerPowerSave {
				continue
			}
			if _, okFirst := firstHopSet[rPub]; !okFirst {
				continue
			}
			rtt := rc.rttMs
			if rtt <= 0 {
				rtt = 10
			}
			loss := lossBPToFloat(rc.lossBP)
			effCost := effectiveEdgeCostMs(rtt, loss)
			key := relayCircuitKey{srcPub: rPub, destPub: targetPub}
			if prev, exists := addedEdge[key]; !exists || effCost < prev {
				addedEdge[key] = effCost
				adj[rPub] = append(adj[rPub], graphEdge{
					to:        targetPub,
					scoreCost: effCost,
					rttCost:   rtt,
					lossRate:  loss,
				})
			}
		}
	}

	// 3. Fresh LSA edges for all relay-capable nodes (enables 1..4 relay hops!).
	for origin, lsa := range e.lsas {
		if lsa == nil || origin == selfPub || origin == targetPub || isExcluded(origin) || now.Sub(lsa.receivedAt) > lsaTTL || !lsa.allowRelay {
			continue
		}
		for _, ed := range lsa.edges {
			if ed.peerPub == selfPub || ed.peerPub == origin || (ed.peerPub != targetPub && isExcluded(ed.peerPub)) {
				continue
			}
			rtt := ed.rttMs
			if rtt <= 0 {
				rtt = 10
			}
			loss := lossBPToFloat(ed.lossBP)
			effCost := effectiveEdgeCostMs(rtt, loss)
			if ed.peerPub == targetPub {
				// Final hop R_k -> targetPub
				key := relayCircuitKey{srcPub: origin, destPub: targetPub}
				if prev, exists := addedEdge[key]; !exists || effCost < prev {
					addedEdge[key] = effCost
					adj[origin] = append(adj[origin], graphEdge{
						to:        targetPub,
						scoreCost: effCost,
						rttCost:   rtt,
						lossRate:  loss,
					})
				}
				continue
			}
			// Intermediate hop R_i -> R_{i+1}: both relays MUST support multi-hop!
			if !lsa.multiHopCap || !canMultiHopRelay(ed.peerPub) {
				continue
			}
			nextLSA, hasNextLSA := e.lsas[ed.peerPub]
			if !hasNextLSA || nextLSA == nil || now.Sub(nextLSA.receivedAt) > lsaTTL || !nextLSA.allowRelay || !nextLSA.multiHopCap {
				continue
			}
			score := effCost + multiHopCostMs + relayNodePenalty(ed.peerPub, nextLSA.behindNAT || ed.nat)
			adj[origin] = append(adj[origin], graphEdge{
				to:        ed.peerPub,
				scoreCost: score,
				rttCost:   rtt,
				lossRate:  loss,
			})
		}
	}

	// Dijkstra over small graph (<= 128 nodes, bounded depth <= MaxMultiHopRelays).
	type stateKey struct {
		node crypto.Key
		hops int
	}
	type stateVal struct {
		score    int64
		rtt      int64
		survival float64
		prev     stateKey
	}

	dist := make(map[stateKey]stateVal)
	visited := make(map[stateKey]bool)
	start := stateKey{node: selfPub, hops: 0}
	dist[start] = stateVal{score: 0, rtt: 0, survival: 1.0}

	var bestTargetState stateKey
	bestTargetScore := int64(1 << 60)
	bestTargetRTT := int64(0)
	bestTargetSurvival := 1.0
	foundTarget := false

	for {
		// Pick unvisited state with minimum score (N <= ~500, simple scan is microseconds & zero heap churn).
		var cur stateKey
		var curVal stateVal
		found := false
		for sk, sv := range dist {
			if visited[sk] {
				continue
			}
			if !found || sv.score < curVal.score || (sv.score == curVal.score && sk.hops < cur.hops) {
				cur = sk
				curVal = sv
				found = true
			}
		}
		if !found {
			break
		}
		if foundTarget && curVal.score >= bestTargetScore {
			break
		}
		visited[cur] = true
		if cur.node == targetPub {
			if curVal.score < bestTargetScore {
				bestTargetScore = curVal.score
				bestTargetRTT = curVal.rtt
				bestTargetSurvival = curVal.survival
				bestTargetState = cur
				foundTarget = true
			}
			continue
		}

		for _, ed := range adj[cur.node] {
			edgeSurv := 1.0 - ed.lossRate
			if edgeSurv < 0 {
				edgeSurv = 0
			}
			if ed.to == targetPub {
				if cur.hops < 1 || cur.hops > MaxMultiHopRelays {
					continue
				}
				// Verify no cycle isn't possible since targetPub != cur.node and targetPub is sink.
				nextKey := stateKey{node: targetPub, hops: cur.hops}
				newScore := curVal.score + ed.scoreCost
				newRTT := curVal.rtt + ed.rttCost
				newSurv := curVal.survival * edgeSurv
				if old, exists := dist[nextKey]; !exists || newScore < old.score {
					dist[nextKey] = stateVal{score: newScore, rtt: newRTT, survival: newSurv, prev: cur}
				}
				continue
			}
			// Stepping to a relay node
			nextHops := cur.hops + 1
			if nextHops > MaxMultiHopRelays {
				continue
			}
			// Prevent visiting any relay already in the current path.
			inPath := false
			for trace := cur; trace.node != selfPub && !trace.node.IsZero(); trace = dist[trace].prev {
				if trace.node == ed.to {
					inPath = true
					break
				}
			}
			if inPath {
				continue
			}
			nextKey := stateKey{node: ed.to, hops: nextHops}
			newScore := curVal.score + ed.scoreCost
			newRTT := curVal.rtt + ed.rttCost
			newSurv := curVal.survival * edgeSurv
			if old, exists := dist[nextKey]; !exists || newScore < old.score {
				dist[nextKey] = stateVal{score: newScore, rtt: newRTT, survival: newSurv, prev: cur}
			}
		}
	}

	if foundTarget {
		// Reconstruct relay path [R1, ..., Rk] excluding selfPub and targetPub.
		rev := make([]crypto.Key, 0, bestTargetState.hops)
		for trace := dist[bestTargetState].prev; trace.node != selfPub && !trace.node.IsZero(); trace = dist[trace].prev {
			rev = append(rev, trace.node)
		}
		for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
			rev[i], rev[j] = rev[j], rev[i]
		}
		if len(rev) >= 1 && len(rev) <= MaxMultiHopRelays {
			pathLoss := 1.0 - bestTargetSurvival
			if pathLoss < 0 {
				pathLoss = 0
			}
			return rev, bestTargetScore, bestTargetRTT, pathLoss
		}
	}

	// Fallback 1: recently observed inbound multi-hop path whose first hop is healthy!
	if len(excluded) == 0 && e.inboundMultiHopPaths != nil {
		if ent, ok := e.inboundMultiHopPaths[targetPub]; ok && now.Sub(ent.lastSeen) <= inboundMultiHopTTL && len(ent.relays) >= 1 {
			first := ent.relays[0]
			if rps, okR := e.peers[first]; okR && e.isDirectNeighborRelayEligibleLocked(rps, now, 5*time.Second) {
				hop1Loss := e.peerDirectLossRateLocked(rps)
				rtt := rps.directRTTMs + int64(len(ent.relays))*25
				score := effectiveEdgeCostMs(rps.directRTTMs, hop1Loss) + int64(len(ent.relays))*25
				for _, r := range ent.relays {
					if e.isRelayPenalizedLocked(ps, r, now) {
						score += relayBreakerPenaltyMs
					}
				}
				return cloneKeySlice(ent.relays), score, rtt, hop1Loss
			}
		}
	}

	// Fallback 2: recently active relayedSession first hop if healthy AND relay still has fresh evidence
	// of reaching targetPub (never resurrect 1-hour-dead offline peers into permanent fake relay loops!).
	if len(excluded) == 0 && ps != nil && ps.relayedSession != nil && !ps.relayedSession.viaRelay.IsZero() &&
		now.Sub(ps.relayedSession.lastUsed) <= lsaTTL {
		rp := ps.relayedSession.viaRelay
		if rps, ok := e.peers[rp]; ok && e.isDirectNeighborRelayEligibleLocked(rps, now, 5*time.Second) {
			relayReachesTarget := false
			var hop2Loss float64
			if rc, okRC := ps.relayCandidates[rp]; okRC && now.Sub(rc.lastSeen) <= lsaTTL {
				relayReachesTarget = true
				hop2Loss = lossBPToFloat(rc.lossBP)
			} else if lsa, okL := e.lsas[rp]; okL && lsa != nil && now.Sub(lsa.receivedAt) <= lsaTTL && lsa.allowRelay {
				for _, ed := range lsa.edges {
					if ed.peerPub == targetPub {
						relayReachesTarget = true
						hop2Loss = lossBPToFloat(ed.lossBP)
						break
					}
				}
			}
			if relayReachesTarget {
				hop1Loss := e.peerDirectLossRateLocked(rps)
				rtt := rps.directRTTMs + 20
				score := effectiveEdgeCostMs(rps.directRTTMs, hop1Loss) + effectiveEdgeCostMs(20, hop2Loss)
				if e.isRelayPenalizedLocked(ps, rp, now) {
					score += relayBreakerPenaltyMs
				}
				return []crypto.Key{rp}, score, rtt, combinePathLoss(hop1Loss, hop2Loss)
			}
		}
	}
	return nil, 0, 0, 0
}

// isRelayPathHealthyLocked checks whether every hop of relayPath [R1, ..., Rk] -> targetPub
// is currently alive and unpenalized.
func (e *Engine) isRelayPathHealthyLocked(targetPub crypto.Key, relayPath []crypto.Key, now time.Time) bool {
	if len(relayPath) == 0 || len(relayPath) > MaxMultiHopRelays {
		return false
	}
	ps := e.peers[targetPub]
	for _, r := range relayPath {
		if e.isRelayPenalizedLocked(ps, r, now) {
			return false
		}
	}
	// First hop must have healthy direct session from self, and no relay in path may be PowerSave.
	for _, r := range relayPath {
		if rps := e.peers[r]; rps != nil && rps.peerPowerSave {
			return false
		}
	}
	r1 := relayPath[0]
	rps, ok := e.peers[r1]
	if !ok || !e.isDirectNeighborRelayEligibleLocked(rps, now, 0) {
		return false
	}
	if len(relayPath) == 1 {
		if ps != nil {
			if rc, okRC := ps.relayCandidates[r1]; okRC && now.Sub(rc.lastSeen) <= lsaTTL {
				return true
			}
		}
		if lsa, okL := e.lsas[r1]; okL && lsa != nil && now.Sub(lsa.receivedAt) <= lsaTTL && lsa.allowRelay {
			for _, ed := range lsa.edges {
				if ed.peerPub == targetPub {
					return true
				}
			}
		}
		return false
	}
	// Multi-hop: check LSA edges along R1 -> R2 -> ... -> Rk -> targetPub.
	allEdgesOK := true
	for i := 0; i < len(relayPath); i++ {
		cur := relayPath[i]
		var wantNext crypto.Key
		if i+1 < len(relayPath) {
			wantNext = relayPath[i+1]
		} else {
			wantNext = targetPub
		}
		lsa, okL := e.lsas[cur]
		if !okL || lsa == nil || now.Sub(lsa.receivedAt) > lsaTTL || !lsa.allowRelay || !lsa.multiHopCap {
			allEdgesOK = false
			break
		}
		found := false
		for _, ed := range lsa.edges {
			if ed.peerPub == wantNext {
				found = true
				break
			}
		}
		if !found {
			allEdgesOK = false
			break
		}
	}
	if allEdgesOK {
		return true
	}
	// Allow recently observed inbound multi-hop path during LSA convergence.
	if e.inboundMultiHopPaths != nil {
		if ent, ok := e.inboundMultiHopPaths[targetPub]; ok && now.Sub(ent.lastSeen) <= inboundMultiHopTTL && relayPathEqual(ent.relays, relayPath) {
			return true
		}
	}
	return false
}

// estimateRelayPathRTTLocked sums the estimated raw RTT along relayPath -> targetPub.
func (e *Engine) estimateRelayPathRTTLocked(targetPub crypto.Key, relayPath []crypto.Key, now time.Time) int64 {
	rawRTT, _, _ := e.estimateRelayPathMetricsLocked(targetPub, relayPath, now)
	return rawRTT
}

// estimateRelayPathMetricsLocked computes (rawRTTMs, compositeScoreMs, endToEndLossRate) along
// relayPath [R1, ..., Rk] -> targetPub using the exact same loss-aware edge cost & penalties
// as selectBestRelayPathWithLossLocked.
func (e *Engine) estimateRelayPathMetricsLocked(targetPub crypto.Key, relayPath []crypto.Key, now time.Time) (int64, int64, float64) {
	if len(relayPath) == 0 {
		return 0, 0, 0
	}
	ps := e.peers[targetPub]
	var totalRTT int64
	var totalScore int64
	surv := 1.0

	hop1RTT := int64(10)
	var hop1Loss float64
	var hop1NAT bool
	if rps, ok := e.peers[relayPath[0]]; ok && rps != nil {
		if rps.directRTTMs > 0 {
			hop1RTT = rps.directRTTMs
		}
		hop1Loss = e.peerDirectLossRateLocked(rps)
		hop1NAT = e.isPeerBehindNATForRoutingLocked(relayPath[0], rps, now)
	}
	totalRTT += hop1RTT
	totalScore += effectiveEdgeCostMs(hop1RTT, hop1Loss)
	if hop1NAT {
		totalScore += relayNATPenaltyMs
	}
	if e.isRelayPenalizedLocked(ps, relayPath[0], now) {
		totalScore += relayBreakerPenaltyMs
	}
	surv *= (1.0 - hop1Loss)

	for i := 0; i < len(relayPath); i++ {
		var next crypto.Key
		isFinal := i+1 == len(relayPath)
		if !isFinal {
			next = relayPath[i+1]
		} else {
			next = targetPub
		}
		hopRTT := int64(20)
		var hopLoss float64
		var hopNAT bool
		foundEdge := false
		if lsa, ok := e.lsas[relayPath[i]]; ok && lsa != nil && now.Sub(lsa.receivedAt) <= lsaTTL {
			for _, ed := range lsa.edges {
				if ed.peerPub == next && ed.rttMs > 0 {
					hopRTT = ed.rttMs
					hopLoss = lossBPToFloat(ed.lossBP)
					hopNAT = ed.nat
					foundEdge = true
					break
				}
			}
		}
		if !foundEdge && len(relayPath) == 1 && isFinal && ps != nil {
			if rc, okRC := ps.relayCandidates[relayPath[0]]; okRC && rc.rttMs > 0 {
				hopRTT = rc.rttMs
				hopLoss = lossBPToFloat(rc.lossBP)
			}
		}
		totalRTT += hopRTT
		totalScore += effectiveEdgeCostMs(hopRTT, hopLoss)
		if !isFinal {
			totalScore += multiHopCostMs
			nextBehindNAT := hopNAT
			if nextLSA, ok := e.lsas[next]; ok && nextLSA != nil && now.Sub(nextLSA.receivedAt) <= lsaTTL {
				nextBehindNAT = nextBehindNAT || nextLSA.behindNAT
			}
			if nextBehindNAT {
				totalScore += relayNATPenaltyMs
			}
			if e.isRelayPenalizedLocked(ps, next, now) {
				totalScore += relayBreakerPenaltyMs
			}
		}
		surv *= (1.0 - hopLoss)
	}
	pathLoss := 1.0 - surv
	if pathLoss < 0 {
		pathLoss = 0
	}
	return totalRTT, totalScore, pathLoss
}

// peerDirectLossAllLocked returns (blended, fast, slow) EWMA loss rates in [0, 1] for peer ps's
// primary direct link.
func (e *Engine) peerDirectLossAllLocked(ps *peerState) (blended, fast, slow float64) {
	if ps == nil {
		return 0, 0, 0
	}
	if ps.directSession != nil && ps.directPaths != nil {
		if dp := ps.directPaths[directPathKeyForSession(ps.directSession)]; dp != nil && dp.loss.hasSamples() {
			return dp.loss.rate(), dp.loss.fastRate(), dp.loss.slowRate()
		}
	}
	return ps.directLoss.rate(), ps.directLoss.fastRate(), ps.directLoss.slowRate()
}

// peerDirectLossRateLocked returns the effective EWMA loss rate [0, 1] of peer ps's primary direct link.
func (e *Engine) peerDirectLossRateLocked(ps *peerState) float64 {
	blended, _, _ := e.peerDirectLossAllLocked(ps)
	return blended
}

func (e *Engine) peerDirectLossBPLocked(ps *peerState) uint16 {
	return lossFloatToBP(e.peerDirectLossRateLocked(ps))
}

// estimateRelayPathWindowLossLocked computes end-to-end (fastLoss, slowLoss) in [0, 1] along
// relayPath [R1, ..., Rk] -> targetPub using per-edge fast/slow loss metrics (falling back to blended loss).
func (e *Engine) estimateRelayPathWindowLossLocked(targetPub crypto.Key, relayPath []crypto.Key, now time.Time) (fastLoss, slowLoss float64) {
	if len(relayPath) == 0 {
		return 0, 0
	}
	ps := e.peers[targetPub]
	survFast, survSlow := 1.0, 1.0
	if rps, ok := e.peers[relayPath[0]]; ok && rps != nil {
		_, f1, s1 := e.peerDirectLossAllLocked(rps)
		survFast *= (1.0 - f1)
		survSlow *= (1.0 - s1)
	}
	for i := 0; i < len(relayPath); i++ {
		var next crypto.Key
		isFinal := i+1 == len(relayPath)
		if !isFinal {
			next = relayPath[i+1]
		} else {
			next = targetPub
		}
		var hf, hs float64
		foundEdge := false
		if lsa, ok := e.lsas[relayPath[i]]; ok && lsa != nil && now.Sub(lsa.receivedAt) <= lsaTTL {
			for _, ed := range lsa.edges {
				if ed.peerPub == next && ed.rttMs > 0 {
					if ed.lossFastBP > 0 || ed.lossSlowBP > 0 {
						hf = lossBPToFloat(ed.lossFastBP)
						hs = lossBPToFloat(ed.lossSlowBP)
					} else {
						hf = lossBPToFloat(ed.lossBP)
						hs = hf
					}
					foundEdge = true
					break
				}
			}
		}
		if !foundEdge && len(relayPath) == 1 && isFinal && ps != nil {
			if rc, okRC := ps.relayCandidates[relayPath[0]]; okRC && rc.rttMs > 0 {
				if rc.lossFastBP > 0 || rc.lossSlowBP > 0 {
					hf = lossBPToFloat(rc.lossFastBP)
					hs = lossBPToFloat(rc.lossSlowBP)
				} else {
					hf = lossBPToFloat(rc.lossBP)
					hs = hf
				}
			}
		}
		survFast *= (1.0 - hf)
		survSlow *= (1.0 - hs)
	}
	fastLoss = 1.0 - survFast
	slowLoss = 1.0 - survSlow
	if fastLoss < 0 {
		fastLoss = 0
	}
	if slowLoss < 0 {
		slowLoss = 0
	}
	return fastLoss, slowLoss
}

func (e *Engine) recordInboundMultiHopPathLocked(remotePub crypto.Key, relays []crypto.Key, now time.Time) {
	if remotePub.IsZero() || len(relays) == 0 || len(relays) > MaxMultiHopRelays {
		return
	}
	if e.inboundMultiHopPaths == nil {
		e.inboundMultiHopPaths = make(map[crypto.Key]inboundPathEntry)
	}
	e.inboundMultiHopPaths[remotePub] = inboundPathEntry{
		relays:   cloneKeySlice(relays),
		lastSeen: now,
	}
}

// resolveRelayCtrlPathLocked chooses the relay path [R1, ..., Rk] for sending a control packet
// to destPub starting via relayPub (when non-zero).
// Returns a 1-hop slice [relayPub] when relayPub directly reaches destPub, or a multi-hop slice
// [relayPub, ..., Rk] when multi-hop is required.
func (e *Engine) resolveRelayCtrlPathLocked(relayPub crypto.Key, destPub crypto.Key, now time.Time) []crypto.Key {
	ps := e.peers[destPub]

	// Verify relayPub actually has a live direct session; if not (e.g. gossip arrived via a relayed peer),
	// clear relayPub so we resolve a valid path starting from one of our real direct neighbors!
	if !relayPub.IsZero() {
		rps := e.peers[relayPub]
		if rps == nil || rps.directSession == nil || rps.directSession.sess == nil || rps.directSession.sess.IsExpired() {
			relayPub = crypto.Key{}
		}
	}

	// 1. If relayPub directly reaches destPub (fresh 1-hop candidate or fresh LSA edge), use 1-hop!
	if !relayPub.IsZero() {
		if ps != nil {
			if rc, ok := ps.relayCandidates[relayPub]; ok && now.Sub(rc.lastSeen) <= lsaTTL {
				return []crypto.Key{relayPub}
			}
		}
		if lsa, ok := e.lsas[relayPub]; ok && lsa != nil && now.Sub(lsa.receivedAt) <= lsaTTL && lsa.allowRelay {
			for _, ed := range lsa.edges {
				if ed.peerPub == destPub {
					return []crypto.Key{relayPub}
				}
			}
		}
	}

	// 2. Active multi-hop path matching relayPub.
	if ps != nil && len(ps.activeRelayPath) >= 2 && (relayPub.IsZero() || ps.activeRelayPath[0] == relayPub) {
		return cloneKeySlice(ps.activeRelayPath)
	}

	// 3. Recently observed inbound multi-hop path matching relayPub.
	if e.inboundMultiHopPaths != nil {
		if ent, ok := e.inboundMultiHopPaths[destPub]; ok && now.Sub(ent.lastSeen) <= inboundMultiHopTTL && len(ent.relays) >= 2 {
			if relayPub.IsZero() || ent.relays[0] == relayPub {
				return cloneKeySlice(ent.relays)
			}
		}
	}

	// 4. Dijkstra best path (preferring one starting with relayPub if available).
	bestPath, _, _ := e.selectBestRelayPathLocked(destPub, now)
	if len(bestPath) >= 2 && (relayPub.IsZero() || bestPath[0] == relayPub) {
		return bestPath
	}
	if len(bestPath) >= 1 && relayPub.IsZero() {
		return bestPath
	}

	// 5. Fallback to 1-hop via relayPub (updated relayPub can still forward via its own multi-hop table).
	if !relayPub.IsZero() {
		return []crypto.Key{relayPub}
	}
	return nil
}

// sendRelayCtrlPath sends rawNoise to destPub along relayPath [R1, ..., Rk].
// For 1-hop, uses legacy FrameRelayCtrlForward (100% backward compatible).
// For >=2 hops, uses FrameMultiHopCtrl.
func (e *Engine) sendRelayCtrlPath(relayPath []crypto.Key, destPub crypto.Key, rawNoise []byte) bool {
	if len(relayPath) == 0 || destPub.IsZero() || len(rawNoise) == 0 {
		return false
	}
	if len(relayPath) == 1 {
		frame := encodeRelayFrame(FrameRelayCtrlForward, destPub, rawNoise)
		return e.sendRawFrameToPeer(relayPath[0], frame, true)
	}
	fullPath := make([]crypto.Key, 0, len(relayPath)+1)
	fullPath = append(fullPath, relayPath...)
	fullPath = append(fullPath, destPub)
	frame, err := encodeMultiHopCtrlFrame(0, e.wgMgr.PublicKey(), fullPath, rawNoise)
	if err != nil {
		return false
	}
	return e.sendRawFrameToPeer(relayPath[0], frame, true)
}

// handleMultiHopCtrl processes an inbound FrameMultiHopCtrl (0x19) from authenticated direct peer `fromPub`.
func (e *Engine) handleMultiHopCtrl(fromPub crypto.Key, frame []byte) {
	hopIdx, origSrcPub, path, noisePkt, err := decodeMultiHopCtrlFrame(frame)
	if err != nil || len(noisePkt) == 0 {
		return
	}
	selfPub := e.wgMgr.PublicKey()
	if path[hopIdx] != selfPub {
		return
	}
	// Strictly authenticate immediate upstream hop to prevent spoofing/reflection!
	expectedPrev := origSrcPub
	if hopIdx > 0 {
		expectedPrev = path[hopIdx-1]
	}
	if fromPub != expectedPrev {
		return
	}

	now := time.Now()
	lastIdx := len(path) - 1

	// Case 1: We are the final destination B!
	if int(hopIdx) == lastIdx {
		if origSrcPub == selfPub {
			return
		}
		// Reverse relay prefix [R_k, ..., R_1] so we can immediately reply along the reverse chain!
		revRelays := make([]crypto.Key, lastIdx)
		for i := 0; i < lastIdx; i++ {
			revRelays[i] = path[lastIdx-1-i]
		}
		e.mu.Lock()
		e.recordInboundMultiHopPathLocked(origSrcPub, revRelays, now)
		e.mu.Unlock()

		// Dispatch identically to FrameRelayCtrlDeliver (with viaRelay = fromPub = R_k).
		if noisePkt[0] == crypto.PacketTransportData {
			e.handleNoisePacket(nil, fromPub, origSrcPub, noisePkt)
		} else {
			pktCopy := append([]byte(nil), noisePkt...)
			relayCopy := fromPub
			srcPubCopy := origSrcPub
			e.submitHandshakeTask(func() {
				e.handleNoisePacket(nil, relayCopy, srcPubCopy, pktCopy)
			})
		}
		return
	}

	// Case 2: We are an intermediate relay R_i.
	if !e.cfg.AllowRelay {
		return
	}
	nextHop := path[int(hopIdx)+1]
	destPub := path[lastIdx]

	// Record reverse path hint so if final destination B is a legacy 1-hop node that replies via
	// FrameRelayCtrlForward(dest=origSrcPub), we can wrap B's reply back along [R_{i-1}, ..., R_1, origSrcPub]!
	if int(hopIdx) > 0 {
		revToOrig := make([]crypto.Key, int(hopIdx))
		for i := 0; i < int(hopIdx); i++ {
			revToOrig[i] = path[int(hopIdx)-1-i]
		}
		e.mu.Lock()
		if e.reverseCtrlHints == nil {
			e.reverseCtrlHints = make(map[reverseCtrlHintKey]reverseCtrlHint)
		}
		if len(e.reverseCtrlHints) < maxReverseCtrlHints {
			e.reverseCtrlHints[reverseCtrlHintKey{origSrcPub: destPub, destPub: origSrcPub}] = reverseCtrlHint{
				returnRelays: revToOrig,
				lastSeen:     now,
			}
		}
		e.mu.Unlock()
	}

	// If nextHop is the final destination B and B does not advertise MultiHopCap,
	// auto-downgrade to legacy FrameRelayCtrlDeliver (0x14) for seamless backward compatibility!
	if int(hopIdx)+1 == lastIdx {
		e.mu.Lock()
		destPS := e.peers[nextHop]
		destMultiHop := destPS != nil && destPS.multiHopCap
		if !destMultiHop {
			if lsa, ok := e.lsas[nextHop]; ok && lsa != nil && now.Sub(lsa.receivedAt) <= lsaTTL && lsa.multiHopCap {
				destMultiHop = true
			}
		}
		e.mu.Unlock()
		if !destMultiHop {
			deliver := encodeRelayFrame(FrameRelayCtrlDeliver, origSrcPub, noisePkt)
			if e.sendRawFrameToPeer(nextHop, deliver, true) {
				e.relayForwarded.Add(1)
			}
			return
		}
	}

	nextFrame, err := encodeMultiHopCtrlFrame(hopIdx+1, origSrcPub, path, noisePkt)
	if err != nil {
		return
	}
	if e.sendRawFrameToPeer(nextHop, nextFrame, true) {
		e.relayForwarded.Add(1)
	}
}

// forwardLegacyRelayCtrlMultiHop is called when a relay receives legacy FrameRelayCtrlForward(destPub)
// from `fromPub` (e.g. a legacy 1-hop destination replying) and has no direct session to destPub.
func (e *Engine) forwardLegacyRelayCtrlMultiHop(fromPub crypto.Key, destPub crypto.Key, noisePkt []byte) bool {
	if !e.cfg.AllowRelay || fromPub.IsZero() || destPub.IsZero() || fromPub == destPub || destPub == e.wgMgr.PublicKey() {
		return false
	}
	now := time.Now()
	var relays []crypto.Key
	e.mu.Lock()
	if e.reverseCtrlHints != nil {
		if h, ok := e.reverseCtrlHints[reverseCtrlHintKey{origSrcPub: fromPub, destPub: destPub}]; ok && now.Sub(h.lastSeen) <= reverseCtrlHintTTL && len(h.returnRelays) > 0 {
			relays = cloneKeySlice(h.returnRelays)
		}
	}
	if len(relays) == 0 {
		best, _, _ := e.selectBestRelayPathLocked(destPub, now)
		if len(best) > 0 && best[0] != fromPub {
			relays = best
		}
	}
	e.mu.Unlock()
	if len(relays) == 0 || len(relays) > MaxMultiHopRelays {
		return false
	}
	for _, r := range relays {
		if r == fromPub || r == destPub || r == e.wgMgr.PublicKey() {
			return false
		}
	}
	// When WE are forwarding on behalf of legacy `fromPub`, prepend selfPub to path and send hopIdx=1
	// so R1 sees expectedPrev == path[0] == selfPub == authenticated direct sender!
	if len(relays)+2 > MaxMultiHopPathLen {
		return false
	}
	fullPathWithSelf := make([]crypto.Key, 0, len(relays)+2)
	fullPathWithSelf = append(fullPathWithSelf, e.wgMgr.PublicKey())
	fullPathWithSelf = append(fullPathWithSelf, relays...)
	fullPathWithSelf = append(fullPathWithSelf, destPub)
	frame, err := encodeMultiHopCtrlFrame(1, fromPub, fullPathWithSelf, noisePkt)
	if err != nil {
		return false
	}
	if e.sendRawFrameToPeer(relays[0], frame, true) {
		e.relayForwarded.Add(1)
		return true
	}
	return false
}

// requestRelayCircuitPath opens/refreshes a constant-+5B relay circuit along relayPath [R1, ..., Rk] -> destPub.
// For 1-hop paths, delegates to legacy requestRelayCircuit (MsgRelayCircuitOpen).
// For >=2 hops, initiates recursive hop-by-hop MsgRelayCircuitBuild stitching!
func (e *Engine) requestRelayCircuitPath(relayPath []crypto.Key, destPub crypto.Key) {
	if len(relayPath) == 0 || len(relayPath) > MaxMultiHopRelays || destPub.IsZero() || destPub == e.wgMgr.PublicKey() {
		return
	}
	if len(relayPath) == 1 {
		e.requestRelayCircuit(relayPath[0], destPub)
		return
	}
	firstRelay := relayPath[0]
	now := time.Now()
	key := txRelayCircuitKey{relayPub: firstRelay, destPub: destPub}

	e.mu.Lock()
	tc, ok := e.txRelayCircuits[key]
	if ok && now.Sub(tc.lastReqAt) < 2*time.Second {
		e.mu.Unlock()
		return
	}
	if !ok {
		if len(e.txRelayCircuits) >= maxRelayCircuitsHosted {
			e.mu.Unlock()
			return
		}
		tc = &txRelayCircuit{}
		e.txRelayCircuits[key] = tc
	}
	tc.lastReqAt = now
	reqID := e.circuitReqSeq.Add(1)
	if e.pendingCircuitBuilds == nil {
		e.pendingCircuitBuilds = make(map[uint64]*pendingCircuitBuild)
	}
	if len(e.pendingCircuitBuilds) < maxPendingCircuitBuilds {
		e.pendingCircuitBuilds[reqID] = &pendingCircuitBuild{
			origSrcPub: e.wgMgr.PublicKey(),
			destPub:    destPub,
			nextHopPub: firstRelay,
			createdAt:  now,
		}
	}
	e.mu.Unlock()

	pathStr := make([]string, 0, len(relayPath)+1)
	for _, r := range relayPath {
		pathStr = append(pathStr, r.Base64())
	}
	pathStr = append(pathStr, destPub.Base64())

	e.sendDirectControlToPeer(firstRelay, &ControlMsg{
		Type:         MsgRelayCircuitBuild,
		OrigSrcPub:   e.wgMgr.PublicKey().Base64(),
		PeerPub:      destPub.Base64(),
		Path:         pathStr,
		HopIndex:     0,
		CircuitReqID: reqID,
	})
}

// handleRelayCircuitBuild processes hop-by-hop constant-+5B multi-hop circuit stitching.
func (e *Engine) handleRelayCircuitBuild(fromPub crypto.Key, msg *ControlMsg) {
	if !e.cfg.AllowRelay || msg.OrigSrcPub == "" || msg.CircuitReqID == 0 {
		return
	}
	if len(msg.Path) < 3 || len(msg.Path) > MaxMultiHopPathLen {
		return
	}
	if msg.HopIndex < 0 || msg.HopIndex >= len(msg.Path)-1 {
		return
	}
	origSrcPub, err := crypto.ParseKey(msg.OrigSrcPub)
	if err != nil || origSrcPub.IsZero() {
		return
	}
	pathKeys := make([]crypto.Key, len(msg.Path))
	for i, s := range msg.Path {
		k, err := crypto.ParseKey(s)
		if err != nil || k.IsZero() || k == origSrcPub {
			return
		}
		for j := 0; j < i; j++ {
			if pathKeys[j] == k {
				return
			}
		}
		pathKeys[i] = k
	}
	selfPub := e.wgMgr.PublicKey()
	if pathKeys[msg.HopIndex] != selfPub {
		return
	}
	expectedPrev := origSrcPub
	if msg.HopIndex > 0 {
		expectedPrev = pathKeys[msg.HopIndex-1]
	}
	if fromPub != expectedPrev {
		return
	}
	nextHop := pathKeys[msg.HopIndex+1]
	destPub := pathKeys[len(pathKeys)-1]

	// Both immediate neighbors (prevHop and nextHop) MUST be registered authenticated direct peers!
	if _, ok := e.reg.GetByPubKey(fromPub.Base64()); !ok {
		return
	}
	if _, ok := e.reg.GetByPubKey(nextHop.Base64()); !ok {
		return
	}

	now := time.Now()
	isFinalRelay := msg.HopIndex == len(pathKeys)-2

	if isFinalRelay {
		// Final relay R_k: allocate (fwdID -> dlvID), bind dest B with standard MsgRelayCircuitBind,
		// and return fwdID upstream in MsgRelayCircuitBuildAck!
		key := relayCircuitKey{srcPub: origSrcPub, destPub: destPub}
		var fwdID, dlvID uint32
		e.mu.Lock()
		prevPS, okPrev := e.peers[fromPub]
		nextPS, okNext := e.peers[nextHop]
		if !okPrev || !okNext ||
			prevPS.directSession == nil || prevPS.directSession.sess == nil || prevPS.directSession.sess.IsExpired() ||
			nextPS.directSession == nil || nextPS.directSession.sess == nil || nextPS.directSession.sess.IsExpired() {
			e.mu.Unlock()
			return
		}
		c, exists := e.hostedCircuits[key]
		if exists && c != nil {
			c.prevHopPub = fromPub
			c.nextHopPub = nextHop
			c.outTag = crypto.PacketRawRelayDlv
			c.expiresAt = now.Add(relayCircuitTTL)
			if c.outID == 0 || now.Sub(c.rotatedAt) >= relayCircuitRotateIntv {
				e.rotateHostedCircuitLocked(c, now, false)
			}
			fwdID = c.fwdID
			dlvID = c.outID
		} else {
			if len(e.hostedCircuits) >= maxRelayCircuitsHosted {
				e.mu.Unlock()
				return
			}
			peerCount := 0
			for _, hc := range e.hostedCircuits {
				if hc.prevHopPub == fromPub {
					peerCount++
				}
			}
			if peerCount >= maxRelayCircuitsPerPeer {
				e.mu.Unlock()
				return
			}
			fwdID = e.randCircuitIDLocked(true, destPub)
			dlvID = e.randCircuitIDLocked(false, destPub)
			if fwdID == 0 || dlvID == 0 {
				e.mu.Unlock()
				return
			}
			c = &hostedRelayCircuit{
				srcPub:     origSrcPub,
				destPub:    destPub,
				prevHopPub: fromPub,
				nextHopPub: nextHop,
				outTag:     crypto.PacketRawRelayDlv,
				fwdID:      fwdID,
				outID:      dlvID,
				createdAt:  now,
				rotatedAt:  now,
				expiresAt:  now.Add(relayCircuitTTL),
			}
			e.hostedCircuits[key] = c
			e.hostedCircuitByFwdID[fwdID] = c
		}
		e.mu.Unlock()

		// Bind receiver B FIRST, then return fwdID upstream so B already knows dlvID!
		e.sendDirectControlToPeer(destPub, &ControlMsg{
			Type:      MsgRelayCircuitBind,
			PeerPub:   origSrcPub.Base64(),
			CircuitID: dlvID,
		})
		e.sendDirectControlToPeer(fromPub, &ControlMsg{
			Type:         MsgRelayCircuitBuildAck,
			OrigSrcPub:   origSrcPub.Base64(),
			PeerPub:      destPub.Base64(),
			CircuitReqID: msg.CircuitReqID,
			CircuitID:    fwdID,
		})
		return
	}

	// Intermediate relay R_i: forward MsgRelayCircuitBuild to nextHop (R_{i+1}) and await BuildAck.
	e.mu.Lock()
	prevPS, okPrev := e.peers[fromPub]
	nextPS, okNext := e.peers[nextHop]
	if !okPrev || !okNext ||
		prevPS.directSession == nil || prevPS.directSession.sess == nil || prevPS.directSession.sess.IsExpired() ||
		nextPS.directSession == nil || nextPS.directSession.sess == nil || nextPS.directSession.sess.IsExpired() {
		e.mu.Unlock()
		return
	}
	if e.pendingCircuitBuilds == nil {
		e.pendingCircuitBuilds = make(map[uint64]*pendingCircuitBuild)
	}
	if len(e.pendingCircuitBuilds) >= maxPendingCircuitBuilds {
		e.mu.Unlock()
		return
	}
	downReqID := e.circuitReqSeq.Add(1)
	e.pendingCircuitBuilds[downReqID] = &pendingCircuitBuild{
		upstreamPub:   fromPub,
		upstreamReqID: msg.CircuitReqID,
		origSrcPub:    origSrcPub,
		destPub:       destPub,
		nextHopPub:    nextHop,
		createdAt:     now,
	}
	e.mu.Unlock()

	e.sendDirectControlToPeer(nextHop, &ControlMsg{
		Type:         MsgRelayCircuitBuild,
		OrigSrcPub:   msg.OrigSrcPub,
		PeerPub:      destPub.Base64(),
		Path:         msg.Path,
		HopIndex:     msg.HopIndex + 1,
		CircuitReqID: downReqID,
	})
}

// handleRelayCircuitBuildAck stitches intermediate label swaps (0x0B -> 0x0B) on the return path
// and completes circuit installation at the originator A.
func (e *Engine) handleRelayCircuitBuildAck(fromPub crypto.Key, msg *ControlMsg) {
	if msg.CircuitID == 0 || msg.CircuitReqID == 0 {
		return
	}
	now := time.Now()
	e.mu.Lock()
	pb, ok := e.pendingCircuitBuilds[msg.CircuitReqID]
	if !ok || pb == nil || pb.nextHopPub != fromPub || now.Sub(pb.createdAt) > circuitBuildTTL {
		e.mu.Unlock()
		return
	}
	delete(e.pendingCircuitBuilds, msg.CircuitReqID)

	// Originator A: install txRelayCircuit for (firstRelay, destPub)!
	if pb.upstreamPub.IsZero() {
		key := txRelayCircuitKey{relayPub: fromPub, destPub: pb.destPub}
		tc, exists := e.txRelayCircuits[key]
		if !exists {
			if len(e.txRelayCircuits) >= maxRelayCircuitsHosted {
				e.mu.Unlock()
				return
			}
			tc = &txRelayCircuit{}
			e.txRelayCircuits[key] = tc
		}
		tc.fwdID = msg.CircuitID
		tc.updatedAt = now
		e.mu.Unlock()
		return
	}

	// Intermediate relay R_i: install/refresh label-swap hosted circuit (0x0B fwdID -> 0x0B msg.CircuitID).
	key := relayCircuitKey{srcPub: pb.origSrcPub, destPub: pb.destPub}
	var fwdID uint32
	c, exists := e.hostedCircuits[key]
	if exists && c != nil {
		c.prevHopPub = pb.upstreamPub
		c.nextHopPub = pb.nextHopPub
		c.outTag = crypto.PacketRawRelayFwd
		c.outID = msg.CircuitID
		c.expiresAt = now.Add(relayCircuitTTL)
		if now.Sub(c.rotatedAt) >= relayCircuitRotateIntv {
			e.rotateHostedCircuitLocked(c, now, false)
		}
		fwdID = c.fwdID
	} else {
		if len(e.hostedCircuits) >= maxRelayCircuitsHosted {
			e.mu.Unlock()
			return
		}
		peerCount := 0
		for _, hc := range e.hostedCircuits {
			if hc.prevHopPub == pb.upstreamPub {
				peerCount++
			}
		}
		if peerCount >= maxRelayCircuitsPerPeer {
			e.mu.Unlock()
			return
		}
		fwdID = e.randCircuitIDLocked(true, pb.destPub)
		if fwdID == 0 {
			e.mu.Unlock()
			return
		}
		c = &hostedRelayCircuit{
			srcPub:     pb.origSrcPub,
			destPub:    pb.destPub,
			prevHopPub: pb.upstreamPub,
			nextHopPub: pb.nextHopPub,
			outTag:     crypto.PacketRawRelayFwd,
			fwdID:      fwdID,
			outID:      msg.CircuitID,
			createdAt:  now,
			rotatedAt:  now,
			expiresAt:  now.Add(relayCircuitTTL),
		}
		e.hostedCircuits[key] = c
		e.hostedCircuitByFwdID[fwdID] = c
	}
	upstreamPub := pb.upstreamPub
	upstreamReqID := pb.upstreamReqID
	origSrcPub := pb.origSrcPub
	destPub := pb.destPub
	e.mu.Unlock()

	e.sendDirectControlToPeer(upstreamPub, &ControlMsg{
		Type:         MsgRelayCircuitBuildAck,
		OrigSrcPub:   origSrcPub.Base64(),
		PeerPub:      destPub.Base64(),
		CircuitReqID: upstreamReqID,
		CircuitID:    fwdID,
	})
}

func (e *Engine) cleanupMultiHopLocked(now time.Time) {
	selfPub := e.wgMgr.PublicKey()
	for k, lsa := range e.lsas {
		if k != selfPub && now.Sub(lsa.receivedAt) > lsaTTL {
			delete(e.lsas, k)
		}
	}
	for id, pb := range e.pendingCircuitBuilds {
		if now.Sub(pb.createdAt) > circuitBuildTTL {
			delete(e.pendingCircuitBuilds, id)
		}
	}
	for k, ent := range e.inboundMultiHopPaths {
		if now.Sub(ent.lastSeen) > inboundMultiHopTTL {
			delete(e.inboundMultiHopPaths, k)
		}
	}
	for k, h := range e.reverseCtrlHints {
		if now.Sub(h.lastSeen) > reverseCtrlHintTTL {
			delete(e.reverseCtrlHints, k)
		}
	}
	for _, ps := range e.peers {
		e.clearExpiredRelayPenaltiesLocked(ps, now)
	}
}

func logRelaySwitch(action string, pk crypto.Key, ip string, path []crypto.Key, detail string) {
	log.Printf("[link] peer=%s (%s) %s relay:%s (%s)",
		pk.Short(), ip, action, formatRelayPathShort(path), detail)
}
