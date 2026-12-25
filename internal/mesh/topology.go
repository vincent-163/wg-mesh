package mesh

import (
	"sort"
	"strings"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

// TopologySnapshot is returned by the local Unix domain socket API (`/topology`).
// It is strictly passive/read-only: it only serializes already-observed in-memory state
// (StatusSnapshot + LSA peer-to-peer edges + shortest/best-relay paths) without sending
// any network packets or mutating engine state.
type TopologySnapshot struct {
	StatusSnapshot
	TimestampUnixMs int64             `json:"timestamp_unix_ms"`
	LocalBehindNAT  bool              `json:"local_behind_nat"`
	LocalAllowRelay bool              `json:"local_allow_relay"`
	PeerRoutes      []PeerRouteInfo   `json:"peer_routes"`
	LSANodes        []LSANodeSnapshot `json:"lsa_nodes"`
	PeerEdges       []TopologyEdge    `json:"peer_edges"`
}

// PeerRouteInfo describes the current path, best relay path, and shortest known route
// from the local node to a peer using strictly passive in-memory state.
type PeerRouteInfo struct {
	PublicKey       string   `json:"public_key"`
	IP              string   `json:"ip"`
	Hostname        string   `json:"hostname,omitempty"`
	BehindNAT       bool     `json:"behind_nat,omitempty"`
	AllowRelay      bool     `json:"allow_relay,omitempty"`
	MultiHopCap     bool     `json:"multi_hop_cap,omitempty"`
	CurrentMode         string   `json:"current_mode"`
	CurrentRTTMs        int64    `json:"current_rtt_ms"`
	CurrentLossPct      float64  `json:"current_loss_pct,omitempty"`
	CurrentLossFastPct  float64  `json:"current_loss_fast_pct,omitempty"`
	CurrentLossSlowPct  float64  `json:"current_loss_slow_pct,omitempty"`
	CurrentEffRTTMs     int64    `json:"current_eff_rtt_ms,omitempty"`
	CurrentBwFastBps    uint64   `json:"current_bw_fast_bps,omitempty"`
	CurrentBwSlowBps    uint64   `json:"current_bw_slow_bps,omitempty"`
	CurrentRxBwFastBps  uint64   `json:"current_rx_bw_fast_bps,omitempty"`
	CurrentTxBwFastBps  uint64   `json:"current_tx_bw_fast_bps,omitempty"`
	CurrentRxBwSlowBps  uint64   `json:"current_rx_bw_slow_bps,omitempty"`
	CurrentTxBwSlowBps  uint64   `json:"current_tx_bw_slow_bps,omitempty"`
	CurrentPath         []string `json:"current_path"`
	CurrentPathHost     []string `json:"current_path_host"`
	BestRelayPath       []string `json:"best_relay_path,omitempty"`
	BestRelayHost       []string `json:"best_relay_host,omitempty"`
	BestRelayRTTMs      int64    `json:"best_relay_rtt_ms,omitempty"`
	BestRelayLossPct    float64  `json:"best_relay_loss_pct,omitempty"`
	BestRelayScore      int64    `json:"best_relay_score_ms,omitempty"`
	ShortestType        string   `json:"shortest_type"` // "direct", "direct-nat", "direct-tls", "relay", "offline"
	ShortestRTTMs       int64    `json:"shortest_rtt_ms"`
	ShortestLossPct     float64  `json:"shortest_loss_pct,omitempty"`
	ShortestLossFastPct float64  `json:"shortest_loss_fast_pct,omitempty"`
	ShortestLossSlowPct float64  `json:"shortest_loss_slow_pct,omitempty"`
	ShortestEffRTTMs    int64    `json:"shortest_eff_rtt_ms,omitempty"`
	ShortestPath        []string `json:"shortest_path"`
	ShortestHosts       []string `json:"shortest_hosts"`
}

// LSANodeSnapshot is a read-only view of a node's cached Link-State Advertisement.
type LSANodeSnapshot struct {
	PublicKey   string            `json:"public_key"`
	IP          string            `json:"ip,omitempty"`
	Hostname    string            `json:"hostname,omitempty"`
	Seq         uint64            `json:"seq"`
	AllowRelay  bool              `json:"allow_relay"`
	MultiHopCap bool              `json:"multi_hop_cap"`
	BehindNAT   bool              `json:"behind_nat"`
	AgeSeconds  int64             `json:"age_seconds"`
	Edges       []LSAEdgeSnapshot `json:"edges"`
}

// LSAEdgeSnapshot represents a directed neighbor latency, loss & bandwidth advertised in a node's LSA.
type LSAEdgeSnapshot struct {
	PeerPub     string  `json:"peer_pub"`
	PeerIP      string  `json:"peer_ip,omitempty"`
	PeerHost    string  `json:"peer_host,omitempty"`
	RTTMs       int64   `json:"rtt_ms"`
	LossPct     float64 `json:"loss_pct,omitempty"`
	LossFastPct float64 `json:"loss_fast_pct,omitempty"`
	LossSlowPct float64 `json:"loss_slow_pct,omitempty"`
	BwFastBps   uint64  `json:"bw_fast_bps,omitempty"`
	BwSlowBps   uint64  `json:"bw_slow_bps,omitempty"`
	EffRTTMs    int64   `json:"eff_rtt_ms,omitempty"`
	NAT         bool    `json:"nat,omitempty"`
}

// TopologyEdge is a deduplicated peer-to-peer latency/loss/bandwidth edge derived passively from local
// measurements, received LSAs, and 1-hop relay candidates.
type TopologyEdge struct {
	FromPub         string  `json:"from_pub"`
	FromIP          string  `json:"from_ip,omitempty"`
	FromHost        string  `json:"from_host,omitempty"`
	ToPub           string  `json:"to_pub"`
	ToIP            string  `json:"to_ip,omitempty"`
	ToHost          string  `json:"to_host,omitempty"`
	RTTMs           int64   `json:"rtt_ms"`
	RTTForward      int64   `json:"rtt_forward_ms,omitempty"`
	RTTReverse      int64   `json:"rtt_reverse_ms,omitempty"`
	LossPct         float64 `json:"loss_pct,omitempty"`
	LossForward     float64 `json:"loss_forward_pct,omitempty"`
	LossReverse     float64 `json:"loss_reverse_pct,omitempty"`
	LossFastPct     float64 `json:"loss_fast_pct,omitempty"`
	LossFastForward float64 `json:"loss_fast_forward_pct,omitempty"`
	LossFastReverse float64 `json:"loss_fast_reverse_pct,omitempty"`
	LossSlowPct     float64 `json:"loss_slow_pct,omitempty"`
	LossSlowForward float64 `json:"loss_slow_forward_pct,omitempty"`
	LossSlowReverse float64 `json:"loss_slow_reverse_pct,omitempty"`
	BwFastBps       uint64  `json:"bw_fast_bps,omitempty"`
	BwFastForward   uint64  `json:"bw_fast_forward_bps,omitempty"`
	BwFastReverse   uint64  `json:"bw_fast_reverse_bps,omitempty"`
	BwSlowBps       uint64  `json:"bw_slow_bps,omitempty"`
	BwSlowForward   uint64  `json:"bw_slow_forward_bps,omitempty"`
	BwSlowReverse   uint64  `json:"bw_slow_reverse_bps,omitempty"`
	EffRTTMs        int64   `json:"eff_rtt_ms,omitempty"`
	NAT             bool    `json:"nat,omitempty"`
	Source          string  `json:"source"` // "local" | "lsa" | "relay_candidate"
	AgeSeconds      int64   `json:"age_seconds"`
}

// Topology returns a passive, side-effect-free snapshot of the mesh topology,
// including peer-to-peer latencies and shortest paths computed purely from in-memory state.
func (e *Engine) Topology() TopologySnapshot {
	now := time.Now()
	status := e.Status()

	selfPub := e.wgMgr.PublicKey()
	selfPubB64 := selfPub.Base64()

	// Build pubkey -> (IP, Hostname) lookup table from status & registry.
	type nodeLabel struct {
		ip   string
		host string
	}
	labels := make(map[string]nodeLabel, len(status.Peers)+1)
	labels[selfPubB64] = nodeLabel{ip: status.LocalIP, host: status.Hostname}
	for _, p := range status.Peers {
		labels[p.PublicKey] = nodeLabel{ip: p.IP, host: p.Hostname}
	}
	for _, b := range e.reg.ListBindings() {
		if _, ok := labels[b.PublicKey]; !ok {
			labels[b.PublicKey] = nodeLabel{ip: b.IP, host: b.Hostname}
		}
	}

	labelOf := func(pubB64 string) (string, string) {
		if lb, ok := labels[pubB64]; ok {
			h := lb.host
			if h == "" {
				h = lb.ip
			}
			return lb.ip, h
		}
		short := pubB64
		if len(short) > 12 {
			short = short[:12]
		}
		return short, short
	}

	e.mu.Lock()
	localBehindNAT := e.isLocalBehindNATLocked()
	localAllowRelay := e.cfg.AllowRelay

	// Build passive edge map for deduplicated PeerEdges and pure-RTT shortest path calculation.
	type edgePairKey struct {
		a string
		b string
	}
	type edgeAccum struct {
		edge TopologyEdge
		prio int // 3=local, 2=lsa, 1=relay_candidate
	}
	edgeMap := make(map[edgePairKey]*edgeAccum)

	upsertDirectedEdge := func(fromPub, toPub string, rttMs int64, lossRate, lossFastRate, lossSlowRate float64, bwFastBps, bwSlowBps uint64, nat bool, source string, ageSec int64, prio int) {
		if fromPub == "" || toPub == "" || fromPub == toPub || rttMs <= 0 {
			return
		}
		lossPct := lossFloatToPct1(lossRate)
		lossFastPct := lossFloatToPct1(lossFastRate)
		lossSlowPct := lossFloatToPct1(lossSlowRate)
		a, b := fromPub, toPub
		forward := true
		if a > b {
			a, b = b, a
			forward = false
		}
		k := edgePairKey{a: a, b: b}
		acc, ok := edgeMap[k]
		if !ok {
			aIP, aHost := labelOf(a)
			bIP, bHost := labelOf(b)
			te := TopologyEdge{
				FromPub:     a,
				FromIP:      aIP,
				FromHost:    aHost,
				ToPub:       b,
				ToIP:        bIP,
				ToHost:      bHost,
				RTTMs:       rttMs,
				LossPct:     lossPct,
				LossFastPct: lossFastPct,
				LossSlowPct: lossSlowPct,
				BwFastBps:   bwFastBps,
				BwSlowBps:   bwSlowBps,
				EffRTTMs:    effectiveEdgeCostMs(rttMs, lossRate),
				NAT:         nat,
				Source:      source,
				AgeSeconds:  ageSec,
			}
			if forward {
				te.RTTForward = rttMs
				te.LossForward = lossPct
				te.LossFastForward = lossFastPct
				te.LossSlowForward = lossSlowPct
				te.BwFastForward = bwFastBps
				te.BwSlowForward = bwSlowBps
			} else {
				te.RTTReverse = rttMs
				te.LossReverse = lossPct
				te.LossFastReverse = lossFastPct
				te.LossSlowReverse = lossSlowPct
				te.BwFastReverse = bwFastBps
				te.BwSlowReverse = bwSlowBps
			}
			edgeMap[k] = &edgeAccum{edge: te, prio: prio}
			return
		}
		if forward {
			if acc.edge.RTTForward == 0 || prio > acc.prio || (prio == acc.prio && rttMs < acc.edge.RTTForward) {
				acc.edge.RTTForward = rttMs
				acc.edge.LossForward = lossPct
				acc.edge.LossFastForward = lossFastPct
				acc.edge.LossSlowForward = lossSlowPct
				acc.edge.BwFastForward = bwFastBps
				acc.edge.BwSlowForward = bwSlowBps
			}
		} else {
			if acc.edge.RTTReverse == 0 || prio > acc.prio || (prio == acc.prio && rttMs < acc.edge.RTTReverse) {
				acc.edge.RTTReverse = rttMs
				acc.edge.LossReverse = lossPct
				acc.edge.LossFastReverse = lossFastPct
				acc.edge.LossSlowReverse = lossSlowPct
				acc.edge.BwFastReverse = bwFastBps
				acc.edge.BwSlowReverse = bwSlowBps
			}
		}
		if nat {
			acc.edge.NAT = true
		}
		if prio > acc.prio {
			acc.prio = prio
			acc.edge.Source = source
		}
		if ageSec < acc.edge.AgeSeconds {
			acc.edge.AgeSeconds = ageSec
		}
		maxF := func(x, y float64) float64 {
			if x >= y {
				return x
			}
			return y
		}
		maxU := func(x, y uint64) uint64 {
			if x >= y {
				return x
			}
			return y
		}
		// Canonical RTTMs: if both directions known, average (rounded); otherwise the known direction.
		if acc.edge.RTTForward > 0 && acc.edge.RTTReverse > 0 {
			acc.edge.RTTMs = (acc.edge.RTTForward + acc.edge.RTTReverse + 1) / 2
			// Use worst-direction loss so asymmetric loss is never hidden by averaging,
			// and max observed bidirectional link bandwidth across the two endpoints.
			acc.edge.LossPct = maxF(acc.edge.LossForward, acc.edge.LossReverse)
			acc.edge.LossFastPct = maxF(acc.edge.LossFastForward, acc.edge.LossFastReverse)
			acc.edge.LossSlowPct = maxF(acc.edge.LossSlowForward, acc.edge.LossSlowReverse)
			acc.edge.BwFastBps = maxU(acc.edge.BwFastForward, acc.edge.BwFastReverse)
			acc.edge.BwSlowBps = maxU(acc.edge.BwSlowForward, acc.edge.BwSlowReverse)
		} else if acc.edge.RTTForward > 0 {
			acc.edge.RTTMs = acc.edge.RTTForward
			acc.edge.LossPct = acc.edge.LossForward
			acc.edge.LossFastPct = acc.edge.LossFastForward
			acc.edge.LossSlowPct = acc.edge.LossSlowForward
			acc.edge.BwFastBps = acc.edge.BwFastForward
			acc.edge.BwSlowBps = acc.edge.BwSlowForward
		} else {
			acc.edge.RTTMs = acc.edge.RTTReverse
			acc.edge.LossPct = acc.edge.LossReverse
			acc.edge.LossFastPct = acc.edge.LossFastReverse
			acc.edge.LossSlowPct = acc.edge.LossSlowReverse
			acc.edge.BwFastBps = acc.edge.BwFastReverse
			acc.edge.BwSlowBps = acc.edge.BwSlowReverse
		}
		acc.edge.EffRTTMs = effectiveEdgeCostMs(acc.edge.RTTMs, acc.edge.LossPct/100.0)
	}

	// 1. Local direct healthy neighbors (strictly read-only, no seq bump).
	localEdges := make([]LSAEdgeSnapshot, 0, len(e.peers))
	for pk, ps := range e.peers {
		if pk == selfPub || ps == nil {
			continue
		}
		if ps.directSession == nil || ps.directSession.sess == nil || ps.directSession.sess.IsExpired() {
			continue
		}
		age := now.Sub(ps.lastDirectPong)
		if age >= 25*time.Second || ps.directFailStreak >= 4 || ps.directRTTMs <= 0 {
			continue
		}
		peerB64 := pk.Base64()
		pIP, pHost := labelOf(peerB64)
		nat := ps.peerBehindNAT || e.isPrivateLANAddr(ps.directSession.remoteAddr)
		loss, lossFast, lossSlow := e.peerDirectLossAllLocked(ps)
		bwFast := ps.linkBw.fastRateAt(now)
		bwSlow := ps.linkBw.slowRateAt(now)
		localEdges = append(localEdges, LSAEdgeSnapshot{
			PeerPub:     peerB64,
			PeerIP:      pIP,
			PeerHost:    pHost,
			RTTMs:       ps.directRTTMs,
			LossPct:     lossFloatToPct1(loss),
			LossFastPct: lossFloatToPct1(lossFast),
			LossSlowPct: lossFloatToPct1(lossSlow),
			BwFastBps:   bwFast,
			BwSlowBps:   bwSlow,
			EffRTTMs:    effectiveEdgeCostMs(ps.directRTTMs, loss),
			NAT:         nat,
		})
		upsertDirectedEdge(selfPubB64, peerB64, ps.directRTTMs, loss, lossFast, lossSlow, bwFast, bwSlow, nat, "local", int64(age.Seconds()), 3)
	}
	sort.Slice(localEdges, func(i, j int) bool {
		if localEdges[i].RTTMs != localEdges[j].RTTMs {
			return localEdges[i].RTTMs < localEdges[j].RTTMs
		}
		return localEdges[i].PeerIP < localEdges[j].PeerIP
	})

	// 2. Cached LSAs from peers (within 2*lsaTTL for observability; Dijkstra uses lsaTTL).
	lsaNodes := make([]LSANodeSnapshot, 0, len(e.lsas)+1)
	lsaNodes = append(lsaNodes, LSANodeSnapshot{
		PublicKey:   selfPubB64,
		IP:          status.LocalIP,
		Hostname:    status.Hostname,
		Seq:         e.lsaSeq,
		AllowRelay:  localAllowRelay,
		MultiHopCap: true,
		BehindNAT:   localBehindNAT,
		AgeSeconds:  0,
		Edges:       localEdges,
	})

	for origin, lsa := range e.lsas {
		if lsa == nil || origin == selfPub {
			continue
		}
		age := now.Sub(lsa.receivedAt)
		if age > 2*lsaTTL {
			continue
		}
		origB64 := origin.Base64()
		oIP, oHost := labelOf(origB64)
		ageSec := int64(age.Seconds())
		if ageSec < 0 {
			ageSec = 0
		}
		edges := make([]LSAEdgeSnapshot, 0, len(lsa.edges))
		for _, ed := range lsa.edges {
			epB64 := ed.peerPub.Base64()
			eIP, eHost := labelOf(epB64)
			edLoss := lossBPToFloat(ed.lossBP)
			edFastLoss := lossBPToFloat(ed.lossFastBP)
			edSlowLoss := lossBPToFloat(ed.lossSlowBP)
			if edLoss > 0 && edFastLoss == 0 && edSlowLoss == 0 {
				edFastLoss = edLoss
				edSlowLoss = edLoss
			}
			edges = append(edges, LSAEdgeSnapshot{
				PeerPub:     epB64,
				PeerIP:      eIP,
				PeerHost:    eHost,
				RTTMs:       ed.rttMs,
				LossPct:     lossFloatToPct1(edLoss),
				LossFastPct: lossFloatToPct1(edFastLoss),
				LossSlowPct: lossFloatToPct1(edSlowLoss),
				BwFastBps:   ed.bwFastBps,
				BwSlowBps:   ed.bwSlowBps,
				EffRTTMs:    effectiveEdgeCostMs(ed.rttMs, edLoss),
				NAT:         ed.nat,
			})
			upsertDirectedEdge(origB64, epB64, ed.rttMs, edLoss, edFastLoss, edSlowLoss, ed.bwFastBps, ed.bwSlowBps, ed.nat, "lsa", ageSec, 2)
		}
		sort.Slice(edges, func(i, j int) bool {
			if edges[i].RTTMs != edges[j].RTTMs {
				return edges[i].RTTMs < edges[j].RTTMs
			}
			return edges[i].PeerIP < edges[j].PeerIP
		})
		lsaNodes = append(lsaNodes, LSANodeSnapshot{
			PublicKey:   origB64,
			IP:          oIP,
			Hostname:    oHost,
			Seq:         lsa.seq,
			AllowRelay:  lsa.allowRelay,
			MultiHopCap: lsa.multiHopCap,
			BehindNAT:   lsa.behindNAT,
			AgeSeconds:  ageSec,
			Edges:       edges,
		})
	}
	sort.Slice(lsaNodes, func(i, j int) bool {
		if lsaNodes[i].PublicKey == selfPubB64 {
			return true
		}
		if lsaNodes[j].PublicKey == selfPubB64 {
			return false
		}
		return lsaNodes[i].IP < lsaNodes[j].IP
	})

	// 3. Legacy 1-hop relay candidates (add peer->target latency if not already in LSAs).
	for targetPub, ps := range e.peers {
		if ps == nil || len(ps.relayCandidates) == 0 {
			continue
		}
		tB64 := targetPub.Base64()
		for rPub, rc := range ps.relayCandidates {
			age := now.Sub(rc.lastSeen)
			if age > 2*lsaTTL || rc.rttMs <= 0 {
				continue
			}
			ageSec := int64(age.Seconds())
			if ageSec < 0 {
				ageSec = 0
			}
			rcLoss := lossBPToFloat(rc.lossBP)
			rcFast := lossBPToFloat(rc.lossFastBP)
			rcSlow := lossBPToFloat(rc.lossSlowBP)
			if rcLoss > 0 && rcFast == 0 && rcSlow == 0 {
				rcFast = rcLoss
				rcSlow = rcLoss
			}
			upsertDirectedEdge(rPub.Base64(), tB64, rc.rttMs, rcLoss, rcFast, rcSlow, rc.bwFastBps, rc.bwSlowBps, false, "relay_candidate", ageSec, 1)
		}
	}

	// Build loss-aware relay graph (from fresh LSAs + local direct edges + relay candidates)
	// for computing the optimal multi-hop route to each peer (reduces identically to pure RTT at 0% loss).
	type rttEdge struct {
		to       crypto.Key
		rttMs    int64
		effCost  int64
		lossRate float64
	}
	pureAdj := make(map[crypto.Key][]rttEdge)
	pureAdded := make(map[relayCircuitKey]int64)
	addPureEdge := func(u, v crypto.Key, rtt int64, loss float64) {
		if u == v || rtt <= 0 {
			return
		}
		eff := effectiveEdgeCostMs(rtt, loss)
		ck := relayCircuitKey{srcPub: u, destPub: v}
		if prev, ok := pureAdded[ck]; !ok || eff < prev {
			pureAdded[ck] = eff
			pureAdj[u] = append(pureAdj[u], rttEdge{to: v, rttMs: rtt, effCost: eff, lossRate: loss})
		}
	}
	for pk, ps := range e.peers {
		if pk == selfPub || ps == nil {
			continue
		}
		if ps.directSession != nil && ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() &&
			now.Sub(ps.lastDirectPong) < 25*time.Second && ps.directFailStreak < 4 && ps.directRTTMs > 0 {
			addPureEdge(selfPub, pk, ps.directRTTMs, e.peerDirectLossRateLocked(ps))
		}
		for rPub, rc := range ps.relayCandidates {
			if now.Sub(rc.lastSeen) <= lsaTTL && rc.rttMs > 0 {
				addPureEdge(rPub, pk, rc.rttMs, lossBPToFloat(rc.lossBP))
			}
		}
	}
	for origin, lsa := range e.lsas {
		if lsa == nil || origin == selfPub || now.Sub(lsa.receivedAt) > lsaTTL || !lsa.allowRelay {
			continue
		}
		for _, ed := range lsa.edges {
			if ed.peerPub == selfPub || ed.peerPub == origin || ed.rttMs <= 0 {
				continue
			}
			addPureEdge(origin, ed.peerPub, ed.rttMs, lossBPToFloat(ed.lossBP))
		}
	}

	// Loss-aware Dijkstra helper (1..MaxMultiHopRelays intermediate hops, read-only).
	findShortestRelayPath := func(targetPub crypto.Key) ([]crypto.Key, int64, int64, float64) {
		type sk struct {
			node crypto.Key
			hops int
		}
		type sv struct {
			eff      int64
			rtt      int64
			survival float64
			prev     sk
		}
		dist := map[sk]sv{{node: selfPub, hops: 0}: {eff: 0, rtt: 0, survival: 1.0}}
		visited := make(map[sk]bool)
		var bestS sk
		bestEff := int64(1 << 60)
		bestRTT := int64(0)
		bestSurv := 1.0
		found := false
		for {
			var cur sk
			var curV sv
			ok := false
			for k, v := range dist {
				if visited[k] {
					continue
				}
				if !ok || v.eff < curV.eff || (v.eff == curV.eff && k.hops < cur.hops) {
					cur = k
					curV = v
					ok = true
				}
			}
			if !ok || (found && curV.eff >= bestEff) {
				break
			}
			visited[cur] = true
			if cur.node == targetPub {
				if curV.eff < bestEff {
					bestEff = curV.eff
					bestRTT = curV.rtt
					bestSurv = curV.survival
					bestS = cur
					found = true
				}
				continue
			}
			for _, ed := range pureAdj[cur.node] {
				edgeSurv := 1.0 - ed.lossRate
				if edgeSurv < 0 {
					edgeSurv = 0
				}
				if ed.to == targetPub {
					if cur.hops < 1 || cur.hops > MaxMultiHopRelays {
						continue
					}
					nk := sk{node: targetPub, hops: cur.hops}
					ne := curV.eff + ed.effCost
					nr := curV.rtt + ed.rttMs
					ns := curV.survival * edgeSurv
					if old, ex := dist[nk]; !ex || ne < old.eff {
						dist[nk] = sv{eff: ne, rtt: nr, survival: ns, prev: cur}
					}
					continue
				}
				// Intermediate node must be relay-capable.
				if lsa, has := e.lsas[ed.to]; has && now.Sub(lsa.receivedAt) <= lsaTTL && !lsa.allowRelay {
					continue
				}
				if cur.hops >= 1 {
					if lsa, has := e.lsas[ed.to]; !has || now.Sub(lsa.receivedAt) > lsaTTL || !lsa.multiHopCap {
						continue
					}
				}
				nh := cur.hops + 1
				if nh > MaxMultiHopRelays {
					continue
				}
				inPath := false
				for tr := cur; tr.node != selfPub && !tr.node.IsZero(); tr = dist[tr].prev {
					if tr.node == ed.to {
						inPath = true
						break
					}
				}
				if inPath {
					continue
				}
				nk := sk{node: ed.to, hops: nh}
				ne := curV.eff + ed.effCost
				nr := curV.rtt + ed.rttMs
				ns := curV.survival * edgeSurv
				if old, ex := dist[nk]; !ex || ne < old.eff {
					dist[nk] = sv{eff: ne, rtt: nr, survival: ns, prev: cur}
				}
			}
		}
		if !found {
			return nil, 0, 0, 0
		}
		rev := make([]crypto.Key, 0, bestS.hops)
		for tr := dist[bestS].prev; tr.node != selfPub && !tr.node.IsZero(); tr = dist[tr].prev {
			rev = append(rev, tr.node)
		}
		for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
			rev[i], rev[j] = rev[j], rev[i]
		}
		pathLoss := 1.0 - bestSurv
		if pathLoss < 0 {
			pathLoss = 0
		}
		return rev, bestRTT, bestEff, pathLoss
	}

	// 4. Compute per-peer route summary (current vs best relay vs shortest).
	peerRoutes := make([]PeerRouteInfo, 0, len(status.Peers))
	for _, p := range status.Peers {
		pk, err := crypto.ParseKey(p.PublicKey)
		if err != nil {
			continue
		}
		ps := e.peers[pk]
		ri := PeerRouteInfo{
			PublicKey:   p.PublicKey,
			IP:          p.IP,
			Hostname:    p.Hostname,
			CurrentMode: p.LinkMode,
		}
		if lsa, ok := e.lsas[pk]; ok && lsa != nil && now.Sub(lsa.receivedAt) <= 2*lsaTTL {
			ri.BehindNAT = lsa.behindNAT
			ri.AllowRelay = lsa.allowRelay
			ri.MultiHopCap = lsa.multiHopCap
		} else if ps != nil {
			ri.BehindNAT = ps.peerBehindNAT
			ri.MultiHopCap = ps.multiHopCap
		}

		// Current active path, RTT, loss & bandwidth
		ri.CurrentRxBwFastBps = p.WGRxBwFastBps
		ri.CurrentTxBwFastBps = p.WGTxBwFastBps
		ri.CurrentRxBwSlowBps = p.WGRxBwSlowBps
		ri.CurrentTxBwSlowBps = p.WGTxBwSlowBps
		wgTotFast := p.WGRxBwFastBps + p.WGTxBwFastBps
		wgTotSlow := p.WGRxBwSlowBps + p.WGTxBwSlowBps

		isOnline := p.DirectReachable || len(p.RelayPath) > 0 || p.PQState == "pq-1rtt"
		if strings.HasPrefix(p.LinkMode, "relay") && len(p.RelayPath) > 0 {
			cIPs := make([]string, 0, len(p.RelayPath)+2)
			cHosts := make([]string, 0, len(p.RelayPath)+2)
			cIPs = append(cIPs, status.LocalIP)
			cHosts = append(cHosts, status.Hostname)
			for _, rkB64 := range p.RelayPath {
				rIP, rHost := labelOf(rkB64)
				cIPs = append(cIPs, rIP)
				cHosts = append(cHosts, rHost)
			}
			cIPs = append(cIPs, p.IP)
			cHosts = append(cHosts, p.Hostname)
			ri.CurrentPath = cIPs
			ri.CurrentPathHost = cHosts
			ri.CurrentRTTMs = p.RelayRTTMs
			ri.CurrentLossPct = p.RelayLossPct
			ri.CurrentLossFastPct = p.RelayLossFastPct
			ri.CurrentLossSlowPct = p.RelayLossSlowPct
			ri.CurrentEffRTTMs = p.RelayEffRTTMs
			ri.CurrentBwFastBps = wgTotFast
			ri.CurrentBwSlowBps = wgTotSlow
		} else if isOnline && p.DirectReachable {
			ri.CurrentPath = []string{status.LocalIP, p.IP}
			ri.CurrentPathHost = []string{status.Hostname, p.Hostname}
			ri.CurrentRTTMs = p.DirectRTTMs
			ri.CurrentLossPct = p.DirectLossPct
			ri.CurrentLossFastPct = p.DirectLossFastPct
			ri.CurrentLossSlowPct = p.DirectLossSlowPct
			ri.CurrentEffRTTMs = p.DirectEffRTTMs
			if p.LinkBwFastBps > wgTotFast {
				ri.CurrentBwFastBps = p.LinkBwFastBps
			} else {
				ri.CurrentBwFastBps = wgTotFast
			}
			if p.LinkBwSlowBps > wgTotSlow {
				ri.CurrentBwSlowBps = p.LinkBwSlowBps
			} else {
				ri.CurrentBwSlowBps = wgTotSlow
			}
		} else {
			ri.CurrentMode = "offline"
			ri.CurrentPath = nil
			ri.CurrentPathHost = nil
			ri.CurrentRTTMs = 0
		}

		// Best engine-scored relay path (read-only: compute without mutating penalties)
		bestRelays, bestScore, bestRawRTT, bestRelayLoss := e.selectBestRelayPathReadOnlyWithLossLocked(pk, now)
		if len(bestRelays) > 0 {
			ri.BestRelayPath = make([]string, len(bestRelays))
			ri.BestRelayHost = make([]string, len(bestRelays))
			for i, rk := range bestRelays {
				ri.BestRelayPath[i], ri.BestRelayHost[i] = labelOf(rk.Base64())
			}
			ri.BestRelayRTTMs = bestRawRTT
			ri.BestRelayLossPct = lossFloatToPct1(bestRelayLoss)
			ri.BestRelayScore = bestScore
		}

		// Shortest known path (comparing healthy direct vs loss-aware shortest relay path by effective cost)
		shortRelay, shortRelayRTT, shortRelayEff, shortRelayLoss := findShortestRelayPath(pk)
		if len(shortRelay) == 0 && len(bestRelays) > 0 && bestRawRTT > 0 {
			shortRelay = bestRelays
			shortRelayRTT = bestRawRTT
			shortRelayEff = bestScore
			shortRelayLoss = bestRelayLoss
		}

		hasDirect := p.DirectReachable && p.DirectRTTMs > 0
		directLoss, directFastLoss, directSlowLoss := e.peerDirectLossAllLocked(ps)
		directEff := int64(0)
		if hasDirect {
			directEff = effectiveEdgeCostMs(p.DirectRTTMs, directLoss)
		}
		hasRelay := len(shortRelay) > 0 && shortRelayRTT > 0
		if hasDirect && (!hasRelay || directEff <= shortRelayEff) {
			stType := "direct"
			if p.LinkMode == "direct-tls" || p.LinkMode == "direct-nat" {
				stType = p.LinkMode
			}
			ri.ShortestType = stType
			ri.ShortestRTTMs = p.DirectRTTMs
			ri.ShortestLossPct = lossFloatToPct1(directLoss)
			ri.ShortestLossFastPct = lossFloatToPct1(directFastLoss)
			ri.ShortestLossSlowPct = lossFloatToPct1(directSlowLoss)
			ri.ShortestEffRTTMs = directEff
			ri.ShortestPath = []string{status.LocalIP, p.IP}
			ri.ShortestHosts = []string{status.Hostname, p.Hostname}
		} else if hasRelay {
			sFast, sSlow := e.estimateRelayPathWindowLossLocked(pk, shortRelay, now)
			ri.ShortestType = "relay"
			ri.ShortestRTTMs = shortRelayRTT
			ri.ShortestLossPct = lossFloatToPct1(shortRelayLoss)
			ri.ShortestLossFastPct = lossFloatToPct1(sFast)
			ri.ShortestLossSlowPct = lossFloatToPct1(sSlow)
			ri.ShortestEffRTTMs = shortRelayEff
			sIPs := make([]string, 0, len(shortRelay)+2)
			sHosts := make([]string, 0, len(shortRelay)+2)
			sIPs = append(sIPs, status.LocalIP)
			sHosts = append(sHosts, status.Hostname)
			for _, rk := range shortRelay {
				rIP, rHost := labelOf(rk.Base64())
				sIPs = append(sIPs, rIP)
				sHosts = append(sHosts, rHost)
			}
			sIPs = append(sIPs, p.IP)
			sHosts = append(sHosts, p.Hostname)
			ri.ShortestPath = sIPs
			ri.ShortestHosts = sHosts
		} else if hasDirect {
			ri.ShortestType = p.LinkMode
			ri.ShortestRTTMs = p.DirectRTTMs
			ri.ShortestLossPct = lossFloatToPct1(directLoss)
			ri.ShortestLossFastPct = lossFloatToPct1(directFastLoss)
			ri.ShortestLossSlowPct = lossFloatToPct1(directSlowLoss)
			ri.ShortestEffRTTMs = directEff
			ri.ShortestPath = []string{status.LocalIP, p.IP}
			ri.ShortestHosts = []string{status.Hostname, p.Hostname}
		} else {
			ri.ShortestType = "offline"
		}

		peerRoutes = append(peerRoutes, ri)
	}
	e.mu.Unlock()

	peerEdges := make([]TopologyEdge, 0, len(edgeMap))
	for _, acc := range edgeMap {
		peerEdges = append(peerEdges, acc.edge)
	}
	sort.Slice(peerEdges, func(i, j int) bool {
		if peerEdges[i].FromIP != peerEdges[j].FromIP {
			return peerEdges[i].FromIP < peerEdges[j].FromIP
		}
		return peerEdges[i].ToIP < peerEdges[j].ToIP
	})

	return TopologySnapshot{
		StatusSnapshot:  status,
		TimestampUnixMs: now.UnixMilli(),
		LocalBehindNAT:  localBehindNAT,
		LocalAllowRelay: localAllowRelay,
		PeerRoutes:      peerRoutes,
		LSANodes:        lsaNodes,
		PeerEdges:       peerEdges,
	}
}

// selectBestRelayPathReadOnlyLocked wraps selectBestRelayPathLocked without mutating
// any penalty maps so /topology remains strictly side-effect-free.
func (e *Engine) selectBestRelayPathReadOnlyLocked(targetPub crypto.Key, now time.Time) ([]crypto.Key, int64, int64) {
	path, score, rawRTT, _ := e.selectBestRelayPathReadOnlyWithLossLocked(targetPub, now)
	return path, score, rawRTT
}

func (e *Engine) selectBestRelayPathReadOnlyWithLossLocked(targetPub crypto.Key, now time.Time) ([]crypto.Key, int64, int64, float64) {
	// Snapshot penalties only if present so we can restore or avoid mutation.
	ps := e.peers[targetPub]
	var savedPenalties map[crypto.Key]time.Time
	if ps != nil && len(ps.relayPenalties) > 0 {
		savedPenalties = make(map[crypto.Key]time.Time, len(ps.relayPenalties))
		for k, v := range ps.relayPenalties {
			savedPenalties[k] = v
		}
	}
	path, score, rawRTT, lossRate := e.selectBestRelayPathWithLossLocked(targetPub, now)
	if ps != nil && savedPenalties != nil {
		ps.relayPenalties = savedPenalties
	}
	return path, score, rawRTT, lossRate
}
