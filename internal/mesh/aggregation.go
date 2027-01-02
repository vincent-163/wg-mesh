package mesh

import (
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	// Maximum number of node-disjoint relay circuits maintained in parallel for bandwidth aggregation.
	maxAggRelayPaths = 3

	// Relative latency thresholds (ZERO absolute millisecond cutoffs so both 10ms fiber
	// and 600ms satellite links operate purely by relative ratio):
	//  - Near-RTT paths (<= 1.20x minRTT) share packets directly via SWRR without risking
	//    inner-TCP out-of-order 3-DupACK slowdowns.
	//  - Far-RTT paths (> 1.20x and <= 3.0x best cost) NEVER interleave per-packet with
	//    faster legs; they participate ONLY via Flowlet switching (whole-burst transfer)
	//    and congestion failover so single TCP flows stay strictly in-order.
	aggNearRTTRatioPct   = 120 // 1.20x of minRTT
	aggMaxRelayCostRatio = 3   // exclude relays >3x worse than best effective cost

	// Congestion detection thresholds (purely relative for RTT inflation + TLS queue fill + loss):
	aggRTTInflateMildRatio   = 1.25 // +25% over baseline minRTT triggers mild congestion awareness
	aggRTTInflateSevereRatio = 1.45 // +45% over baseline minRTT triggers immediate spillover
	aggTLSFillMild           = 0.40 // start shifting traffic before TLS queue approaches 75% TailDrop
	aggTLSFillSevere         = 0.70 // immediate congestion spillover threshold
	aggMinRTTDecayInterval   = 2 * time.Minute

	// Active-traffic thresholds to avoid warming extra relay circuits or leaving native kernel
	// direct WG on completely idle links:
	aggActiveTrafficWindow      = 2 * time.Minute
	aggCircuitWarmupBwThreshold = 16 * 1024  // 16 KiB/s (~128 Kbps) warms up parallel relay circuits
	aggDirectBwThreshold        = 64 * 1024  // 64 KiB/s (~512 Kbps) activates healthy multi-direct SWRR
	aggCrossRelayBwThreshold    = 256 * 1024 // 256 KiB/s (~2 Mbps) allows direct+relay Flowlet aggregation
	aggDirectPromoteBwThreshold = 256 * 1024 // 256 KiB/s (~2 Mbps) promotes native direct -> loopback proxy
	aggLatchDuration            = 5 * time.Minute

	// Flowlet switching parameters for large-RTT-gap paths:
	// True Flowlet switching ONLY changes legs across a real inter-packet silence gap (>= deltaRTT/2)
	// or on severe congestion/failure, NEVER mid-burst by packet-count cap, so continuous single-stream
	// TCP never suffers packet overtaking / 3-DupACK cwnd collapse.
	aggMinFlowletGap   = 15 * time.Millisecond
	aggMinViableWRatio = 0.05 // ignore legs >20x lower weight than best
)

// aggRelayPath caches one node-disjoint relay path and its per-peer aggregation state.
type aggRelayPath struct {
	path        []crypto.Key
	firstHop    crypto.Key
	key         string // "relay:<short1->short2>"
	scoreMs     int64
	rawRTTMs    int64
	lossRate    float64
	schedWeight float64
	txBytes     uint64
	txPkts      uint64
	lastTxAt    time.Time
}

type aggLegKind int

const (
	aggLegDirect aggLegKind = iota
	aggLegRelay
)

type aggLeg struct {
	kind           aggLegKind
	key            string
	directKey      string
	directAddr     *net.UDPAddr
	directTLS      string
	relayPub       crypto.Key
	relayPath      []crypto.Key
	fwdID          uint32
	needCircuitReq bool
	rttMs          int64
	minRTTMs       int64
	lossRate       float64
	weight         float64
	inflateRatio   float64
	tlsFill        float64
	congested      bool
	severeCong     bool
	spotless       bool
	degraded       bool
	dp             *directPath
	arp            *aggRelayPath
}

type aggDispatchPlan struct {
	primary    *aggLeg
	spillover  *aggLeg
	dupBackup  *aggLeg
	schedMode  string // "single", "swrr", "flowlet", "spillover"
	activeLegs int
}

// observeBaselineRTT updates a directPath's sliding minimum baseline RTT so queue-induced
// RTT inflation (bufferbloat / shaper saturation) is detected purely relative to the path's
// own uncongested RTT without any absolute millisecond threshold.
func (dp *directPath) observeBaselineRTT(rawRTTMs int64, now time.Time) {
	if dp == nil || rawRTTMs <= 0 {
		return
	}
	if dp.minRTTMs <= 0 || rawRTTMs < dp.minRTTMs {
		dp.minRTTMs = rawRTTMs
		dp.minRTTAt = now
		return
	}
	if dp.minRTTAt.IsZero() {
		dp.minRTTAt = now
		return
	}
	if now.Sub(dp.minRTTAt) >= aggMinRTTDecayInterval {
		target := dp.rttMs
		if target <= 0 {
			target = rawRTTMs
		}
		if target > dp.minRTTMs {
			next := (dp.minRTTMs*3 + target) / 4
			if next <= dp.minRTTMs {
				next = dp.minRTTMs + 1
			}
			dp.minRTTMs = next
		}
		dp.minRTTAt = now
	}
}

// directPathCongestionLocked evaluates relative RTT inflation, TLS queue fill, and loss
// on a single directPath. Returns (inflateRatio, tlsFill, congested, severeCongested).
func (e *Engine) directPathCongestionLocked(dp *directPath) (inflateRatio float64, tlsFill float64, congested bool, severe bool) {
	inflateRatio = 1.0
	if dp == nil {
		return inflateRatio, 0, false, false
	}
	if dp.minRTTMs > 0 && dp.rttMs > dp.minRTTMs {
		inflateRatio = float64(dp.rttMs) / float64(dp.minRTTMs)
	}
	if dp.transport == "tls" && dp.tlsChannelID != "" {
		if m := e.tlsMgr.Load(); m != nil {
			tlsFill = m.ChannelQueueFillRatio(dp.tlsChannelID)
		}
	}
	loss := dp.loss.rate()
	if f := dp.loss.fastRate(); f > loss {
		loss = f
	}
	congested = inflateRatio >= aggRTTInflateMildRatio ||
		tlsFill >= aggTLSFillMild ||
		loss >= 0.01 ||
		dp.failStreak > 0 ||
		dp.unstable
	severe = inflateRatio >= aggRTTInflateSevereRatio ||
		tlsFill >= aggTLSFillSevere ||
		loss >= 0.05 ||
		dp.failStreak >= 2 ||
		dp.unstable
	return inflateRatio, tlsFill, congested, severe
}

// congestionWeightScale computes a smooth weight multiplier in (0.15, 1.0] that penalizes
// paths experiencing relative RTT inflation or TLS send-queue backpressure so traffic shifts
// onto uncongested parallel paths before packet drops or TailDrop occur.
func congestionWeightScale(inflateRatio, tlsFill float64) float64 {
	scale := 1.0
	if inflateRatio >= aggRTTInflateMildRatio {
		// Mild 1.25x -> 0.91x, 1.50x -> 0.625x, 2.00x -> 0.385x, 3.00x -> 0.217x
		excess := inflateRatio - 1.20
		scale /= (1.0 + 2.0*excess)
	}
	if tlsFill >= aggTLSFillMild {
		// 0.40 -> 0.93x, 0.70 -> 0.54x, 0.95 -> 0.22x
		qScale := 1.0 - 0.85*(tlsFill-0.35)/0.65
		if qScale < 0.15 {
			qScale = 0.15
		}
		if qScale < scale {
			scale = qScale
		}
	}
	if scale < 0.15 {
		scale = 0.15
	}
	if scale > 1.0 {
		scale = 1.0
	}
	return scale
}

// selectAggregateRelayPathsLocked discovers up to maxPaths strictly node-disjoint relay paths
// to targetPub using iterative loss-aware Dijkstra. Node-disjointness guarantees:
//  1. Independent physical relay bandwidth pools (e.g., bandw + tokyo + ali in parallel);
//  2. Zero hostedCircuits[{src, dest}] key collisions on shared intermediate/final relays.
//
// Paths whose composite cost exceeds aggMaxRelayCostRatio (3x) of the reference best cost are
// excluded using pure relative comparison (zero absolute millisecond cutoff).
func (e *Engine) selectAggregateRelayPathsLocked(targetPub crypto.Key, maxPaths int, now time.Time) []*aggRelayPath {
	return e.selectAggregateRelayPathsWithFirstLocked(targetPub, maxPaths, nil, 0, 0, 0, now)
}

// selectAggregateRelayPathsWithFirstLocked reuses an already-computed first-best relay path
// when provided (avoiding a redundant Dijkstra pass inside probeAndEvaluateLinks).
func (e *Engine) selectAggregateRelayPathsWithFirstLocked(
	targetPub crypto.Key,
	maxPaths int,
	firstPath []crypto.Key,
	firstScore int64,
	firstRawRTT int64,
	firstLoss float64,
	now time.Time,
) []*aggRelayPath {
	if maxPaths <= 0 || targetPub.IsZero() || targetPub == e.wgMgr.PublicKey() {
		return nil
	}
	ps := e.peers[targetPub]
	prevByKey := make(map[string]*aggRelayPath)
	if ps != nil {
		for _, old := range ps.aggRelayPaths {
			if old != nil && old.key != "" {
				prevByKey[old.key] = old
			}
		}
	}

	excluded := make(map[crypto.Key]struct{})
	out := make([]*aggRelayPath, 0, maxPaths)

	// Reference cost: min(best healthy direct effective cost, first relay score).
	var refBestCost int64
	if ps != nil {
		if _, _, dEff, okDirect := e.bestDirectPathMetricsLocked(ps, now); okDirect && dEff > 0 {
			refBestCost = dEff
		}
	}

	var bestRelayLoss float64
	for i := 0; i < maxPaths; i++ {
		var path []crypto.Key
		var score, rawRTT int64
		var lossRate float64
		if i == 0 && len(firstPath) > 0 {
			path = firstPath
			score = firstScore
			rawRTT = firstRawRTT
			lossRate = firstLoss
		} else {
			path, score, rawRTT, lossRate = e.selectBestRelayPathWithExclusionsLocked(targetPub, excluded, now)
		}
		if len(path) == 0 {
			break
		}
		if i > 0 {
			if refBestCost > 0 && score > refBestCost*aggMaxRelayCostRatio {
				break
			}
			if lossRate >= 0.25 && lossRate > bestRelayLoss+0.05 {
				continue
			}
			// Never recruit behind-NAT or same-LAN peers as extra parallel aggregation relays:
			// a same-LAN peer shares the exact same physical broadband uplink (zero extra capacity
			// plus an extra hop & NAT penalty). Only public non-NAT relays provide independent WAN paths.
			hasNATRelay := false
			for _, r := range path {
				if rps := e.peers[r]; rps != nil {
					if e.isPeerBehindNATForRoutingLocked(r, rps, now) ||
						(rps.directSession != nil && rps.directSession.tlsChannelID == "" && e.isPrivateLANAddr(rps.directSession.remoteAddr)) {
						hasNATRelay = true
						break
					}
				} else if lsa, okL := e.lsas[r]; okL && lsa != nil && lsa.behindNAT {
					hasNATRelay = true
					break
				}
			}
			if hasNATRelay {
				for _, r := range path {
					excluded[r] = struct{}{}
				}
				continue
			}
		} else {
			bestRelayLoss = lossRate
			if refBestCost <= 0 || (score > 0 && score < refBestCost) {
				refBestCost = score
			}
		}

		// Mark every relay in this path as excluded for subsequent iterations (strict node-disjoint).
		for _, r := range path {
			excluded[r] = struct{}{}
		}

		key := "relay:" + formatRelayPathShort(path)
		entry := &aggRelayPath{
			path:     cloneKeySlice(path),
			firstHop: path[0],
			key:      key,
			scoreMs:  score,
			rawRTTMs: rawRTT,
			lossRate: lossRate,
		}
		if old, ok := prevByKey[key]; ok {
			entry.schedWeight = old.schedWeight
			entry.txBytes = old.txBytes
			entry.txPkts = old.txPkts
			entry.lastTxAt = old.lastTxAt
		}
		out = append(out, entry)
	}
	return out
}

// isPeerLANHealthyLocked reports whether peer ps currently has a healthy low-loss private LAN
// direct UDP path (which should never be diluted with public WAN relays).
func (e *Engine) isPeerLANHealthyLocked(ps *peerState, now time.Time) bool {
	if ps == nil {
		return false
	}
	for _, dp := range ps.directPaths {
		if dp == nil || dp.transport != "udp" || dp.remoteAddr == nil || !e.isPrivateLANIP(dp.remoteAddr.IP) {
			continue
		}
		if e.isDirectPathHealthyLocked(ps, dp, now) && dp.loss.rate() < 0.01 && dp.failStreak == 0 {
			return true
		}
	}
	if ps.directSession != nil && ps.directSession.tlsChannelID == "" &&
		e.isPrivateLANAddr(ps.directSession.remoteAddr) &&
		now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) &&
		ps.directFailStreak == 0 && e.peerDirectLossRateLocked(ps) < 0.01 {
		return true
	}
	return false
}

// shouldWarmupAggregateRelaysLocked decides whether probeAndEvaluateLinks should proactively
// open/refresh extra node-disjoint relay circuits for peer pk/ps.
// Keeps completely idle peers, LAN peers, and PowerSave peers at ZERO extra circuit overhead.
func (e *Engine) shouldWarmupAggregateRelaysLocked(ps *peerState, now time.Time) bool {
	if ps == nil || !ps.rawWGCap || e.cfg.PowerSave || ps.peerPowerSave {
		return false
	}
	if len(ps.aggRelayPaths) == 0 {
		return false
	}
	if e.isPeerLANHealthyLocked(ps, now) {
		return false
	}
	recentTraffic := !ps.lastWGDataAt.IsZero() && now.Sub(ps.lastWGDataAt) <= aggActiveTrafficWindow
	activeBw := ps.wgTxBw.fastRateAt(now) >= aggCircuitWarmupBwThreshold || ps.wgRxBw.fastRateAt(now) >= aggCircuitWarmupBwThreshold

	if ps.linkMode == "relay" {
		if len(ps.aggRelayPaths) < 2 {
			return false
		}
		if recentTraffic || activeBw {
			return true
		}
		// Also warm backup relay if active first-hop relay is congested/lossy.
		if !ps.activeRelay.IsZero() {
			if rps := e.peers[ps.activeRelay]; rps != nil {
				if dp := rps.directPaths[directPathKeyForSession(rps.directSession)]; dp != nil {
					_, _, cong, _ := e.directPathCongestionLocked(dp)
					if cong {
						return true
					}
				}
			}
		}
		return false
	}

	if ps.linkMode == "direct-nat" || ps.linkMode == "direct-tls" {
		if activeBw {
			return true
		}
		// Warm backup relay when any active direct path is congested and traffic was recent.
		if recentTraffic {
			for _, dp := range ps.directPaths {
				if dp == nil || !e.isDirectPathAliveLocked(ps, dp, now) {
					continue
				}
				_, _, cong, _ := e.directPathCongestionLocked(dp)
				if cong {
					return true
				}
			}
		}
	}
	return false
}

// shouldAggregateNativeDirectLocked decides whether a peer currently in native kernel "direct"
// mode should smoothly enter loopback proxy mode ("direct-nat") for bandwidth aggregation.
// Only engages for non-LAN, non-PowerSave, rawWGCap peers that have viable extra capacity
// (another healthy direct path or a relative-cost-viable relay) AND are actively pushing
// sustained throughput or suffering direct-path congestion, with a 5-minute hysteresis latch
// to guarantee zero direct <-> direct-nat flapping.
func (e *Engine) shouldAggregateNativeDirectLocked(pk crypto.Key, ps *peerState, now time.Time) bool {
	if ps == nil || !ps.rawWGCap || e.cfg.PowerSave || ps.peerPowerSave {
		return false
	}
	if e.isPeerLANHealthyLocked(ps, now) {
		return false
	}

	hasExtraDirect := e.hasAliveDualDirectTransportsLocked(ps, now)
	hasViableRelay := false
	if len(ps.aggRelayPaths) > 0 {
		_, _, directEff, okDirect := e.bestDirectPathMetricsLocked(ps, now)
		if !okDirect {
			directEff = 0
		}
		for _, arp := range ps.aggRelayPaths {
			if arp == nil || len(arp.path) == 0 || arp.lossRate >= 0.05 {
				continue
			}
			if !e.isRelayPathHealthyLocked(pk, arp.path, now) {
				continue
			}
			if directEff <= 0 || arp.scoreMs*10 <= directEff*25 { // <= 2.5x direct effective cost
				hasViableRelay = true
				break
			}
		}
	}
	if !hasExtraDirect && !hasViableRelay {
		return false
	}

	// Preserve active 5-minute aggregation hysteresis latch as long as extra capacity remains alive.
	if !ps.aggLatchUntil.IsZero() && now.Before(ps.aggLatchUntil) {
		return true
	}

	txBw := ps.wgTxBw.fastRateAt(now)
	primaryCongested := false
	if ps.directSession != nil && ps.directPaths != nil {
		if dp := ps.directPaths[directPathKeyForSession(ps.directSession)]; dp != nil {
			inf, fill, _, severe := e.directPathCongestionLocked(dp)
			if severe || inf >= 1.30 || fill >= aggTLSFillMild {
				primaryCongested = true
			}
		}
	}

	if txBw >= aggDirectPromoteBwThreshold || (primaryCongested && txBw >= 32*1024) {
		ps.aggLatchUntil = now.Add(aggLatchDuration)
		return true
	}
	return false
}

// buildRelayAggLegLocked constructs a ready-to-send aggLeg for one relay path candidate.
// When requireCircuit is true, returns nil if no valid non-expired txRelayCircuit fwdID exists
// yet (preventing blackhole sends onto unbuilt backup relay circuits).
func (e *Engine) buildRelayAggLegLocked(
	destPub crypto.Key,
	arp *aggRelayPath,
	pktLen int,
	isWGHandshake bool,
	requireCircuit bool,
	now time.Time,
) *aggLeg {
	if arp == nil || len(arp.path) == 0 {
		return nil
	}
	firstHop := arp.path[0]
	ps := e.peers[destPub]
	if ps != nil {
		for _, r := range arp.path {
			if e.isRelayPenalizedLocked(ps, r, now) {
				return nil
			}
		}
	}
	rps := e.peers[firstHop]
	if rps == nil || !rps.rawWGCap || rps.peerPowerSave {
		return nil
	}
	if !e.isDirectNeighborRelayEligibleLocked(rps, now, 5*time.Second) {
		return nil
	}

	var hopAddr *net.UDPAddr
	var hopTLS string
	var hopDP *directPath
	if prim, _, _ := e.selectOutboundDirectPathsForPacketLocked(rps, pktLen, isWGHandshake, now); prim != nil &&
		(prim.remoteAddr != nil || prim.tlsChannelID != "") {
		hopAddr = prim.remoteAddr
		hopTLS = prim.tlsChannelID
		hopDP = prim
	} else if rps.directSession != nil && rps.directSession.sess != nil && !rps.directSession.sess.IsExpired() &&
		(rps.directSession.remoteAddr != nil || rps.directSession.tlsChannelID != "") {
		hopAddr = rps.directSession.remoteAddr
		hopTLS = rps.directSession.tlsChannelID
		if rps.directPaths != nil {
			hopDP = rps.directPaths[directPathKeyForSession(rps.directSession)]
		}
	}
	if hopAddr == nil && hopTLS == "" {
		return nil
	}

	var fwdID uint32
	needReq := false
	if tc, okTC := e.txRelayCircuits[txRelayCircuitKey{relayPub: firstHop, destPub: destPub}]; okTC && tc != nil &&
		tc.fwdID != 0 && now.Sub(tc.updatedAt) < relayCircuitTTL {
		fwdID = tc.fwdID
		if now.Sub(tc.updatedAt) >= relayCircuitRefreshIntv {
			needReq = true
		}
	} else {
		needReq = true
	}
	if requireCircuit && fwdID == 0 {
		return nil
	}

	rttMs := arp.rawRTTMs
	if rttMs <= 0 {
		rttMs = arp.scoreMs
	}
	if rttMs <= 0 {
		rttMs = 250
	}
	loss := arp.lossRate
	if loss < 0 {
		loss = 0
	} else if loss > 0.99 {
		loss = 0.99
	}
	delivery := 1.0 - loss
	if delivery < 0.01 {
		delivery = 0.01
	}

	infRatio, tlsFill, cong, severe := 1.0, 0.0, false, false
	if hopDP != nil {
		infRatio, tlsFill, cong, severe = e.directPathCongestionLocked(hopDP)
	}
	if loss >= 0.01 {
		cong = true
	}
	if loss >= 0.05 {
		severe = true
	}
	// Never borrow an already-congested or behind-NAT relay as an EXTRA aggregation leg
	// (protects rate-limited relays like 3Mbps ali from being saturated by other peers' overflow
	// and avoids same-LAN NAT hairpinning).
	if requireCircuit {
		if e.isPeerBehindNATForRoutingLocked(firstHop, rps, now) ||
			(rps.directSession != nil && rps.directSession.tlsChannelID == "" && e.isPrivateLANAddr(rps.directSession.remoteAddr)) {
			return nil
		}
		if cong || loss >= 0.02 {
			return nil
		}
	}
	// If first-hop relay is carrying heavy traffic AND experiencing RTT inflation or queue fill,
	// scale down its incremental weight so parallel uncongested relays absorb overflow smoothly.
	w := 1000.0 * (delivery * delivery) / float64(rttMs)
	w *= congestionWeightScale(infRatio, tlsFill)

	spotless := loss < 0.01 && !cong && tlsFill < aggTLSFillMild
	degraded := loss >= lossDegradedThreshold || severe

	return &aggLeg{
		kind:           aggLegRelay,
		key:            arp.key,
		directAddr:     hopAddr,
		directTLS:      hopTLS,
		relayPub:       firstHop,
		relayPath:      cloneKeySlice(arp.path),
		fwdID:          fwdID,
		needCircuitReq: needReq,
		rttMs:          rttMs,
		minRTTMs:       rttMs,
		lossRate:       loss,
		weight:         w,
		inflateRatio:   infRatio,
		tlsFill:        tlsFill,
		congested:      cong,
		severeCong:     severe,
		spotless:       spotless,
		degraded:       degraded,
		arp:            arp,
	}
}

// buildDirectAggLegsLocked builds viable direct UDP/TLS aggLegs for peer ps (up to 3 legs:
// best UDP, second non-LAN UDP, best TLS), honoring MTU large-packet gating and relative
// high-latency auto-ignore without any absolute RTT threshold.
func (e *Engine) buildDirectAggLegsLocked(ps *peerState, pktLen int, now time.Time) []*aggLeg {
	e.ensureDirectPathsMapLocked(ps, now)
	if len(ps.directPaths) == 0 {
		return nil
	}
	bestRef := e.bestHealthyDirectRefLocked(ps, now)
	type cand struct {
		dp         *directPath
		weight     float64
		mtuBlocked bool
		infRatio   float64
		tlsFill    float64
		cong       bool
		severe     bool
	}
	var bestUDP, secondUDP, bestTLS, anyAlive *cand
	hasNonMTUBlocked := false
	for _, dp := range ps.directPaths {
		if dp == nil || !e.isDirectPathAliveLocked(ps, dp, now) {
			continue
		}
		w, mtuBlk, fill := e.directPathPacketWeightLocked(dp, pktLen, now)
		inf, _, cong, severe := e.directPathCongestionLocked(dp)
		c := &cand{
			dp:         dp,
			weight:     w,
			mtuBlocked: mtuBlk,
			infRatio:   inf,
			tlsFill:    fill,
			cong:       cong,
			severe:     severe,
		}
		if anyAlive == nil || (!c.mtuBlocked && anyAlive.mtuBlocked) || (c.mtuBlocked == anyAlive.mtuBlocked && c.weight > anyAlive.weight) {
			anyAlive = c
		}
		if bestRef != nil && dp != bestRef && (bestRef.largeOK || !dp.largeOK) && e.isPathLatencyExcessiveLocked(dp, bestRef) {
			continue
		}
		if !mtuBlk {
			hasNonMTUBlocked = true
		}
		if dp.transport == "tls" {
			if bestTLS == nil || (!c.mtuBlocked && bestTLS.mtuBlocked) || (c.mtuBlocked == bestTLS.mtuBlocked && c.weight > bestTLS.weight) {
				bestTLS = c
			}
		} else {
			if bestUDP == nil || (!c.mtuBlocked && bestUDP.mtuBlocked) || (c.mtuBlocked == bestUDP.mtuBlocked && c.weight > bestUDP.weight) {
				if bestUDP != nil && (secondUDP == nil || (!bestUDP.mtuBlocked && secondUDP.mtuBlocked) || (bestUDP.mtuBlocked == secondUDP.mtuBlocked && bestUDP.weight > secondUDP.weight)) {
					secondUDP = bestUDP
				}
				bestUDP = c
			} else if secondUDP == nil || (!c.mtuBlocked && secondUDP.mtuBlocked) || (c.mtuBlocked == secondUDP.mtuBlocked && c.weight > secondUDP.weight) {
				secondUDP = c
			}
		}
	}
	if anyAlive == nil {
		return nil
	}
	if hasNonMTUBlocked {
		if bestUDP != nil && bestUDP.mtuBlocked {
			bestUDP = nil
		}
		if secondUDP != nil && secondUDP.mtuBlocked {
			secondUDP = nil
		}
		if bestTLS != nil && bestTLS.mtuBlocked {
			bestTLS = nil
		}
	}

	var picked []*cand
	if bestUDP != nil {
		picked = append(picked, bestUDP)
	}
	if bestTLS != nil {
		picked = append(picked, bestTLS)
	}
	if secondUDP != nil &&
		(secondUDP.dp.remoteAddr == nil || !e.isPrivateLANIP(secondUDP.dp.remoteAddr.IP)) &&
		(bestUDP == nil || bestUDP.dp.remoteAddr == nil || !e.isPrivateLANIP(bestUDP.dp.remoteAddr.IP)) {
		picked = append(picked, secondUDP)
	}
	if len(picked) == 0 {
		picked = append(picked, anyAlive)
	}

	legs := make([]*aggLeg, 0, len(picked))
	for _, c := range picked {
		dp := c.dp
		loss := dp.loss.rate()
		if f := dp.loss.fastRate(); f > loss {
			loss = f
		}
		rttMs := dp.rttMs
		if rttMs <= 0 {
			rttMs = 250
		}
		minRTT := dp.minRTTMs
		if minRTT <= 0 {
			minRTT = rttMs
		}
		spotless := loss < 0.01 && !dp.unstable && dp.failStreak == 0 && !c.cong
		degraded := loss >= lossDegradedThreshold || dp.unstable || dp.failStreak > 0
		legs = append(legs, &aggLeg{
			kind:         aggLegDirect,
			key:          dp.key,
			directKey:    dp.key,
			directAddr:   dp.remoteAddr,
			directTLS:    dp.tlsChannelID,
			rttMs:        rttMs,
			minRTTMs:     minRTT,
			lossRate:     loss,
			weight:       c.weight,
			inflateRatio: c.infRatio,
			tlsFill:      c.tlsFill,
			congested:    c.cong,
			severeCong:   c.severe,
			spotless:     spotless,
			degraded:     degraded,
			dp:           dp,
		})
	}
	return legs
}

func (l *aggLeg) getSchedWeight() float64 {
	if l.kind == aggLegDirect && l.dp != nil {
		return l.dp.schedWeight
	}
	if l.kind == aggLegRelay && l.arp != nil {
		return l.arp.schedWeight
	}
	return 0
}

func (l *aggLeg) setSchedWeight(w float64) {
	if l.kind == aggLegDirect && l.dp != nil {
		l.dp.schedWeight = w
	} else if l.kind == aggLegRelay && l.arp != nil {
		l.arp.schedWeight = w
	}
}

// pickSWRRLeg runs Smooth Weighted Round-Robin over legs (len >= 1) and returns
// (chosen, bestAlternate).
func pickSWRRLeg(legs []*aggLeg) (*aggLeg, *aggLeg) {
	if len(legs) == 0 {
		return nil, nil
	}
	if len(legs) == 1 {
		return legs[0], nil
	}
	totalW := 0.0
	for _, l := range legs {
		totalW += l.weight
	}
	if totalW <= 0 {
		return legs[0], legs[1]
	}
	var best *aggLeg
	bestSW := 0.0
	for i, l := range legs {
		sw := l.getSchedWeight() + l.weight
		l.setSchedWeight(sw)
		if i == 0 || sw > bestSW {
			best = l
			bestSW = sw
		}
	}
	newSW := best.getSchedWeight() - totalW
	if newSW < -totalW {
		newSW = -totalW
	}
	best.setSchedWeight(newSW)

	var alt *aggLeg
	for _, l := range legs {
		if l == best {
			continue
		}
		if alt == nil || l.weight > alt.weight {
			alt = l
		}
	}
	return best, alt
}

// computeDynamicFlowletGap returns an adaptive inter-packet gap for switching across
// paths with a large RTT difference (purely relative to the two paths' RTTs, clamped
// from below at aggMinFlowletGap=15ms so tight bursts stay in-order for inner TCP).
func computeDynamicFlowletGap(fastRTTMs, slowRTTMs int64) time.Duration {
	if fastRTTMs <= 0 {
		fastRTTMs = 20
	}
	if slowRTTMs <= fastRTTMs {
		return aggMinFlowletGap
	}
	deltaHalf := (slowRTTMs - fastRTTMs) / 2
	fastHalf := fastRTTMs / 2
	gapMs := deltaHalf
	if fastHalf > gapMs {
		gapMs = fastHalf
	}
	if gapMs > slowRTTMs {
		gapMs = slowRTTMs
	}
	gap := time.Duration(gapMs) * time.Millisecond
	if gap < aggMinFlowletGap {
		gap = aggMinFlowletGap
	}
	return gap
}

// selectAggregateOutboundLocked is the unified Option-A multi-path bandwidth aggregation
// scheduler for onLocalWGToRelay. It unifies:
//   - Direct UDP + REALITY-TLS + multi-IP direct paths, AND
//   - Multiple node-disjoint relay circuits (up to maxAggRelayPaths)
// using a two-tier congestion-aware strategy:
//  1. Near-RTT legs (rtt <= 1.35x minRTT): Smooth Weighted Round-Robin (SWRR) weighted by
//     (1-loss)^2 / RTT with dynamic RTT-inflation and TLS-queue congestion scaling.
//  2. Far-RTT legs (rtt > 1.35x minRTT): Flowlet inter-packet-gap switching + immediate
//     congestion spillover when the primary path suffers RTT inflation, TLS queue pressure,
//     packet loss, or enqueue failure — maximizing aggregate throughput without reordering
//     uncongested single TCP flows.
func (e *Engine) selectAggregateOutboundLocked(
	destPub crypto.Key,
	ps *peerState,
	mode string,
	activeRelayPath []crypto.Key,
	pktLen int,
	isWGHandshake bool,
	now time.Time,
) aggDispatchPlan {
	var plan aggDispatchPlan
	if ps == nil {
		return plan
	}

	isLAN := e.isPeerLANHealthyLocked(ps, now)
	powerSave := e.cfg.PowerSave || ps.peerPowerSave
	txBw := ps.wgTxBw.fastRateAt(now)
	var legs []*aggLeg

	if mode == "direct-nat" || mode == "direct-tls" {
		directLegs := e.buildDirectAggLegsLocked(ps, pktLen, now)
		legs = append(legs, directLegs...)

		// Consider adding ready node-disjoint relay circuits alongside direct paths when:
		//  - non-LAN, non-PowerSave, rawWGCap
		//  - AND either ALL direct legs are congested/degraded (no clean uncongested direct path
		//    left — avoid spilling clean direct-tls onto a small relay merely because UDP has loss)
		//    OR sustained high throughput is flowing (>= aggCrossRelayBwThreshold).
		if !isLAN && !powerSave && ps.rawWGCap && len(ps.aggRelayPaths) > 0 {
			allDirectCong := len(directLegs) > 0
			var bestDirectRTT int64
			for _, dl := range directLegs {
				if !dl.congested && !dl.degraded {
					allDirectCong = false
				}
				if dl.rttMs > 0 && (bestDirectRTT == 0 || dl.rttMs < bestDirectRTT) {
					bestDirectRTT = dl.rttMs
				}
			}
			allowCrossRelay := allDirectCong || txBw >= aggCrossRelayBwThreshold
			if allowCrossRelay {
				for _, arp := range ps.aggRelayPaths {
					if arp == nil || len(arp.path) == 0 {
						continue
					}
					if bestDirectRTT > 0 && arp.rawRTTMs > bestDirectRTT*aggMaxRelayCostRatio {
						continue
					}
					if !allDirectCong && arp.lossRate >= 0.05 {
						continue
					}
					rl := e.buildRelayAggLegLocked(destPub, arp, pktLen, isWGHandshake, true, now)
					if rl != nil {
						legs = append(legs, rl)
					}
				}
			}
		}
	} else if mode == "relay" {
		// Gather primary activeRelayPath + any ready node-disjoint backup relay circuits.
		seenFirst := make(map[crypto.Key]struct{})
		if len(activeRelayPath) > 0 {
			var primaryARP *aggRelayPath
			for _, arp := range ps.aggRelayPaths {
				if arp != nil && relayPathEqual(arp.path, activeRelayPath) {
					primaryARP = arp
					break
				}
			}
			if primaryARP == nil {
				rRaw, rScore, rLoss := e.estimateRelayPathMetricsLocked(destPub, activeRelayPath, now)
				primaryARP = &aggRelayPath{
					path:     cloneKeySlice(activeRelayPath),
					firstHop: activeRelayPath[0],
					key:      "relay:" + formatRelayPathShort(activeRelayPath),
					scoreMs:  rScore,
					rawRTTMs: rRaw,
					lossRate: rLoss,
				}
			}
			if rl := e.buildRelayAggLegLocked(destPub, primaryARP, pktLen, isWGHandshake, false, now); rl != nil {
				legs = append(legs, rl)
				seenFirst[rl.relayPub] = struct{}{}
			}
		}
		if !powerSave && !isLAN {
			for _, arp := range ps.aggRelayPaths {
				if arp == nil || len(arp.path) == 0 {
					continue
				}
				if _, dup := seenFirst[arp.path[0]]; dup {
					continue
				}
				// Backup relay legs MUST already have a ready fwdID so we never blackhole packets.
				if rl := e.buildRelayAggLegLocked(destPub, arp, pktLen, isWGHandshake, true, now); rl != nil {
					legs = append(legs, rl)
					seenFirst[rl.relayPub] = struct{}{}
				}
			}
		}
	}

	if len(legs) == 0 {
		return plan
	}

	sort.Slice(legs, func(i, j int) bool {
		if legs[i].weight != legs[j].weight {
			return legs[i].weight > legs[j].weight
		}
		return legs[i].key < legs[j].key
	})

	// 1. WireGuard handshake/cookie packets (1/2/3): send on best leg + duplicate on best alternate.
	if isWGHandshake {
		plan.primary = legs[0]
		if len(legs) > 1 {
			plan.dupBackup = legs[1]
		}
		plan.schedMode = "handshake"
		plan.activeLegs = len(legs)
		return plan
	}

	// Single leg available.
	if len(legs) == 1 {
		plan.primary = legs[0]
		plan.schedMode = "single"
		plan.activeLegs = 1
		ps.aggLastPktAt = now
		ps.aggFlowletKey = legs[0].key
		ps.aggSchedMode = plan.schedMode
		return plan
	}

	// Filter out near-blackhole legs (>20x lower weight than best), keeping best alternate for failover spillover.
	bestW := legs[0].weight
	viable := make([]*aggLeg, 0, len(legs))
	for _, l := range legs {
		if bestW <= 0 || l.weight >= bestW*aggMinViableWRatio {
			viable = append(viable, l)
		}
	}
	if len(viable) == 0 {
		viable = legs[:1]
	}
	if len(viable) == 1 {
		plan.primary = viable[0]
		plan.spillover = legs[1]
		plan.schedMode = "single"
		plan.activeLegs = 1
		ps.aggLastPktAt = now
		ps.aggFlowletKey = viable[0].key
		ps.aggSchedMode = plan.schedMode
		return plan
	}

	// Protect spotless uncongested primary from lossy/unstable degraded alternates.
	if legs[0].spotless {
		cleanViable := make([]*aggLeg, 0, len(viable))
		cleanViable = append(cleanViable, legs[0])
		for _, l := range viable[1:] {
			if !l.degraded {
				cleanViable = append(cleanViable, l)
			}
		}
		if len(cleanViable) == 1 {
			plan.primary = legs[0]
			plan.spillover = legs[1]
			plan.schedMode = "single"
			plan.activeLegs = 1
			ps.aggLastPktAt = now
			ps.aggFlowletKey = legs[0].key
			ps.aggSchedMode = plan.schedMode
			return plan
		}
		viable = cleanViable
	}

	// Compute minimum RTT across viable legs for pure-relative near/far classification.
	minRTT := viable[0].rttMs
	for _, l := range viable[1:] {
		if l.rttMs > 0 && (minRTT <= 0 || l.rttMs < minRTT) {
			minRTT = l.rttMs
		}
	}
	if minRTT <= 0 {
		minRTT = 1
	}

	nearPool := make([]*aggLeg, 0, len(viable))
	farPool := make([]*aggLeg, 0, len(viable))
	for _, l := range viable {
		if l.rttMs <= 0 || l.rttMs*100 <= minRTT*aggNearRTTRatioPct {
			nearPool = append(nearPool, l)
		} else {
			farPool = append(farPool, l)
		}
	}
	if len(nearPool) == 0 {
		nearPool = append(nearPool, viable[0])
		farPool = viable[1:]
	}

	// Determine whether active aggregation should engage right now.
	dualDirectActive := (mode == "direct-nat" || mode == "direct-tls") && !isLAN && e.isDualDirectActiveLocked(ps, now)
	anyCongested := false
	allNearSevere := true
	for _, l := range nearPool {
		if l.congested {
			anyCongested = true
		}
		if !l.severeCong {
			allNearSevere = false
		}
	}
	hasRelayInPool := false
	for _, l := range viable {
		if l.kind == aggLegRelay {
			hasRelayInPool = true
			break
		}
	}
	bwActive := txBw >= aggDirectBwThreshold || (mode == "relay" && hasRelayInPool && txBw >= aggCircuitWarmupBwThreshold)
	aggEngaged := dualDirectActive || anyCongested || bwActive || (mode == "relay" && len(nearPool) >= 2)

	// Not engaged (idle/light spotless single-direct traffic): stay on primary with spillover ready.
	if !aggEngaged {
		plan.primary = viable[0]
		if len(viable) > 1 {
			plan.spillover = viable[1]
		} else if len(legs) > 1 {
			plan.spillover = legs[1]
		}
		plan.schedMode = "single"
		plan.activeLegs = 1
		ps.aggLastPktAt = now
		ps.aggFlowletKey = plan.primary.key
		ps.aggSchedMode = plan.schedMode
		return plan
	}

	// Tier 1: Multiple near-RTT legs (<= 1.20x minRTT) -> direct per-packet SWRR aggregation!
	// Far-RTT legs (> 1.20x minRTT) are NEVER mixed into per-packet SWRR (even under severe
	// congestion) because interleaving packets across large RTT gaps triggers inner-TCP 3-DupACK
	// reordering collapse; instead, when all near legs are severely congested we fall through to
	// Tier 2 Flowlet switching so whole bursts move cleanly to an uncongested far leg in-order!
	if len(nearPool) >= 2 && !(allNearSevere && len(farPool) > 0) {
		pool := nearPool
		prim, alt := pickSWRRLeg(pool)
		plan.primary = prim
		plan.spillover = alt
		if plan.spillover == nil && len(farPool) > 0 {
			plan.spillover = farPool[0]
		}
		plan.schedMode = "swrr"
		plan.activeLegs = len(pool)
		// Redundant backup ONLY when chosen direct leg is degraded while alternate direct leg is healthy.
		if prim.kind == aggLegDirect && prim.dp != nil && plan.spillover != nil && plan.spillover.kind == aggLegDirect && plan.spillover.dp != nil {
			legacyPrim := ps.directPaths[directPathKeyForSession(ps.directSession)]
			legacyDeg := legacyPrim != nil && (legacyPrim.unstable || legacyPrim.failStreak > 0 || legacyPrim.largeFailStreak > 0)
			if (prim.dp.unstable || prim.dp.failStreak > 0 || prim.dp.largeFailStreak > 0 || legacyDeg) &&
				e.isDirectPathHealthyLocked(ps, plan.spillover.dp, now) {
				plan.dupBackup = plan.spillover
			}
		}
		ps.aggLastPktAt = now
		ps.aggFlowletKey = prim.key
		ps.aggSchedMode = plan.schedMode
		return plan
	}

	// Defensive guard: if no far-RTT leg exists (e.g. only 1 viable leg remained), stay on nearPool[0].
	if len(farPool) == 0 {
		plan.primary = nearPool[0]
		for _, l := range legs {
			if l != plan.primary {
				plan.spillover = l
				break
			}
		}
		plan.schedMode = "single"
		plan.activeLegs = 1
		ps.aggLastPktAt = now
		ps.aggFlowletKey = plan.primary.key
		ps.aggSchedMode = plan.schedMode
		return plan
	}

	// Tier 2: Large-RTT-gap Flowlet switching (or whole-flowlet congestion spillover when all near
	// legs are severely congested and an uncongested far leg is available).
	// Tight bursts of a single TCP flow stay strictly pinned in-order on one leg; new flowlets
	// (or immediate relief when the pinned leg becomes severely congested) switch whole bursts cleanly!
	primLeg := nearPool[0]
	bestFar := farPool[0]
	flowletGap := computeDynamicFlowletGap(primLeg.rttMs, bestFar.rttMs)
	pktGap := time.Duration(0)
	if !ps.aggLastPktAt.IsZero() && now.After(ps.aggLastPktAt) {
		pktGap = now.Sub(ps.aggLastPktAt)
	}

	// Look up currently pinned flowlet leg in viable pool.
	var curPinned *aggLeg
	for _, l := range viable {
		if l.key == ps.aggFlowletKey {
			curPinned = l
			break
		}
	}

	// When all near legs are severely congested and uncongested far legs exist, prefer switching
	// the whole flowlet cleanly onto the uncongested far pool (mode="spillover") instead of
	// interleaving per-packet across a large RTT gap.
	var flowletPool []*aggLeg
	schedMode := "flowlet"
	if allNearSevere {
		for _, fl := range farPool {
			if !fl.severeCong {
				flowletPool = append(flowletPool, fl)
			}
		}
		if len(flowletPool) > 0 {
			schedMode = "spillover"
		}
	}
	if len(flowletPool) == 0 {
		flowletPool = viable
	}

	pinnedInPool := false
	if curPinned != nil {
		for _, l := range flowletPool {
			if l == curPinned {
				pinnedInPool = true
				break
			}
		}
	}

	// True Flowlet boundary: only switch when pinned leg is gone/severely congested OR a real
	// silence gap >= flowletGap has elapsed (in-flight burst drained -> strictly zero TCP reordering!).
	needNewFlowlet := !pinnedInPool ||
		curPinned.severeCong ||
		pktGap >= flowletGap

	if needNewFlowlet {
		chosen, alt := pickSWRRLeg(flowletPool)
		plan.primary = chosen
		plan.spillover = alt
		if plan.spillover == nil {
			for _, l := range viable {
				if l != chosen {
					plan.spillover = l
					break
				}
			}
		}
		ps.aggFlowletKey = chosen.key
		ps.aggFlowletPkts = 1
		ps.aggFlowletBytes = uint64(pktLen)
	} else {
		plan.primary = curPinned
		for _, l := range viable {
			if l != curPinned {
				plan.spillover = l
				break
			}
		}
		ps.aggFlowletPkts++
		ps.aggFlowletBytes += uint64(pktLen)
	}
	plan.schedMode = schedMode
	plan.activeLegs = len(viable)
	ps.aggLastPktAt = now
	ps.aggSchedMode = plan.schedMode
	return plan
}

// buildPeerAggPathStatusesLocked returns a compact status slice describing the active
// aggregation legs for peer ps (exposed in /status for live observability).
func (e *Engine) buildPeerAggPathStatusesLocked(pk crypto.Key, ps *peerState, now time.Time) []AggPathStatus {
	if ps == nil {
		return nil
	}
	out := make([]AggPathStatus, 0, len(ps.directPaths)+len(ps.aggRelayPaths))
	for _, dp := range ps.directPaths {
		if dp == nil || !e.isDirectPathAliveLocked(ps, dp, now) {
			continue
		}
		inf, fill, cong, _ := e.directPathCongestionLocked(dp)
		w, _, _ := e.directPathPacketWeightLocked(dp, 1200, now)
		out = append(out, AggPathStatus{
			Kind:         "direct-" + dp.transport,
			Key:          dp.key,
			RTTMs:        dp.rttMs,
			MinRTTMs:     dp.minRTTMs,
			LossPct:      lossFloatToPct1(dp.loss.rate()),
			Weight:       roundWeight2(w),
			Congested:    cong,
			InflateRatio: roundWeight2(inf),
			TLSQueueFill: roundWeight2(fill),
			TxBytes:      dp.txBytes,
			TxPkts:       dp.txPkts,
		})
	}
	for _, arp := range ps.aggRelayPaths {
		if arp == nil || len(arp.path) == 0 {
			continue
		}
		ready := false
		if tc, ok := e.txRelayCircuits[txRelayCircuitKey{relayPub: arp.firstHop, destPub: pk}]; ok && tc != nil &&
			tc.fwdID != 0 && now.Sub(tc.updatedAt) < relayCircuitTTL {
			ready = true
		}
		out = append(out, AggPathStatus{
			Kind:         "relay",
			Key:          arp.key,
			RTTMs:        arp.rawRTTMs,
			MinRTTMs:     arp.rawRTTMs,
			LossPct:      lossFloatToPct1(arp.lossRate),
			CircuitReady: ready,
			TxBytes:      arp.txBytes,
			TxPkts:       arp.txPkts,
		})
	}
	if len(out) <= 1 && ps.aggSchedMode == "" {
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TxBytes != out[j].TxBytes {
			return out[i].TxBytes > out[j].TxBytes
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func roundWeight2(v float64) float64 {
	if v <= 0 {
		return 0
	}
	return float64(int64(v*100+0.5)) / 100.0
}

func formatAggLegSummary(leg *aggLeg) string {
	if leg == nil {
		return "none"
	}
	return fmt.Sprintf("%s(rtt=%dms,w=%.2f,cong=%v)", leg.key, leg.rttMs, leg.weight, leg.congested)
}
