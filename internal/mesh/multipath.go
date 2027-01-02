package mesh

import (
	"context"
	"log"
	"net"
	"sort"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	// Controlled per-peer direct transport redundancy caps:
	// allow up to 4 simultaneous UDP direct paths (supporting multi-public-IP / dual-WAN /
	// transparent forwarder paths alongside LAN) + 2 simultaneous REALITY-PSK TLS channels per peer.
	defaultMaxDirectUDPPaths = 4
	defaultMaxDirectTLSPaths = 2

	// Graduation thresholds before a new path is considered proven and eligible to evict old unstable paths:
	// must continuously transfer >= 32 KiB across >= 16 packets/probes AND survive >= 30s without errors.
	defaultPathMinProvenBytes      = 32 * 1024
	defaultPathMinProvenPkts       = 16
	defaultPathMinSurvivalAge      = 30 * time.Second
	defaultUnstablePathMaxRetain   = 3 * time.Minute
	defaultRedundantDialInterval   = 20 * time.Second
	dualTransportInstabilityWindow = 30 * time.Minute
	dualPathMinViableWeightRatio   = 0.05 // exclude paths >20x worse than best in per-packet SWRR

	// Relative high-latency auto-ignore ratios (ZERO absolute RTT thresholds so high-RTT
	// uplinks such as GEO/MEO satellite links work seamlessly by pure shortest-path comparison):
	//  - Same transport (e.g. multiple public UDP IPs or forwarders): ignore when BOTH raw RTT
	//    and effective cost rtt/(1-loss) are >= 2x worse than the best healthy reference path.
	//    Because effectiveEdgeCostMs already scales ref upward with ref's loss, a clean backup
	//    path automatically rescues a genuinely dying primary without double-counting loss.
	//  - Cross transport (UDP vs REALITY-PSK TLS): TCP/TLS queueing or relay load commonly runs
	//    2.5-3.5x slower than raw UDP while still serving as the sole loss-resistant second leg,
	//    so use wider relative ratios (>= 4x clean, >= 6x lossy) before ignoring cross-transport.
	//  - highLatencyStandbyProbe MUST stay strictly below baseDirectPongTimeout()/2 (~12s < 25s)
	//    so throttled standby paths never falsely expire as dead_or_expired and trigger reconnect loops.
	highLatencySameTransportRatio       = 2 // 2x (same transport, checked on BOTH rttMs and effCostMs)
	highLatencyCrossTransportCleanRatio = 4 // 4x (UDP vs TLS, clean ref)
	highLatencyCrossTransportLossyRatio = 6 // 6x (UDP vs TLS, lossy ref)
	highLatencyStandbyProbe             = 12 * time.Second
)

// directPath tracks one live direct transport connection (either UDP or REALITY-PSK TLS)
// between this node and a remote peer. Multiple UDP and TLS directPaths may coexist per peer
// so newly established paths can warm up, prove continuous data delivery + survival time,
// and seamlessly replace old unstable paths without cutover blackouts.
type directPath struct {
	key             string // "udp:<ip:port>" or "tls:<channelID>"
	transport       string // "udp" or "tls"
	session         *activeSession
	remoteAddr      *net.UDPAddr
	tlsChannelID    string
	createdAt       time.Time
	lastTxAt        time.Time
	lastRxAt        time.Time
	lastPongAt         time.Time
	lastLargePongAt    time.Time
	rttMs              int64
	minRTTMs           int64
	minRTTAt           time.Time
	rttSpikeStreak     int
	lastSpikeConfirmAt time.Time
	txBytes            uint64
	rxBytes         uint64
	txPkts          uint64
	rxPkts          uint64
	consecDataBytes uint64 // continuous verified bytes (WG data + verified large probes) since last error
	consecDataPkts  uint64 // continuous verified packets/probes since last error
	failStreak      int
	okStreak        int
	largeOK         bool
	largeFailStreak int
	unstable         bool
	dataPlaneStalled bool
	degradedAt       time.Time
	provenLogged     bool
	schedWeight      float64
	lastRekeyAttempt     time.Time
	lastProbeSentAt      time.Time
	lastLargeProbeSentAt time.Time
	pendingPings     map[uint64]time.Time
	pendingLarge     map[uint64]pendingPing
	lossCountedPings map[uint64]struct{}
	loss             lossTracker
	bw               bwTracker
	lastBwBytes      uint64
	lastBwAt         time.Time
}

func directPathKey(src *net.UDPAddr, tlsChanID string) string {
	if tlsChanID != "" {
		return "tls:" + tlsChanID
	}
	if src != nil {
		return "udp:" + src.String()
	}
	return ""
}

func directPathKeyForSession(as *activeSession) string {
	if as == nil {
		return ""
	}
	return directPathKey(as.remoteAddr, as.tlsChannelID)
}

func (dp *directPath) recordData(nBytes uint64, now time.Time, isTx bool) {
	if dp == nil {
		return
	}
	if isTx {
		dp.txBytes += nBytes
		dp.txPkts++
		dp.lastTxAt = now
	} else {
		dp.rxBytes += nBytes
		dp.rxPkts++
		dp.lastRxAt = now
	}
	if !dp.unstable && dp.failStreak == 0 && dp.largeFailStreak < largeProbeFailThreshold {
		dp.consecDataBytes += nBytes
		dp.consecDataPkts++
	}
}

func (dp *directPath) markUnstable(now time.Time) {
	if dp == nil {
		return
	}
	if !dp.unstable {
		dp.unstable = true
		dp.degradedAt = now
	}
	dp.consecDataBytes = 0
	dp.consecDataPkts = 0
	dp.okStreak = 0
	dp.provenLogged = false
}

func (dp *directPath) isProven(now time.Time, minBytes, minPkts uint64, minAge time.Duration) bool {
	if dp == nil || dp.unstable {
		return false
	}
	if !dp.largeOK || dp.failStreak > 0 || dp.largeFailStreak >= largeProbeFailThreshold {
		return false
	}
	if dp.loss.rate() >= lossDegradedThreshold {
		return false
	}
	if now.Sub(dp.createdAt) < minAge {
		return false
	}
	return dp.consecDataBytes >= minBytes && dp.consecDataPkts >= minPkts
}

func (e *Engine) isDirectPathAliveLocked(ps *peerState, dp *directPath, now time.Time) bool {
	if dp == nil || dp.session == nil || dp.session.sess == nil || dp.session.sess.IsExpired() {
		return false
	}
	if dp.transport == "tls" {
		if dp.tlsChannelID == "" {
			return false
		}
		if m := e.tlsMgr.Load(); m != nil && !m.HasActiveChannel(dp.tlsChannelID) {
			return false
		}
	} else if dp.remoteAddr == nil {
		return false
	}
	if dp.failStreak >= 4 {
		return false
	}
	baseTimeout := e.peerDirectPongTimeoutLocked(ps)
	pongWin := baseTimeout + 5*time.Second
	if pongWin < 25*time.Second {
		pongWin = 25 * time.Second
	}
	if !dp.lastPongAt.IsZero() && now.Sub(dp.lastPongAt) < pongWin {
		return true
	}
	return now.Sub(dp.createdAt) < baseTimeout
}

func (e *Engine) isDirectPathHealthyLocked(ps *peerState, dp *directPath, now time.Time) bool {
	if !e.isDirectPathAliveLocked(ps, dp, now) {
		return false
	}
	if dp.unstable || dp.failStreak >= 2 || dp.largeFailStreak >= largeProbeFailThreshold {
		return false
	}
	return true
}

// hasHealthyTLSPathLocked returns true if the peer already has a healthy REALITY-PSK TLS path,
// either as the active primary directSession or as an active healthy standby in ps.directPaths.
func (e *Engine) hasHealthyTLSPathLocked(ps *peerState, now time.Time) bool {
	if ps == nil {
		return false
	}
	primaryKey := directPathKeyForSession(ps.directSession)
	if ps.directSession != nil && ps.directSession.tlsChannelID != "" &&
		ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() &&
		!ps.lastDirectPong.IsZero() && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) &&
		ps.directFailStreak < 4 && ps.directLargeFailStreak < largeProbeFailThreshold {
		if m := e.tlsMgr.Load(); m == nil || m.HasActiveChannel(ps.directSession.tlsChannelID) {
			return true
		}
	}
	for k, dp := range ps.directPaths {
		if k == primaryKey {
			continue
		}
		if dp != nil && dp.transport == "tls" && e.isDirectPathHealthyLocked(ps, dp, now) {
			return true
		}
	}
	return false
}

func (e *Engine) ensureDirectPathsMapLocked(ps *peerState, now time.Time) {
	if ps == nil {
		return
	}
	if ps.directPaths == nil {
		ps.directPaths = make(map[string]*directPath)
	}
	// Mirror legacy ps.directSession into ps.directPaths if not yet present, and keep primary's
	// pong/fail counters synchronized if callers updated ps.lastDirectPong / ps.directFailStreak directly.
	if ps.directSession != nil && ps.directSession.isDirect {
		k := directPathKeyForSession(ps.directSession)
		if k != "" {
			if existing, ok := ps.directPaths[k]; !ok || existing == nil {
				tr := "udp"
				if ps.directSession.tlsChannelID != "" {
					tr = "tls"
				}
				pongAt := ps.lastDirectPong
				if pongAt.IsZero() {
					pongAt = now
				}
				ps.directPaths[k] = &directPath{
					key:             k,
					transport:       tr,
					session:         ps.directSession,
					remoteAddr:      ps.directSession.remoteAddr,
					tlsChannelID:    ps.directSession.tlsChannelID,
					createdAt:       pongAt,
					lastPongAt:      pongAt,
					lastLargePongAt: ps.lastLargePong,
					rttMs:           ps.directRTTMs,
					failStreak:      ps.directFailStreak,
					okStreak:        ps.directOKStreak,
					largeOK:         ps.directLargeOK,
					largeFailStreak:  ps.directLargeFailStreak,
					unstable:         ps.directFailStreak >= 2 || ps.directLargeFailStreak >= largeProbeFailThreshold,
					pendingPings:     make(map[uint64]time.Time),
					pendingLarge:     make(map[uint64]pendingPing),
					lossCountedPings: make(map[uint64]struct{}),
					loss:             ps.directLoss,
				}
			} else {
				if !ps.lastDirectPong.IsZero() && (ps.lastDirectPong.After(existing.lastPongAt) || ps.directFailStreak >= 2) {
					existing.lastPongAt = ps.lastDirectPong
				}
				if ps.directFailStreak > existing.failStreak {
					existing.failStreak = ps.directFailStreak
					if existing.failStreak >= 2 {
						existing.markUnstable(now)
					}
				} else if ps.directFailStreak == 0 && existing.failStreak >= 2 && ps.lastDirectPong.After(existing.lastPongAt.Add(-time.Second)) {
					existing.failStreak = 0
					if existing.largeFailStreak < largeProbeFailThreshold {
						existing.unstable = false
						existing.degradedAt = time.Time{}
					}
				}
				if ps.directLargeFailStreak > existing.largeFailStreak {
					existing.largeFailStreak = ps.directLargeFailStreak
					if existing.largeFailStreak >= largeProbeFailThreshold {
						existing.largeOK = false
						existing.markUnstable(now)
					}
				}
				if ps.directOKStreak > existing.okStreak {
					existing.okStreak = ps.directOKStreak
				}
			}
		}
	}
}

func (e *Engine) countDirectPathsByTransportLocked(ps *peerState) (udpCount, tlsCount int) {
	if ps == nil {
		return 0, 0
	}
	for _, dp := range ps.directPaths {
		if dp == nil {
			continue
		}
		if dp.transport == "tls" {
			tlsCount++
		} else {
			udpCount++
		}
	}
	return udpCount, tlsCount
}

// upsertDirectPathLocked registers or refreshes an authenticated direct session inside ps.directPaths.
// Returns the upserted path and any excess TLS channel IDs to close after releasing e.mu.
func (e *Engine) upsertDirectPathLocked(ps *peerState, as *activeSession, now time.Time) (*directPath, []string) {
	e.ensureDirectPathsMapLocked(ps, now)
	key := directPathKeyForSession(as)
	if key == "" {
		return nil, nil
	}
	tr := "udp"
	if as.tlsChannelID != "" {
		tr = "tls"
	}

	dp, exists := ps.directPaths[key]
	if exists && dp != nil {
		dp.session = as
		dp.remoteAddr = as.remoteAddr
		dp.tlsChannelID = as.tlsChannelID
		dp.lastPongAt = now
		dp.failStreak = 0
		if dp.largeFailStreak < largeProbeFailThreshold {
			dp.unstable = false
			dp.dataPlaneStalled = false
			dp.degradedAt = time.Time{}
		}
		if dp.pendingPings == nil {
			dp.pendingPings = make(map[uint64]time.Time)
		}
		if dp.pendingLarge == nil {
			dp.pendingLarge = make(map[uint64]pendingPing)
		}
		if dp.lossCountedPings == nil {
			dp.lossCountedPings = make(map[uint64]struct{})
		}
	} else {
		dp = &directPath{
			key:              key,
			transport:        tr,
			session:          as,
			remoteAddr:       as.remoteAddr,
			tlsChannelID:     as.tlsChannelID,
			createdAt:        now,
			lastPongAt:       now,
			okStreak:         1,
			pendingPings:     make(map[uint64]time.Time),
			pendingLarge:     make(map[uint64]pendingPing),
			lossCountedPings: make(map[uint64]struct{}),
		}
		ps.directPaths[key] = dp
	}

	if as.tlsChannelID != "" {
		e.tlsChanToPub[as.tlsChannelID] = ps.pubKey
	} else if as.remoteAddr != nil {
		e.addrToPub[as.remoteAddr.String()] = ps.pubKey
	}

	evictedTLS := e.enforcePerTransportCapLocked(ps, tr, key, now)
	return dp, evictedTLS
}

func (e *Engine) enforcePerTransportCapLocked(ps *peerState, transport string, keepKey string, now time.Time) []string {
	capLimit := e.maxDirectUDPPaths
	if transport == "tls" {
		capLimit = e.maxDirectTLSPaths
	}
	if capLimit <= 0 {
		capLimit = 2
	}

	primaryKey := directPathKeyForSession(ps.directSession)
	var same []*directPath
	for _, dp := range ps.directPaths {
		if dp != nil && dp.transport == transport {
			same = append(same, dp)
		}
	}
	if len(same) <= capLimit {
		return nil
	}

	// Sort candidates so worst/most-expendable paths come FIRST:
	// dead > excessively high latency > unstable > unproven > higher effective cost > oldest.
	// Protect active primary and LAN paths, and never let an unproven/excessive newcomer evict
	// a proven low-latency path when cap is reached.
	bestRef := e.bestHealthyDirectRefLocked(ps, now)
	sort.Slice(same, func(i, j int) bool {
		a, b := same[i], same[j]
		aLAN := a.transport == "udp" && a.remoteAddr != nil && e.isPrivateLANIP(a.remoteAddr.IP)
		bLAN := b.transport == "udp" && b.remoteAddr != nil && e.isPrivateLANIP(b.remoteAddr.IP)
		aPrim := a.key == primaryKey || aLAN
		bPrim := b.key == primaryKey || bLAN
		if aPrim != bPrim {
			return !aPrim
		}
		aAlive := e.isDirectPathAliveLocked(ps, a, now)
		bAlive := e.isDirectPathAliveLocked(ps, b, now)
		if aAlive != bAlive {
			return !aAlive
		}
		aExcess := bestRef != nil && a != bestRef && (bestRef.largeOK || !a.largeOK) && e.isPathLatencyExcessiveLocked(a, bestRef)
		bExcess := bestRef != nil && b != bestRef && (bestRef.largeOK || !b.largeOK) && e.isPathLatencyExcessiveLocked(b, bestRef)
		if aExcess != bExcess {
			return aExcess
		}
		if a.unstable != b.unstable {
			return a.unstable
		}
		aProv := a.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge)
		bProv := b.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge)
		if aProv != bProv {
			return !aProv
		}
		if a.key == keepKey || b.key == keepKey {
			if a.key != b.key {
				return b.key == keepKey
			}
		}
		if a.rttMs > 0 && b.rttMs > 0 {
			aEff := effectiveEdgeCostMs(a.rttMs, a.loss.rate())
			bEff := effectiveEdgeCostMs(b.rttMs, b.loss.rate())
			if aEff != bEff {
				return aEff > bEff
			}
		}
		return a.createdAt.Before(b.createdAt)
	})

	var closeTLS []string
	excess := len(same) - capLimit
	for i := 0; i < excess && i < len(same); i++ {
		victim := same[i]
		if victim.key == primaryKey {
			continue
		}
		if ch := e.removeDirectPathLocked(ps, victim.key); ch != "" {
			closeTLS = append(closeTLS, ch)
		}
	}
	return closeTLS
}

func (e *Engine) removeDirectPathLocked(ps *peerState, key string) string {
	if ps == nil || ps.directPaths == nil {
		return ""
	}
	dp, ok := ps.directPaths[key]
	if !ok || dp == nil {
		return ""
	}
	delete(ps.directPaths, key)

	var closeTLS string
	if dp.tlsChannelID != "" {
		if mapped, okMap := e.tlsChanToPub[dp.tlsChannelID]; okMap && mapped == ps.pubKey {
			// Verify no other path on this peer shares the channel ID.
			stillUsed := false
			for _, other := range ps.directPaths {
				if other != nil && other.tlsChannelID == dp.tlsChannelID {
					stillUsed = true
					break
				}
			}
			if !stillUsed {
				delete(e.tlsChanToPub, dp.tlsChannelID)
				closeTLS = dp.tlsChannelID
			}
		}
	} else if dp.remoteAddr != nil {
		addrStr := dp.remoteAddr.String()
		if mapped, okMap := e.addrToPub[addrStr]; okMap && mapped == ps.pubKey {
			stillUsed := false
			for _, other := range ps.directPaths {
				if other != nil && other.remoteAddr != nil && other.remoteAddr.String() == addrStr {
					stillUsed = true
					break
				}
			}
			if !stillUsed {
				delete(e.addrToPub, addrStr)
			}
		}
	}
	if ps.directSession == dp.session {
		ps.directSession = nil
	}
	return closeTLS
}

// syncPrimaryMirrorLocked copies primary directPath metrics into legacy peerState fields
// so existing status/probe/relay logic stays 100% consistent.
func (e *Engine) syncPrimaryMirrorLocked(ps *peerState, primary *directPath) {
	if ps == nil || primary == nil {
		return
	}
	ps.directSession = primary.session
	ps.lastDirectPong = primary.lastPongAt
	ps.directRTTMs = primary.rttMs
	ps.directFailStreak = primary.failStreak
	ps.directOKStreak = primary.okStreak
	ps.directLargeOK = primary.largeOK
	ps.lastLargePong = primary.lastLargePongAt
	ps.directLargeFailStreak = primary.largeFailStreak
	ps.directLoss = primary.loss
	if primary.transport == "udp" && primary.remoteAddr != nil {
		ps.controlEndpoint = primary.remoteAddr.String()
		if !e.isPrivateLANIP(primary.remoteAddr.IP) {
			ps.wanEndpoint = primary.remoteAddr.String()
		}
	} else if primary.transport == "tls" && e.isOutboundPublicTLSChan(primary.tlsChannelID) {
		ps.peerBehindNAT = false
		ps.lanBehindNAT = false
	}
}

// recordTransportInstabilityLocked remembers recent instability per transport ("udp"/"tls")
// so peers where direct UDP and/or TLS are unstable keep both transports connected and active
// in non-exclusive per-packet scheduling.
func (e *Engine) recordTransportInstabilityLocked(ps *peerState, transport string, now time.Time) {
	if ps == nil {
		return
	}
	if transport == "tls" {
		ps.tlsLastUnstableAt = now
	} else if transport == "udp" {
		ps.udpLastUnstableAt = now
	}
}

// isPathLatencyExcessiveLocked reports whether cand's measured latency & effective cost are
// excessively worse than a healthy lower-latency reference path ref using PURE relative ratios
// (no absolute millisecond threshold, so high-RTT satellite uplinks work seamlessly by shortest-path).
func (e *Engine) isPathLatencyExcessiveLocked(cand, ref *directPath) bool {
	if cand == nil || ref == nil || cand == ref {
		return false
	}
	if cand.rttMs <= 0 || ref.rttMs <= 0 {
		return false
	}
	refLoss := ref.loss.rate()
	refEff := effectiveEdgeCostMs(ref.rttMs, refLoss)
	candEff := effectiveEdgeCostMs(cand.rttMs, cand.loss.rate())
	if refEff <= 0 {
		refEff = ref.rttMs
	}
	if candEff <= 0 {
		candEff = cand.rttMs
	}
	if cand.transport != ref.transport {
		if refLoss < lossRecoveryMaxThreshold {
			return cand.rttMs >= ref.rttMs*highLatencyCrossTransportCleanRatio &&
				candEff >= refEff*highLatencyCrossTransportCleanRatio
		}
		return cand.rttMs >= ref.rttMs*highLatencyCrossTransportLossyRatio &&
			candEff >= refEff*highLatencyCrossTransportLossyRatio
	}
	return cand.rttMs >= ref.rttMs*highLatencySameTransportRatio &&
		candEff >= refEff*highLatencySameTransportRatio
}

// bestHealthyDirectRefLocked returns the lowest-effective-cost healthy measured directPath
// for peer ps, preferring large-packet-capable (largeOK) paths over non-largeOK ones.
func (e *Engine) bestHealthyDirectRefLocked(ps *peerState, now time.Time) *directPath {
	if ps == nil || len(ps.directPaths) == 0 {
		return nil
	}
	var bestLarge, bestAny *directPath
	var bestLargeEff, bestAnyEff int64
	for _, dp := range ps.directPaths {
		if dp == nil || dp.rttMs <= 0 || !e.isDirectPathHealthyLocked(ps, dp, now) {
			continue
		}
		eff := effectiveEdgeCostMs(dp.rttMs, dp.loss.rate())
		if eff <= 0 {
			eff = dp.rttMs
		}
		if dp.largeOK {
			if bestLarge == nil || eff < bestLargeEff || (eff == bestLargeEff && dp.rttMs < bestLarge.rttMs) {
				bestLarge = dp
				bestLargeEff = eff
			}
		} else {
			if bestAny == nil || eff < bestAnyEff || (eff == bestAnyEff && dp.rttMs < bestAny.rttMs) {
				bestAny = dp
				bestAnyEff = eff
			}
		}
	}
	if bestLarge != nil {
		return bestLarge
	}
	return bestAny
}

// isDirectPathExcessiveLatencyLocked reports whether dp should be automatically ignored for
// traffic/SWRR/large-probing/rekey because peer ps already has a much faster healthy path.
func (e *Engine) isDirectPathExcessiveLatencyLocked(ps *peerState, dp *directPath, now time.Time) bool {
	if ps == nil || dp == nil || dp.rttMs <= 0 {
		return false
	}
	ref := e.bestHealthyDirectRefLocked(ps, now)
	if ref == nil || ref == dp {
		return false
	}
	if !ref.largeOK && dp.largeOK {
		return false
	}
	return e.isPathLatencyExcessiveLocked(dp, ref)
}

// bestNonLANUDPPathLocked returns the best (lowest effective cost, preferring healthy/largeOK)
// alive non-LAN UDP directPath for peer ps, or nil if none exists.
func (e *Engine) bestNonLANUDPPathLocked(ps *peerState, now time.Time) *directPath {
	if ps == nil || len(ps.directPaths) == 0 {
		return nil
	}
	var best *directPath
	var bestEff int64
	for _, dp := range ps.directPaths {
		if dp == nil || dp.transport != "udp" || dp.remoteAddr == nil || e.isPrivateLANIP(dp.remoteAddr.IP) {
			continue
		}
		if !e.isDirectPathAliveLocked(ps, dp, now) {
			continue
		}
		eff := int64(1 << 30)
		if dp.rttMs > 0 {
			eff = effectiveEdgeCostMs(dp.rttMs, dp.loss.rate())
		}
		if best == nil {
			best = dp
			bestEff = eff
			continue
		}
		bestHealthy := e.isDirectPathHealthyLocked(ps, best, now)
		dpHealthy := e.isDirectPathHealthyLocked(ps, dp, now)
		if dpHealthy != bestHealthy {
			if dpHealthy {
				best = dp
				bestEff = eff
			}
			continue
		}
		if dp.largeOK != best.largeOK {
			if dp.largeOK {
				best = dp
				bestEff = eff
			}
			continue
		}
		if eff < bestEff {
			best = dp
			bestEff = eff
		}
	}
	return best
}

// hasAliveDualDirectTransportsLocked reports whether peer ps currently has at least one viable
// (non-excessive-latency) non-LAN UDP direct path AND at least one viable REALITY-PSK TLS path,
// OR >= 2 verified (measured RTT > 0) viable non-LAN/non-loopback UDP paths (multi-public-IP /
// transparent forwarder coexistence).
func (e *Engine) hasAliveDualDirectTransportsLocked(ps *peerState, now time.Time) bool {
	if ps == nil || len(ps.directPaths) < 2 {
		return false
	}
	bestRef := e.bestHealthyDirectRefLocked(ps, now)
	udpCount, verifiedUDPCount, tlsCount := 0, 0, 0
	for _, dp := range ps.directPaths {
		if dp == nil || !e.isDirectPathAliveLocked(ps, dp, now) {
			continue
		}
		if bestRef != nil && dp != bestRef && (bestRef.largeOK || !dp.largeOK) && e.isPathLatencyExcessiveLocked(dp, bestRef) {
			continue
		}
		if dp.transport == "tls" {
			tlsCount++
		} else if dp.remoteAddr != nil && !e.isPrivateLANIP(dp.remoteAddr.IP) && !dp.remoteAddr.IP.IsLoopback() {
			udpCount++
			if dp.rttMs > 0 {
				verifiedUDPCount++
			}
		}
		if (udpCount >= 1 && tlsCount >= 1) || verifiedUDPCount >= 2 {
			return true
		}
	}
	return false
}

// hasAliveDualDirectRawLocked reports whether peer ps physically has >=2 alive non-LAN
// multi-path direct sessions (>=1 UDP + >=1 TLS, or >=2 verified UDP), without filtering
// transient RTT spikes. Used to preserve an already-latched dualDirectActive mode across
// brief congestion RTT spikes so linkMode does not bounce direct-nat <-> direct every 4s.
func (e *Engine) hasAliveDualDirectRawLocked(ps *peerState, now time.Time) bool {
	if ps == nil || len(ps.directPaths) < 2 {
		return false
	}
	udpCount, verifiedUDPCount, tlsCount := 0, 0, 0
	for _, dp := range ps.directPaths {
		if dp == nil || !e.isDirectPathAliveLocked(ps, dp, now) {
			continue
		}
		if dp.transport == "tls" {
			tlsCount++
		} else if dp.remoteAddr != nil && !e.isPrivateLANIP(dp.remoteAddr.IP) && !dp.remoteAddr.IP.IsLoopback() {
			udpCount++
			if dp.rttMs > 0 {
				verifiedUDPCount++
			}
		}
		if (udpCount >= 1 && tlsCount >= 1) || verifiedUDPCount >= 2 {
			return true
		}
	}
	return false
}

// isDualDirectActiveLocked reports whether peer ps should operate in non-exclusive active-active
// multi-path mode (per-packet RTT/loss scheduling across viable UDP+TLS or multi-IP UDP paths).
// Enabled whenever a non-LAN peer has >=2 viable paths alive and either transport is currently or
// recently (within 30m) unstable/lossy. Excessively high-latency paths are ignored.
// Applies a 5-minute hysteresis latch once engaged so fast-window EWMA loss hovering near
// lossNoiseFloor or transient congestion RTT spikes cannot bounce linkMode between direct-nat
// and direct every few seconds.
func (e *Engine) isDualDirectActiveLocked(ps *peerState, now time.Time) bool {
	if !e.hasAliveDualDirectTransportsLocked(ps, now) {
		// Preserve an active 5m hysteresis latch across transient congestion RTT spikes
		// as long as >=2 direct paths are still physically alive (SWRR shifts traffic to the
		// fast path without tearing down/rebuilding the loopback proxy every 4s).
		if !ps.dualDirectLatchUntil.IsZero() && now.Before(ps.dualDirectLatchUntil) && e.hasAliveDualDirectRawLocked(ps, now) {
			return true
		}
		return false
	}
	bestRef := e.bestHealthyDirectRefLocked(ps, now)
	engaged := false
	if !ps.udpLastUnstableAt.IsZero() && now.Sub(ps.udpLastUnstableAt) <= dualTransportInstabilityWindow {
		engaged = true
	}
	if !engaged && !ps.tlsLastUnstableAt.IsZero() && now.Sub(ps.tlsLastUnstableAt) <= dualTransportInstabilityWindow {
		engaged = true
	}
	if !engaged {
		for _, dp := range ps.directPaths {
			if dp == nil || !e.isDirectPathAliveLocked(ps, dp, now) {
				continue
			}
			if bestRef != nil && dp != bestRef && (bestRef.largeOK || !dp.largeOK) && e.isPathLatencyExcessiveLocked(dp, bestRef) {
				continue
			}
			if dp.unstable || dp.failStreak > 0 || dp.largeFailStreak > 0 ||
				dp.loss.rate() >= lossNoiseFloor || dp.loss.fastRate() >= lossNoiseFloor {
				engaged = true
				break
			}
		}
	}
	if engaged {
		latchUntil := now.Add(5 * time.Minute)
		if latchUntil.After(ps.dualDirectLatchUntil) {
			ps.dualDirectLatchUntil = latchUntil
		}
		return true
	}
	return !ps.dualDirectLatchUntil.IsZero() && now.Before(ps.dualDirectLatchUntil)
}

// bestDirectPathMetricsLocked returns the lowest effective-cost alive direct path's (rttMs, loss, effCostMs).
func (e *Engine) bestDirectPathMetricsLocked(ps *peerState, now time.Time) (bestRTT int64, bestLoss float64, bestEff int64, ok bool) {
	if ps == nil || len(ps.directPaths) == 0 {
		return 0, 0, 0, false
	}
	for _, dp := range ps.directPaths {
		if dp == nil || !e.isDirectPathAliveLocked(ps, dp, now) {
			continue
		}
		if dp.largeFailStreak >= largeProbeFailThreshold {
			continue
		}
		r := dp.rttMs
		if r <= 0 {
			continue
		}
		l := dp.loss.rate()
		eff := effectiveEdgeCostMs(r, l)
		if !ok || eff < bestEff {
			bestRTT = r
			bestLoss = l
			bestEff = eff
			ok = true
		}
	}
	return bestRTT, bestLoss, bestEff, ok
}

// reconcileDirectPathsLocked performs two duties for peer ps:
// 1. Promotes the best healthy/proven direct path when primary is missing, dead, or unstable
//    (or when a proven healthier path should take over), aligning linkMode cleanly.
// 2. Evicts dead/expired paths and same-transport (or data-plane-stalled) unstable paths once a
//    replacement proves itself, while NEVER evicting a live cross-transport path (UDP vs TLS) so
//    unstable peers keep both direct UDP and TLS connected simultaneously (non-exclusive).
func (e *Engine) reconcileDirectPathsLocked(ps *peerState, now time.Time) (closeTLS []string, promotedToTLS bool, promotedToUDP bool) {
	e.ensureDirectPathsMapLocked(ps, now)
	if len(ps.directPaths) == 0 {
		return nil, false, false
	}

	primaryKey := directPathKeyForSession(ps.directSession)
	primary := ps.directPaths[primaryKey]

	// First check if any path newly graduated to proven (log once for observability)
	// and record per-transport instability memory for non-exclusive dual-path mode.
	var provenBest *directPath
	var provenUDPBest *directPath
	var provenTLSBest *directPath
	var verifiedHealthyBest *directPath
	var aliveFallbackBest *directPath
	for _, dp := range ps.directPaths {
		if dp == nil {
			continue
		}
		alive := e.isDirectPathAliveLocked(ps, dp, now)
		if !alive {
			dp.markUnstable(now)
			e.recordTransportInstabilityLocked(ps, dp.transport, now)
			continue
		}
		if dp.unstable || dp.failStreak > 0 || dp.largeFailStreak > 0 ||
			dp.loss.rate() >= 0.01 || dp.loss.fastRate() >= 0.01 {
			e.recordTransportInstabilityLocked(ps, dp.transport, now)
		}
		healthy := e.isDirectPathHealthyLocked(ps, dp, now)
		if healthy && dp.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge) {
			if !dp.provenLogged {
				dp.provenLogged = true
				if len(ps.directPaths) > 1 {
					log.Printf("[multipath] peer=%s (%s) PROVEN %s path %s (bytes=%d pkts=%d age=%s rtt=%dms)",
						ps.pubKey.Short(), ps.ip, dp.transport, dp.key,
						dp.consecDataBytes, dp.consecDataPkts, now.Sub(dp.createdAt).Round(time.Second), dp.rttMs)
				}
			}
			if provenBest == nil || e.isPathBetterLocked(dp, provenBest, now) {
				provenBest = dp
			}
			if dp.transport == "tls" {
				if provenTLSBest == nil || e.isPathBetterLocked(dp, provenTLSBest, now) {
					provenTLSBest = dp
				}
			} else if provenUDPBest == nil || e.isPathBetterLocked(dp, provenUDPBest, now) {
				provenUDPBest = dp
			}
		}
		if healthy {
			// A path is verified only after it has received at least one real MsgPong (rttMs > 0).
			if dp.rttMs > 0 {
				if verifiedHealthyBest == nil || e.isPathBetterLocked(dp, verifiedHealthyBest, now) {
					verifiedHealthyBest = dp
				}
			} else if aliveFallbackBest == nil || e.isPathBetterLocked(dp, aliveFallbackBest, now) {
				aliveFallbackBest = dp
			}
		}
	}

	// Keep ps.wanEndpoint aligned with the best alive non-LAN UDP path so a slower secondary IP
	// or high-RTT forwarder never shadows a faster direct public IP in gossip or recovery dials.
	if bestNonLANUDP := e.bestNonLANUDPPathLocked(ps, now); bestNonLANUDP != nil && bestNonLANUDP.remoteAddr != nil {
		ps.wanEndpoint = bestNonLANUDP.remoteAddr.String()
	}

	dualDirectActive := e.isDualDirectActiveLocked(ps, now)
	bestHealthyRef := e.bestHealthyDirectRefLocked(ps, now)

	// Select replacement primary if current primary is missing, dead, unstable, OR has excessively
	// high latency compared to an already-healthy much faster path in ps.directPaths!
	// NEVER promote an un-ponged (rttMs == 0) standby path over a still-alive primary!
	primaryAlive := primary != nil && e.isDirectPathAliveLocked(ps, primary, now)
	primaryHealthy := primary != nil && e.isDirectPathHealthyLocked(ps, primary, now)
	excessiveCooldownOK := ps.lastLinkSwitch.IsZero() || now.Sub(ps.lastLinkSwitch) >= 30*time.Second
	primaryExcessiveLatency := primaryHealthy && bestHealthyRef != nil && bestHealthyRef != primary &&
		bestHealthyRef.failStreak == 0 && bestHealthyRef.largeFailStreak == 0 &&
		(bestHealthyRef.largeOK || !primary.largeOK) &&
		e.isPathLatencyExcessiveLocked(primary, bestHealthyRef) &&
		excessiveCooldownOK
	var candidate *directPath
	if primaryExcessiveLatency {
		candidate = bestHealthyRef
	} else if !primaryHealthy {
		if provenBest != nil {
			candidate = provenBest
		} else if verifiedHealthyBest != nil {
			candidate = verifiedHealthyBest
		} else if !primaryAlive && aliveFallbackBest != nil {
			candidate = aliveFallbackBest
		}
		// Never promote an excessively slower candidate over a still-alive primary (prevents
		// 154ms UDP <-> 3564ms TLS 4s ping-pong AND 16ms -> 525ms / 145ms -> 446ms high-RTT
		// forwarder hijacks during transient UDP burst loss or large-probe jitter).
		// Only allow large-probe failover if candidate passes large probes and stays within 3x RTT;
		// even during brief (!primaryAlive) UDP burst grace (<45s), hold off promoting an unproven
		// >3x slower same-transport detour.
		if candidate != nil && primary != nil && primary.rttMs > 0 && candidate.rttMs > 0 {
			if primaryAlive {
				allowLargeRescue := primary.largeFailStreak >= largeProbeFailThreshold &&
					candidate.largeOK &&
					(candidate.transport != primary.transport || candidate.rttMs <= primary.rttMs*3)
				if !allowLargeRescue && (e.isPathLatencyExcessiveLocked(candidate, primary) || candidate.rttMs > primary.rttMs*3) {
					candidate = nil
				}
			} else if candidate.transport == primary.transport &&
				!primary.lastPongAt.IsZero() && now.Sub(primary.lastPongAt) < 45*time.Second &&
				!candidate.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge) &&
				candidate.rttMs > primary.rttMs*3 {
				candidate = nil
			}
		}
	} else if dualDirectActive {
		// In dualDirectActive mode, keep ps.directSession (status/control/LSA mirror) aligned with a
		// markedly cleaner alive path whenever the current mirror is degraded (>=8% loss) while the
		// other transport is clean (<4% loss), WITHOUT evicting the other transport or churning linkMode.
		primLoss := primary.loss.rate()
		if primLoss >= lossDegradedThreshold || primary.failStreak > 0 {
			var cleaner *directPath
			var cleanerEff int64
			primEff := effectiveEdgeCostMs(primary.rttMs, primLoss)
			for _, dp := range ps.directPaths {
				if dp == nil || dp == primary || !e.isDirectPathHealthyLocked(ps, dp, now) || dp.rttMs <= 0 || !dp.largeOK {
					continue
				}
				cl := dp.loss.rate()
				ce := effectiveEdgeCostMs(dp.rttMs, cl)
				if cl < lossRecoveryMaxThreshold && (primEff <= 0 || ce < primEff) {
					if cleaner == nil || ce < cleanerEff {
						cleaner = dp
						cleanerEff = ce
					}
				}
			}
			if cleaner != nil {
				e.syncPrimaryMirrorLocked(ps, cleaner)
				primary = cleaner
				primaryKey = cleaner.key
			}
		}
	} else {
		// When single-path active (not in dual-transport per-packet mode), promote a proven LAN path
		// over WAN/TLS, a proven TLS path when PreferTLSWAN=true, or a markedly cleaner proven path.
		// In dualDirectActive mode, per-packet scheduling already uses both UDP and TLS continuously,
		// so we avoid needless linkMode flips between direct-tls and direct-nat.
		curIsLAN := primary.transport == "udp" && primary.remoteAddr != nil && e.isPrivateLANIP(primary.remoteAddr.IP)
		if provenBest != nil && provenBest != primary {
			candIsLAN := provenBest.transport == "udp" && provenBest.remoteAddr != nil && e.isPrivateLANIP(provenBest.remoteAddr.IP)
			primLoss := primary.loss.rate()
			candLoss := provenBest.loss.rate()
			primEff := effectiveEdgeCostMs(primary.rttMs, primLoss)
			candEff := effectiveEdgeCostMs(provenBest.rttMs, candLoss)
			lossPromotion := provenBest.largeOK &&
				candLoss < lossDegradedThreshold &&
				primLoss >= lossDegradedThreshold &&
				candLoss+lossImprovementMinDelta < primLoss &&
				candEff+30 < primEff &&
				(ps.lastLinkSwitch.IsZero() || now.Sub(ps.lastLinkSwitch) >= 30*time.Second)
			if (!curIsLAN && candIsLAN) ||
				(e.cfg.PreferTLSWAN && !curIsLAN && primary.transport == "udp" && provenBest.transport == "tls") ||
				(!curIsLAN && lossPromotion) {
				candidate = provenBest
			}
		}
	}

	if candidate != nil && candidate != primary {
		oldKey := ""
		if primary != nil {
			oldKey = primary.key
		}
		e.syncPrimaryMirrorLocked(ps, candidate)
		primary = candidate
		primaryKey = candidate.key
		ws, hasWG := e.wgStatsCache[ps.pubKey.Base64()]
		// When both UDP and TLS are active concurrently over the same local loopback proxy
		// (dualDirectActive) and ps.linkMode is already a loopback direct mode, keep linkMode
		// stable instead of flipping direct-nat <-> direct-tls and bumping linkSwitchCount.
		keepDualLoopbackMode := dualDirectActive &&
			(ps.linkMode == "direct-nat" || ps.linkMode == "direct-tls") &&
			isLoopbackEndpoint(ps.activeEndpoint)
		if !keepDualLoopbackMode {
			if candidate.transport == "tls" {
				if ps.ip != "" && ps.linkMode != "direct-tls" && ps.linkMode != "relay" {
					ps.linkMode = "direct-tls"
					ps.activeRelay = crypto.Key{}
					ps.activeRelayPath = nil
					e.resetDataPlaneProgressLocked(ps, ws, hasWG, now)
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					promotedToTLS = true
				} else if ps.ip != "" && ps.linkMode == "direct-tls" {
					e.resetDataPlaneProgressLocked(ps, ws, hasWG, now)
					if !candidate.unstable && candidate.rttMs > 0 {
						promotedToTLS = true
					}
				}
			} else if ps.ip != "" && ps.linkMode == "direct-tls" {
				ps.linkMode = "direct-nat"
				ps.activeRelay = crypto.Key{}
				ps.activeRelayPath = nil
				e.resetDataPlaneProgressLocked(ps, ws, hasWG, now)
				ps.lastLinkSwitch = now
				ps.linkSwitchCount++
				promotedToUDP = true
			}
		}
		log.Printf("[multipath] peer=%s (%s) PROMOTE primary %s -> %s (proven=%v bytes=%d pkts=%d age=%s rtt=%dms)",
			ps.pubKey.Short(), ps.ip, oldKey, candidate.key,
			candidate.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge),
			candidate.consecDataBytes, candidate.consecDataPkts, now.Sub(candidate.createdAt).Round(time.Second), candidate.rttMs)
	}

	// Eviction pass:
	// - Evict completely dead/expired paths (closed TLS TCP sockets or expired sessions) to prevent leaks.
	//   For a non-expired UDP path experiencing a brief 16s burst loss (failStreak>=4 while lastPong < 45s),
	//   hold eviction briefly so transient WAN bursts recover in-place without PQ re-handshake churn
	//   (isDirectPathAliveLocked already excludes it from packet scheduling during the burst).
	// - Evict an unstable SAME-transport path once a replacement of the SAME transport proves itself.
	// - Evict a data-plane-stalled (half-open/blackholed) path once any replacement proves itself.
	// - NEVER evict a LIVE cross-transport path (UDP vs TLS) merely because the other transport graduated:
	//   direct UDP and TLS coexist non-exclusively and share packets by real-time RTT & loss!
	type evictCandidate struct {
		dp     *directPath
		reason string
	}
	var toEvict []evictCandidate
	udpGraceWin := 45 * time.Second
	if pw := e.peerDirectPongTimeoutLocked(ps) + 20*time.Second; pw > udpGraceWin {
		udpGraceWin = pw
	}
	for _, dp := range ps.directPaths {
		if dp == nil || dp.key == primaryKey {
			continue
		}
		alive := e.isDirectPathAliveLocked(ps, dp, now)
		if !alive && now.Sub(dp.createdAt) >= 15*time.Second {
			// Hold eviction for a non-expired UDP standby path during brief burst loss so
			// probeLoop can recover it in-place when packets resume.
			udpBurstGrace := dp.transport == "udp" &&
				dp.session != nil && dp.session.sess != nil && !dp.session.sess.IsExpired() &&
				!dp.lastPongAt.IsZero() && now.Sub(dp.lastPongAt) < udpGraceWin
			if udpBurstGrace {
				continue
			}
			// Socket/session is dead or persistently unreachable.
			if provenBest != nil || (dp.degradedAt.IsZero() || now.Sub(dp.degradedAt) >= 20*time.Second) {
				toEvict = append(toEvict, evictCandidate{dp: dp, reason: "dead_or_expired"})
			}
			continue
		}
		if dp.unstable {
			sameTransportProven := provenUDPBest
			if dp.transport == "tls" {
				sameTransportProven = provenTLSBest
			}
			if sameTransportProven != nil && sameTransportProven != dp {
				toEvict = append(toEvict, evictCandidate{dp: dp, reason: "replaced_by_proven:" + sameTransportProven.key})
				continue
			}
			if dp.dataPlaneStalled && provenBest != nil && provenBest != dp {
				toEvict = append(toEvict, evictCandidate{dp: dp, reason: "data_plane_stalled_replaced:" + provenBest.key})
				continue
			}
			if !dualDirectActive && !dp.degradedAt.IsZero() && now.Sub(dp.degradedAt) >= e.unstablePathMaxRetain {
				toEvict = append(toEvict, evictCandidate{dp: dp, reason: "unstable_timeout"})
			}
		}
	}

	for _, vc := range toEvict {
		victim := vc.dp
		log.Printf("[multipath] peer=%s (%s) EVICT unstable %s path %s (reason=%s, proven_bytes=%d, proven_pkts=%d)",
			ps.pubKey.Short(), ps.ip, victim.transport, victim.key, vc.reason,
			func() uint64 {
				if provenBest != nil {
					return provenBest.consecDataBytes
				}
				return 0
			}(),
			func() uint64 {
				if provenBest != nil {
					return provenBest.consecDataPkts
				}
				return 0
			}())
		if ch := e.removeDirectPathLocked(ps, victim.key); ch != "" {
			closeTLS = append(closeTLS, ch)
		}
	}
	return closeTLS, promotedToTLS, promotedToUDP
}

func (e *Engine) isPathBetterLocked(a, b *directPath, now time.Time) bool {
	if b == nil {
		return true
	}
	if a == nil {
		return false
	}
	aLAN := a.transport == "udp" && a.remoteAddr != nil && e.isPrivateLANIP(a.remoteAddr.IP)
	bLAN := b.transport == "udp" && b.remoteAddr != nil && e.isPrivateLANIP(b.remoteAddr.IP)
	if aLAN != bLAN {
		return aLAN
	}
	// Transport-neutral MTU/large-packet gate: a path passing 1300B random large probes
	// always beats one failing or unverified for large packets (regardless of UDP vs TLS).
	if a.largeOK != b.largeOK {
		return a.largeOK
	}
	// Never let a relatively much slower path beat a faster responsive path solely
	// because it accumulated historical proven bytes or uses a preferred transport.
	if a.rttMs > 0 && b.rttMs > 0 {
		if e.isPathLatencyExcessiveLocked(a, b) {
			return false
		}
		if e.isPathLatencyExcessiveLocked(b, a) {
			return true
		}
		aEff := effectiveEdgeCostMs(a.rttMs, a.loss.rate())
		bEff := effectiveEdgeCostMs(b.rttMs, b.loss.rate())
		if aEff >= bEff*3 {
			return false
		}
		if bEff >= aEff*3 {
			return true
		}
	}
	aProv := a.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge)
	bProv := b.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge)
	if aProv != bProv {
		return aProv
	}
	if e.cfg.PreferTLSWAN && a.transport != b.transport {
		return a.transport == "tls"
	}
	if a.rttMs > 0 && b.rttMs > 0 {
		aEff := effectiveEdgeCostMs(a.rttMs, a.loss.rate())
		bEff := effectiveEdgeCostMs(b.rttMs, b.loss.rate())
		if aEff != bEff {
			return aEff < bEff
		}
	}
	return a.consecDataBytes > b.consecDataBytes
}

// directPathPacketWeightLocked computes a real-time per-packet scheduling weight for dp
// based on instantaneous RTT and dual-window EWMA loss rate:
//
//	effCost = RTT_ms / max(1 - loss, 0.01)^2
//	weight  = 1000 / effCost = 1000 * max(1 - loss, 0.01)^2 / RTT_ms
//
// Lower RTT and lower loss produce smoothly higher per-packet share; congested TLS data
// lanes (>75% queue fill) are scaled down dynamically so packets steer onto UDP before TailDrop.
func (e *Engine) directPathPacketWeightLocked(dp *directPath, pktLen int, now time.Time) (weight float64, mtuBlocked bool, tlsFill float64) {
	if dp == nil {
		return 0, false, 0
	}
	if pktLen > 1000 && !dp.largeOK && dp.largeFailStreak >= largeProbeFailThreshold {
		mtuBlocked = true
	}
	loss := dp.loss.rate()
	if f := dp.loss.fastRate(); f > loss {
		loss = f
	}
	switch {
	case dp.failStreak >= 3:
		if loss < 0.85 {
			loss = 0.85
		}
	case dp.failStreak == 2:
		if loss < 0.45 {
			loss = 0.45
		}
	case dp.failStreak == 1:
		if loss < 0.15 {
			loss = 0.15
		}
	}
	if loss < 0 {
		loss = 0
	} else if loss > 0.99 {
		loss = 0.99
	}

	rttMs := float64(dp.rttMs)
	if rttMs <= 0 {
		rttMs = 250.0
	}
	if rttMs < 1.0 {
		rttMs = 1.0
	}
	delivery := 1.0 - loss
	if delivery < 0.01 {
		delivery = 0.01
	}
	weight = 1000.0 * (delivery * delivery) / rttMs

	inflateRatio := 1.0
	if dp.minRTTMs > 0 && dp.rttMs > dp.minRTTMs {
		inflateRatio = float64(dp.rttMs) / float64(dp.minRTTMs)
	}
	if dp.transport == "tls" {
		if m := e.tlsMgr.Load(); m != nil && dp.tlsChannelID != "" {
			tlsFill = m.ChannelQueueFillRatio(dp.tlsChannelID)
		}
	}
	weight *= congestionWeightScale(inflateRatio, tlsFill)
	return weight, mtuBlocked, tlsFill
}

// selectOutboundDirectPathsLocked preserves backward compatibility for callers/tests expecting
// (primary, dupBackup) without spillover.
func (e *Engine) selectOutboundDirectPathsLocked(ps *peerState, isWGHandshake bool, now time.Time) (primary *directPath, backup *directPath) {
	p, dup, _ := e.selectOutboundDirectPathsForPacketLocked(ps, 0, isWGHandshake, now)
	return p, dup
}

// selectOutboundDirectPathsForPacketLocked chooses per-packet outbound direct path(s) across all
// alive UDP and REALITY-PSK TLS paths in ps.directPaths:
//   - primary: path chosen for this packet. When both UDP and TLS are alive on an unstable WAN peer
//     (or when TLS queue is filling), uses Smooth Weighted Round-Robin (SWRR) weighted by real-time
//     (1 - loss)^2 / RTT_ms so every packet dynamically favors the faster/cleaner path without mutual exclusion.
//   - dupBackup: optional redundant duplicate path (ONLY for tiny WG handshakes/cookies, degraded primary,
//     or warming up an unproven standby path).
//   - spillover: best alternate alive path used immediately ONLY if primary enqueue fails (e.g. TLS TailDrop).
func (e *Engine) selectOutboundDirectPathsForPacketLocked(
	ps *peerState,
	pktLen int,
	isWGHandshake bool,
	now time.Time,
) (primary *directPath, dupBackup *directPath, spillover *directPath) {
	e.ensureDirectPathsMapLocked(ps, now)
	if len(ps.directPaths) == 0 {
		return nil, nil, nil
	}

	type scoredPath struct {
		dp         *directPath
		weight     float64
		mtuBlocked bool
		tlsFill    float64
	}

	// Select the best viable alive UDP path(s) and best viable alive TLS path, automatically
	// ignoring paths whose latency is excessively worse than a healthy lower-latency reference path.
	bestRef := e.bestHealthyDirectRefLocked(ps, now)
	var bestUDP, secondUDP, bestTLS *scoredPath
	var anyAlive *scoredPath
	hasNonMTUBlocked := false
	for _, dp := range ps.directPaths {
		if dp == nil || !e.isDirectPathAliveLocked(ps, dp, now) {
			continue
		}
		w, mtuBlk, fill := e.directPathPacketWeightLocked(dp, pktLen, now)
		sp := &scoredPath{dp: dp, weight: w, mtuBlocked: mtuBlk, tlsFill: fill}
		if anyAlive == nil || (!sp.mtuBlocked && anyAlive.mtuBlocked) || (sp.mtuBlocked == anyAlive.mtuBlocked && sp.weight > anyAlive.weight) {
			anyAlive = sp
		}
		if bestRef != nil && dp != bestRef && (bestRef.largeOK || !dp.largeOK) && e.isPathLatencyExcessiveLocked(dp, bestRef) {
			continue
		}
		if !mtuBlk {
			hasNonMTUBlocked = true
		}
		if dp.transport == "tls" {
			if bestTLS == nil || (!sp.mtuBlocked && bestTLS.mtuBlocked) || (sp.mtuBlocked == bestTLS.mtuBlocked && sp.weight > bestTLS.weight) {
				bestTLS = sp
			}
		} else {
			if bestUDP == nil || (!sp.mtuBlocked && bestUDP.mtuBlocked) || (sp.mtuBlocked == bestUDP.mtuBlocked && sp.weight > bestUDP.weight) {
				if bestUDP != nil && (secondUDP == nil || (!bestUDP.mtuBlocked && secondUDP.mtuBlocked) || (bestUDP.mtuBlocked == secondUDP.mtuBlocked && bestUDP.weight > secondUDP.weight)) {
					secondUDP = bestUDP
				}
				bestUDP = sp
			} else if secondUDP == nil || (!sp.mtuBlocked && secondUDP.mtuBlocked) || (sp.mtuBlocked == secondUDP.mtuBlocked && sp.weight > secondUDP.weight) {
				secondUDP = sp
			}
		}
	}
	if anyAlive == nil {
		// Fall back to legacy primary if present (e.g. dry-run tests without active pong timestamps).
		primaryKey := directPathKeyForSession(ps.directSession)
		if p := ps.directPaths[primaryKey]; p != nil {
			return p, nil, nil
		}
		return nil, nil, nil
	}

	// Filter out MTU-blackholed path for large packets whenever another large-capable path exists.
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

	// Collect up to 2 viable candidates: best UDP + best TLS (cross-transport), or top-2 viable
	// non-LAN UDP paths (multi-public-IP / fast transparent forwarder coexistence) when TLS is absent.
	var cands []*scoredPath
	if bestUDP != nil {
		cands = append(cands, bestUDP)
	}
	if bestTLS != nil {
		cands = append(cands, bestTLS)
	} else if bestUDP != nil && secondUDP != nil &&
		(bestUDP.dp.remoteAddr == nil || !e.isPrivateLANIP(bestUDP.dp.remoteAddr.IP)) &&
		(secondUDP.dp.remoteAddr == nil || !e.isPrivateLANIP(secondUDP.dp.remoteAddr.IP)) {
		cands = append(cands, secondUDP)
	}
	if len(cands) == 0 {
		cands = append(cands, anyAlive)
	}

	// Determine highest-weight single path and alternate path.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].weight != cands[j].weight {
			return cands[i].weight > cands[j].weight
		}
		return cands[i].dp.key < cands[j].dp.key
	})

	// 1. WireGuard handshake/cookie packets (1/2/3): send on best path + duplicate on best viable alternate path.
	if isWGHandshake {
		primary = cands[0].dp
		if len(cands) > 1 {
			dupBackup = cands[1].dp
		} else {
			// Check for a same-transport healthy non-excessive standby path for handshake redundancy.
			for _, dp := range ps.directPaths {
				if dp == nil || dp == primary || !e.isDirectPathHealthyLocked(ps, dp, now) {
					continue
				}
				if bestRef != nil && dp != bestRef && (bestRef.largeOK || !dp.largeOK) && e.isPathLatencyExcessiveLocked(dp, bestRef) {
					continue
				}
				if dupBackup == nil || e.isPathBetterLocked(dp, dupBackup, now) {
					dupBackup = dp
				}
			}
		}
		return primary, dupBackup, nil
	}

	// 2. Active-active multi-path per-packet SWRR scheduling across viable UDP+TLS (or multi-IP UDP)
	//    on a non-LAN peer when either path is unstable/lossy or TLS queue is under load!
	nonLANPair := len(cands) == 2 &&
		(cands[0].dp.transport == "tls" || cands[0].dp.remoteAddr == nil || !e.isPrivateLANIP(cands[0].dp.remoteAddr.IP)) &&
		(cands[1].dp.transport == "tls" || cands[1].dp.remoteAddr == nil || !e.isPrivateLANIP(cands[1].dp.remoteAddr.IP))
	dualSched := nonLANPair &&
		(e.isDualDirectActiveLocked(ps, now) || (bestTLS != nil && bestTLS.tlsFill >= aggTLSFillMild))

	if dualSched {
		maxW := cands[0].weight
		minW := cands[1].weight
		// If the best path is completely clean (<1% loss, healthy, not queue-congested) while the
		// alternate path is actively degraded (>=8% loss or failing/unstable), protect the clean path
		// from unnecessary packet loss by routing 100% onto it while retaining the alternate live as
		// instant spillover & ready to re-enter SWRR the moment both paths become unstable/congested.
		bestLoss := cands[0].dp.loss.rate()
		if f := cands[0].dp.loss.fastRate(); f > bestLoss {
			bestLoss = f
		}
		altLoss := cands[1].dp.loss.rate()
		if f := cands[1].dp.loss.fastRate(); f > altLoss {
			altLoss = f
		}
		bestSpotless := bestLoss < 0.01 && !cands[0].dp.unstable && cands[0].dp.failStreak == 0 && cands[0].tlsFill < 0.75
		altDegraded := altLoss >= lossDegradedThreshold || cands[1].dp.unstable || cands[1].dp.failStreak > 0
		if bestSpotless && altDegraded {
			primary = cands[0].dp
			spillover = cands[1].dp
		} else if maxW > 0 && minW >= maxW*dualPathMinViableWeightRatio {
			// Both paths are unstable/comparable (or TLS queue filling): Smooth Weighted Round-Robin
			// across both transports using real-time (1-loss)^2 / RTT weights!
			totalW := cands[0].weight + cands[1].weight
			cands[0].dp.schedWeight += cands[0].weight
			cands[1].dp.schedWeight += cands[1].weight
			if cands[0].dp.schedWeight >= cands[1].dp.schedWeight {
				primary = cands[0].dp
				spillover = cands[1].dp
				cands[0].dp.schedWeight -= totalW
			} else {
				primary = cands[1].dp
				spillover = cands[0].dp
				cands[1].dp.schedWeight -= totalW
			}
			// Keep schedWeight bounded in case weights change abruptly.
			if primary.schedWeight < -totalW {
				primary.schedWeight = -totalW
			}
		} else {
			// Alternate path is >20x worse (near-blackhole): send 100% on best path, keep alternate as spillover.
			primary = cands[0].dp
			spillover = cands[1].dp
		}
		// Duplicate only during active primary degradation/failover (chosen primary OR legacy directSession primary unstable)
		// while spillover is healthy, giving 0-ms cutover protection without wasting 2x bandwidth in steady state.
		legacyPrimary := ps.directPaths[directPathKeyForSession(ps.directSession)]
		legacyDegraded := legacyPrimary != nil && (legacyPrimary.unstable || legacyPrimary.failStreak > 0 || legacyPrimary.largeFailStreak > 0)
		if (primary.unstable || primary.failStreak > 0 || primary.largeFailStreak > 0 || legacyDegraded) &&
			spillover != nil && e.isDirectPathHealthyLocked(ps, spillover, now) {
			dupBackup = spillover
		}
		return primary, dupBackup, spillover
	}

	// 3. Single-transport or spotless 0%-loss link: keep legacy primary preference when healthy and
	//    not excessively slower than a healthy alternative, with spillover to alternate viable path
	//    and warmup duplication only for non-excessive newly-dialed replacements.
	primaryKey := directPathKeyForSession(ps.directSession)
	if p := ps.directPaths[primaryKey]; p != nil && e.isDirectPathAliveLocked(ps, p, now) &&
		!(bestRef != nil && p != bestRef && (bestRef.largeOK || !p.largeOK) && e.isPathLatencyExcessiveLocked(p, bestRef)) &&
		(!hasNonMTUBlocked || !(pktLen > 1000 && !p.largeOK && p.largeFailStreak >= largeProbeFailThreshold)) {
		primary = p
	} else {
		primary = cands[0].dp
	}
	for _, c := range cands {
		if c.dp != primary {
			spillover = c.dp
			break
		}
	}
	primaryDegraded := primary.unstable || primary.failStreak > 0 || primary.largeFailStreak > 0
	for _, dp := range ps.directPaths {
		if dp == nil || dp == primary || !e.isDirectPathHealthyLocked(ps, dp, now) {
			continue
		}
		if bestRef != nil && dp != bestRef && (bestRef.largeOK || !dp.largeOK) && e.isPathLatencyExcessiveLocked(dp, bestRef) {
			continue
		}
		needsWarmup := !dp.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge) &&
			(dp.consecDataBytes < e.pathMinProvenBytes || dp.consecDataPkts < e.pathMinProvenPkts)
		if primaryDegraded || needsWarmup {
			if dupBackup == nil || e.isPathBetterLocked(dp, dupBackup, now) {
				dupBackup = dp
			}
		}
	}
	return primary, dupBackup, spillover
}

// isWireGuardHandshakePayload reports whether raw WG payload is Handshake Init(1), Resp(2), or Cookie(3).
func isWireGuardHandshakePayload(wgPacket []byte) bool {
	if len(wgPacket) < 4 {
		return false
	}
	t := wgPacket[0]
	return t == 1 || t == 2 || t == 3
}

// dialRedundantTLSEndpoint opens a fresh independent REALITY-PSK TLS channel (new poolID)
// to serverAddr so an unstable existing TLS channel can remain alive in parallel while the
// replacement channel warms up and proves sustained data delivery + survival time.
func (e *Engine) dialRedundantTLSEndpoint(serverAddr, sni, source string) {
	m := e.tlsMgr.Load()
	if m == nil || serverAddr == "" {
		return
	}
	ap, ok := e.parsePeerControlEndpoint(serverAddr)
	if !ok {
		return
	}
	norm := ap.String()
	now := time.Now()

	e.mu.Lock()
	if until, ok := e.tlsEndpointBackoff[norm]; ok && now.Before(until) {
		e.mu.Unlock()
		return
	}
	redKey := "tls-red:" + norm
	if last := e.candidates[redKey]; !last.IsZero() && now.Sub(last) < defaultRedundantDialInterval {
		e.mu.Unlock()
		return
	}
	e.candidates[redKey] = now
	var matchedPub crypto.Key
	for pk, ps := range e.peers {
		for _, ep := range ps.tlsEndpoints {
			if ep == norm {
				matchedPub = pk
				break
			}
		}
		if !matchedPub.IsZero() {
			break
		}
	}
	if !matchedPub.IsZero() {
		if ps := e.peers[matchedPub]; ps != nil {
			_, tlsCnt := e.countDirectPathsByTransportLocked(ps)
			if tlsCnt >= e.maxDirectTLSPaths {
				e.mu.Unlock()
				return
			}
		}
	}
	e.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	chID, err := m.DialRedundantOutbound(ctx, norm, sni)
	cancel()
	if err != nil {
		return
	}
	// Guard against leaking orphan redundant TLS channels if the PQ handshake never binds to a peer.
	time.AfterFunc(25*time.Second, func() {
		e.mu.Lock()
		_, bound := e.tlsChanToPub[chID]
		e.mu.Unlock()
		if !bound {
			e.closeTLSChannel(chID)
		}
	})
	if !matchedPub.IsZero() {
		if cached, okCached := e.pqStore.GetByWGPub(matchedPub); okCached {
			e.initiatePQHandshakeOn(cached, nil, chID, crypto.Key{})
			return
		}
	}
	e.initiatePQBootstrapOn(nil, chID, crypto.Key{}, matchedPub)
}
