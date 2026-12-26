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
	// allow up to 2 simultaneous UDP direct paths + 2 simultaneous REALITY-PSK TLS channels per peer.
	defaultMaxDirectUDPPaths = 2
	defaultMaxDirectTLSPaths = 2

	// Graduation thresholds before a new path is considered proven and eligible to evict old unstable paths:
	// must continuously transfer >= 32 KiB across >= 16 packets/probes AND survive >= 30s without errors.
	defaultPathMinProvenBytes    = 32 * 1024
	defaultPathMinProvenPkts     = 16
	defaultPathMinSurvivalAge    = 30 * time.Second
	defaultUnstablePathMaxRetain = 3 * time.Minute
	defaultRedundantDialInterval = 20 * time.Second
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
	lastPongAt      time.Time
	lastLargePongAt time.Time
	rttMs           int64
	txBytes         uint64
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
	degradedAt       time.Time
	provenLogged     bool
	lastRekeyAttempt time.Time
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

func (e *Engine) isDirectPathAliveLocked(dp *directPath, now time.Time) bool {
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
	if !dp.lastPongAt.IsZero() && now.Sub(dp.lastPongAt) < 25*time.Second {
		return true
	}
	return now.Sub(dp.createdAt) < 20*time.Second
}

func (e *Engine) isDirectPathHealthyLocked(dp *directPath, now time.Time) bool {
	if !e.isDirectPathAliveLocked(dp, now) {
		return false
	}
	if dp.unstable || dp.failStreak >= 2 || dp.largeFailStreak >= largeProbeFailThreshold {
		return false
	}
	return true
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
	// dead > unstable > un-proven > oldest, never evicting keepKey or active primary if avoidable.
	sort.Slice(same, func(i, j int) bool {
		a, b := same[i], same[j]
		aProt := a.key == keepKey || a.key == primaryKey
		bProt := b.key == keepKey || b.key == primaryKey
		if aProt != bProt {
			return !aProt
		}
		aAlive := e.isDirectPathAliveLocked(a, now)
		bAlive := e.isDirectPathAliveLocked(b, now)
		if aAlive != bAlive {
			return !aAlive
		}
		if a.unstable != b.unstable {
			return a.unstable
		}
		aProv := a.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge)
		bProv := b.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge)
		if aProv != bProv {
			return !aProv
		}
		return a.createdAt.Before(b.createdAt)
	})

	var closeTLS []string
	excess := len(same) - capLimit
	for i := 0; i < excess && i < len(same); i++ {
		victim := same[i]
		if victim.key == keepKey {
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
	}
}

// reconcileDirectPathsLocked performs two duties for peer ps:
// 1. Promotes the best healthy/proven direct path when primary is missing, dead, or unstable
//    (or when a proven healthier path should take over), aligning linkMode cleanly.
// 2. Evicts old UNSTABLE paths ONLY AFTER at least one replacement path has continuously
//    transferred >= pathMinProvenBytes across >= pathMinProvenPkts AND survived >= pathMinSurvivalAge
//    without error (or when an unstable/dead path has been dead/degraded past unstablePathMaxRetain).
func (e *Engine) reconcileDirectPathsLocked(ps *peerState, now time.Time) (closeTLS []string, promotedToTLS bool, promotedToUDP bool) {
	e.ensureDirectPathsMapLocked(ps, now)
	if len(ps.directPaths) == 0 {
		return nil, false, false
	}

	primaryKey := directPathKeyForSession(ps.directSession)
	primary := ps.directPaths[primaryKey]

	// First check if any path newly graduated to proven (log once for observability).
	var provenBest *directPath
	var verifiedHealthyBest *directPath
	var aliveFallbackBest *directPath
	for _, dp := range ps.directPaths {
		if dp == nil {
			continue
		}
		alive := e.isDirectPathAliveLocked(dp, now)
		if !alive {
			dp.markUnstable(now)
			continue
		}
		if dp.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge) {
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
		}
		if e.isDirectPathHealthyLocked(dp, now) {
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

	// Select replacement primary if current primary is missing, dead, or unstable.
	// NEVER promote an un-ponged (rttMs == 0) standby path over a still-alive primary!
	primaryAlive := primary != nil && e.isDirectPathAliveLocked(primary, now)
	primaryHealthy := primary != nil && e.isDirectPathHealthyLocked(primary, now)
	var candidate *directPath
	if !primaryHealthy {
		if provenBest != nil {
			candidate = provenBest
		} else if verifiedHealthyBest != nil {
			candidate = verifiedHealthyBest
		} else if !primaryAlive && aliveFallbackBest != nil {
			candidate = aliveFallbackBest
		}
		// Never promote a severely congested candidate (e.g. 4000-5000ms RTT spike) over a still-alive,
		// large-packet-capable primary with much lower latency.
		if candidate != nil && primaryAlive && primary.largeOK && primary.rttMs > 0 &&
			candidate.rttMs > 2500 && candidate.rttMs > primary.rttMs*3 {
			candidate = nil
		}
	} else {
		// Even when primary is healthy, promote a proven LAN path over WAN/TLS, a proven TLS path when
		// PreferTLSWAN=true, or a markedly cleaner proven path when primary is suffering sustained loss.
		curIsLAN := primary.transport == "udp" && primary.remoteAddr != nil && e.isPrivateLANIP(primary.remoteAddr.IP)
		if provenBest != nil && provenBest != primary {
			candIsLAN := provenBest.transport == "udp" && provenBest.remoteAddr != nil && e.isPrivateLANIP(provenBest.remoteAddr.IP)
			primLoss := primary.loss.rate()
			candLoss := provenBest.loss.rate()
			primEff := effectiveEdgeCostMs(primary.rttMs, primLoss)
			candEff := effectiveEdgeCostMs(provenBest.rttMs, candLoss)
			lossPromotion := provenBest.largeOK &&
				candLoss < lossDegradedThreshold &&
				(provenBest.rttMs <= 0 || provenBest.rttMs < 2000) &&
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
		log.Printf("[multipath] peer=%s (%s) PROMOTE primary %s -> %s (proven=%v bytes=%d pkts=%d age=%s rtt=%dms)",
			ps.pubKey.Short(), ps.ip, oldKey, candidate.key,
			candidate.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge),
			candidate.consecDataBytes, candidate.consecDataPkts, now.Sub(candidate.createdAt).Round(time.Second), candidate.rttMs)
	}

	// Eviction pass:
	// - Evict old UNSTABLE paths ONLY when a proven healthy replacement exists (provenBest != nil && provenBest != dp)
	//   AND the unstable path has had >=30s warmup grace (so brand-new standby paths aren't churned every 20s).
	// - Also evict completely dead/expired paths (e.g. closed TLS TCP sockets or expired sessions or > unstablePathMaxRetain)
	//   so dead sockets cannot leak memory indefinitely.
	var toEvict []*directPath
	for _, dp := range ps.directPaths {
		if dp == nil || dp.key == primaryKey {
			continue
		}
		alive := e.isDirectPathAliveLocked(dp, now)
		if !alive && now.Sub(dp.createdAt) >= 15*time.Second {
			// Socket/session is already dead.
			if provenBest != nil || (dp.degradedAt.IsZero() || now.Sub(dp.degradedAt) >= 20*time.Second) {
				toEvict = append(toEvict, dp)
			}
			continue
		}
		if dp.unstable {
			if provenBest != nil && provenBest != dp {
				toEvict = append(toEvict, dp)
				continue
			}
			if !dp.degradedAt.IsZero() && now.Sub(dp.degradedAt) >= e.unstablePathMaxRetain {
				toEvict = append(toEvict, dp)
			}
		}
	}

	for _, victim := range toEvict {
		reason := "dead_or_expired"
		if provenBest != nil && provenBest != victim {
			reason = "replaced_by_proven:" + provenBest.key
		}
		log.Printf("[multipath] peer=%s (%s) EVICT unstable %s path %s (reason=%s, proven_bytes=%d, proven_pkts=%d)",
			ps.pubKey.Short(), ps.ip, victim.transport, victim.key, reason,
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
	// Never let a severely congested path (e.g. 4000-5000ms effective cost, >=3x worse) beat a
	// responsive path solely because it accumulated historical proven bytes long ago.
	if a.rttMs > 0 && b.rttMs > 0 {
		aEff := effectiveEdgeCostMs(a.rttMs, a.loss.rate())
		bEff := effectiveEdgeCostMs(b.rttMs, b.loss.rate())
		if aEff >= 1500 && aEff >= bEff*3 {
			return false
		}
		if bEff >= 1500 && bEff >= aEff*3 {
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

// selectOutboundDirectPathsLocked chooses the primary direct path and at most ONE redundant secondary
// direct path for outbound WireGuard data-plane packets on direct-nat/direct-tls.
// Redundant duplication is enabled automatically when:
//   - primary is unstable/degraded (0-ms seamless failover; WireGuard deduplicates by AEAD counter), OR
//   - a healthy standby path is still warming up toward pathMinProvenBytes/pathMinProvenPkts, OR
//   - the packet is a tiny high-priority WireGuard handshake/cookie (types 1/2/3).
func (e *Engine) selectOutboundDirectPathsLocked(ps *peerState, isWGHandshake bool, now time.Time) (primary *directPath, backup *directPath) {
	e.ensureDirectPathsMapLocked(ps, now)
	if len(ps.directPaths) == 0 {
		return nil, nil
	}
	primaryKey := directPathKeyForSession(ps.directSession)
	primary = ps.directPaths[primaryKey]
	if primary == nil {
		for _, dp := range ps.directPaths {
			if e.isDirectPathAliveLocked(dp, now) {
				primary = dp
				break
			}
		}
	}
	if primary == nil {
		return nil, nil
	}

	primaryDegraded := primary.unstable || primary.failStreak > 0 || primary.largeFailStreak > 0
	for _, dp := range ps.directPaths {
		if dp == nil || dp == primary || !e.isDirectPathHealthyLocked(dp, now) {
			continue
		}
		needsWarmup := !dp.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge) &&
			(dp.consecDataBytes < e.pathMinProvenBytes || dp.consecDataPkts < e.pathMinProvenPkts)
		if primaryDegraded || needsWarmup || isWGHandshake {
			if backup == nil || e.isPathBetterLocked(dp, backup, now) {
				backup = dp
			}
		}
	}
	return primary, backup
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
