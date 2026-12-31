package mesh

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	defaultNATBlackholeTimeout = 25 * time.Second
	defaultNATRebindCooldown   = 45 * time.Second
	defaultNATCanaryTimeout    = 2500 * time.Millisecond
	defaultWGPortRotateMinIntv = 30 * time.Second
	observedEndpointStaleTTL   = 2 * time.Minute
)

// currentUDPConn returns the active control/DHT UDP socket (lock-free).
func (e *Engine) currentUDPConn() *net.UDPConn {
	return e.udpConn.Load()
}

// writeUDP writes data to addr via the currently active UDP control socket.
func (e *Engine) writeUDP(data []byte, addr *net.UDPAddr) (int, error) {
	conn := e.udpConn.Load()
	if conn == nil || addr == nil {
		return 0, net.ErrClosed
	}
	return conn.WriteToUDP(data, addr)
}

// markDirectCtrlRx records the receipt of a cryptographically authenticated direct UDP control/handshake packet.
func (e *Engine) markDirectCtrlRx() {
	e.lastDirectCtrlRx.Store(time.Now().UnixNano())
}

// markDirectUDPCtrlRx records an authenticated direct UDP packet from src (even if session
// installation is later declined to protect a healthy direct-tls or LAN session), so the
// NAT blackhole A/B canary accurately sees that the existing UDP socket IS working!
func (e *Engine) markDirectUDPCtrlRx(src *net.UDPAddr) {
	now := time.Now()
	e.lastDirectCtrlRx.Store(now.UnixNano())
	if src == nil || src.IP == nil {
		return
	}
	ipStr := src.IP.String()
	e.mu.Lock()
	if e.lastDirectUDPRxByIP == nil {
		e.lastDirectUDPRxByIP = make(map[string]time.Time)
	}
	e.lastDirectUDPRxByIP[ipStr] = now
	e.mu.Unlock()
}

// localHasPublicIPv4 reports whether any UP non-overlay host interface holds a global public IPv4 address.
func (e *Engine) localHasPublicIPv4() bool {
	if e.hasPublicIPv4Fn != nil {
		return e.hasPublicIPv4Fn()
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isIgnoredLANInterface(ifi.Name) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if ok && isPublicGlobalIPv4(addr) {
				return true
			}
		}
	}
	return false
}

// canAutoRebindNATLocked reports whether this node is eligible for automatic NAT conntrack blackhole
// UDP port rebinding and WireGuard ListenPort rotation.
// Nodes configured with --static-port or holding a direct public IPv4 on a host interface never rebind.
func (e *Engine) canAutoRebindNATLocked() bool {
	if e.cfg.StaticPort || e.cfg.DisableDirect {
		return false
	}
	if e.localHasPublicIPv4() {
		return false
	}
	return true
}

func (e *Engine) healthyDirectPeerCountLocked(now time.Time) int {
	cnt := 0
	for _, ps := range e.peers {
		if ps.directSession != nil && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4 {
			cnt++
		}
	}
	return cnt
}

// healthyDirectUDPPeerCountLocked counts peers with a healthy direct UDP control session
// (excluding REALITY-PSK TLS-TCP channels, which bypass UDP NAT conntrack tables).
func (e *Engine) healthyDirectUDPPeerCountLocked(now time.Time) int {
	cnt := 0
	for _, ps := range e.peers {
		if ps.directSession != nil && ps.directSession.tlsChannelID == "" &&
			now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4 {
			cnt++
		}
	}
	return cnt
}

// healthyDirectPublicWANUDPPeerCountLocked counts peers with a healthy direct UDP control session
// over a global public WAN IP (excluding LAN/private peers and same-site peers sharing our own public IP).
// When >= 1 public WAN UDP peer (e.g. a domestic relay) is healthy on the active UDP socket, our local
// NAT egress mapping is provably alive — degraded overseas WAN peers reflect remote/cross-border UDP QoS
// rather than a local NAT conntrack blackhole, so global UDP socket & WG ListenPort rotation MUST NOT fire.
func (e *Engine) healthyDirectPublicWANUDPPeerCountLocked(now time.Time) int {
	cnt := 0
	for _, ps := range e.peers {
		if ps == nil || ps.directSession == nil || ps.directSession.tlsChannelID != "" || ps.directSession.remoteAddr == nil {
			continue
		}
		if now.Sub(ps.lastDirectPong) >= e.peerDirectPongTimeoutLocked(ps) || ps.directFailStreak >= 4 {
			continue
		}
		ep := ps.directSession.remoteAddr.String()
		if !e.isPublicWANEndpoint(ep) {
			continue
		}
		if e.observedEndpoint != "" && samePublicIP(e.observedEndpoint, ep) {
			continue
		}
		cnt++
	}
	return cnt
}

// collectPartialBlackholeTargetsLocked returns up to 3 currently unreachable (non-healthy-direct)
// active peers' control/LAN endpoints that may be stuck behind stale per-flow NAT [ASSURED]
// conntrack entries even while 1-2 other peers still have working UDP/TLS sessions.
func (e *Engine) collectPartialBlackholeTargetsLocked(now time.Time) ([]string, int) {
	seen := make(map[string]struct{})
	out := make([]string, 0, 3)
	degradedCount := 0

	add := func(ep string) {
		if ep == "" || e.selfEndpoints[ep] {
			return
		}
		if _, dup := seen[ep]; dup {
			return
		}
		seen[ep] = struct{}{}
		if len(out) < 3 {
			out = append(out, ep)
		}
	}

	tlsMgr := e.tlsMgr.Load()
	for _, ps := range e.peers {
		if ps == nil || ps.ip == "" {
			continue
		}
		// Skip peers that ALREADY have a healthy direct session over EITHER UDP or active REALITY-PSK TLS!
		// Treating a healthy direct-tls peer as a "degraded UDP blackhole target" causes false partial=true
		// NAT rebinds because Probe A's UDP reply is intentionally declined to protect the healthy TLS session
		// while Probe B's canary socket accepts it.
		if ps.directSession != nil && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4 {
			if ps.directSession.tlsChannelID == "" {
				continue
			}
			if tlsMgr == nil || tlsMgr.HasActiveChannel(ps.directSession.tlsChannelID) {
				continue
			}
		}
		// Skip peers currently in intentional UDP cooldown (e.g. rotated onto TLS/relay after large-probe failure).
		if now.Before(ps.directUDPFailedUntil) {
			continue
		}
		// Count peers that are either alive via relay OR were recently active (<30m), so truly
		// long-offline peers never trigger spurious probes while peers cut off by stale per-flow
		// conntrack (even before relayed sessions recover) ARE probed promptly.
		relayedAlive := e.isRelayedSessionHealthyLocked(ps, now)
		recentlyActive := !ps.lastSeen.IsZero() && now.Sub(ps.lastSeen) < 30*time.Minute
		if !relayedAlive && !recentlyActive {
			continue
		}
		sameSite := e.observedEndpoint != "" && (samePublicIP(e.observedEndpoint, ps.wanEndpoint) || samePublicIP(e.observedEndpoint, ps.controlEndpoint))
		isPublic := e.isPublicWANEndpoint(ps.controlEndpoint) || e.isPublicWANEndpoint(ps.wanEndpoint)
		if !sameSite && !isPublic {
			continue
		}
		degradedCount++
		if sameSite && len(ps.lanEndpoints) > 0 {
			add(ps.lanEndpoints[0])
		} else if e.isPublicWANEndpoint(ps.controlEndpoint) {
			add(ps.controlEndpoint)
		} else if e.isPublicWANEndpoint(ps.wanEndpoint) {
			add(ps.wanEndpoint)
		} else if ps.controlEndpoint != "" {
			add(ps.controlEndpoint)
		}
	}
	return out, degradedCount
}

// collectCanaryTargetsLocked returns up to 3 distinct control endpoints (bootstrap peers first,
// then known peer WAN/control endpoints) suitable for A/B NAT conntrack blackhole probing.
func (e *Engine) collectCanaryTargetsLocked() []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 3)

	addTarget := func(raw string, requirePublic bool) {
		if len(out) >= 3 || raw == "" || e.selfEndpoints[raw] {
			return
		}
		if _, dup := seen[raw]; dup {
			return
		}
		if requirePublic && !e.cfg.AllowPrivateDiscovery && !e.isPublicWANEndpoint(raw) {
			return
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}

	// Priority 1: configured bootstrap peers (may be host:port or ip:port)
	for _, bp := range e.cfg.BootstrapPeers {
		addTarget(bp, false)
	}
	// Priority 2: known peers' public WAN endpoints
	for _, ps := range e.peers {
		if ps.wanEndpoint != "" {
			addTarget(ps.wanEndpoint, true)
		}
	}
	// Priority 3: known peers' control endpoints (public in production, any in AllowPrivateDiscovery tests)
	for _, ps := range e.peers {
		if ps.controlEndpoint != "" {
			addTarget(ps.controlEndpoint, true)
		}
	}
	return out
}

// maybeTriggerNATBlackholeCheck evaluates whether all direct control peers have been unreachable
// long enough to suspect an upstream NAT [ASSURED] conntrack blackhole (e.g., after egress IP drift),
// and launches an asynchronous simultaneous A/B canary probe on an ephemeral UDP port.
func (e *Engine) maybeTriggerNATBlackholeCheck() {
	now := time.Now()
	blackholeTimeout := e.cfg.NATBlackholeTimeout
	if blackholeTimeout <= 0 {
		blackholeTimeout = defaultNATBlackholeTimeout
	}
	rebindCooldown := e.cfg.NATRebindCooldown
	if rebindCooldown <= 0 {
		rebindCooldown = defaultNATRebindCooldown
	}

	e.mu.Lock()
	if !e.canAutoRebindNATLocked() || e.currentUDPConn() == nil {
		e.blackholeSince = time.Time{}
		e.mu.Unlock()
		return
	}
	healthyUDP := e.healthyDirectUDPPeerCountLocked(now)
	healthyPublicWANUDP := e.healthyDirectPublicWANUDPPeerCountLocked(now)
	partialMode := false
	var targets []string
	if healthyUDP == 0 {
		targets = e.collectCanaryTargetsLocked()
	} else if healthyPublicWANUDP == 0 {
		// LAN/same-site UDP peers are alive, but ZERO public WAN UDP peers are healthy (classic stale
		// router NAT conntrack after WAN PPPoE/egress IP drift). Probe degraded public WAN targets.
		// Conversely, if >= 1 public WAN UDP peer IS healthy, our NAT egress works and any degraded
		// overseas peers are suffering cross-border UDP loss — never rotate global ports & wreck LAN!
		var degradedCount int
		targets, degradedCount = e.collectPartialBlackholeTargetsLocked(now)
		if degradedCount >= 2 && len(targets) > 0 {
			partialMode = true
		} else {
			targets = nil
		}
	}
	if len(targets) == 0 {
		e.blackholeSince = time.Time{}
		e.mu.Unlock()
		return
	}

	if e.blackholeSince.IsZero() {
		e.blackholeSince = now
	}
	if !partialMode {
		// Full UDP blackhole: require direct control RX silent for blackholeTimeout.
		lastRxNano := e.lastDirectCtrlRx.Load()
		var silentSince time.Time
		if lastRxNano > 0 {
			silentSince = time.Unix(0, lastRxNano)
		} else {
			silentSince = e.startedAt
		}
		if now.Sub(silentSince) < blackholeTimeout {
			e.mu.Unlock()
			return
		}
	} else {
		// Partial stale-conntrack blackhole: require >=2 degraded same-site/public peers for blackholeTimeout.
		if now.Sub(e.blackholeSince) < blackholeTimeout {
			e.mu.Unlock()
			return
		}
	}
	if !e.lastNATRebindAttempt.IsZero() && now.Sub(e.lastNATRebindAttempt) < rebindCooldown {
		e.mu.Unlock()
		return
	}
	if !e.natCanaryRunning.CompareAndSwap(false, true) {
		e.mu.Unlock()
		return
	}
	e.lastNATRebindAttempt = now
	ctx := e.runCtx
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Unlock()

	e.hsWg.Add(1)
	go func() {
		defer e.hsWg.Done()
		defer e.natCanaryRunning.Store(false)
		e.runNATBlackholeCanaryWithMode(ctx, targets, partialMode)
	}()
}

type canaryProbeEntry struct {
	addr     *net.UDPAddr
	hs       *crypto.PQHandshakeState
	bs       *crypto.PQBootstrapState
	msg1     []byte
	localIdx uint32
}

// runNATBlackholeCanary performs a simultaneous A/B probe:
//   - Probe A sends a fresh PQ handshake on the existing (suspected blackholed) UDP socket.
//   - Probe B sends an authenticated PQ handshake on a brand-new ephemeral UDP socket (:0).
//
// ONLY if Probe B receives a cryptographically authenticated reply (AEAD-verified PQResp /
// PQBootstrapResp or MAC1-verified PQNeedBootstrap) while the existing socket receives ZERO
// authenticated packets (including a short grace window) is the canary socket atomically
// promoted to replace e.udpConn. This cleanly separates NAT conntrack blackholes from true
// offline periods or transient outages without port thrashing.
func (e *Engine) runNATBlackholeCanary(ctx context.Context, targets []string) {
	e.runNATBlackholeCanaryWithMode(ctx, targets, false)
}

func (e *Engine) runNATBlackholeCanaryWithMode(ctx context.Context, targets []string, partialMode bool) {
	if ctx.Err() != nil {
		return
	}
	probeStartedAt := time.Now()

	// Resolve up to 3 probe targets (skipping any self endpoints).
	resolved := make([]*net.UDPAddr, 0, len(targets))
	e.mu.Lock()
	selfSnapshot := make(map[string]bool, len(e.selfEndpoints))
	for k, v := range e.selfEndpoints {
		selfSnapshot[k] = v
	}
	e.mu.Unlock()

	for _, ep := range targets {
		ua, err := net.ResolveUDPAddr("udp4", ep)
		if err != nil || ua == nil || ua.IP == nil || ua.Port == 0 {
			continue
		}
		if selfSnapshot[ua.String()] {
			continue
		}
		resolved = append(resolved, ua)
	}
	if len(resolved) == 0 {
		return
	}

	canaryConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		log.Printf("[nat] canary probe listen failed: %v", err)
		return
	}
	_ = canaryConn.SetReadBuffer(4 * 1024 * 1024)
	_ = canaryConn.SetWriteBuffer(4 * 1024 * 1024)
	canaryPort := uint16(canaryConn.LocalAddr().(*net.UDPAddr).Port)
	promoted := false
	defer func() {
		if !promoted {
			_ = canaryConn.Close()
		}
	}()

	stopAfter := context.AfterFunc(ctx, func() {
		_ = canaryConn.SetReadDeadline(time.Now())
	})
	defer stopAfter()

	oldPort := e.ActualControlPort()
	oldRxBefore := e.lastDirectCtrlRx.Load()

	// Build authenticated PQ probe packets for Probe B (canary socket).
	probes := make(map[uint32]*canaryProbeEntry, len(resolved))
	defer func() {
		for _, pe := range probes {
			if pe.hs != nil {
				pe.hs.Zero()
			}
			if pe.bs != nil {
				pe.bs.Zero()
			}
		}
	}()

	for _, ua := range resolved {
		localIdx := e.randIndex()
		entry := &canaryProbeEntry{
			addr:     ua,
			localIdx: localIdx,
		}
		if cached := e.lookupCachedPQPeerByAddr(ua); cached != nil {
			hs, msg1, err := crypto.NewPQInitiatorHandshake(e.pqID, cached, e.netKeys, localIdx)
			if err == nil {
				entry.hs = hs
				entry.msg1 = msg1
			}
		}
		if len(entry.msg1) == 0 {
			bs, msg1, err := crypto.NewPQBootstrapInitiator(e.pqID, e.netKeys, localIdx)
			if err == nil {
				entry.bs = bs
				entry.msg1 = msg1
			}
		}
		if len(entry.msg1) > 0 {
			probes[localIdx] = entry
		}
	}
	if len(probes) == 0 {
		return
	}

	// Simultaneous A/B fire: Probe A on existing socket, Probe B on canary socket.
	// In partialMode, send a quick second Probe A 150ms later so random single-packet WAN loss
	// cannot cause a false positive promotion over a healthy UDP socket.
	for _, ua := range resolved {
		e.initiateHandshake(ua, crypto.Key{})
	}
	if partialMode {
		time.AfterFunc(150*time.Millisecond, func() {
			if ctx.Err() != nil {
				return
			}
			for _, ua := range resolved {
				e.initiateHandshake(ua, crypto.Key{})
			}
		})
	}
	for _, pe := range probes {
		_, _ = canaryConn.WriteToUDP(pe.msg1, pe.addr)
	}

	timeout := e.cfg.NATCanaryTimeout
	if timeout <= 0 {
		timeout = defaultNATCanaryTimeout
	}
	deadline := time.Now().Add(timeout)
	retransmitAt := time.Now().Add(600 * time.Millisecond)
	retransmitted := false

	buf := make([]byte, 4096)
	var validatedSess *crypto.TransportSession
	var validatedSrc *net.UDPAddr
	var validatedBootstrap bool
	var validatedNeedBoot bool

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		// Abort early if the old socket already recovered!
		if !partialMode && e.lastDirectCtrlRx.Load() > oldRxBefore {
			log.Printf("[nat] existing UDP :%d received authenticated reply during A/B probe; aborting rebind", oldPort)
			return
		}

		readLimit := deadline
		if !retransmitted && retransmitAt.Before(readLimit) {
			readLimit = retransmitAt
		}
		_ = canaryConn.SetReadDeadline(readLimit)
		n, src, err := canaryConn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if !retransmitted && !time.Now().Before(retransmitAt) {
					retransmitted = true
					for _, ua := range resolved {
						e.initiateHandshake(ua, crypto.Key{})
					}
					for _, pe := range probes {
						_, _ = canaryConn.WriteToUDP(pe.msg1, pe.addr)
					}
				}
				continue
			}
			return
		}
		if n < 9 || src == nil {
			continue
		}
		pkt := buf[:n]

		switch pkt[0] {
		case crypto.PacketPQResp:
			if len(pkt) != crypto.PQRespSize || !crypto.VerifyPQMAC1(e.netKeys.MAC1Key, pkt) {
				continue
			}
			recvIdx := binary.LittleEndian.Uint32(pkt[5:9])
			pe, ok := probes[recvIdx]
			if !ok || pe.hs == nil {
				continue
			}
			sess, _, err := pe.hs.ConsumePQResp(pkt)
			if err != nil || sess == nil || sess.RemotePub == e.wgMgr.PublicKey() {
				continue
			}
			validatedSess = sess
			validatedSrc = src
			validatedBootstrap = false

		case crypto.PacketPQBootstrapResp:
			if len(pkt) != crypto.PQBootstrapRespSize || !crypto.VerifyPQMAC1(e.netKeys.MAC1Key, pkt) {
				continue
			}
			recvIdx := binary.LittleEndian.Uint32(pkt[5:9])
			pe, ok := probes[recvIdx]
			if !ok || pe.bs == nil {
				continue
			}
			bootSess, _, err := pe.bs.ConsumePQBootstrapResp(pkt)
			if err != nil || bootSess == nil || bootSess.RemotePub == e.wgMgr.PublicKey() {
				continue
			}
			validatedSess = bootSess
			validatedSrc = src
			validatedBootstrap = true

		case crypto.PacketPQNeedBootstrap:
			initIdx, responderPQID, err := crypto.ParsePQNeedBootstrap(pkt, e.netKeys.MAC1Key)
			if err != nil {
				continue
			}
			pe, ok := probes[initIdx]
			if !ok || pe.hs == nil || responderPQID != pe.hs.RemotePQKeyID() {
				continue
			}
			if pe.addr != nil && src.String() != pe.addr.String() {
				continue
			}
			validatedSrc = src
			validatedNeedBoot = true
		}

		if validatedSess != nil || validatedNeedBoot {
			break
		}
	}

	if validatedSess == nil && !validatedNeedBoot {
		// Neither old socket nor canary received any authenticated reply -> genuine network offline; do NOT rebind.
		return
	}

	// Brief grace window (250ms) so simultaneous Probe A on oldConn has every chance to arrive if oldConn is merely slow.
	oldSocketRecoveredForTarget := func() bool {
		if !partialMode {
			return e.lastDirectCtrlRx.Load() > oldRxBefore
		}
		if validatedSrc == nil {
			return false
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if validatedSrc.IP != nil {
			if ts, ok := e.lastDirectUDPRxByIP[validatedSrc.IP.String()]; ok && !ts.Before(probeStartedAt) {
				return true
			}
		}
		if validatedSess != nil {
			if ps, ok := e.peers[validatedSess.RemotePub]; ok && ps != nil && ps.directSession != nil &&
				ps.directSession.tlsChannelID == "" && !ps.lastDirectPong.Before(probeStartedAt) {
				return true
			}
		}
		for _, ps := range e.peers {
			if ps != nil && ps.directSession != nil && ps.directSession.tlsChannelID == "" &&
				ps.directSession.remoteAddr != nil && ps.directSession.remoteAddr.IP.Equal(validatedSrc.IP) &&
				!ps.lastDirectPong.Before(probeStartedAt) {
				return true
			}
		}
		return false
	}

	graceDur := 250 * time.Millisecond
	if partialMode {
		graceDur = 400 * time.Millisecond
	}
	graceEnd := time.Now().Add(graceDur)
	for time.Now().Before(graceEnd) {
		if ctx.Err() != nil {
			return
		}
		if oldSocketRecoveredForTarget() {
			log.Printf("[nat] existing UDP :%d also recovered within grace window; keeping control port :%d", oldPort, oldPort)
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	if oldSocketRecoveredForTarget() {
		log.Printf("[nat] existing UDP :%d also recovered; keeping control port :%d", oldPort, oldPort)
		return
	}

	// Confirmed NAT conntrack blackhole on oldPort: atomically promote canaryConn!
	_ = canaryConn.SetReadDeadline(time.Time{})
	promoted = true
	log.Printf("[nat] CONFIRMED NAT conntrack blackhole on UDP :%d (partial=%v, canary :%d received authenticated reply from %s); promoting canary socket",
		oldPort, partialMode, canaryPort, validatedSrc.String())
	e.promoteCanaryUDPConn(canaryConn, validatedSess, validatedSrc, validatedBootstrap, validatedNeedBoot)
}

// promoteCanaryUDPConn atomically swaps e.udpConn to newConn, updates discovery services,
// installs any already-authenticated canary session, rotates kernel WireGuard ListenPort,
// and immediately redials all bootstrap & known peer endpoints.
func (e *Engine) promoteCanaryUDPConn(
	newConn *net.UDPConn,
	validatedSess *crypto.TransportSession,
	validatedSrc *net.UDPAddr,
	isBootstrap bool,
	needBootstrap bool,
) {
	newPort := uint16(newConn.LocalAddr().(*net.UDPAddr).Port)
	oldConn := e.udpConn.Swap(newConn)
	e.ctrlPort.Store(uint32(newPort))
	e.udpRebinds.Add(1)
	e.markDirectCtrlRx()
	e.emitMetricEvent(MetricsEvent{
		Kind:   "nat_rebind",
		To:     fmt.Sprintf(":%d", newPort),
		Reason: "nat_blackhole_canary",
	})

	// Closing oldConn immediately wakes udpReadLoop so it switches to reading from newConn.
	if oldConn != nil && oldConn != newConn {
		_ = oldConn.Close()
	}

	e.mu.Lock()
	e.cfg.ControlPort = newPort
	e.blackholeSince = time.Time{}
	e.observedEndpoint = ""
	e.observedEndpointAt = time.Time{}
	e.observedPublicIPs = make(map[string]time.Time)
	e.selfEndpoints = map[string]bool{
		fmt.Sprintf("127.0.0.1:%d", newPort): true,
	}
	e.refreshSelfEndpointsLocked()
	// Clear exponential backoff & fail streaks so all peers reconnect immediately on the clean port.
	e.candidateFails = make(map[string]int)
	redialEPs := make([]string, 0, len(e.cfg.BootstrapPeers)+len(e.peers))
	seenEP := make(map[string]struct{})
	if validatedSrc != nil && validatedSess != nil && !isBootstrap {
		seenEP[validatedSrc.String()] = struct{}{}
	}
	for _, bp := range e.cfg.BootstrapPeers {
		if bp != "" {
			if _, dup := seenEP[bp]; !dup {
				seenEP[bp] = struct{}{}
				redialEPs = append(redialEPs, bp)
			}
		}
	}
	for _, ps := range e.peers {
		ps.directFailStreak = 0
		ps.directLargeFailStreak = 0
		ps.directLargeOK = false
		ps.directRecoveryFails = 0
		ps.relayedFailStreak = 0
		ps.lastDirectAttempt = time.Time{}
		ps.lastLANProbe = time.Time{}
		ps.directWGFailedUntil = time.Time{}
		ps.directWGFailedAt = time.Time{}
		ps.directTLSFailedUntil = time.Time{}
		ps.directUDPFailedUntil = time.Time{}
		clear(ps.pendingPings)
		clear(ps.pendingLargeProbes)
		clear(ps.lossCountedPings)
		ps.directLoss.reset()
		for _, dp := range ps.directPaths {
			if dp != nil {
				clear(dp.pendingPings)
				clear(dp.pendingLarge)
				clear(dp.lossCountedPings)
				dp.loss.reset()
			}
		}
		if ps.wanEndpoint != "" {
			if _, dup := seenEP[ps.wanEndpoint]; !dup {
				seenEP[ps.wanEndpoint] = struct{}{}
				redialEPs = append(redialEPs, ps.wanEndpoint)
			}
		}
		if ps.controlEndpoint != "" {
			if _, dup := seenEP[ps.controlEndpoint]; !dup {
				seenEP[ps.controlEndpoint] = struct{}{}
				redialEPs = append(redialEPs, ps.controlEndpoint)
			}
		}
	}
	e.mu.Unlock()

	// Sync new control port into discovery modules (DHT implied_port=1 uses newConn automatically too).
	if e.dht != nil {
		e.dht.SetAnnouncePort(newPort)
	}
	if e.tracker != nil {
		e.tracker.SetAnnouncePort(newPort)
	}
	if e.lanBeacon != nil {
		e.lanBeacon.SetControlPort(newPort)
	}

	// Immediately install the already-authenticated canary session for <1s recovery!
	if validatedSess != nil && validatedSrc != nil {
		if isBootstrap {
			e.installBootstrapSession(validatedSess, validatedSrc, crypto.Key{})
		} else {
			installed := e.installSessionWithMode(validatedSess, validatedSrc, crypto.Key{}, true)
			if installed != nil {
				if frame, err := encodeControlFrame(e.buildRegisterMsg(validatedSrc)); err == nil {
					e.sendOnSession(installed, frame)
				}
				for _, px := range e.buildPeerExchangeBatches(validatedSrc) {
					if frame, err := encodeControlFrame(px); err == nil {
						e.sendOnSession(installed, frame)
					}
				}
			}
		}
	} else if needBootstrap && validatedSrc != nil {
		e.initiatePQBootstrap(validatedSrc, crypto.Key{}, crypto.Key{})
	}

	// Also rotate kernel WireGuard ListenPort so direct WG data-plane traffic escapes any dead
	// [ASSURED] NAT conntrack bound to the old static WG port (e.g. :51820/:51830).
	e.maybeRotateWGListenPort("nat-ctrl-rebind")

	// Immediately redial all bootstrap & known peer endpoints on the new UDP socket.
	for _, ep := range redialEPs {
		target := ep
		e.submitHandshakeTask(func() {
			e.dialCandidateAddress(target, "nat-rebind")
		})
	}
}

// maybeRotateWGListenPort rotates the WireGuard interface's ListenPort to a fresh ephemeral port
// on NAT-behind nodes when public egress IP drift or a control-plane NAT conntrack blackhole is detected.
func (e *Engine) maybeRotateWGListenPort(reason string) {
	if e.localNativeWGBlocked {
		// On WSL2 mirrored hosts, kernel WireGuard only communicates over local loopback (127.0.0.2)
		// to the userspace proxy and never holds external NAT conntrack state.
		return
	}
	now := time.Now()
	e.mu.Lock()
	if !e.canAutoRebindNATLocked() {
		e.mu.Unlock()
		return
	}
	minIntv := e.cfg.WGPortRotateCooldown
	if minIntv <= 0 {
		minIntv = defaultWGPortRotateMinIntv
	}
	if !e.lastWGPortRotate.IsZero() && now.Sub(e.lastWGPortRotate) < minIntv {
		e.mu.Unlock()
		return
	}
	e.lastWGPortRotate = now
	e.mu.Unlock()

	oldPort := e.wgMgr.ListenPort()
	newPort, err := e.wgMgr.RotateListenPort()
	if err != nil {
		log.Printf("[nat] warn: failed to rotate WireGuard ListenPort (reason=%s): %v", reason, err)
		return
	}
	if newPort == 0 || newPort == oldPort {
		return
	}

	// Keep RelayProxyManager loopback source-port check & injection target strictly in sync!
	if e.relays != nil {
		e.relays.SetLocalWGPort(newPort)
	}

	e.mu.Lock()
	e.cfg.WGPort = newPort
	// Stale external :51820 NAT mappings belong to the old ListenPort -> clear immediately.
	e.selfObservedWGEPs = make(map[crypto.Key]observedWGEPEntry)
	e.selfObservedWGEP = ""
	e.selfWGSymmetricNAT = false
	for _, ps := range e.peers {
		ps.directWGFailedUntil = time.Time{}
		ps.directEnteredAt = time.Time{}
	}
	localIP := e.localIP
	e.mu.Unlock()

	if localIP.IsValid() {
		_, _, _ = e.reg.Register(localIP.String(), e.wgMgr.PublicKey(), e.cfg.Hostname, newPort, "", "", true)
	}
	e.wgPortRotations.Add(1)
	log.Printf("[nat] rotated WireGuard ListenPort :%d -> :%d (reason=%s) to bypass stale NAT conntrack", oldPort, newPort, reason)
	e.emitMetricEvent(MetricsEvent{
		Kind:   "wg_port_rotate",
		From:   fmt.Sprintf(":%d", oldPort),
		To:     fmt.Sprintf(":%d", newPort),
		Reason: reason,
	})

	e.triggerWGSync()
	e.broadcastRegisterToAllPeers()
}
