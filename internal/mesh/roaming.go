package mesh

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	tlstransport "github.com/vincent-163/wg-mesh/internal/transport/tls"
)

const (
	networkMonitorInterval    = 3 * time.Second
	networkSwitchDebounce     = 8 * time.Second
	networkOfflineRecoveryMin = 15 * time.Second
	tlsCertBindingBackoff     = 15 * time.Minute
	tlsConnRefusedBackoff     = 5 * time.Minute
)

// isExcludedFingerprintAddr reports whether ip falls inside the mesh's own overlay subnet
// or any user-configured --exclude-lan-subnet (e.g. sibling WireGuard plane mirrored into WSL2).
func isExcludedFingerprintAddr(ip net.IP, excludePrefixes []netip.Prefix) bool {
	if ip == nil || len(excludePrefixes) == 0 {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(v4)
	if !ok {
		return false
	}
	for _, pfx := range excludePrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// collectLocalNetFingerprint builds a deterministic sorted fingerprint of all UP non-loopback
// physical/uplink network interfaces and their non-link-local IP addresses, excluding the mesh's
// own WireGuard interface, known virtual/ignored interfaces, and overlay/excluded CIDR subnets.
func collectLocalNetFingerprint(excludeIface string, excludePrefixes []netip.Prefix) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var entries []string
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if excludeIface != "" && ifi.Name == excludeIface {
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
			if ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() || ipNet.IP.IsUnspecified() {
				continue
			}
			if isExcludedFingerprintAddr(ipNet.IP, excludePrefixes) {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				ones, _ := ipNet.Mask.Size()
				entries = append(entries, fmt.Sprintf("%s:%s/%d", ifi.Name, v4.String(), ones))
			} else if v16 := ipNet.IP.To16(); v16 != nil {
				ones, _ := ipNet.Mask.Size()
				entries = append(entries, fmt.Sprintf("%s:%s/%d", ifi.Name, v16.String(), ones))
			}
		}
	}
	sort.Strings(entries)
	return strings.Join(entries, ",")
}

func (e *Engine) currentLocalNetFingerprint() string {
	e.mu.Lock()
	fn := e.localNetFingerprintFn
	excludeIface := e.cfg.Interface
	excludePrefixes := make([]netip.Prefix, 0, len(e.excludedLANPrefixes)+1)
	if e.reg != nil && e.reg.Prefix().IsValid() {
		excludePrefixes = append(excludePrefixes, e.reg.Prefix())
	}
	excludePrefixes = append(excludePrefixes, e.excludedLANPrefixes...)
	e.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return collectLocalNetFingerprint(excludeIface, excludePrefixes)
}

// checkLocalNetworkChange polls the local interface/address fingerprint and triggers immediate
// roaming recovery when the host switches networks (e.g. Wi-Fi <-> cellular, DHCP IP change).
func (e *Engine) checkLocalNetworkChange() {
	fp := e.currentLocalNetFingerprint()
	e.mu.Lock()
	prev := e.localNetFingerprint
	if prev == "" && fp == "" {
		e.mu.Unlock()
		return
	}
	if prev == fp {
		e.mu.Unlock()
		return
	}
	e.localNetFingerprint = fp
	e.mu.Unlock()

	if prev == "" {
		// Initial snapshot captured after startup.
		return
	}
	if fp == "" {
		log.Printf("[roam] local network interfaces went down (prev=%s)", prev)
		return
	}
	log.Printf("[roam] local network interface/IP changed: %q -> %q", prev, fp)
	e.handleNetworkSwitch("local-iface-changed", true)
}

// trackUplinkOfflineStateLocked tracks prolonged total-offline periods (0 healthy direct peers)
// and detects the exact moment connectivity returns so stale stall clocks & backoffs are cleared.
func (e *Engine) trackUplinkOfflineStateLocked(now time.Time) (recovered bool, offlineDur time.Duration) {
	if len(e.peers) == 0 {
		e.allPeersOfflineSince = time.Time{}
		return false, 0
	}
	if e.healthyDirectPeerCountLocked(now) == 0 {
		if e.allPeersOfflineSince.IsZero() {
			e.allPeersOfflineSince = now
		}
		return false, 0
	}
	if !e.allPeersOfflineSince.IsZero() {
		dur := now.Sub(e.allPeersOfflineSince)
		e.allPeersOfflineSince = time.Time{}
		if dur >= networkOfflineRecoveryMin {
			return true, dur
		}
	}
	return false, 0
}

// handleNetworkSwitch performs coordinated fast recovery whenever the device changes networks,
// changes external public IP, or recovers from a prolonged connectivity outage:
//  1. Refreshes local LAN subnet prefixes & self-endpoint filters.
//  2. Clears stale transport/path/relay backoffs and resets WG stall timers so recovering peers
//     never suffer false idle=28m native-WG 2-minute backoffs.
//  3. On true egress/interface change, closes dead outbound TLS channels from the old uplink,
//     prunes dead LAN endpoints, rotates the WireGuard ListenPort for a clean NAT mapping,
//     and immediately launches a redial wave to bootstrap + public UDP/TLS peers.
func (e *Engine) handleNetworkSwitch(reason string, egressChanged bool) {
	now := time.Now()
	e.mu.Lock()
	if !e.lastNetworkSwitchAt.IsZero() && now.Sub(e.lastNetworkSwitchAt) < networkSwitchDebounce {
		// Allow an immediate egressChanged upgrade right after an uplink-recovered trigger,
		// but debounce duplicate triggers of equal or lower severity.
		if !egressChanged || e.lastNetworkSwitchEgress {
			e.mu.Unlock()
			return
		}
	}
	e.lastNetworkSwitchAt = now
	e.lastNetworkSwitchEgress = egressChanged
	e.mu.Unlock()

	// Refresh local LAN prefixes & selfEndpoints outside e.mu (localLANEndpoints locks internally).
	_ = e.localLANEndpoints()

	closedTLS := 0
	if egressChanged {
		if m := e.tlsMgr.Load(); m != nil {
			closedTLS = m.CloseAllOutbound()
		}
	}

	type tlsDialTarget struct {
		addr string
		sni  string
	}
	var udpTargets []string
	var tlsTargets []tlsDialTarget
	seenUDP := make(map[string]struct{})
	seenTLS := make(map[string]struct{})

	e.mu.Lock()
	e.candidateFails = make(map[string]int)
	e.candidates = make(map[string]time.Time)

	if egressChanged {
		e.selfObservedWGEPs = make(map[crypto.Key]observedWGEPEntry)
		e.selfObservedWGEP = ""
		e.selfWGSymmetricNAT = false
	}
	if reason == "local-iface-changed" || reason == "uplink-recovered" {
		// Clear observed multi-IP cache after an explicit local interface switch or total outage.
		e.observedPublicIPs = make(map[string]time.Time)
	}

	for _, ps := range e.peers {
		// Clear stale old-network transport & path cooldowns so new uplink probes fresh immediately.
		// Preserve proven native-:51820 NAT block counts/backoff on transient same-network signal fades
		// (egressChanged=false) so mobile uplinks do not re-suffer 2x native-WG blackholes after every brief blip!
		if egressChanged {
			ps.directWGFailedUntil = time.Time{}
			ps.directWGFailedAt = time.Time{}
			ps.directWGStallCount = 0
			ps.peerDirectNATBackoffCount = 0
			ps.udpLastUnstableAt = time.Time{}
			ps.tlsLastUnstableAt = time.Time{}
			ps.dualDirectLatchUntil = time.Time{}
		}
		ps.directTLSFailedUntil = time.Time{}
		ps.directUDPFailedUntil = time.Time{}
		ps.reclaimedFromRelay = false
		ps.reclaimedFromRelayBetter = false
		ps.relayBetterReclaimFails = 0
		ps.directReclaimNotBefore = time.Time{}
		ps.relayPenalties = nil
		ps.directRecoveryFails = 0
		ps.lastDirectAttempt = time.Time{}
		ps.lastLANProbe = time.Time{}
		ps.lastTLSAttempt = time.Time{}
		ps.lastRedundantDial = time.Time{}
		ps.directFailStreak = 0
		ps.directLargeFailStreak = 0
		ps.staleWGResyncStreak = 0
		ps.betterRelayPathStreak = 0
		ps.directRTTMs = 0
		ps.directLoss.reset()
		clear(ps.lossCountedPings)
		for _, dp := range ps.directPaths {
			if dp != nil {
				dp.loss.reset()
				clear(dp.lossCountedPings)
			}
		}

		// Reset WG stall timers so offline duration NEVER triggers immediate false 2m backoffs on recovery!
		ps.directEnteredAt = time.Time{}
		ps.directLastProgressAt = time.Time{}
		ps.directActiveTxSince = time.Time{}
		ps.directLoopbackSince = time.Time{}
		ps.dataPlaneEnteredAt = time.Time{}
		ps.dataPlaneLastProgressAt = time.Time{}
		ps.dataPlaneActiveTxSince = time.Time{}

		if egressChanged {
			// Remove closed outbound TLS channels from directPaths and directSession.
			for k, dp := range ps.directPaths {
				if dp != nil && dp.transport == "tls" && strings.HasPrefix(dp.tlsChannelID, "out:") {
					delete(ps.directPaths, k)
					delete(e.tlsChanToPub, dp.tlsChannelID)
				}
			}
			if ps.directSession != nil && strings.HasPrefix(ps.directSession.tlsChannelID, "out:") {
				delete(e.tlsChanToPub, ps.directSession.tlsChannelID)
				ps.directSession = nil
			}
			// If peer's controlEndpoint was a private LAN IP that is no longer in our current LAN subnet
			// (e.g. moved from home Wi-Fi 192.168.1.x to cellular), fall back to its public wanEndpoint.
			if ps.controlEndpoint != "" {
				if ap, err := netip.ParseAddrPort(ps.controlEndpoint); err == nil && ap.Addr().Is4() {
					ip4 := net.IP(ap.Addr().AsSlice())
					if e.isPrivateLANIP(ip4) && !e.isPrivateIPInLocalLANSubnetLocked(ip4) {
						ps.controlEndpoint = ps.wanEndpoint
					}
				}
			}
		}

		// Queue immediate redials for public WAN UDP endpoints and non-backed-off TLS endpoints,
		// skipping long-offline / never-seen decommissioned peers so roaming recovery never burns
		// handshake workers on dead servers (e.g. cancelled nodes still present in FCFS registry).
		peerLongOffline := (ps.lastSeen.IsZero() && now.Sub(e.startedAt) > 2*time.Minute) ||
			(!ps.lastSeen.IsZero() && now.Sub(ps.lastSeen) > 30*time.Minute)
		if peerLongOffline {
			continue
		}
		for _, ep := range []string{ps.wanEndpoint, ps.controlEndpoint} {
			if ep == "" {
				continue
			}
			if _, dup := seenUDP[ep]; dup {
				continue
			}
			if ap, err := netip.ParseAddrPort(ep); err == nil && ap.Addr().Is4() {
				if isPublicGlobalIPv4(ap.Addr()) || e.cfg.AllowPrivateDiscovery {
					seenUDP[ep] = struct{}{}
					udpTargets = append(udpTargets, ep)
				}
			}
		}
		if e.tlsMgr.Load() != nil {
			for _, ep := range ps.tlsEndpoints {
				if ep == "" {
					continue
				}
				if until, ok := e.tlsEndpointBackoff[ep]; ok && now.Before(until) {
					continue
				}
				if _, dup := seenTLS[ep]; dup {
					continue
				}
				seenTLS[ep] = struct{}{}
				tlsTargets = append(tlsTargets, tlsDialTarget{addr: ep, sni: ps.tlsSNI})
			}
		}
	}

	bootstrapPeers := append([]string(nil), e.cfg.BootstrapPeers...)
	e.mu.Unlock()

	e.networkSwitches.Add(1)
	log.Printf("[roam] network recovery triggered (reason=%s, egress_changed=%v, closed_outbound_tls=%d, redial_udp=%d, redial_tls=%d)",
		reason, egressChanged, closedTLS, len(udpTargets), len(tlsTargets))
	e.emitMetricEvent(MetricsEvent{
		Kind:   "net_switch",
		Reason: reason,
		Detail: fmt.Sprintf("egress_changed=%v closed_tls=%d redial_udp=%d redial_tls=%d", egressChanged, closedTLS, len(udpTargets), len(tlsTargets)),
	})

	if egressChanged {
		go e.maybeRotateWGListenPort("network-switch:" + reason)
	}
	e.triggerWGSync()
	go e.broadcastRegisterToAllPeers()

	// Immediately redial bootstrap peers + known public UDP/TLS peers without waiting for next tick.
	for _, bp := range bootstrapPeers {
		if tlsAddr, tlsSNI, isTLS := tlstransport.ParseTLSBootstrap(bp); isTLS {
			addrCopy, sniCopy := tlsAddr, tlsSNI
			e.submitHandshakeTask(func() {
				e.dialTLSEndpoint(addrCopy, sniCopy, "roam-bootstrap")
			})
			continue
		}
		e.dialCandidateAddress(bp, "roam-bootstrap")
	}
	for _, ep := range udpTargets {
		e.dialCandidateAddress(ep, "roam-udp")
	}
	for _, tgt := range tlsTargets {
		t := tgt
		e.submitHandshakeTask(func() {
			e.dialTLSEndpoint(t.addr, t.sni, "roam-tls")
		})
	}
}
