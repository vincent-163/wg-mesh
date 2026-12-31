package mesh

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	suspectedProxyIPTTL    = 30 * time.Minute
	maxSuspectedProxyIPs   = 256
	proxyLogRateInterval   = 60 * time.Second
	selfIPConfirmWindow    = 5 * time.Minute
	oldIPStillAliveWindow  = 90 * time.Second
	oldIPActivePongWindow  = 30 * time.Second
)

// localStaticPublicIPSetLocked returns the set of global public IPv4 addresses bound directly
// to local non-ignored physical NICs or explicitly advertised in this node's --tls-endpoints.
// On public VPS nodes (e.g. static IP + REALITY-PSK listener), this set is non-empty and
// authoritatively identifies this node's real public IPv4(s). On NATted nodes, it is empty.
func (e *Engine) localStaticPublicIPSetLocked() map[string]bool {
	out := make(map[string]bool)
	if e.localPublicIPsOverride != nil {
		for _, s := range e.localPublicIPsOverride() {
			if addr, err := netip.ParseAddr(s); err == nil && isPublicGlobalIPv4(addr.Unmap()) {
				out[addr.Unmap().String()] = true
			}
		}
		return out
	}
	for _, ep := range e.cfg.TLSAdvertiseAddrs {
		if ap, err := netip.ParseAddrPort(ep); err == nil && isPublicGlobalIPv4(ap.Addr().Unmap()) {
			out[ap.Addr().Unmap().String()] = true
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if e.cfg.Interface != "" && ifi.Name == e.cfg.Interface {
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
			if !ok || !isPublicGlobalIPv4(addr) {
				continue
			}
			if e.reg != nil && e.reg.Prefix().IsValid() && e.reg.Prefix().Contains(addr) {
				continue
			}
			if isExcludedFingerprintAddr(v4, e.excludedLANPrefixes) {
				continue
			}
			out[addr.String()] = true
		}
	}
	return out
}

// confirmedSelfPublicIPLocked returns this node's authenticated/consensus public IPv4.
// Priority:
//  1. Local static public IPv4 (NIC or --tls-endpoints) -> isStatic=true
//  2. Consensus across live authenticated peers (either >=1 healthy live direct-TLS peer or >=2 distinct live peers).
func (e *Engine) confirmedSelfPublicIPLocked(now time.Time) (ip string, isStatic bool) {
	staticSet := e.localStaticPublicIPSetLocked()
	if len(staticSet) > 0 {
		// Prefer the current observedEndpoint IP if it belongs to our static set; otherwise deterministic smallest.
		if ap, err := netip.ParseAddrPort(e.observedEndpoint); err == nil {
			cur := ap.Addr().Unmap().String()
			if staticSet[cur] {
				return cur, true
			}
		}
		ips := make([]string, 0, len(staticSet))
		for s := range staticSet {
			ips = append(ips, s)
		}
		sort.Strings(ips)
		return ips[0], true
	}

	tlsVotes := make(map[string]int)
	totalVotes := make(map[string]int)
	for pk, ent := range e.observedPublicIPByPeer {
		if ent.ep == "" || now.Sub(ent.seenAt) > selfIPConfirmWindow {
			continue
		}
		ps := e.peers[pk]
		if ps == nil {
			continue
		}
		hasHealthyTLS := e.hasHealthyTLSPathLocked(ps, now)
		hasLiveDirect := ps.directSession != nil && now.Sub(ps.lastDirectPong) < selfIPConfirmWindow
		if !hasHealthyTLS && !hasLiveDirect {
			continue
		}
		totalVotes[ent.ep]++
		if hasHealthyTLS {
			tlsVotes[ent.ep]++
		}
	}

	bestIP := ""
	bestTLS := 0
	bestTotal := 0
	for cand, cnt := range totalVotes {
		tv := tlsVotes[cand]
		if tv < 1 && cnt < 2 {
			continue
		}
		if tv > bestTLS || (tv == bestTLS && (cnt > bestTotal || (cnt == bestTotal && (bestIP == "" || cand < bestIP)))) {
			bestIP = cand
			bestTLS = tv
			bestTotal = cnt
		}
	}
	return bestIP, false
}

// isOldPublicIPStillConfirmedByOthersLocked reports whether oldIP is still actively confirmed
// by other live peers (excluding excludePeer): either >=1 healthy live direct-TLS peer or >=2
// distinct live direct peers observed oldIP recently.
func (e *Engine) isOldPublicIPStillConfirmedByOthersLocked(oldIP string, excludePeer crypto.Key, now time.Time) bool {
	if oldIP == "" {
		return false
	}
	staticSet := e.localStaticPublicIPSetLocked()
	if staticSet[oldIP] {
		return true
	}
	otherLive := 0
	for pk, ent := range e.observedPublicIPByPeer {
		if pk == excludePeer || ent.ep != oldIP || now.Sub(ent.seenAt) > oldIPStillAliveWindow {
			continue
		}
		ps := e.peers[pk]
		if ps == nil {
			continue
		}
		if e.hasHealthyTLSPathLocked(ps, now) {
			return true
		}
		if ps.directSession != nil && ps.directFailStreak < 2 && now.Sub(ps.lastDirectPong) < oldIPActivePongWindow {
			otherLive++
		}
	}
	return otherLive >= 2
}

// peerTLSPublicIPsLocked extracts all global public IPv4s from ps.tlsEndpoints.
func (e *Engine) peerTLSPublicIPsLocked(ps *peerState) map[string]bool {
	if ps == nil || len(ps.tlsEndpoints) == 0 {
		return nil
	}
	var out map[string]bool
	for _, ep := range ps.tlsEndpoints {
		if ap, err := netip.ParseAddrPort(ep); err == nil && isPublicGlobalIPv4(ap.Addr().Unmap()) {
			if out == nil {
				out = make(map[string]bool, len(ps.tlsEndpoints))
			}
			out[ap.Addr().Unmap().String()] = true
		}
	}
	return out
}

// peerExpectedPublicIPsLocked returns the peer's cryptographically authenticated public IPv4s
// (from PQ-authenticated TLSEndpoints and SelfPublicIP).
func (e *Engine) peerExpectedPublicIPsLocked(ps *peerState) map[string]bool {
	out := e.peerTLSPublicIPsLocked(ps)
	if ps != nil && ps.selfPublicIP != "" {
		if addr, err := netip.ParseAddr(ps.selfPublicIP); err == nil && isPublicGlobalIPv4(addr.Unmap()) {
			if out == nil {
				out = make(map[string]bool, 1)
			}
			out[addr.Unmap().String()] = true
		}
	}
	return out
}

// isSuspectedProxyIPLocked reports whether ipv4 is currently quarantined as a transparent UDP MITM/proxy.
func (e *Engine) isSuspectedProxyIPLocked(ipStr string, now time.Time) bool {
	if ipStr == "" || len(e.suspectedProxyIPs) == 0 {
		return false
	}
	exp, ok := e.suspectedProxyIPs[ipStr]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(e.suspectedProxyIPs, ipStr)
		return false
	}
	return true
}

func (e *Engine) isSuspectedProxyIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	now := time.Now()
	e.mu.Lock()
	res := e.isSuspectedProxyIPLocked(v4.String(), now)
	e.mu.Unlock()
	return res
}

func (e *Engine) isSuspectedProxyEndpointLocked(ep string, now time.Time) bool {
	if ep == "" {
		return false
	}
	ap, err := netip.ParseAddrPort(ep)
	if err != nil || !ap.Addr().Unmap().Is4() {
		return false
	}
	return e.isSuspectedProxyIPLocked(ap.Addr().Unmap().String(), now)
}

// isSuspectedProxyUDPPathLocked detects transparent UDP MITM / DHT-injected UDP proxy paths
// (e.g. third-party UDP relays that forward raw PQ-1RTT packets between mesh nodes while rewriting
// both source and observed public IPs).
//
// Only applies to global public IPv4 direct UDP packets (never LAN or loopback/test private IPs).
func (e *Engine) isSuspectedProxyUDPPathLocked(ps *peerState, src *net.UDPAddr, reportedMyObsIP string, now time.Time) (bool, string) {
	if src == nil || src.IP == nil {
		return false, ""
	}
	v4 := src.IP.To4()
	if v4 == nil {
		return false, ""
	}
	srcAddr, ok := netip.AddrFromSlice(v4)
	if !ok || !isPublicGlobalIPv4(srcAddr) {
		return false, ""
	}
	srcIP := srcAddr.String()
	if e.isSuspectedProxyIPLocked(srcIP, now) {
		return true, "quarantined_ip"
	}

	tlsIPs := e.peerTLSPublicIPsLocked(ps)
	expectedPeerIPs := e.peerExpectedPublicIPsLocked(ps)
	myConfirmedIP, myStatic := e.confirmedSelfPublicIPLocked(now)
	myStaticSet := e.localStaticPublicIPSetLocked()
	myObsMismatch := false
	if reportedMyObsIP != "" {
		if myStatic {
			myObsMismatch = !myStaticSet[reportedMyObsIP]
		} else if myConfirmedIP != "" {
			myObsMismatch = reportedMyObsIP != myConfirmedIP
		}
	}

	// 1. Peer advertises static public REALITY-PSK TLS endpoints (VPS): legitimate direct UDP
	// from this peer MUST originate from one of its authenticated public IPs (or selfPublicIP).
	if len(tlsIPs) > 0 && !expectedPeerIPs[srcIP] {
		return true, "peer_tls_ip_mismatch"
	}

	// 2. Peer has an authenticated SelfPublicIP that disagrees with srcIP:
	if len(expectedPeerIPs) > 0 && !expectedPeerIPs[srcIP] {
		if myObsMismatch {
			// Both endpoints' public IPs disagree simultaneously -> definitive transparent UDP MITM.
			return true, "both_ips_mismatch"
		}
		// If peer still has a healthy live direct path matching its expected IP (or live TLS),
		// the peer has NOT roamed; this mismatched srcIP is a third-party UDP proxy.
		if ps != nil {
			if e.hasHealthyTLSPathLocked(ps, now) {
				return true, "peer_self_ip_mismatch_with_tls"
			}
			for _, dp := range ps.directPaths {
				if dp == nil || dp.transport != "udp" || dp.remoteAddr == nil {
					continue
				}
				if expectedPeerIPs[dp.remoteAddr.IP.String()] && e.isDirectPathAliveLocked(dp, now) && now.Sub(dp.lastPongAt) < 45*time.Second {
					return true, "peer_self_ip_mismatch_while_healthy"
				}
			}
		}
	}

	// 3. Reported ObservedAddress for THIS node disagrees with our confirmed real public IP:
	if myObsMismatch {
		if myStatic {
			// Static public VPS cannot legitimately appear with a foreign egress IP on a direct path.
			return true, "local_static_ip_mismatch"
		}
		// NAT node: if srcIP is NOT one of the peer's authenticated static TLS IPs (which could
		// be a legitimate dual-WAN PBR route to a known VPS), and our real egress IP is confirmed
		// alive across other peers/TLS, then this foreign srcIP reporting a foreign egress IP is a UDP proxy.
		if !tlsIPs[srcIP] {
			return true, "self_consensus_ip_mismatch"
		}
	}

	return false, ""
}

// quarantineSuspectedProxyLocked adds srcIP to the bounded TTL quarantine set and immediately
// purges any poisoned directPaths, endpoint caches, and address mappings pointing to srcIP.
func (e *Engine) quarantineSuspectedProxyLocked(srcIP string, ps *peerState, now time.Time, reason string) {
	if srcIP == "" {
		return
	}
	if e.suspectedProxyIPs == nil {
		e.suspectedProxyIPs = make(map[string]time.Time)
	}
	if len(e.suspectedProxyIPs) >= maxSuspectedProxyIPs {
		for k, exp := range e.suspectedProxyIPs {
			if !now.Before(exp) {
				delete(e.suspectedProxyIPs, k)
			}
		}
		if len(e.suspectedProxyIPs) >= maxSuspectedProxyIPs {
			var oldestK string
			var oldestT time.Time
			for k, exp := range e.suspectedProxyIPs {
				if oldestK == "" || exp.Before(oldestT) {
					oldestK = k
					oldestT = exp
				}
			}
			if oldestK != "" {
				delete(e.suspectedProxyIPs, oldestK)
			}
		}
	}
	e.suspectedProxyIPs[srcIP] = now.Add(suspectedProxyIPTTL)

	evicted := 0
	for _, p := range e.peers {
		if p == nil {
			continue
		}
		for k, dp := range p.directPaths {
			if dp != nil && dp.transport == "udp" && dp.remoteAddr != nil && dp.remoteAddr.IP.String() == srcIP {
				delete(p.directPaths, k)
				if dp.session != nil && dp.session.sess != nil {
					delete(e.sessionsByIdx, dp.session.sess.LocalIndex)
				}
				evicted++
			}
		}
		if p.directSession != nil && p.directSession.tlsChannelID == "" && p.directSession.remoteAddr != nil && p.directSession.remoteAddr.IP.String() == srcIP {
			// Fall back cleanly to any surviving healthy path (TLS or authentic UDP) to avoid blackout.
			var fallback *directPath
			for _, dp := range p.directPaths {
				if dp != nil && e.isDirectPathAliveLocked(dp, now) {
					if fallback == nil || dp.transport == "tls" {
						fallback = dp
					}
				}
			}
			if fallback != nil {
				e.syncPrimaryMirrorLocked(p, fallback)
			} else {
				p.directSession = nil
			}
		}
		// Restore clean wanEndpoint / controlEndpoint if polluted with srcIP.
		cleanEP := ""
		for _, dp := range p.directPaths {
			if dp != nil && dp.transport == "udp" && dp.remoteAddr != nil && !e.isPrivateLANIP(dp.remoteAddr.IP) && dp.remoteAddr.IP.String() != srcIP {
				cleanEP = dp.remoteAddr.String()
				break
			}
		}
		if cleanEP == "" && p.remoteCtrlPort > 0 {
			for tip := range e.peerTLSPublicIPsLocked(p) {
				cleanEP = fmt.Sprintf("%s:%d", tip, p.remoteCtrlPort)
				break
			}
		}
		if ap, err := netip.ParseAddrPort(p.wanEndpoint); err == nil && ap.Addr().Unmap().String() == srcIP {
			p.wanEndpoint = cleanEP
		}
		if ap, err := netip.ParseAddrPort(p.controlEndpoint); err == nil && ap.Addr().Unmap().String() == srcIP {
			p.controlEndpoint = cleanEP
		}
	}
	for ep := range e.addrToPub {
		if ap, err := netip.ParseAddrPort(ep); err == nil && ap.Addr().Unmap().String() == srcIP {
			delete(e.addrToPub, ep)
		}
	}
	for ep := range e.candidates {
		if ap, err := netip.ParseAddrPort(ep); err == nil && ap.Addr().Unmap().String() == srcIP {
			delete(e.candidates, ep)
			delete(e.candidateFails, ep)
		}
	}

	if e.suspectedProxyLogAt == nil {
		e.suspectedProxyLogAt = make(map[string]time.Time)
	}
	if last, ok := e.suspectedProxyLogAt[srcIP]; !ok || now.Sub(last) >= proxyLogRateInterval {
		e.suspectedProxyLogAt[srcIP] = now
		peerDesc := "unknown"
		peerIP := ""
		if ps != nil {
			peerDesc = ps.pubKey.Short()
			peerIP = ps.ip
		}
		log.Printf("[security] QUARANTINED suspected transparent UDP MITM/proxy ip=%s peer=%s (%s) reason=%s evicted_paths=%d ttl=%s",
			srcIP, peerDesc, peerIP, reason, evicted, suspectedProxyIPTTL)
	}
}
