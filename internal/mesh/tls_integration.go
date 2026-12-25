package mesh

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/registry"
	tlstransport "github.com/vincent-163/wg-mesh/internal/transport/tls"
)

const (
	maxTLSEndpointsPerPeer = 4
	tlsDialMinInterval     = 10 * time.Second
	tlsEndpointTTL         = 15 * time.Minute
	tlsAuthHoldWindow      = 2 * time.Minute
)

type tlsBootstrapTarget struct {
	addr string
	sni  string
}

func (e *Engine) initTLSTransport() error {
	// Always initialize a lightweight Manager so any node (even NAT client-only nodes without
	// --tls-listen) can transparently dial remote REALITY-PSK TLS endpoints discovered via
	// --bootstrap tls://... or Gossip TLSEndpoints!
	if e.cfg.TLSListenAddr != "" && strings.TrimSpace(e.cfg.TLSDestAddr) == "" {
		return fmt.Errorf("--tls-dest is required when --tls-listen is enabled")
	}

	sni := strings.TrimSpace(e.cfg.TLSSNI)
	if sni == "" && e.cfg.TLSDestAddr != "" {
		if host, _, err := net.SplitHostPort(e.cfg.TLSDestAddr); err == nil {
			sni = host
		} else {
			sni = e.cfg.TLSDestAddr
		}
	}

	mgr, err := tlstransport.NewManager(tlstransport.ManagerConfig{
		ListenAddr:  strings.TrimSpace(e.cfg.TLSListenAddr),
		DestAddr:    strings.TrimSpace(e.cfg.TLSDestAddr),
		ServerName:  sni,
		RealityPriv: e.netKeys.TLSRealityPriv,
		RealityPub:  e.netKeys.TLSRealityPub,
		ShortID:     e.netKeys.TLSShortID,
		DataLanes:   e.cfg.TLSDataLanes,
		OnPacket:    e.onTLSPacket,
	})
	if err != nil {
		return fmt.Errorf("init REALITY-PSK TLS transport: %w", err)
	}
	e.tlsMgr.Store(mgr)

	if mgr.ListenAddr() != "" {
		log.Printf("[tls] REALITY-PSK listener active on %s (fallback_dest=%s, sni=%s, chrome_utls=HelloChrome_Auto)",
			mgr.ListenAddr(), e.cfg.TLSDestAddr, sni)
	}
	return nil
}

// ActualTLSListenPort returns the bound TCP port of the REALITY-PSK listener, or 0 if not listening.
func (e *Engine) ActualTLSListenPort() uint16 {
	m := e.tlsMgr.Load()
	if m == nil {
		return 0
	}
	addr := m.ListenAddr()
	if addr == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	var p int
	_, _ = fmt.Sscanf(portStr, "%d", &p)
	if p <= 0 || p > 65535 {
		return 0
	}
	return uint16(p)
}

func (e *Engine) localTLSSNI() string {
	if s := strings.TrimSpace(e.cfg.TLSSNI); s != "" {
		return s
	}
	if e.cfg.TLSDestAddr != "" {
		if host, _, err := net.SplitHostPort(e.cfg.TLSDestAddr); err == nil {
			return host
		}
		return e.cfg.TLSDestAddr
	}
	return ""
}

// localTLSEndpoints returns this node's advertised REALITY-PSK TLS endpoints (ip:port) for Gossip.
func (e *Engine) localTLSEndpoints() []string {
	tlsPort := e.ActualTLSListenPort()
	if tlsPort == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			return
		}
		if _, dup := seen[ep]; !dup {
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}

	// 1. Explicit --tls-advertise addresses take priority.
	for _, adv := range e.cfg.TLSAdvertiseAddrs {
		clean, ok := registry.ValidateEndpoint(adv)
		if ok {
			add(clean)
		}
	}
	if len(out) > 0 {
		return out
	}

	// 2. Auto-detect global public IPv4 on host interfaces.
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || isIgnoredLANInterface(ifi.Name) {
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
				if addr, okAddr := netip.AddrFromSlice(v4); okAddr && isPublicGlobalIPv4(addr) {
					add(fmt.Sprintf("%s:%d", addr.String(), tlsPort))
				}
			}
		}
	}

	// 3. Fallback to observed public IP (e.g. cloud 1:1 EIP like Alibaba Cloud / Tencent Lighthouse).
	if len(out) == 0 {
		e.mu.Lock()
		obs := e.observedEndpoint
		e.mu.Unlock()
		if obs != "" {
			if ap, err := netip.ParseAddrPort(obs); err == nil && (isPublicGlobalIPv4(ap.Addr()) || e.cfg.AllowPrivateDiscovery) {
				add(fmt.Sprintf("%s:%d", ap.Addr().String(), tlsPort))
			}
		}
	}

	// 4. In private test environments, advertise loopback when listening on loopback/any.
	if len(out) == 0 && e.cfg.AllowPrivateDiscovery {
		add(fmt.Sprintf("127.0.0.1:%d", tlsPort))
	}
	return out
}

func (e *Engine) pruneTLSEndpointsLocked(ps *peerState, now time.Time) {
	if ps == nil {
		return
	}
	if ps.tlsEndpointSeen == nil {
		if len(ps.tlsEndpoints) == 0 {
			return
		}
		ps.tlsEndpointSeen = make(map[string]time.Time, len(ps.tlsEndpoints))
		for _, ep := range ps.tlsEndpoints {
			ps.tlsEndpointSeen[ep] = now
		}
	}
	type epEntry struct {
		ep   string
		seen time.Time
	}
	// When completely offline (0 healthy direct peers), never prune a peer's LAST known TLS endpoint(s)
	// to empty so known :443 REALITY endpoints remain available for instant recovery when connectivity returns.
	// Still prune older stale endpoints (e.g. deprecated :8443) whenever fresher endpoints exist!
	offline := e.healthyDirectPeerCountLocked(now) == 0
	kept := make([]epEntry, 0, len(ps.tlsEndpointSeen))
	var expired []epEntry
	for ep, seen := range ps.tlsEndpointSeen {
		if now.Sub(seen) > tlsEndpointTTL {
			expired = append(expired, epEntry{ep: ep, seen: seen})
			continue
		}
		kept = append(kept, epEntry{ep: ep, seen: seen})
	}
	if len(kept) > 0 || !offline {
		for _, drop := range expired {
			delete(ps.tlsEndpointSeen, drop.ep)
		}
	} else if len(expired) > 0 {
		// Offline and every endpoint exceeded TTL -> retain the freshest endpoint(s) until back online.
		kept = append(kept, expired...)
	}
	sort.Slice(kept, func(i, j int) bool {
		if !kept[i].seen.Equal(kept[j].seen) {
			return kept[i].seen.After(kept[j].seen)
		}
		return kept[i].ep < kept[j].ep
	})
	if len(kept) > maxTLSEndpointsPerPeer {
		for _, drop := range kept[maxTLSEndpointsPerPeer:] {
			delete(ps.tlsEndpointSeen, drop.ep)
		}
		kept = kept[:maxTLSEndpointsPerPeer]
	}
	if len(kept) == 0 {
		ps.tlsEndpoints = nil
		return
	}
	out := make([]string, len(kept))
	for i, k := range kept {
		out[i] = k.ep
	}
	ps.tlsEndpoints = out
}

func (e *Engine) mergeTLSEndpointsLocked(ps *peerState, incoming []string, sni string, authoritative bool) {
	now := time.Now()
	e.pruneTLSEndpointsLocked(ps, now)
	if ps.tlsEndpointSeen == nil {
		ps.tlsEndpointSeen = make(map[string]time.Time)
	}
	valid := make([]string, 0, len(incoming))
	seenIn := make(map[string]struct{}, len(incoming))
	for _, raw := range incoming {
		clean, ok := registry.ValidateEndpoint(strings.TrimSpace(raw))
		if !ok {
			continue
		}
		ap, err := netip.ParseAddrPort(clean)
		if err != nil || !ap.IsValid() || !ap.Addr().Is4() || ap.Port() == 0 {
			continue
		}
		if !isPublicGlobalIPv4(ap.Addr()) && !e.cfg.AllowPrivateDiscovery {
			continue
		}
		if _, dup := seenIn[clean]; dup {
			continue
		}
		seenIn[clean] = struct{}{}
		valid = append(valid, clean)
		if len(valid) >= maxTLSEndpointsPerPeer {
			break
		}
	}
	if authoritative {
		ps.tlsEndpointsAuthAt = now
		clear(ps.tlsEndpointSeen)
		for _, ep := range valid {
			ps.tlsEndpointSeen[ep] = now
		}
		if sni != "" && len(sni) <= 253 && !strings.ContainsAny(sni, " \t\r\n/\\") {
			ps.tlsSNI = sni
		} else if len(valid) == 0 {
			ps.tlsSNI = ""
		}
		e.pruneTLSEndpointsLocked(ps, now)
		return
	}
	if sni != "" && len(sni) <= 253 && !strings.ContainsAny(sni, " \t\r\n/\\") {
		if ps.tlsEndpointsAuthAt.IsZero() || now.Sub(ps.tlsEndpointsAuthAt) > tlsAuthHoldWindow || ps.tlsSNI == "" {
			ps.tlsSNI = sni
		}
	}
	if len(valid) == 0 {
		return
	}
	// If we recently received an authoritative direct update from the peer itself, ignore stale third-party
	// gossip trying to resurrect endpoints the peer no longer advertises.
	authFresh := !ps.tlsEndpointsAuthAt.IsZero() && now.Sub(ps.tlsEndpointsAuthAt) <= tlsAuthHoldWindow
	for _, ep := range valid {
		if authFresh {
			if _, ok := ps.tlsEndpointSeen[ep]; !ok {
				continue
			}
		}
		ps.tlsEndpointSeen[ep] = now
	}
	e.pruneTLSEndpointsLocked(ps, now)
}

func (e *Engine) sendDirectCtrl(remoteAddr *net.UDPAddr, tlsChanID string, pkt []byte) bool {
	if len(pkt) == 0 {
		return false
	}
	if tlsChanID != "" {
		m := e.tlsMgr.Load()
		if m == nil {
			return false
		}
		return m.SendCtrl(tlsChanID, pkt)
	}
	if remoteAddr == nil {
		return false
	}
	_, err := e.writeUDP(pkt, remoteAddr)
	return err == nil
}

func (e *Engine) sendDirectDataPlane(remoteAddr *net.UDPAddr, tlsChanID string, flowHash uint32, pkt []byte) bool {
	if len(pkt) == 0 {
		return false
	}
	if tlsChanID != "" {
		m := e.tlsMgr.Load()
		if m == nil {
			return false
		}
		return m.SendData(tlsChanID, flowHash, pkt)
	}
	udpConn := e.currentUDPConn()
	if remoteAddr == nil || udpConn == nil {
		return false
	}
	_, err := udpConn.WriteToUDP(pkt, remoteAddr)
	return err == nil
}

// onTLSPacket dispatches complete wg-mesh datagrams received over an authenticated REALITY-PSK TLS channel.
func (e *Engine) onTLSPacket(channelID string, _ net.Addr, pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	switch pkt[0] {
	case crypto.PacketRawDirectWG:
		e.handleRawDirectWGOrigin(nil, channelID, pkt)
	case crypto.PacketRawRelayFwd:
		e.handleRawRelayFwdOrigin(nil, channelID, pkt)
	case crypto.PacketRawRelayDlv:
		e.handleRawRelayDlvOrigin(nil, channelID, pkt)
	case crypto.PacketTransportData:
		e.handleNoisePacketOrigin(nil, channelID, crypto.Key{}, crypto.Key{}, pkt)
	case crypto.PacketPQBootstrapInit, crypto.PacketPQBootstrapResp,
		crypto.PacketPQInit, crypto.PacketPQResp, crypto.PacketPQNeedBootstrap:
		pktCopy := make([]byte, len(pkt))
		copy(pktCopy, pkt)
		chCopy := channelID
		e.submitHandshakeTask(func() {
			e.handleNoisePacketOrigin(nil, chCopy, crypto.Key{}, crypto.Key{}, pktCopy)
		})
	}
}

// dialTLSEndpoint dials an outbound REALITY-PSK TLS channel and initiates a PQ-1RTT (or Phase 0 Bootstrap) handshake.
func (e *Engine) dialTLSEndpoint(serverAddr, sni, source string) {
	m := e.tlsMgr.Load()
	if m == nil || serverAddr == "" {
		return
	}
	norm := serverAddr
	if source != "bootstrap" {
		ap, ok := e.parsePeerControlEndpoint(serverAddr)
		if !ok {
			return
		}
		norm = ap.String()
	} else {
		host, port, err := net.SplitHostPort(serverAddr)
		if err != nil || host == "" || port == "" {
			return
		}
		norm = net.JoinHostPort(host, port)
	}

	chID := tlstransport.OutboundChannelID(norm)
	now := time.Now()

	e.mu.Lock()
	// Avoid redundant handshakes if we already have a healthy TLS session on this channel.
	if pk, ok := e.tlsChanToPub[chID]; ok {
		if ps := e.peers[pk]; ps != nil && ps.directSession != nil &&
			ps.directSession.tlsChannelID == chID &&
			now.Sub(ps.lastDirectPong) < 20*time.Second && ps.directFailStreak < 3 &&
			m.HasActiveChannel(chID) {
			e.mu.Unlock()
			return
		}
	}
	// Respect per-endpoint backoff for wrong-plane / connection-refused TLS endpoints.
	if until, ok := e.tlsEndpointBackoff[norm]; ok && now.Before(until) {
		e.mu.Unlock()
		return
	}
	// Rate-limit TLS dials per endpoint.
	tlsKey := "tls:" + norm
	lastDial := e.candidates[tlsKey]
	if !lastDial.IsZero() && now.Sub(lastDial) < tlsDialMinInterval {
		e.mu.Unlock()
		return
	}
	e.candidates[tlsKey] = now
	// Look up cached PQ peer by matching tlsEndpoints or tlsChanToPub for instant 1-RTT PQ handshake!
	var matchedPub crypto.Key
	if pk, ok := e.tlsChanToPub[chID]; ok {
		matchedPub = pk
	} else {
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
	}
	ctx := e.runCtx
	e.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	outChID, err := m.EnsureOutbound(dialCtx, norm, sni)
	if err != nil {
		log.Printf("[tls] dial %s (sni=%s, src=%s) failed: %v", norm, sni, source, err)
		errStr := err.Error()
		if strings.Contains(errStr, "certificate binding verification failed") {
			e.recordTLSEndpointBackoff(norm, tlsCertBindingBackoff, true)
		} else if strings.Contains(errStr, "connection refused") {
			e.recordTLSEndpointBackoff(norm, tlsConnRefusedBackoff, false)
		} else {
			e.recordTLSEndpointBackoff(norm, 30*time.Second, false)
		}
		return
	}
	e.mu.Lock()
	delete(e.tlsEndpointBackoff, norm)
	e.mu.Unlock()
	if !matchedPub.IsZero() {
		if cached, ok := e.pqStore.GetByWGPub(matchedPub); ok {
			e.initiatePQHandshakeOn(cached, nil, outChID, crypto.Key{})
			return
		}
	}
	e.initiatePQBootstrapOn(nil, outChID, crypto.Key{}, crypto.Key{})
}

func (e *Engine) recordTLSEndpointBackoff(norm string, dur time.Duration, pruneNonAuth bool) {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tlsEndpointBackoff == nil {
		e.tlsEndpointBackoff = make(map[string]time.Time)
	}
	e.tlsEndpointBackoff[norm] = now.Add(dur)
	if !pruneNonAuth {
		return
	}
	// If a remote endpoint failed REALITY certificate HMAC binding (e.g. different PSK plane),
	// prune it from peers that haven't freshly authoritatively advertised it.
	for _, ps := range e.peers {
		if ps == nil || len(ps.tlsEndpoints) == 0 {
			continue
		}
		if !ps.tlsEndpointsAuthAt.IsZero() && now.Sub(ps.tlsEndpointsAuthAt) <= tlsAuthHoldWindow {
			continue
		}
		if ps.tlsEndpointSeen != nil {
			delete(ps.tlsEndpointSeen, norm)
		}
		filtered := ps.tlsEndpoints[:0]
		for _, ep := range ps.tlsEndpoints {
			if ep != norm {
				filtered = append(filtered, ep)
			}
		}
		if len(filtered) == 0 {
			ps.tlsEndpoints = nil
		} else {
			ps.tlsEndpoints = filtered
		}
	}
}

func (e *Engine) lookupCachedPQPeerByTLSChannel(tlsChanID string) *crypto.CachedPQPeer {
	if tlsChanID == "" {
		return nil
	}
	e.mu.Lock()
	pk, ok := e.tlsChanToPub[tlsChanID]
	e.mu.Unlock()
	if !ok || pk.IsZero() {
		return nil
	}
	cached, _ := e.pqStore.GetByWGPub(pk)
	return cached
}
