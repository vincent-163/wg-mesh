package mesh

import (
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func newTestProxyEngine(t *testing.T, tlsEndpoints []string, staticLocalIPs []string) *Engine {
	t.Helper()
	var psk crypto.Key
	copy(psk[:], []byte("test-proxy-defense-psk-01234567"))
	e, err := NewEngine(Config{
		PSK:                   psk,
		StateDir:              t.TempDir(),
		Subnet:                "192.168.37.0/24",
		Interface:             "wg-test0",
		WGPort:                51830,
		ControlPort:           51831,
		Hostname:              "test-node",
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		DisableMetricsLog:     true,
		DryRunWG:              true,
		TLSAdvertiseAddrs:     tlsEndpoints,
		AllowPrivateDiscovery: false,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if staticLocalIPs != nil {
		ips := append([]string(nil), staticLocalIPs...)
		e.localPublicIPsOverride = func() []string { return ips }
	} else {
		// Isolate unit tests from the host machine's real NICs.
		e.localPublicIPsOverride = func() []string { return nil }
	}
	return e
}

func makeDummyActiveSession(pub crypto.Key, remoteAddr *net.UDPAddr, tlsChanID string) *activeSession {
	return &activeSession{
		sess: &crypto.TransportSession{
			RemotePub:  pub,
			LocalIndex: 1,
			CreatedAt:  time.Now(),
		},
		remoteAddr:   remoteAddr,
		tlsChannelID: tlsChanID,
		lastUsed:     time.Now(),
	}
}

func TestUDPProxyDefense_StaticVPSRejectsMITMAndNeverTriggersPublicIPChange(t *testing.T) {
	// Simulate bandw (74.211.104.103) receiving a transparent UDP MITM packet for tokyo (101.32.101.46)
	// arriving via 190.104.116.48:11591 and claiming bandw's egress IP is 190.14.139.121:44275.
	e := newTestProxyEngine(t, []string{"74.211.104.103:443"}, []string{"74.211.104.103"})
	now := time.Now()

	var tokyoPub crypto.Key
	tokyoPub[0] = 0x28
	realAddr := &net.UDPAddr{IP: net.ParseIP("101.32.101.46"), Port: 51831}
	mitmAddr := &net.UDPAddr{IP: net.ParseIP("190.104.116.48"), Port: 11591}

	e.mu.Lock()
	e.observedEndpoint = "74.211.104.103:51831"
	e.observedEndpointAt = now
	e.observedPublicIPByPeer[tokyoPub] = observedWGEPEntry{ep: "74.211.104.103", seenAt: now}
	e.recentObservedPubIPs["74.211.104.103"] = now

	ps := e.getOrCreatePeerLocked(tokyoPub)
	ps.ip = "192.168.37.28"
	ps.hostname = "tokyo"
	ps.remoteCtrlPort = 51831
	ps.tlsEndpoints = []string{"101.32.101.46:443"}
	ps.wanEndpoint = "101.32.101.46:51831"
	ps.controlEndpoint = "101.32.101.46:51831"
	realAS := makeDummyActiveSession(tokyoPub, realAddr, "")
	ps.directSession = realAS
	ps.lastDirectPong = now
	dp, _ := e.upsertDirectPathLocked(ps, realAS, now)
	dp.lastPongAt = now
	dp.rttMs = 115

	suspected, reason := e.isSuspectedProxyUDPPathLocked(ps, mitmAddr, "190.14.139.121", now)
	if !suspected {
		e.mu.Unlock()
		t.Fatalf("expected transparent UDP MITM path to be detected as suspected proxy")
	}
	if reason != "peer_tls_ip_mismatch" {
		e.mu.Unlock()
		t.Fatalf("expected reason=peer_tls_ip_mismatch, got %q", reason)
	}
	e.mu.Unlock()

	// Feed MsgRegister arriving from the MITM address -> must quarantine, NOT overwrite observedEndpoint/wanEndpoint.
	e.handleControlMsgOn(tokyoPub, crypto.Key{}, mitmAddr, "", crypto.Key{}, &ControlMsg{
		Type:            MsgRegister,
		IP:              "192.168.37.28",
		Hostname:        "tokyo",
		ControlPort:     51831,
		WGPort:          51830,
		ObservedAddress: "190.14.139.121:44275",
		TLSEndpoints:    []string{"101.32.101.46:443"},
	})

	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.isSuspectedProxyIPLocked("190.104.116.48", time.Now()) {
		t.Fatalf("expected 190.104.116.48 to be quarantined")
	}
	if e.observedEndpoint != "74.211.104.103:51831" {
		t.Fatalf("observedEndpoint was polluted by MITM: got %q", e.observedEndpoint)
	}
	if ps.wanEndpoint != "101.32.101.46:51831" || ps.controlEndpoint != "101.32.101.46:51831" {
		t.Fatalf("peer endpoints were polluted by MITM: wan=%q ctrl=%q", ps.wanEndpoint, ps.controlEndpoint)
	}
	if _, exists := ps.directPaths["udp:190.104.116.48:11591"]; exists {
		t.Fatalf("MITM path must not remain in directPaths")
	}
}

func TestUDPProxyDefense_StaticVPSColdStartCatchesForeignObservedIP(t *testing.T) {
	// Even before peer TLSEndpoints are known, a static public VPS must reject a direct UDP packet
	// reporting a foreign ObservedAddress (190.14.139.121 instead of local 74.211.104.103).
	e := newTestProxyEngine(t, []string{"74.211.104.103:443"}, []string{"74.211.104.103"})
	now := time.Now()

	var peerPub crypto.Key
	peerPub[0] = 0x14
	mitmAddr := &net.UDPAddr{IP: net.ParseIP("190.104.116.143"), Port: 2317}

	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(peerPub)
	suspected, reason := e.isSuspectedProxyUDPPathLocked(ps, mitmAddr, "190.14.139.121", now)
	e.mu.Unlock()
	if !suspected || reason != "local_static_ip_mismatch" {
		t.Fatalf("expected (true, local_static_ip_mismatch), got (%v, %q)", suspected, reason)
	}
}

func TestUDPProxyDefense_NATNodeConsensusCatchesMITMBetweenTwoNATPeers(t *testing.T) {
	// Simulate s500 (NAT egress 180.173.121.243 confirmed by 2 live peers) receiving a MITM UDP packet
	// from legion2-win (real egress 219.142.146.103) via 190.104.116.143:2317 claiming s500 is 190.104.116.183:33805.
	e := newTestProxyEngine(t, nil, nil)
	now := time.Now()

	var aliPub, bandwPub, winPub crypto.Key
	aliPub[0] = 0x09
	bandwPub[0] = 0x07
	winPub[0] = 0x14

	e.mu.Lock()
	e.observedEndpoint = "180.173.121.243:51831"
	e.observedEndpointAt = now
	for _, pair := range []struct {
		pk crypto.Key
		ip string
	}{{aliPub, "59.110.138.44"}, {bandwPub, "74.211.104.103"}} {
		p := e.getOrCreatePeerLocked(pair.pk)
		p.directSession = makeDummyActiveSession(pair.pk, &net.UDPAddr{IP: net.ParseIP(pair.ip), Port: 51831}, "")
		p.lastDirectPong = now
		e.observedPublicIPByPeer[pair.pk] = observedWGEPEntry{ep: "180.173.121.243", seenAt: now}
	}

	psWin := e.getOrCreatePeerLocked(winPub)
	psWin.ip = "192.168.37.14"
	psWin.selfPublicIP = "219.142.146.103"
	psWin.linkMode = "relay"
	e.observedPublicIPByPeer[winPub] = observedWGEPEntry{ep: "180.173.121.243", seenAt: now}

	mitmAddr := &net.UDPAddr{IP: net.ParseIP("190.104.116.143"), Port: 2317}
	suspected, reason := e.isSuspectedProxyUDPPathLocked(psWin, mitmAddr, "190.104.116.183", now)
	e.mu.Unlock()

	if !suspected || reason != "both_ips_mismatch" {
		t.Fatalf("expected (true, both_ips_mismatch), got (%v, %q)", suspected, reason)
	}
}

func TestUDPProxyDefense_ZeroFalsePositiveOnDualWANPBRAndMobileRoaming(t *testing.T) {
	// 1. Legitimate dual-WAN PBR: NAT node's primary consensus IP is 180.173.121.243 (via ali & bandw),
	//    while traffic to tokyo's REAL static TLS IP 101.32.101.46:51831 egresses ISP-2 (219.142.146.103).
	//    Must NOT quarantine tokyo's real IP 101.32.101.46!
	e := newTestProxyEngine(t, nil, nil)
	now := time.Now()

	var aliPub, bandwPub, tokyoPub, phonePub crypto.Key
	aliPub[0] = 0x09
	bandwPub[0] = 0x07
	tokyoPub[0] = 0x28
	phonePub[0] = 0x25

	e.mu.Lock()
	for _, pair := range []struct {
		pk crypto.Key
		ip string
	}{{aliPub, "59.110.138.44"}, {bandwPub, "74.211.104.103"}} {
		p := e.getOrCreatePeerLocked(pair.pk)
		p.directSession = makeDummyActiveSession(pair.pk, &net.UDPAddr{IP: net.ParseIP(pair.ip), Port: 51831}, "")
		p.lastDirectPong = now
		e.observedPublicIPByPeer[pair.pk] = observedWGEPEntry{ep: "180.173.121.243", seenAt: now}
	}

	psTokyo := e.getOrCreatePeerLocked(tokyoPub)
	psTokyo.tlsEndpoints = []string{"101.32.101.46:443"}
	tokyoAddr := &net.UDPAddr{IP: net.ParseIP("101.32.101.46"), Port: 51831}
	if suspected, reason := e.isSuspectedProxyUDPPathLocked(psTokyo, tokyoAddr, "219.142.146.103", now); suspected {
		e.mu.Unlock()
		t.Fatalf("dual-WAN PBR to authentic VPS IP must NOT be flagged as proxy (reason=%q)", reason)
	}
	if !e.isOldPublicIPStillConfirmedByOthersLocked("180.173.121.243", tokyoPub, now) {
		e.mu.Unlock()
		t.Fatalf("expected old IP 180.173.121.243 to remain confirmed by ali & bandw")
	}

	// 2. Legitimate mobile roaming: phone moves from Wi-Fi (219.142.146.103, now dead) to 5G (117.136.1.2).
	//    Old path is dead, phone reports our real IP 180.173.121.243 -> must be ACCEPTED immediately.
	psPhone := e.getOrCreatePeerLocked(phonePub)
	psPhone.selfPublicIP = "219.142.146.103"
	oldPhoneAddr := &net.UDPAddr{IP: net.ParseIP("219.142.146.103"), Port: 26000}
	oldAS := makeDummyActiveSession(phonePub, oldPhoneAddr, "")
	dpOld, _ := e.upsertDirectPathLocked(psPhone, oldAS, now.Add(-2*time.Minute))
	dpOld.lastPongAt = now.Add(-2 * time.Minute)
	dpOld.failStreak = 5 // dead Wi-Fi path

	newPhoneAddr := &net.UDPAddr{IP: net.ParseIP("117.136.1.2"), Port: 41000}
	if suspected, reason := e.isSuspectedProxyUDPPathLocked(psPhone, newPhoneAddr, "180.173.121.243", now); suspected {
		e.mu.Unlock()
		t.Fatalf("legitimate mobile roaming must NOT be flagged as proxy (reason=%q)", reason)
	}

	// 3. Legitimate PPPoE redial: old IP 180.173.121.243 is no longer seen by other peers -> allowed to trigger change.
	e.observedPublicIPByPeer[aliPub] = observedWGEPEntry{ep: "180.173.121.243", seenAt: now.Add(-3 * time.Minute)}
	e.observedPublicIPByPeer[bandwPub] = observedWGEPEntry{ep: "180.173.121.243", seenAt: now.Add(-3 * time.Minute)}
	if e.isOldPublicIPStillConfirmedByOthersLocked("180.173.121.243", tokyoPub, now) {
		e.mu.Unlock()
		t.Fatalf("stale old IP (>90s) must NOT block legitimate public-ip-changed detection")
	}
	e.mu.Unlock()
}

func TestUDPProxyDefense_QuarantinePurgesPoisonedPathsAndGossip(t *testing.T) {
	e := newTestProxyEngine(t, []string{"74.211.104.103:443"}, []string{"74.211.104.103"})
	now := time.Now()

	var tokyoPub crypto.Key
	tokyoPub[0] = 0x28
	mitmAddr := &net.UDPAddr{IP: net.ParseIP("190.104.116.48"), Port: 11591}

	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(tokyoPub)
	ps.ip = "192.168.37.28"
	ps.hostname = "tokyo"
	ps.remoteCtrlPort = 51831
	ps.tlsEndpoints = []string{"101.32.101.46:443"}
	ps.wanEndpoint = "190.104.116.48:11591"
	ps.controlEndpoint = "190.104.116.48:11591"
	mitmAS := makeDummyActiveSession(tokyoPub, mitmAddr, "")
	ps.directSession = mitmAS
	_, _ = e.upsertDirectPathLocked(ps, mitmAS, now)
	e.addrToPub["190.104.116.48:11591"] = tokyoPub

	e.quarantineSuspectedProxyLocked("190.104.116.48", ps, now, "peer_tls_ip_mismatch")
	if len(ps.directPaths) != 0 {
		e.mu.Unlock()
		t.Fatalf("expected poisoned directPath to be evicted, got %d", len(ps.directPaths))
	}
	if ps.wanEndpoint != "101.32.101.46:51831" || ps.controlEndpoint != "101.32.101.46:51831" {
		e.mu.Unlock()
		t.Fatalf("expected endpoints restored from TLSEndpoints+remoteCtrlPort, got wan=%q ctrl=%q", ps.wanEndpoint, ps.controlEndpoint)
	}
	if _, ok := e.addrToPub["190.104.116.48:11591"]; ok {
		e.mu.Unlock()
		t.Fatalf("expected addrToPub entry for MITM IP to be purged")
	}
	e.mu.Unlock()

	// Gossip must never advertise the quarantined MITM endpoint.
	px := e.buildPeerExchangeMsg(nil)
	for _, gp := range px.Peers {
		if gp.ControlEndpoint == "190.104.116.48:11591" {
			t.Fatalf("buildPeerExchangeMsg leaked quarantined MITM endpoint")
		}
	}
}
