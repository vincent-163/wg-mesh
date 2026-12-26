package mesh

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	tlstransport "github.com/vincent-163/wg-mesh/internal/transport/tls"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

// TestMultiPathCoexistenceAndGraduatedEviction verifies:
// 1. Two nodes can simultaneously hold up to 2 UDP + 2 TLS direct paths (4 concurrent paths).
// 2. An old unstable path is NOT evicted while the replacement path has insufficient continuous
//    transferred bytes (< pathMinProvenBytes), insufficient continuous packets (< pathMinProvenPkts),
//    or insufficient survival time (< pathMinSurvivalAge).
// 3. Any instability on the candidate resets its continuous counters, requiring uninterrupted delivery.
// 4. Once the replacement proves continuous data volume AND survival age, reconcileDirectPathsLocked
//    promotes it (if needed) and evicts the old unstable connection cleanly.
// 5. Outbound selection duplicates traffic onto a warming/healthy backup path when primary is degraded
//    or standby is warming up, and stops duplicating bulk traffic once both are proven & healthy.
func TestMultiPathCoexistenceAndGraduatedEviction(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "mp-node",
		Subnet:                "192.168.37.0/24",
		StateDir:              t.TempDir(),
		DryRunWG:              true,
		AllowRelay:            true,
		AllowPrivateDiscovery: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	peerPub := makeTestKey(201)
	peerPQ := makeTestKey(202)
	udp1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 51831}
	udp2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 51832}
	tls1 := "out:198.51.100.10:443"
	tls2 := "out:198.51.100.10:443#aabbccdd"

	now := time.Now()
	eng.mu.Lock()
	ps := eng.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.28"
	ps.rawWGCap = true
	ps.linkMode = "direct-tls"

	// Install 2 TLS + 2 UDP simultaneous direct paths!
	sTLS1 := &activeSession{sess: &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 1001, IsPQFull: true}, tlsChannelID: tls1, isDirect: true, lastUsed: now}
	sTLS2 := &activeSession{sess: &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 1002, IsPQFull: true}, tlsChannelID: tls2, isDirect: true, lastUsed: now}
	sUDP1 := &activeSession{sess: &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 1003, IsPQFull: true}, remoteAddr: udp1, isDirect: true, lastUsed: now}
	sUDP2 := &activeSession{sess: &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 1004, IsPQFull: true}, remoteAddr: udp2, isDirect: true, lastUsed: now}

	dpTLS1, _ := eng.upsertDirectPathLocked(ps, sTLS1, now)
	ps.directSession = sTLS1
	dpTLS2, _ := eng.upsertDirectPathLocked(ps, sTLS2, now)
	dpUDP1, _ := eng.upsertDirectPathLocked(ps, sUDP1, now)
	_, _ = eng.upsertDirectPathLocked(ps, sUDP2, now)

	uCnt, tCnt := eng.countDirectPathsByTransportLocked(ps)
	if uCnt != 2 || tCnt != 2 {
		eng.mu.Unlock()
		t.Fatalf("expected 2 UDP + 2 TLS simultaneous paths, got udp=%d tls=%d", uCnt, tCnt)
	}

	// Mark old TLS #1 unstable; TLS #2 is healthy & warming up (not yet proven).
	dpTLS1.markUnstable(now)
	dpTLS2.largeOK = true
	dpTLS2.rttMs = 80
	dpUDP1.largeOK = true
	dpUDP1.rttMs = 90

	// 1. Outbound selection should pick a backup path for redundant warming/protection.
	prim, backup := eng.selectOutboundDirectPathsLocked(ps, false, now)
	if prim == nil || backup == nil || prim == backup {
		eng.mu.Unlock()
		t.Fatalf("expected redundant primary+backup selection while primary unstable & standby warming, got prim=%v backup=%v", prim, backup)
	}

	// 2. Reconcile BEFORE TLS #2 meets data volume & survival age:
	//    TLS #2 may be promoted to primary (replacing unstable TLS #1),
	//    BUT unstable TLS #1 MUST NOT be evicted yet!
	evicted, _, _ := eng.reconcileDirectPathsLocked(ps, now.Add(5*time.Second))
	if len(evicted) != 0 {
		eng.mu.Unlock()
		t.Fatalf("unstable path evicted too early (only 5s age, 0 bytes): evicted=%v", evicted)
	}
	if _, stillKept := ps.directPaths["tls:"+tls1]; !stillKept {
		eng.mu.Unlock()
		t.Fatal("expected unstable TLS #1 to remain retained until replacement proves continuous data + survival age")
	}

	// 3. Feed enough continuous data bytes & packets on TLS #2, but survival age still < 30s -> MUST NOT evict yet!
	for i := 0; i < int(eng.pathMinProvenPkts); i++ {
		dpTLS2.recordData(eng.pathMinProvenBytes/eng.pathMinProvenPkts+128, now.Add(10*time.Second), true)
	}
	dpTLS2.lastPongAt = now.Add(10 * time.Second)
	dpTLS1.lastPongAt = now.Add(10 * time.Second)
	dpUDP1.lastPongAt = now.Add(10 * time.Second)
	evicted, _, _ = eng.reconcileDirectPathsLocked(ps, now.Add(10*time.Second))
	if len(evicted) != 0 {
		eng.mu.Unlock()
		t.Fatalf("unstable path evicted before minSurvivalAge (10s < 30s): evicted=%v", evicted)
	}

	// 4. Advance past minSurvivalAge (35s), but simulate insufficient bytes on a reset candidate ->
	//    verify markUnstable resets continuous counters cleanly.
	dpTLS2.markUnstable(now.Add(15 * time.Second))
	if dpTLS2.consecDataBytes != 0 || dpTLS2.consecDataPkts != 0 {
		eng.mu.Unlock()
		t.Fatalf("markUnstable must reset continuous counters, got bytes=%d pkts=%d", dpTLS2.consecDataBytes, dpTLS2.consecDataPkts)
	}
	// Restore TLS #2 as healthy and feed fresh continuous data after recovery, then pass minSurvivalAge.
	dpTLS2.unstable = false
	dpTLS2.degradedAt = time.Time{}
	tMature := now.Add(eng.pathMinSurvivalAge + 5*time.Second)
	dpTLS2.lastPongAt = tMature
	dpTLS1.lastPongAt = tMature
	dpUDP1.lastPongAt = tMature
	for i := 0; i < int(eng.pathMinProvenPkts); i++ {
		dpTLS2.recordData(eng.pathMinProvenBytes/eng.pathMinProvenPkts+128, tMature, true)
	}

	// Now TLS #2 is PROVEN (continuous bytes >= 32KiB, pkts >= 16, age >= 30s, 0 failures) ->
	// reconcile MUST evict old unstable TLS #1!
	evicted, _, _ = eng.reconcileDirectPathsLocked(ps, tMature)
	if len(evicted) != 1 || evicted[0] != tls1 {
		eng.mu.Unlock()
		t.Fatalf("expected unstable TLS #1 (%s) to be evicted once TLS #2 proved itself, got evicted=%v", tls1, evicted)
	}
	if _, exists := ps.directPaths["tls:"+tls1]; exists {
		eng.mu.Unlock()
		t.Fatal("evicted unstable TLS #1 should be removed from ps.directPaths")
	}

	// 5. Once primary (TLS #2) is proven & healthy AND all remaining paths are proven,
	//    bulk non-handshake packets must NOT be duplicated, while WG handshakes still get 2x redundancy!
	for _, dp := range ps.directPaths {
		dp.lastPongAt = tMature
		dp.createdAt = now
		dp.consecDataBytes = eng.pathMinProvenBytes + 1024
		dp.consecDataPkts = eng.pathMinProvenPkts + 4
		dp.largeOK = true
		dp.unstable = false
	}
	primBulk, backupBulk := eng.selectOutboundDirectPathsLocked(ps, false, tMature)
	if primBulk == nil || backupBulk != nil {
		eng.mu.Unlock()
		t.Fatalf("expected 1x bulk send once primary and standbys are all proven & healthy, got prim=%v backup=%v", primBulk, backupBulk)
	}
	primHS, backupHS := eng.selectOutboundDirectPathsLocked(ps, true, tMature)
	if primHS == nil || backupHS == nil || primHS == backupHS {
		eng.mu.Unlock()
		t.Fatalf("expected 2x redundancy for WG handshake packets, got prim=%v backup=%v", primHS, backupHS)
	}
	eng.mu.Unlock()
}

// TestMultiPathInboundAcceptsBothUDPAndTLS verifies handleRawDirectWGOrigin accepts valid
// WireGuard packets arriving on BOTH primary TLS and redundant standby UDP paths, updating
// each path's rxBytes/consecDataBytes counters.
func TestMultiPathInboundAcceptsBothUDPAndTLS(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "mp-rx",
		Subnet:                "192.168.37.0/24",
		StateDir:              t.TempDir(),
		DryRunWG:              true,
		AllowPrivateDiscovery: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	peerPub := makeTestKey(210)
	peerPQ := makeTestKey(211)
	if _, _, err := eng.reg.Register("192.168.37.28", peerPub, "tokyo", 51830, "", "", false); err != nil {
		t.Fatal(err)
	}
	udpAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 28), Port: 51831}
	tlsChan := "in:1122334455667788"
	now := time.Now()

	eng.mu.Lock()
	ps := eng.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.28"
	sTLS := &activeSession{sess: &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 2001, IsPQFull: true}, tlsChannelID: tlsChan, isDirect: true, lastUsed: now}
	sUDP := &activeSession{sess: &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 2002, IsPQFull: true}, remoteAddr: udpAddr, isDirect: true, lastUsed: now}
	eng.upsertDirectPathLocked(ps, sTLS, now)
	ps.directSession = sTLS
	eng.upsertDirectPathLocked(ps, sUDP, now)
	eng.mu.Unlock()

	// Build a valid WireGuard Transport Data (type=4) packet wrapped in 0x0A.
	rawPkt := make([]byte, crypto.RawDirectWGHdrSize+128)
	rawPkt[0] = crypto.PacketRawDirectWG
	rawPkt[1] = 4 // WG MessageTransportData

	eng.handleRawDirectWGOrigin(nil, tlsChan, rawPkt)
	eng.handleRawDirectWGOrigin(udpAddr, "", rawPkt)

	eng.mu.Lock()
	defer eng.mu.Unlock()
	dpTLS := ps.directPaths["tls:"+tlsChan]
	dpUDP := ps.directPaths["udp:"+udpAddr.String()]
	if dpTLS == nil || dpTLS.rxBytes != 128 || dpTLS.rxPkts != 1 {
		t.Fatalf("expected TLS primary path to record 128B RX, got %+v", dpTLS)
	}
	if dpUDP == nil || dpUDP.rxBytes != 128 || dpUDP.rxPkts != 1 {
		t.Fatalf("expected UDP standby path to record 128B RX, got %+v", dpUDP)
	}
}

// TestRedundantTLSChannelsSimultaneous verifies two independent outbound REALITY-PSK TLS channels
// (EnsureOutbound + DialRedundantOutbound) can connect simultaneously to the same server and
// both deliver packets concurrently.
func TestRedundantTLSChannelsSimultaneous(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	nk := crypto.DeriveNetworkKeys(psk, "192.168.37.0/24")

	// Dummy TCP listener for fallback dest (never dialed by authenticated clients)
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()

	rxChans := make(chan string, 16)
	srvMgr, err := tlstransport.NewManager(tlstransport.ManagerConfig{
		ListenAddr:  "127.0.0.1:0",
		DestAddr:    fbLn.Addr().String(),
		ServerName:  "redundant.example.test",
		RealityPriv: nk.TLSRealityPriv,
		RealityPub:  nk.TLSRealityPub,
		ShortID:     nk.TLSShortID,
		DataLanes:   1,
		OnPacket: func(chID string, _ net.Addr, payload []byte) {
			rxChans <- chID + ":" + string(payload)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvMgr.Close()

	cliMgr, err := tlstransport.NewManager(tlstransport.ManagerConfig{
		ServerName:  "redundant.example.test",
		RealityPriv: nk.TLSRealityPriv,
		RealityPub:  nk.TLSRealityPub,
		ShortID:     nk.TLSShortID,
		DataLanes:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliMgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ch1, err := cliMgr.EnsureOutbound(ctx, srvMgr.ListenAddr(), "redundant.example.test")
	if err != nil {
		t.Fatalf("EnsureOutbound: %v", err)
	}
	ch2, err := cliMgr.DialRedundantOutbound(ctx, srvMgr.ListenAddr(), "redundant.example.test")
	if err != nil {
		t.Fatalf("DialRedundantOutbound: %v", err)
	}
	if ch1 == ch2 {
		t.Fatalf("expected distinct channel IDs for redundant TLS pools, got both %q", ch1)
	}

	if !cliMgr.SendCtrl(ch1, []byte("from-ch1")) || !cliMgr.SendCtrl(ch2, []byte("from-ch2")) {
		t.Fatal("failed to send on both simultaneous TLS channels")
	}

	seen := make(map[string]bool)
	seenInChans := make(map[string]bool)
	deadline := time.After(5 * time.Second)
	for len(seen) < 2 {
		select {
		case msg := <-rxChans:
			// msg format: "in:<poolID>:from-chX"
			if len(msg) > 8 {
				seen[msg[len(msg)-8:]] = true
				seenInChans[msg[:len(msg)-9]] = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for both redundant TLS channels; seen=%v", seen)
		}
	}
	if len(seenInChans) != 2 {
		t.Fatalf("expected server to observe 2 distinct inbound TLS channels, got %v", seenInChans)
	}
}

// TestMultipathStandbyNoPSKRotationAndVerifiedPromotion verifies production multipath invariants:
//  1. Adding a redundant standby path while primary direct session is healthy symmetrically stages/commits
//     WGPairPSK (preventing asymmetric primary/standby PSK split-brain between peers) AND WGPSKTag on MsgPong
//     atomically commits pendingWGPairPSK even across a different direct path.
//  2. reconcileDirectPathsLocked MUST NOT promote a brand-new un-ponged (rttMs == 0) standby path
//     over a still-alive primary; once the standby receives a real pong (rttMs > 0), promotion succeeds.
//  3. isPeerRecentlyActiveLocked returns false for decommissioned registry peers (lastSeen==0 after >5m uptime),
//     and checkDirectWGStalledLocked fast-aborts newly entered native direct probation (~20s) on active blackhole.
func TestMultipathStandbyNoPSKRotationAndVerifiedPromotion(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "mp-guard",
		Subnet:                "192.168.37.0/24",
		StateDir:              t.TempDir(),
		DryRunWG:              true,
		AllowPrivateDiscovery: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	peerPub := makeTestKey(220)
	peerPQ := makeTestKey(221)
	pskPrimary := makeTestKey(222)
	pskStandby := makeTestKey(223)
	now := time.Now()

	// 1. Install healthy primary direct-tls with pskPrimary.
	tlsChan1 := "out:74.211.104.103:443"
	sessPrim := &crypto.TransportSession{
		RemotePub:     peerPub,
		RemotePQKeyID: peerPQ,
		LocalIndex:    3001,
		IsPQFull:      true,
		WGPairPSK:     pskPrimary,
	}
	if got := eng.installSessionWithModeOn(sessPrim, nil, tlsChan1, crypto.Key{}, false); got == nil {
		t.Fatal("failed to install primary TLS session")
	}
	eng.mu.Lock()
	ps := eng.peers[peerPub]
	ps.ip = "192.168.37.7"
	ps.linkMode = "direct-tls"
	ps.directRTTMs = 140
	ps.directPaths["tls:"+tlsChan1].rttMs = 140
	eng.mu.Unlock()

	// Install redundant standby UDP session as initiator (deferWGPSK=true) carrying pskStandby:
	// primary wgPairPSK stays active until responder confirms, while pendingWGPairPSK is staged symmetrically
	// so asymmetric primary/standby nodes stay 100% in sync!
	udpAddr := &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831}
	sessStandby := &crypto.TransportSession{
		RemotePub:     peerPub,
		RemotePQKeyID: peerPQ,
		LocalIndex:    3002,
		IsPQFull:      true,
		WGPairPSK:     pskStandby,
	}
	if got := eng.installSessionWithModeOn(sessStandby, udpAddr, "", crypto.Key{}, true); got == nil {
		t.Fatal("expected standby UDP session to be accepted into directPaths")
	}

	eng.mu.Lock()
	if ps.wgPairPSK != pskPrimary {
		eng.mu.Unlock()
		t.Fatalf("deferred standby initiator handshake must keep primary wgPairPSK until confirmed")
	}
	if ps.pendingWGPairPSK != pskStandby || ps.pendingWGPSKIdx != 3002 {
		eng.mu.Unlock()
		t.Fatalf("standby initiator handshake must stage pendingWGPairPSK symmetrically")
	}
	if len(ps.directPaths) != 2 {
		eng.mu.Unlock()
		t.Fatalf("expected 2 direct paths, got %d", len(ps.directPaths))
	}
	eng.mu.Unlock()

	// Simulate MsgPong arriving over the PRIMARY TLS path carrying responder's WGPSKTag(pskStandby):
	// even if standby's own reply dropped, pendingWGPairPSK commits immediately across paths!
	pongFrame, err := encodeControlFrame(&ControlMsg{
		Type:     MsgPong,
		PingID:   99999,
		WGPSKTag: wgPSKTag(pskStandby),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.handleTransportFrameOn(peerPub, peerPQ, nil, tlsChan1, crypto.Key{}, pongFrame)

	eng.mu.Lock()
	if ps.wgPairPSK != pskStandby || !ps.pendingWGPairPSK.IsZero() {
		eng.mu.Unlock()
		t.Fatalf("expected MsgPong WGPSKTag to atomically commit pendingWGPairPSK across paths")
	}

	// 2. Mark primary unstable (but still alive!) while standby has rttMs == 0 (never ponged yet).
	dpTLS := ps.directPaths["tls:"+tlsChan1]
	dpUDP := ps.directPaths["udp:"+udpAddr.String()]
	dpTLS.markUnstable(now)
	dpUDP.rttMs = 0

	_, promTLS, promUDP := eng.reconcileDirectPathsLocked(ps, now.Add(2*time.Second))
	if promTLS || promUDP || ps.directSession != dpTLS.session {
		eng.mu.Unlock()
		t.Fatalf("must NOT promote un-ponged (rttMs=0) standby path over still-alive primary")
	}

	// Once standby receives a real pong (rttMs=145), reconcileDirectPathsLocked should promote it cleanly.
	dpUDP.rttMs = 145
	dpUDP.lastPongAt = now.Add(4 * time.Second)
	_, _, promUDP2 := eng.reconcileDirectPathsLocked(ps, now.Add(4*time.Second))
	if !promUDP2 || ps.directSession != dpUDP.session {
		eng.mu.Unlock()
		t.Fatalf("expected verified (rttMs=145) standby UDP path to be promoted over unstable primary")
	}

	// 3. Long-offline peer loaded from persistent registry (lastSeen==0, uptime > 5m) must NOT be treated as active.
	eng.startedAt = now.Add(-10 * time.Minute)
	offlinePS := &peerState{pubKey: makeTestKey(224), ip: "192.168.37.31"}
	if eng.isPeerRecentlyActiveLocked(offlinePS, false, now) {
		eng.mu.Unlock()
		t.Fatalf("registry peer with zero lastSeen after >5m uptime must not be treated as recently active")
	}
	eng.startedAt = now.Add(-1 * time.Minute)
	if !eng.isPeerRecentlyActiveLocked(offlinePS, false, now) {
		eng.mu.Unlock()
		t.Fatalf("registry peer with zero lastSeen within 5m startup grace should be active")
	}

	// 4. Fast probation abort (~20s) when newly entered native direct has active outbound blackhole.
	psProb := &peerState{
		pubKey:               makeTestKey(225),
		ip:                   "192.168.37.28",
		linkMode:             "direct",
		directEnteredAt:      now.Add(-22 * time.Second),
		directLastProgressAt: now.Add(-22 * time.Second),
		directActiveTxSince:  now.Add(-16 * time.Second),
		directInitRx:         1000,
		directInitTx:         1000,
		directInitHS:         now.Add(-30 * time.Second),
	}
	wsBlackhole := wg.PeerRuntimeStats{
		Endpoint:        "101.32.101.46:51830",
		LatestHandshake: now.Add(-30 * time.Second),
		RxBytes:         1000,
		TxBytes:         1000 + activeTxStallThresholdBytes + 512,
	}
	if !eng.checkDirectWGStalledLocked(psProb.pubKey, psProb, wsBlackhole, true, false, true, true, now) {
		eng.mu.Unlock()
		t.Fatalf("expected fast probation abort on 22s active blackhole after switching into direct")
	}
	eng.mu.Unlock()
}

// TestSessionRekeyLeadTimeAndFrameDirectWGTLSGuard verifies:
//  1. DefaultSessionMaxLifetime strictly exceeds default PQRekeyIntv + 60s jitter with ample margin
//     so periodic in-place rekeys never race against hard session expiry.
//  2. Receiving a FrameDirectWG packet over an active direct-tls channel never mutates ps.linkMode
//     to "direct-nat" or increments ps.linkSwitchCount.
func TestSessionRekeyLeadTimeAndFrameDirectWGTLSGuard(t *testing.T) {
	var cfg Config
	cfg.applyDefaults()
	if crypto.DefaultSessionMaxLifetime < cfg.PQRekeyIntv+3*time.Minute {
		t.Fatalf("DefaultSessionMaxLifetime (%v) must exceed default PQRekeyIntv (%v) by >=3m",
			crypto.DefaultSessionMaxLifetime, cfg.PQRekeyIntv)
	}

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "mp-frame-guard",
		Subnet:                "192.168.37.0/24",
		StateDir:              t.TempDir(),
		DryRunWG:              true,
		AllowPrivateDiscovery: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	peerPub := makeTestKey(230)
	peerPQ := makeTestKey(231)
	tlsChan := "in:feedface12345678"
	if _, _, err := eng.reg.Register("192.168.37.7", peerPub, "bandw", 51830, "74.211.104.103:51830", "74.211.104.103:51831", true); err != nil {
		t.Fatal(err)
	}
	sess := &crypto.TransportSession{
		RemotePub:     peerPub,
		RemotePQKeyID: peerPQ,
		LocalIndex:    4001,
		IsPQFull:      true,
		CreatedAt:     time.Now(),
	}
	if got := eng.installSessionWithModeOn(sess, nil, tlsChan, crypto.Key{}, false); got == nil {
		t.Fatal("failed to install direct-tls session")
	}
	eng.mu.Lock()
	ps := eng.peers[peerPub]
	ps.ip = "192.168.37.7"
	ps.linkMode = "direct-tls"
	swBefore := ps.linkSwitchCount
	eng.mu.Unlock()

	// Deliver a FrameDirectWG frame arriving on the TLS channel (simulating peer fallback or old node):
	// must NOT downgrade direct-tls -> direct-nat or bump linkSwitchCount!
	frame := make([]byte, 1+48)
	frame[0] = FrameDirectWG
	frame[1] = 4 // WG Transport Data
	eng.handleTransportFrameOn(peerPub, peerPQ, nil, tlsChan, crypto.Key{}, frame)

	eng.mu.Lock()
	defer eng.mu.Unlock()
	if ps.linkMode != "direct-tls" {
		t.Fatalf("FrameDirectWG on TLS channel mutated linkMode to %q (want direct-tls)", ps.linkMode)
	}
	if ps.linkSwitchCount != swBefore {
		t.Fatalf("FrameDirectWG on TLS channel bumped linkSwitchCount %d -> %d", swBefore, ps.linkSwitchCount)
	}
}

// TestRelayRecoveryRespectsStallCountAndPassiveRoaming verifies that recovering from relay:
//  1. A non-LAN peer with directWGStallCount >= 2 and !nativeWGProven switches relay -> direct-nat
//     (NOT relay -> direct :51830).
//  2. A public server with passiveRoaming && !nativeWGProven switches relay -> direct-nat
//     (NOT relay -> direct with an empty endpoint="").
func TestRelayRecoveryRespectsStallCountAndPassiveRoaming(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "relay-guard-node",
		Subnet:                "192.168.37.0/24",
		ControlPort:           51831,
		WGPort:                51830,
		StateDir:              t.TempDir(),
		DryRunWG:              true,
		AllowRelay:            true,
		AllowPrivateDiscovery: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	now := time.Now()
	// Pretend we are a public server (observedEndpoint matches our local ControlPort 51831).
	eng.mu.Lock()
	eng.observedEndpoint = "62.83.234.123:51831"
	eng.observedEndpointAt = now
	eng.mu.Unlock()

	// Case 1: NAT peer with directWGStallCount >= 2 (public server or NAT client with stalled native WG).
	peer1 := makeTestKey(240)
	peer1PQ := makeTestKey(241)
	if _, _, err := eng.reg.Register("192.168.37.28", peer1, "tokyo", 51830, "101.32.101.46:51830", "101.32.101.46:51831", true); err != nil {
		t.Fatal(err)
	}
	addr1 := &net.UDPAddr{IP: net.IPv4(101, 32, 101, 46), Port: 51831}
	sess1 := &crypto.TransportSession{RemotePub: peer1, RemotePQKeyID: peer1PQ, LocalIndex: 5001, IsPQFull: true, CreatedAt: now}
	if eng.installSessionWithModeOn(sess1, addr1, "", crypto.Key{}, false) == nil {
		t.Fatal("install sess1")
	}

	// Case 2: Public server <-> NAT client (passiveRoaming=true, !nativeWGProven, directWGStallCount=0).
	peer2 := makeTestKey(242)
	peer2PQ := makeTestKey(243)
	if _, _, err := eng.reg.Register("192.168.37.25", peer2, "k70pro", 51830, "", "101.90.164.54:45278", true); err != nil {
		t.Fatal(err)
	}
	addr2 := &net.UDPAddr{IP: net.IPv4(101, 90, 164, 54), Port: 45278}
	sess2 := &crypto.TransportSession{RemotePub: peer2, RemotePQKeyID: peer2PQ, LocalIndex: 5002, IsPQFull: true, CreatedAt: now}
	if eng.installSessionWithModeOn(sess2, addr2, "", crypto.Key{}, false) == nil {
		t.Fatal("install sess2")
	}

	eng.mu.Lock()
	ps1 := eng.peers[peer1]
	ps1.ip = "192.168.37.28"
	ps1.wgPort = 51830
	ps1.remoteCtrlPort = 51831
	ps1.linkMode = "relay"
	ps1.directWGStallCount = 2
	ps1.directOKStreak = 5
	ps1.directLargeOK = true
	ps1.directRTTMs = 170
	ps1.lastDirectPong = now
	ps1.lastLinkSwitch = now.Add(-30 * time.Second)

	ps2 := eng.peers[peer2]
	ps2.ip = "192.168.37.25"
	ps2.wgPort = 51830
	ps2.remoteCtrlPort = 51831
	ps2.peerBehindNAT = true
	ps2.linkMode = "relay"
	ps2.directWGStallCount = 0
	ps2.directOKStreak = 5
	ps2.directLargeOK = true
	ps2.directRTTMs = 230
	ps2.lastDirectPong = now
	ps2.lastLinkSwitch = now.Add(-30 * time.Second)
	eng.mu.Unlock()

	eng.probeAndEvaluateLinks()

	eng.mu.Lock()
	defer eng.mu.Unlock()
	if ps1.linkMode != "direct-nat" {
		t.Fatalf("peer1 (directWGStallCount=2) expected relay -> direct-nat, got %q (ep=%s)", ps1.linkMode, ps1.activeEndpoint)
	}
	if ps2.linkMode != "direct-nat" {
		t.Fatalf("peer2 (passiveRoaming && !nativeWGProven) expected relay -> direct-nat, got %q (ep=%s)", ps2.linkMode, ps2.activeEndpoint)
	}
}

// TestHealthyRelayNotOverriddenByDirectTLSRegisterOrRekey verifies that when a peer is intentionally
// on a healthy relay path (e.g. relay_better: 90ms relay vs 220ms direct-tls), NEITHER periodic
// MsgRegister over direct-tls NOR a direct-tls PQ-1RTT rekey clobbers linkMode back to direct-tls!
func TestHealthyRelayNotOverriddenByDirectTLSRegisterOrRekey(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "s500-relay-hold",
		Subnet:                "192.168.37.0/24",
		StateDir:              t.TempDir(),
		DryRunWG:              true,
		AllowRelay:            true,
		AllowPrivateDiscovery: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	relayPub := makeTestKey(250)
	relayPQ := makeTestKey(251)
	peerPub := makeTestKey(252)
	peerPQ := makeTestKey(253)
	now := time.Now()

	// Register and establish healthy direct link to relay (ali, 30ms).
	if _, _, err := eng.reg.Register("192.168.37.9", relayPub, "ali", 51830, "", "59.110.138.44:51831", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.reg.Register("192.168.37.28", peerPub, "tokyo", 51830, "", "101.32.101.46:51831", false); err != nil {
		t.Fatal(err)
	}
	relayAddr := &net.UDPAddr{IP: net.IPv4(59, 110, 138, 44), Port: 51831}
	eng.installSessionWithModeOn(&crypto.TransportSession{
		RemotePub: relayPub, RemotePQKeyID: relayPQ, LocalIndex: 6001, IsPQFull: true, CreatedAt: now,
	}, relayAddr, "", crypto.Key{}, false)

	tlsChan := "out:101.32.101.46:443"
	eng.installSessionWithModeOn(&crypto.TransportSession{
		RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 6002, IsPQFull: true, CreatedAt: now,
	}, nil, tlsChan, crypto.Key{}, false)

	eng.mu.Lock()
	psRelay := eng.peers[relayPub]
	psRelay.ip = "192.168.37.9"
	psRelay.lastDirectPong = now
	psRelay.directRTTMs = 30
	psRelay.directFailStreak = 0

	psPeer := eng.peers[peerPub]
	psPeer.ip = "192.168.37.28"
	psPeer.linkMode = "relay"
	psPeer.activeRelay = relayPub
	psPeer.activeRelayPath = []crypto.Key{relayPub}
	psPeer.relayCandidates[relayPub] = relayCandidate{rttMs: 60, lastSeen: now}
	psPeer.directRTTMs = 220
	psPeer.lastDirectPong = now
	psPeer.lastLinkSwitch = now.Add(-2 * time.Minute) // past old 60s MsgRegister window!
	swBefore := psPeer.linkSwitchCount
	eng.mu.Unlock()

	// 1. Periodic MsgRegister arriving over direct-tls >60s after entering relay MUST NOT switch back!
	eng.handleControlMsgOn(peerPub, peerPQ, nil, tlsChan, crypto.Key{}, &ControlMsg{
		Type:     MsgRegister,
		IP:       "192.168.37.28",
		Hostname: "tokyo",
		WGPort:   51830,
	})
	eng.mu.Lock()
	if psPeer.linkMode != "relay" || psPeer.linkSwitchCount != swBefore {
		t.Fatalf("MsgRegister over direct-tls clobbered healthy relay: mode=%q sw=%d->%d", psPeer.linkMode, swBefore, psPeer.linkSwitchCount)
	}
	eng.mu.Unlock()

	// 2. Periodic PQ-1RTT rekey completing on direct-tls MUST NOT clobber healthy relay!
	eng.installSessionWithModeOn(&crypto.TransportSession{
		RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 6003, IsPQFull: true, CreatedAt: time.Now(),
	}, nil, tlsChan, crypto.Key{}, false)
	eng.mu.Lock()
	if psPeer.linkMode != "relay" || psPeer.linkSwitchCount != swBefore {
		t.Fatalf("direct-tls PQ rekey clobbered healthy relay: mode=%q sw=%d->%d", psPeer.linkMode, swBefore, psPeer.linkSwitchCount)
	}
	eng.mu.Unlock()

	// 3. If the relay actually dies, MsgRegister/rekey over direct-tls MUST recover immediately!
	eng.mu.Lock()
	psRelay.lastDirectPong = now.Add(-2 * time.Minute)
	psRelay.directFailStreak = 5
	eng.mu.Unlock()

	eng.handleControlMsgOn(peerPub, peerPQ, nil, tlsChan, crypto.Key{}, &ControlMsg{
		Type:     MsgRegister,
		IP:       "192.168.37.28",
		Hostname: "tokyo",
		WGPort:   51830,
	})
	eng.mu.Lock()
	if psPeer.linkMode != "direct-tls" {
		t.Fatalf("expected direct-tls recovery once relay died, got %q", psPeer.linkMode)
	}
	eng.mu.Unlock()
}

// TestMultipathProvenRequiresLargeOKAndLowLossAndCircuitBreakerSkipsOffline verifies:
//  1. A path that has NOT passed large-packet verification (largeOK=false) or has >=5% EWMA loss is NOT proven.
//  2. A congested 5000ms path never beats a healthy 180ms path in isPathBetterLocked or reconcileDirectPathsLocked.
//  3. Dead-Relay Circuit Breaker does NOT penalize healthy relays or churn linkSwitchCount for long-offline peers.
func TestMultipathProvenRequiresLargeOKAndLowLossAndCircuitBreakerSkipsOffline(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "guard-node",
		Subnet:                "192.168.37.0/24",
		StateDir:              t.TempDir(),
		DryRunWG:              false, // exercise circuit breaker gate with injected wgStatsCache
		AllowRelay:            true,
		AllowPrivateDiscovery: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	now := time.Now()
	dpNoLarge := &directPath{
		key: "udp:101.32.101.46:51831", transport: "udp",
		createdAt: now.Add(-2 * time.Minute), lastPongAt: now, rttMs: 180,
		consecDataBytes: 100 * 1024, consecDataPkts: 100, largeOK: false,
	}
	if dpNoLarge.isProven(now, defaultPathMinProvenBytes, defaultPathMinProvenPkts, defaultPathMinSurvivalAge) {
		t.Fatal("path with largeOK=false must NOT be proven")
	}

	dpLossy := &directPath{
		key: "udp:101.32.101.46:51831", transport: "udp",
		createdAt: now.Add(-2 * time.Minute), lastPongAt: now, rttMs: 180,
		consecDataBytes: 100 * 1024, consecDataPkts: 100, largeOK: true,
	}
	for i := 0; i < 6; i++ {
		dpLossy.loss.observe(true, largeProbeLossWeight, now)
	}
	if dpLossy.isProven(now, defaultPathMinProvenBytes, defaultPathMinProvenPkts, defaultPathMinSurvivalAge) {
		t.Fatal("path with >=5% EWMA loss must NOT be proven")
	}

	dpSlow := &directPath{
		key: "udp:101.32.101.46:51831", transport: "udp",
		createdAt: now.Add(-1 * time.Hour), lastPongAt: now, rttMs: 5358,
		consecDataBytes: 5 * 1024 * 1024, consecDataPkts: 5000, largeOK: true,
	}
	dpFast := &directPath{
		key: "tls:out:101.32.101.46:443", transport: "tls",
		createdAt: now.Add(-10 * time.Second), lastPongAt: now, rttMs: 180,
		consecDataBytes: 4096, consecDataPkts: 4, largeOK: true,
	}
	if eng.isPathBetterLocked(dpSlow, dpFast, now) {
		t.Fatal("5358ms congested path must NOT beat 180ms responsive largeOK path")
	}

	// Verify Dead-Relay Circuit Breaker skips long-offline peer with no active TX traffic.
	relay1 := makeTestKey(160)
	relay2 := makeTestKey(161)
	deadPeer := makeTestKey(162)

	eng.mu.Lock()
	eng.startedAt = now.Add(-2 * time.Hour)
	for i, rk := range []crypto.Key{relay1, relay2} {
		rp := eng.getOrCreatePeerLocked(rk)
		rp.ip = "192.168.37.9"
		if i == 1 {
			rp.ip = "192.168.37.7"
		}
		rp.directSession = &activeSession{
			sess: &crypto.TransportSession{RemotePub: rk, LocalIndex: uint32(7000 + i), IsPQFull: true, CreatedAt: now},
			remoteAddr: &net.UDPAddr{IP: net.IPv4(59, 110, 138, byte(44+i)), Port: 51831},
			isDirect: true, lastUsed: now,
		}
		rp.lastDirectPong = now
		rp.directRTTMs = 40
	}
	psDead := eng.getOrCreatePeerLocked(deadPeer)
	psDead.ip = "192.168.37.31"
	psDead.createdAt = now.Add(-2 * time.Hour)
	psDead.lastSeen = now.Add(-12 * time.Hour) // long offline
	psDead.linkMode = "relay"
	psDead.activeRelay = relay1
	psDead.activeRelayPath = []crypto.Key{relay1}
	psDead.relayEnteredAt = now.Add(-40 * time.Second)
	psDead.relayInitRx = 1000
	psDead.relayInitTx = 2000
	psDead.relayCandidates[relay1] = relayCandidate{rttMs: 50, lastSeen: now}
	psDead.relayCandidates[relay2] = relayCandidate{rttMs: 60, lastSeen: now}
	eng.wgStatsCache[deadPeer.Base64()] = wg.PeerRuntimeStats{
		RxBytes:         1000,
		TxBytes:         2000 + 308, // idle keepalive only, below activeTxStallThresholdBytes
		LatestHandshake: now.Add(-12 * time.Hour),
	}
	eng.mu.Unlock()

	eng.probeAndEvaluateLinks()

	eng.mu.Lock()
	defer eng.mu.Unlock()
	if psDead.activeRelay != relay1 || psDead.linkSwitchCount != 0 {
		t.Fatalf("offline peer triggered relay circuit breaker/failover: activeRelay=%s sw=%d", psDead.activeRelay.Short(), psDead.linkSwitchCount)
	}
	if until, penalized := psDead.relayPenalties[relay1]; penalized && until.After(now) {
		t.Fatalf("offline peer penalized healthy relay1 until %v", until)
	}
}
