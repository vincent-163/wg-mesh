package mesh

import (
	"context"
	"encoding/binary"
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
	eng.wgStatsOverride = func() map[string]wg.PeerRuntimeStats {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		cp := make(map[string]wg.PeerRuntimeStats, len(eng.wgStatsCache))
		for k, v := range eng.wgStatsCache {
			cp[k] = v
		}
		return cp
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

// TestMultipathAsymmetricRelayFwdAndDlv verifies that single-layer relay forwarding (0x0B)
// and delivery (0x0C) accept packets arriving on ANY live authenticated path in ps.directPaths
// (including standby UDP/TLS paths when two peers independently select different primary paths
// in [1u+1t] or [0u+2t] multipath mode), preventing asymmetric relay blackholes and false
// DroppedInvalidMAC storms.
func TestMultipathAsymmetricRelayFwdAndDlv(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "mp-relay-asym",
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

	// Create a real loopback UDP listener as destination so handleRawRelayFwdOrigin can forward 0x0C!
	destConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer destConn.Close()
	engConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer engConn.Close()
	eng.udpConn.Store(engConn)

	peerA := makeTestKey(170)
	peerB := makeTestKey(171)
	relayR := makeTestKey(172)
	now := time.Now()

	if _, _, err := eng.reg.Register("192.168.37.25", peerA, "k70pro", 51830, "", "101.82.212.155:5573", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.reg.Register("192.168.37.32", peerB, "netcup-us", 51830, "", destConn.LocalAddr().String(), false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.reg.Register("192.168.37.7", relayR, "bandw", 51830, "", "74.211.104.103:51831", false); err != nil {
		t.Fatal(err)
	}

	udpA := &net.UDPAddr{IP: net.IPv4(101, 82, 212, 155), Port: 5573}
	tlsA := "in:deadbeef00112233"
	udpR := &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831}
	tlsR := "out:74.211.104.103:443"

	eng.mu.Lock()
	// 1) Relay forwarding (0x0B): eng's primary to peerA is UDP, standby is TLS.
	//    peerA sends 0x0B over TLS -> must match standby TLS path and forward 0x0C to peerB!
	psA := eng.getOrCreatePeerLocked(peerA)
	psA.ip = "192.168.37.25"
	psA.rawWGCap = true
	asAUDP := &activeSession{
		sess: &crypto.TransportSession{RemotePub: peerA, LocalIndex: 8101, IsPQFull: true, CreatedAt: now},
		remoteAddr: udpA, isDirect: true, lastUsed: now,
	}
	asATLS := &activeSession{
		sess: &crypto.TransportSession{RemotePub: peerA, LocalIndex: 8102, IsPQFull: true, CreatedAt: now},
		tlsChannelID: tlsA, isDirect: true, lastUsed: now,
	}
	psA.directSession = asAUDP
	psA.lastDirectPong = now
	eng.upsertDirectPathLocked(psA, asAUDP, now)
	eng.upsertDirectPathLocked(psA, asATLS, now)

	psB := eng.getOrCreatePeerLocked(peerB)
	psB.ip = "192.168.37.32"
	psB.rawWGCap = true
	asB := &activeSession{
		sess: &crypto.TransportSession{RemotePub: peerB, LocalIndex: 8103, IsPQFull: true, CreatedAt: now},
		remoteAddr: destConn.LocalAddr().(*net.UDPAddr), isDirect: true, lastUsed: now,
	}
	psB.directSession = asB
	psB.lastDirectPong = now
	eng.upsertDirectPathLocked(psB, asB, now)

	const fwdID uint32 = 0x11223344
	const dlvID uint32 = 0x55667788
	eng.hostedCircuitByFwdID[fwdID] = &hostedRelayCircuit{
		srcPub:     peerA,
		destPub:    peerB,
		prevHopPub: peerA,
		nextHopPub: peerB,
		outTag:     crypto.PacketRawRelayDlv,
		fwdID:      fwdID,
		outID:      dlvID,
		expiresAt:  now.Add(5 * time.Minute),
	}

	// 2) Relay delivery (0x0C): eng's primary to relayR is TLS, standby is UDP.
	//    relayR sends 0x0C over UDP -> must match standby UDP path and accept!
	psR := eng.getOrCreatePeerLocked(relayR)
	psR.ip = "192.168.37.7"
	psR.rawWGCap = true
	asRTLS := &activeSession{
		sess: &crypto.TransportSession{RemotePub: relayR, LocalIndex: 8104, IsPQFull: true, CreatedAt: now},
		tlsChannelID: tlsR, isDirect: true, lastUsed: now,
	}
	asRUDP := &activeSession{
		sess: &crypto.TransportSession{RemotePub: relayR, LocalIndex: 8105, IsPQFull: true, CreatedAt: now},
		remoteAddr: udpR, isDirect: true, lastUsed: now,
	}
	psR.directSession = asRTLS
	psR.lastDirectPong = now
	eng.upsertDirectPathLocked(psR, asRTLS, now)
	eng.upsertDirectPathLocked(psR, asRUDP, now)

	const rxDlvID uint32 = 0x99AABBCC
	eng.rxRelayCircuits[rxRelayCircuitKey{relayPub: relayR, dlvID: rxDlvID}] = &rxRelayCircuit{
		origSrcPub: peerB,
		expiresAt:  now.Add(5 * time.Minute),
	}
	eng.mu.Unlock()

	// Build a valid 148B WireGuard Handshake Initiation wrapped in 0x0B and send via peerA's STANDBY TLS channel!
	wgInit := make([]byte, 148)
	wgInit[0] = 1
	pkt0B := make([]byte, crypto.RawRelayWGHdrSize+len(wgInit))
	pkt0B[0] = crypto.PacketRawRelayFwd
	binary.LittleEndian.PutUint32(pkt0B[1:5], fwdID)
	copy(pkt0B[5:], wgInit)

	eng.handleRawRelayFwdOrigin(nil, tlsA, pkt0B)

	if got := eng.droppedInvalidMAC.Load(); got != 0 {
		t.Fatalf("0x0B on standby TLS path was falsely dropped (droppedInvalidMAC=%d)", got)
	}
	if got := eng.relayForwarded.Load(); got != 1 {
		t.Fatalf("expected relayForwarded=1 for standby TLS 0x0B, got %d", got)
	}
	_ = destConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 512)
	n, _, err := destConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected forwarded 0x0C packet at destConn, got err=%v", err)
	}
	if n != len(pkt0B) || buf[0] != crypto.PacketRawRelayDlv || binary.LittleEndian.Uint32(buf[1:5]) != dlvID {
		t.Fatalf("unexpected forwarded 0x0C header: len=%d tag=0x%02x id=0x%x", n, buf[0], binary.LittleEndian.Uint32(buf[1:5]))
	}

	// Now send 0x0C from relayR over STANDBY UDP while eng's primary to relayR is TLS!
	pkt0C := make([]byte, crypto.RawRelayWGHdrSize+len(wgInit))
	pkt0C[0] = crypto.PacketRawRelayDlv
	binary.LittleEndian.PutUint32(pkt0C[1:5], rxDlvID)
	copy(pkt0C[5:], wgInit)
	beforeBytes := psR.relayLinkBytes
	eng.handleRawRelayDlvOrigin(udpR, "", pkt0C)

	eng.mu.Lock()
	afterBytes := psR.relayLinkBytes
	eng.mu.Unlock()
	if afterBytes <= beforeBytes {
		t.Fatalf("0x0C on standby UDP path from relay was silently dropped (relayLinkBytes %d -> %d)", beforeBytes, afterBytes)
	}
}

// TestTLSStallBackoffAndRelayBetterHysteresis verifies:
// 1. After direct-tls -> relay due to tls_wg_stalled (directTLSFailedUntil active), NEITHER
//    MsgRegister over TLS NOR case "relay" bounces back to direct-tls during backoff.
// 2. reconcileDirectPathsLocked returns promotedToTLS=true when switching to a genuinely healthy
//    alternate TLS path while already in direct-tls.
// 3. After switching direct-nat -> relay via relay_better (relayReasonBetter=true), a temporary
//    loss dip to 6% after 16s does NOT flap back; recovery requires >=60s cooldown, clean loss (<4%),
//    and directBetterStreak >= 5 sustained ticks.
func TestTLSStallBackoffAndRelayBetterHysteresis(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "k70pro-hysteresis",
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

	relay1 := makeTestKey(180)
	relay2 := makeTestKey(181)
	peerTLS := makeTestKey(182)
	peerLossy := makeTestKey(183)
	now := time.Now()

	for i, rk := range []crypto.Key{relay1, relay2} {
		ip := "192.168.37.7"
		ep := "74.211.104.103:51831"
		if i == 1 {
			ip = "192.168.37.9"
			ep = "59.110.138.44:51831"
		}
		if _, _, err := eng.reg.Register(ip, rk, "relay", 51830, "", ep, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := eng.reg.Register("192.168.37.32", peerTLS, "netcup-us", 51830, "", "62.83.234.123:51831", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.reg.Register("192.168.37.3", peerLossy, "r730xd", 51830, "", "180.173.121.243:51831", true); err != nil {
		t.Fatal(err)
	}

	tlsChan1 := "out:62.83.234.123:443"
	tlsChan2 := "out:62.83.234.123:443#a5c0a091"

	eng.mu.Lock()
	for i, rk := range []crypto.Key{relay1, relay2} {
		rp := eng.getOrCreatePeerLocked(rk)
		rp.ip = "192.168.37.7"
		addr := &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831}
		if i == 1 {
			rp.ip = "192.168.37.9"
			addr = &net.UDPAddr{IP: net.IPv4(59, 110, 138, 44), Port: 51831}
		}
		rp.directSession = &activeSession{
			sess: &crypto.TransportSession{RemotePub: rk, LocalIndex: uint32(8200 + i), IsPQFull: true, CreatedAt: now},
			remoteAddr: addr, isDirect: true, lastUsed: now,
		}
		rp.lastDirectPong = now
		rp.directRTTMs = 80
	}

	// Part 1: peerTLS is in relay with active directTLSFailedUntil (just failed tls_wg_stalled).
	psTLS := eng.getOrCreatePeerLocked(peerTLS)
	psTLS.ip = "192.168.37.32"
	psTLS.linkMode = "relay"
	psTLS.activeRelay = relay1
	psTLS.activeRelayPath = []crypto.Key{relay1}
	psTLS.relayEnteredAt = now.Add(-5 * time.Second)
	psTLS.lastLinkSwitch = now.Add(-20 * time.Second)
	psTLS.directTLSFailedUntil = now.Add(55 * time.Second)
	asT1 := &activeSession{
		sess: &crypto.TransportSession{RemotePub: peerTLS, LocalIndex: 8210, IsPQFull: true, CreatedAt: now},
		tlsChannelID: tlsChan1, isDirect: true, lastUsed: now,
	}
	psTLS.directSession = asT1
	psTLS.lastDirectPong = now
	psTLS.directOKStreak = 5
	psTLS.directRTTMs = 200
	psTLS.directLargeOK = true
	dpT1, _ := eng.upsertDirectPathLocked(psTLS, asT1, now)
	dpT1.rttMs = 200
	dpT1.largeOK = true
	psTLS.relayCandidates[relay1] = relayCandidate{rttMs: 140, lastSeen: now}
	psTLS.relayCandidates[relay2] = relayCandidate{rttMs: 160, lastSeen: now}
	eng.mu.Unlock()

	// 1a. MsgRegister arriving over TLS during directTLSFailedUntil must NOT yank back to direct-tls!
	eng.handleControlMsgOn(peerTLS, makeTestKey(184), nil, tlsChan1, crypto.Key{}, &ControlMsg{
		Type:     MsgRegister,
		IP:       "192.168.37.32",
		Hostname: "netcup-us",
		WGPort:   51830,
	})
	eng.mu.Lock()
	if psTLS.linkMode != "relay" {
		t.Fatalf("MsgRegister yanked peerTLS out of relay during directTLSFailedUntil backoff: mode=%s", psTLS.linkMode)
	}
	eng.mu.Unlock()

	// 1b. probeAndEvaluateLinks() during directTLSFailedUntil must NOT bounce back to direct-tls!
	eng.probeAndEvaluateLinks()
	eng.mu.Lock()
	if psTLS.linkMode != "relay" {
		t.Fatalf("probeAndEvaluateLinks bounced peerTLS back to direct-tls during backoff: mode=%s", psTLS.linkMode)
	}

	// 1c. reconcileDirectPathsLocked in direct-tls mode promoting a genuinely healthy 2nd TLS path
	//     must return promotedToTLS=true!
	psTLS.linkMode = "direct-tls"
	psTLS.directTLSFailedUntil = time.Time{}
	dpT1.markUnstable(now)
	psTLS.directSession = nil
	asT2 := &activeSession{
		sess: &crypto.TransportSession{RemotePub: peerTLS, LocalIndex: 8211, IsPQFull: true, CreatedAt: now},
		tlsChannelID: tlsChan2, isDirect: true, lastUsed: now,
	}
	dpT2, _ := eng.upsertDirectPathLocked(psTLS, asT2, now)
	dpT2.rttMs = 240
	dpT2.largeOK = true
	_, promTLS, _ := eng.reconcileDirectPathsLocked(psTLS, now)
	if !promTLS || psTLS.directSession == nil || psTLS.directSession.tlsChannelID != tlsChan2 {
		t.Fatalf("expected reconcileDirectPathsLocked to promote healthy tlsChan2 with promotedToTLS=true, got promTLS=%v sess=%v", promTLS, psTLS.directSession)
	}

	// Part 2: relay_better recovery hysteresis (no 16s ping-pong when direct loss dips to 6%).
	psL := eng.getOrCreatePeerLocked(peerLossy)
	psL.ip = "192.168.37.3"
	psL.peerBehindNAT = true
	psL.linkMode = "relay"
	psL.relayReasonBetter = true
	psL.activeRelay = relay1
	psL.activeRelayPath = []crypto.Key{relay1}
	psL.relayEnteredAt = now.Add(-16 * time.Second)
	psL.lastLinkSwitch = now.Add(-16 * time.Second) // past 12s cooldownPassed, below 60s relaySwitchCooldown!
	asL := &activeSession{
		sess: &crypto.TransportSession{RemotePub: peerLossy, LocalIndex: 8212, IsPQFull: true, CreatedAt: now},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(180, 173, 121, 243), Port: 51831},
		isDirect: true, lastUsed: now,
	}
	psL.directSession = asL
	psL.lastDirectPong = now
	psL.directOKStreak = 10
	psL.directLargeOK = true
	psL.directRTTMs = 140
	dpL, _ := eng.upsertDirectPathLocked(psL, asL, now)
	dpL.rttMs = 140
	dpL.largeOK = true
	// Seed ~6% loss (below old 8% threshold, above new 4% recovery gate).
	for i := 0; i < 16; i++ {
		dpL.loss.observe(i == 0, 1.0, now)
	}
	psL.directLoss = dpL.loss
	psL.relayCandidates[relay1] = relayCandidate{rttMs: 70, lastSeen: now} // total relay ~150ms + 15ms hop = 165ms
	eng.mu.Unlock()

	eng.probeAndEvaluateLinks()
	eng.mu.Lock()
	if psL.linkMode != "relay" {
		t.Fatalf("peerLossy flapped back from relay_better after 16s at ~6%% loss: mode=%s", psL.linkMode)
	}

	// Even after 65s cooldown, 6% loss is still above 4% recovery threshold -> stay on clean relay!
	psL.lastLinkSwitch = now.Add(-65 * time.Second)
	psL.relayEnteredAt = now.Add(-65 * time.Second)
	eng.mu.Unlock()
	eng.probeAndEvaluateLinks()
	eng.mu.Lock()
	if psL.linkMode != "relay" {
		t.Fatalf("peerLossy reclaimed relay_better while direct still has ~6%% loss: mode=%s", psL.linkMode)
	}

	// Once direct loss drops cleanly to 0% and cooldown >= 60s, require directBetterStreak >= 5 sustained ticks!
	dpL.loss.reset()
	psL.directLoss.reset()
	psL.directBetterStreak = 0
	eng.mu.Unlock()
	for i := 1; i < directBetterStreakRequired; i++ {
		eng.mu.Lock()
		psL.lastDirectPong = time.Now()
		dpL.lastPongAt = time.Now()
		clear(dpL.pendingPings)
		clear(dpL.pendingLarge)
		eng.mu.Unlock()
		eng.probeAndEvaluateLinks()
		eng.mu.Lock()
		if psL.linkMode != "relay" {
			t.Fatalf("peerLossy reclaimed relay_better prematurely on tick %d/%d", i, directBetterStreakRequired)
		}
		eng.mu.Unlock()
	}
	eng.mu.Lock()
	psL.lastDirectPong = time.Now()
	dpL.lastPongAt = time.Now()
	clear(dpL.pendingPings)
	clear(dpL.pendingLarge)
	eng.mu.Unlock()
	eng.probeAndEvaluateLinks()
	eng.mu.Lock()
	if psL.linkMode != "direct-nat" {
		t.Fatalf("expected peerLossy to cleanly reclaim direct-nat after %d clean ticks, got mode=%s streak=%d",
			directBetterStreakRequired, psL.linkMode, psL.directBetterStreak)
	}
	eng.mu.Unlock()
}

// TestRelayCircuitBreakerActiveTxAndOneWayRxDeadlock verifies:
//  1. Active-traffic relay blackhole (Tx advancing >1536B for >=45s with 0 Rx/HS progress) fires
//     CIRCUIT-BREAKER and fails over to an alternate relay in ~45s without waiting 3 minutes.
//  2. Healthy idle relay (fresh HS, Tx growth <= 1536B) does NOT falsely trigger CIRCUIT-BREAKER.
//  3. Asymmetric one-way RX drip past 3m (where ws.RxBytes > relayInitRx previously latched
//     wgProgressed=true forever and permanently disabled CIRCUIT-BREAKER!) now fires CIRCUIT-BREAKER
//     once HS exceeds 3m25s (hardStaleHS) or 25s after a stray RX packet stops (staleIdleRelay).
func TestRelayCircuitBreakerActiveTxAndOneWayRxDeadlock(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "relay-cb-fixes",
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
	relay1 := makeTestKey(190)
	relay2 := makeTestKey(191)
	peerActive := makeTestKey(192)
	peerIdle := makeTestKey(193)
	peerOneWay := makeTestKey(194)
	peerStrayRx := makeTestKey(195)

	setupRelays := func() {
		eng.mu.Lock()
		eng.startedAt = now.Add(-1 * time.Hour)
		ips := []string{"192.168.37.2", "192.168.37.9"}
		for i, rk := range []crypto.Key{relay1, relay2} {
			rp := eng.getOrCreatePeerLocked(rk)
			rp.ip = ips[i]
			rp.directSession = &activeSession{
				sess:       &crypto.TransportSession{RemotePub: rk, LocalIndex: uint32(9100 + i), IsPQFull: true, CreatedAt: now},
				remoteAddr: &net.UDPAddr{IP: net.IPv4(59, 110, 138, byte(44+i)), Port: 51831},
				isDirect:   true,
				lastUsed:   now,
			}
			rp.lastDirectPong = now
			rp.directRTTMs = 35 + int64(i*10)
		}
		eng.mu.Unlock()
	}
	setupRelays()

	eng.mu.Lock()
	// 1) Active-traffic blackhole on relay1 despite fresh WG handshake (30s old)
	psAct := eng.getOrCreatePeerLocked(peerActive)
	psAct.ip = "192.168.37.28"
	psAct.lastSeen = now
	psAct.linkMode = "relay"
	psAct.activeRelay = relay1
	psAct.activeRelayPath = []crypto.Key{relay1}
	psAct.relayEnteredAt = now.Add(-60 * time.Second)
	psAct.relayLastProgressAt = now.Add(-50 * time.Second)
	psAct.relayActiveTxSince = now.Add(-50 * time.Second)
	psAct.relayInitRx = 5000
	psAct.relayInitTx = 10000
	psAct.relayInitHS = now.Add(-30 * time.Second)
	psAct.relayCandidates[relay1] = relayCandidate{rttMs: 40, lastSeen: now}
	psAct.relayCandidates[relay2] = relayCandidate{rttMs: 60, lastSeen: now}
	eng.wgStatsCache[peerActive.Base64()] = wg.PeerRuntimeStats{
		RxBytes:         5000,
		TxBytes:         10000 + 2048, // > activeTxStallThresholdBytes (1536)
		LatestHandshake: now.Add(-30 * time.Second),
	}

	// 2) Healthy idle relay (fresh HS, tiny keepalive Tx <= 1536B) -> must NOT trip CB
	psIdle := eng.getOrCreatePeerLocked(peerIdle)
	psIdle.ip = "192.168.37.7"
	psIdle.lastSeen = now
	psIdle.linkMode = "relay"
	psIdle.activeRelay = relay1
	psIdle.activeRelayPath = []crypto.Key{relay1}
	psIdle.relayEnteredAt = now.Add(-90 * time.Second)
	psIdle.relayLastProgressAt = now.Add(-60 * time.Second)
	psIdle.relayInitRx = 5000
	psIdle.relayInitTx = 10000
	psIdle.relayInitHS = now.Add(-60 * time.Second)
	psIdle.relayCandidates[relay1] = relayCandidate{rttMs: 40, lastSeen: now}
	psIdle.relayCandidates[relay2] = relayCandidate{rttMs: 60, lastSeen: now}
	eng.wgStatsCache[peerIdle.Base64()] = wg.PeerRuntimeStats{
		RxBytes:         5000,
		TxBytes:         10000 + 308, // idle keepalive overhead only
		LatestHandshake: now.Add(-60 * time.Second),
	}

	// 3) Asymmetric 1-way RX drip past 3m25s (ws.RxBytes > relayInitRx, HS stale 3m30s) -> must STILL trip CB!
	psOW := eng.getOrCreatePeerLocked(peerOneWay)
	psOW.ip = "192.168.37.32"
	psOW.lastSeen = now
	psOW.linkMode = "relay"
	psOW.activeRelay = relay1
	psOW.activeRelayPath = []crypto.Key{relay1}
	psOW.relayEnteredAt = now.Add(-4 * time.Minute)
	psOW.relayLastProgressAt = now.Add(-2 * time.Second)
	psOW.relayInitRx = 9000
	psOW.relayInitTx = 12000
	psOW.relayInitHS = now.Add(-3*time.Minute - 30*time.Second)
	psOW.relayCandidates[relay1] = relayCandidate{rttMs: 40, lastSeen: now}
	psOW.relayCandidates[relay2] = relayCandidate{rttMs: 60, lastSeen: now}
	eng.wgStatsCache[peerOneWay.Base64()] = wg.PeerRuntimeStats{
		RxBytes:         9064, // 1-way RX still ticking!
		TxBytes:         12300,
		LatestHandshake: now.Add(-3*time.Minute - 30*time.Second),
	}

	// 4) Single stray RX packet at 3m05s -> first tick advances baseline, 26s later with no further RX -> trips CB!
	psSR := eng.getOrCreatePeerLocked(peerStrayRx)
	psSR.ip = "192.168.37.29"
	psSR.lastSeen = now
	psSR.linkMode = "relay"
	psSR.activeRelay = relay1
	psSR.activeRelayPath = []crypto.Key{relay1}
	psSR.relayEnteredAt = now.Add(-3 * time.Minute)
	psSR.relayLastProgressAt = now.Add(-30 * time.Second)
	psSR.relayInitRx = 4000
	psSR.relayInitTx = 8000
	psSR.relayInitHS = now.Add(-3*time.Minute - 5*time.Second)
	psSR.relayCandidates[relay1] = relayCandidate{rttMs: 40, lastSeen: now}
	psSR.relayCandidates[relay2] = relayCandidate{rttMs: 60, lastSeen: now}
	eng.wgStatsCache[peerStrayRx.Base64()] = wg.PeerRuntimeStats{
		RxBytes:         4032, // single stray RX packet just arrived
		TxBytes:         8100,
		LatestHandshake: now.Add(-3*time.Minute - 5*time.Second),
	}
	eng.wgStatsOverride = func() map[string]wg.PeerRuntimeStats {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		cp := make(map[string]wg.PeerRuntimeStats, len(eng.wgStatsCache))
		for k, v := range eng.wgStatsCache {
			cp[k] = v
		}
		return cp
	}
	eng.mu.Unlock()

	eng.probeAndEvaluateLinks()

	eng.mu.Lock()
	if psAct.activeRelay != relay2 {
		t.Fatalf("active-traffic relay blackhole did not fail over to relay2 in 45s: activeRelay=%s", psAct.activeRelay.Short())
	}
	if _, pen := psAct.relayPenalties[relay1]; !pen {
		t.Fatalf("expected relay1 to be penalized on active-traffic stall")
	}
	if psIdle.activeRelay != relay1 || psIdle.linkSwitchCount != 0 {
		t.Fatalf("healthy idle relay falsely triggered CB: activeRelay=%s sw=%d", psIdle.activeRelay.Short(), psIdle.linkSwitchCount)
	}
	if psOW.activeRelay != relay2 {
		t.Fatalf("one-way RX drip past 3m25s deadlocked CB instead of failing over to relay2: activeRelay=%s", psOW.activeRelay.Short())
	}
	// Stray RX ticked once at 3m05s: baseline slid to 4032 (not permanently deadlocked!), relay1 kept for 25s grace.
	if psSR.activeRelay != relay1 || psSR.relayInitRx != 4032 {
		t.Fatalf("stray RX at 3m05s should slide baseline to 4032 and wait 25s: activeRelay=%s initRx=%d", psSR.activeRelay.Short(), psSR.relayInitRx)
	}
	// Simulate 26s passing with zero further RX -> CB must now fire (old code stayed stuck forever!).
	psSR.relayLastProgressAt = time.Now().Add(-26 * time.Second)
	eng.mu.Unlock()

	eng.probeAndEvaluateLinks()

	eng.mu.Lock()
	if psSR.activeRelay != relay2 {
		t.Fatalf("after stray RX stopped for 26s, CB still did not fail over to relay2: activeRelay=%s", psSR.activeRelay.Short())
	}
	eng.mu.Unlock()
}

// TestLSASkipsStalledDirectAndJitterPreservesTLS verifies:
//  1. refreshLocalLSALocked omits direct neighbors whose active transport is in WG data-plane stall backoff.
//  2. A single-ping jitter (directFailStreak=1 < 2) on an active direct-tls session does NOT let an incoming
//     WAN UDP handshake clobber ps.directSession or force linkMode direct-tls -> direct-nat (udp_session_aligned);
//     instead the UDP session is added cleanly as a redundant standby in ps.directPaths.
func TestLSASkipsStalledDirectAndJitterPreservesTLS(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "lsa-tls-guard",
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

	now := time.Now()
	peerTLSStalled := makeTestKey(196)
	peerUDPStalled := makeTestKey(197)
	peerHealthy := makeTestKey(198)

	eng.mu.Lock()
	p1 := eng.getOrCreatePeerLocked(peerTLSStalled)
	p1.ip = "192.168.37.28"
	p1.directSession = &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerTLSStalled, LocalIndex: 9201, IsPQFull: true, CreatedAt: now},
		tlsChannelID: "out:101.32.101.46:443",
		isDirect:     true,
		lastUsed:     now,
	}
	p1.lastDirectPong = now
	p1.directRTTMs = 90
	p1.directTLSFailedUntil = now.Add(60 * time.Second)

	p2 := eng.getOrCreatePeerLocked(peerUDPStalled)
	p2.ip = "192.168.37.9"
	p2.directSession = &activeSession{
		sess:       &crypto.TransportSession{RemotePub: peerUDPStalled, LocalIndex: 9202, IsPQFull: true, CreatedAt: now},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(59, 110, 138, 44), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	p2.lastDirectPong = now
	p2.directRTTMs = 30
	p2.directUDPFailedUntil = now.Add(60 * time.Second)

	p3 := eng.getOrCreatePeerLocked(peerHealthy)
	p3.ip = "192.168.37.7"
	p3.linkMode = "direct-tls"
	tlsChan := "out:74.211.104.103:443"
	tlsSess := &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerHealthy, LocalIndex: 9203, IsPQFull: true, CreatedAt: now},
		tlsChannelID: tlsChan,
		isDirect:     true,
		lastUsed:     now,
	}
	p3.directSession = tlsSess
	p3.lastDirectPong = now
	p3.directRTTMs = 135
	p3.directFailStreak = 1 // single-ping jitter (still healthy in multipath: < 2)
	eng.upsertDirectPathLocked(p3, tlsSess, now)

	lsa := eng.refreshLocalLSALocked(now, true)
	eng.mu.Unlock()

	if len(lsa.edges) != 1 || lsa.edges[0].peerPub != peerHealthy {
		t.Fatalf("expected LSA to advertise only healthy peer (%s), got %d edges", peerHealthy.Short(), len(lsa.edges))
	}

	// Now simulate an incoming WAN UDP handshake for peerHealthy while direct-tls has directFailStreak=1:
	// MUST be added as standby in directPaths and NEVER clobber direct-tls -> direct-nat!
	udpSess := &crypto.TransportSession{
		RemotePub:  peerHealthy,
		LocalIndex: 9204,
		IsPQFull:   true,
		CreatedAt:  now,
	}
	udpAddr := &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831}
	eng.installSessionWithModeOn(udpSess, udpAddr, "", crypto.Key{}, false)

	eng.mu.Lock()
	defer eng.mu.Unlock()
	if p3.linkMode != "direct-tls" {
		t.Fatalf("single-ping jitter allowed UDP handshake to clobber direct-tls -> %q", p3.linkMode)
	}
	if p3.directSession == nil || p3.directSession.tlsChannelID != tlsChan {
		t.Fatalf("expected primary directSession to remain TLS %s", tlsChan)
	}
	if _, hasUDPStandby := p3.directPaths[directPathKey(udpAddr, "")]; !hasUDPStandby {
		t.Fatalf("expected incoming UDP path to be added as redundant standby in directPaths")
	}
}

func TestHasHealthyTLSPathLocked_StandbyPreventsRedundantFallback(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "standby-tls-guard",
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

	now := time.Now()
	peerPK := makeTestKey(211)

	eng.mu.Lock()
	defer eng.mu.Unlock()

	ps := eng.getOrCreatePeerLocked(peerPK)
	ps.ip = "192.168.37.28"
	ps.linkMode = "relay"
	ps.tlsEndpoints = []string{"101.32.101.46:443"}

	// Primary directSession is UDP while a healthy standby TLS path exists in ps.directPaths.
	udpSess := &activeSession{
		sess:       &crypto.TransportSession{RemotePub: peerPK, LocalIndex: 9301, IsPQFull: true, CreatedAt: now},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(101, 32, 101, 46), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	tlsSess := &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerPK, LocalIndex: 9302, IsPQFull: true, CreatedAt: now},
		tlsChannelID: "out:101.32.101.46:443",
		isDirect:     true,
		lastUsed:     now,
	}
	ps.directSession = udpSess
	ps.lastDirectPong = now
	eng.upsertDirectPathLocked(ps, udpSess, now)
	tlsDP, _ := eng.upsertDirectPathLocked(ps, tlsSess, now)
	tlsDP.lastPongAt = now
	tlsDP.largeOK = true

	if !eng.hasHealthyTLSPathLocked(ps, now) {
		t.Fatalf("expected hasHealthyTLSPathLocked=true when healthy TLS standby exists alongside UDP primary")
	}

	// Mark standby TLS path unstable -> must report false so tls-fallback can dial a fresh path.
	tlsDP.unstable = true
	if eng.hasHealthyTLSPathLocked(ps, now) {
		t.Fatalf("expected hasHealthyTLSPathLocked=false once standby TLS path is marked unstable")
	}

	// Primary TLS path degraded via ps.directFailStreak>=4 -> must report false even if its mirrored dp has failStreak=0.
	tlsDP.unstable = false
	ps.directSession = tlsSess
	ps.directFailStreak = 4
	if eng.hasHealthyTLSPathLocked(ps, now) {
		t.Fatalf("expected hasHealthyTLSPathLocked=false when primary TLS directFailStreak=4 and no other healthy standby exists")
	}

	// Restore primary TLS health -> true.
	ps.directFailStreak = 0
	ps.directLargeFailStreak = 0
	if !eng.hasHealthyTLSPathLocked(ps, now) {
		t.Fatalf("expected hasHealthyTLSPathLocked=true for healthy primary TLS session")
	}
}

// TestOfflinePeerNoLoopbackStallSpam verifies that an offline peer (>5m since lastSeen)
// sitting in direct-nat with zero outbound traffic does NOT fire 48s stall/TLS-recovery
// loops forever, while active outbound traffic or recently-seen peers still trigger stall detection.
func TestOfflinePeerNoLoopbackStallSpam(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "offline-stall-guard",
		Subnet:   "192.168.37.0/24",
		StateDir: t.TempDir(),
		DryRunWG: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	eng.mu.Lock()
	defer eng.mu.Unlock()
	eng.startedAt = now.Add(-2 * time.Hour)

	peerPK := makeTestKey(221)
	ps := eng.getOrCreatePeerLocked(peerPK)
	ps.ip = "192.168.37.30"
	ps.linkMode = "direct-nat"
	ps.lastSeen = now.Add(-4 * time.Hour)
	ps.dataPlaneEnteredAt = now.Add(-2 * time.Minute)
	ps.dataPlaneLastProgressAt = now.Add(-2 * time.Minute)
	ps.dataPlaneInitRx = 1000
	ps.dataPlaneInitTx = 1000
	ps.dataPlaneInitHS = now.Add(-4 * time.Hour)

	offlineWS := wg.PeerRuntimeStats{
		PublicKey:       peerPK.Base64(),
		Endpoint:        "127.0.0.2:47533",
		LatestHandshake: now.Add(-4 * time.Hour),
		RxBytes:         1000,
		TxBytes:         1000,
	}
	if eng.checkLoopbackDataPlaneStalledLocked(peerPK, ps, offlineWS, true, now) {
		t.Fatal("offline peer (>5m since lastSeen, tx_delta=0) must NOT trigger loopback data-plane stall")
	}
	if !ps.dataPlaneLastProgressAt.Equal(now) {
		t.Fatalf("expected silent baseline refresh for offline peer, got dataPlaneLastProgressAt=%v", ps.dataPlaneLastProgressAt)
	}

	// If real outbound traffic attempts to flow (+2048B) against a 4h-stale handshake,
	// stall MUST trigger immediately so recovery wakes up without blackholing traffic.
	ps.dataPlaneEnteredAt = now.Add(-2 * time.Minute)
	ps.dataPlaneLastProgressAt = now.Add(-2 * time.Minute)
	activeWS := offlineWS
	activeWS.TxBytes = 3048
	if !eng.checkLoopbackDataPlaneStalledLocked(peerPK, ps, activeWS, true, now) {
		t.Fatal("expected active outbound traffic against 4h-stale handshake to trigger immediate stall recovery")
	}

	// A recently-seen peer (lastSeen 30s ago) with 4h-stale handshake MUST still trigger idle stall even at tx_delta=0.
	ps.lastSeen = now.Add(-30 * time.Second)
	ps.dataPlaneEnteredAt = now.Add(-2 * time.Minute)
	ps.dataPlaneLastProgressAt = now.Add(-2 * time.Minute)
	if !eng.checkLoopbackDataPlaneStalledLocked(peerPK, ps, offlineWS, true, now) {
		t.Fatal("expected recently-seen peer with stale WG handshake to still trigger loopback stall")
	}
}

// TestRelayBetterReclaimExponentialBackoff verifies that repeated short-lived direct reclaims
// from relay_better (<6m before degrading again) escalate backoff (2m -> 5m -> 10m -> 20m)
// to stop 2-minute idle-probe <-> loaded-loss ping-pong, while emergency failover on dead relay
// remains immediate and 10m+ stable direct resets the backoff.
func TestRelayBetterReclaimExponentialBackoff(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "relay-backoff-test",
		Subnet:   "192.168.37.0/24",
		StateDir: t.TempDir(),
		DryRunWG: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	eng.mu.Lock()
	defer eng.mu.Unlock()

	peerPK := makeTestKey(222)
	ps := eng.getOrCreatePeerLocked(peerPK)
	ps.ip = "192.168.37.23"

	// 1. First relay_better enter (not recently reclaimed) -> 0 extra backoff.
	eng.recordRelayBetterEnterLocked(ps, now)
	if !ps.relayReasonBetter || ps.relayBetterReclaimFails != 0 || !ps.directReclaimNotBefore.IsZero() {
		t.Fatalf("expected first relay_better enter to have 0 backoff, got fails=%d notBefore=%v",
			ps.relayBetterReclaimFails, ps.directReclaimNotBefore)
	}

	// 2. Reclaim direct, then fail back into relay_better within 2m -> escalates 2m -> 5m -> 10m -> 20m -> 20m.
	wantBackoffs := []time.Duration{2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 20 * time.Minute}
	cur := now
	for i, want := range wantBackoffs {
		cur = cur.Add(time.Minute)
		eng.recordDirectReclaimLocked(ps, cur)
		if !ps.reclaimedFromRelayBetter {
			t.Fatalf("step %d: expected reclaimedFromRelayBetter=true", i+1)
		}
		cur = cur.Add(2 * time.Minute) // < 6m short-lived direct!
		eng.recordRelayBetterEnterLocked(ps, cur)
		got := ps.directReclaimNotBefore.Sub(cur)
		if got != want {
			t.Fatalf("step %d: expected backoff=%v, got %v (fails=%d)", i+1, want, got, ps.relayBetterReclaimFails)
		}
	}

	// 3. Reclaim direct and stay healthy >= 6m (e.g. 11m) before next relay_better -> resets backoff to 0.
	cur = cur.Add(21 * time.Minute)
	eng.recordDirectReclaimLocked(ps, cur)
	cur = cur.Add(11 * time.Minute)
	eng.recordRelayBetterEnterLocked(ps, cur)
	if ps.relayBetterReclaimFails != 0 || !ps.directReclaimNotBefore.IsZero() {
		t.Fatalf("expected stable direct (>=6m) to reset backoff, got fails=%d notBefore=%v",
			ps.relayBetterReclaimFails, ps.directReclaimNotBefore)
	}
}

// TestDualDirectNonExclusiveAndPerPacketRTTLossScheduling verifies:
//  1. Live UDP and TLS paths on an unstable WAN peer are NEVER mutually exclusive:
//     reconcileDirectPathsLocked retains both UDP and TLS even after one transport graduates.
//  2. Outbound packets are scheduled per-packet via Smooth Weighted Round-Robin (SWRR) using
//     real-time RTT & loss weights ((1-loss)^2 / RTT_ms), dynamically shifting share immediately
//     when either path's RTT or loss changes, without waiting for linkMode switches.
//  3. Large packets (>1000B) bypass an MTU-broken path while keeping alternate spillover available,
//     and WG handshakes duplicate across both UDP and TLS.
func TestDualDirectNonExclusiveAndPerPacketRTTLossScheduling(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "dual-direct-sched",
		Subnet:   "192.168.37.0/24",
		StateDir: t.TempDir(),
		DryRunWG: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	eng.mu.Lock()
	defer eng.mu.Unlock()

	peerPK := makeTestKey(230)
	ps := eng.getOrCreatePeerLocked(peerPK)
	ps.ip = "192.168.37.7"
	ps.linkMode = "direct-tls"

	udpAddr := &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831}
	tlsChan := "out:74.211.104.103:443"
	udpSess := &activeSession{
		sess:       &crypto.TransportSession{RemotePub: peerPK, LocalIndex: 9401, IsPQFull: true, CreatedAt: now},
		remoteAddr: udpAddr,
		isDirect:   true,
		lastUsed:   now,
	}
	tlsSess := &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerPK, LocalIndex: 9402, IsPQFull: true, CreatedAt: now},
		tlsChannelID: tlsChan,
		isDirect:     true,
		lastUsed:     now,
	}

	dpUDP, _ := eng.upsertDirectPathLocked(ps, udpSess, now)
	dpTLS, _ := eng.upsertDirectPathLocked(ps, tlsSess, now)
	ps.directSession = tlsSess
	ps.lastDirectPong = now

	// 1. Both paths alive; UDP had transient instability while TLS graduated -> MUST NOT evict live UDP!
	dpUDP.createdAt = now.Add(-2 * time.Minute)
	dpUDP.lastPongAt = now
	dpUDP.rttMs = 100
	dpUDP.largeOK = true
	dpUDP.markUnstable(now.Add(-10 * time.Second)) // live but unstable (not dead, not dataPlaneStalled)

	dpTLS.createdAt = now.Add(-2 * time.Minute)
	dpTLS.lastPongAt = now
	dpTLS.rttMs = 100
	dpTLS.largeOK = true
	dpTLS.consecDataBytes = eng.pathMinProvenBytes * 2
	dpTLS.consecDataPkts = eng.pathMinProvenPkts * 2

	evicted, _, _ := eng.reconcileDirectPathsLocked(ps, now)
	if len(evicted) != 0 {
		t.Fatalf("live cross-transport UDP path must NOT be evicted when TLS proves itself: evicted=%v", evicted)
	}
	if len(ps.directPaths) != 2 {
		t.Fatalf("expected both UDP and TLS paths retained non-exclusively, got %d paths", len(ps.directPaths))
	}
	if !eng.isDualDirectActiveLocked(ps, now) {
		t.Fatal("expected isDualDirectActiveLocked=true when UDP+TLS coexist with recent instability")
	}

	// Helper to feed exact loss ratio into a directPath's lossTracker.
	setLoss := func(dp *directPath, losses, successes int) {
		dp.loss.reset()
		for i := 0; i < losses; i++ {
			dp.loss.observe(true, 1.0, now)
		}
		for i := 0; i < successes; i++ {
			dp.loss.observe(false, 1.0, now)
		}
	}

	// 2a. Equal RTT (100ms) and equal 10% loss on both UDP & TLS -> ~50/50 split with spillover always set.
	dpUDP.unstable = false
	dpUDP.failStreak = 0
	dpUDP.rttMs = 100
	dpTLS.rttMs = 100
	setLoss(dpUDP, 1, 9) // 10% loss
	setLoss(dpTLS, 1, 9) // 10% loss

	udpCount, tlsCount := 0, 0
	for i := 0; i < 100; i++ {
		prim, dup, spill := eng.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
		if prim == nil || spill == nil || prim == spill {
			t.Fatalf("pkt %d: expected distinct primary and spillover across UDP+TLS, got prim=%v spill=%v", i, prim, spill)
		}
		if dup != nil {
			t.Fatalf("pkt %d: healthy dual-path data packet should not needlessly duplicate: dup=%v", i, dup)
		}
		if prim.transport == "udp" {
			udpCount++
		} else {
			tlsCount++
		}
	}
	if udpCount != 50 || tlsCount != 50 {
		t.Fatalf("expected 50/50 split on equal RTT & loss, got udp=%d tls=%d", udpCount, tlsCount)
	}

	// 2b. UDP degrades to 50% loss (delivery=0.5 -> w=2.5) while TLS stays 10% loss (delivery=0.9 -> w=8.1)
	//     -> TLS should immediately receive ~76% of packets (expected ~76/24).
	setLoss(dpUDP, 5, 5) // 50% loss
	setLoss(dpTLS, 1, 9) // 10% loss
	dpUDP.schedWeight = 0
	dpTLS.schedWeight = 0
	udpCount, tlsCount = 0, 0
	for i := 0; i < 100; i++ {
		prim, _, _ := eng.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
		if prim.transport == "udp" {
			udpCount++
		} else {
			tlsCount++
		}
	}
	if tlsCount < 70 || tlsCount > 82 || udpCount < 18 || udpCount > 30 {
		t.Fatalf("expected ~76%% TLS / ~24%% UDP when UDP=50%% loss vs TLS=10%% loss, got tls=%d udp=%d", tlsCount, udpCount)
	}

	// 2c. Instant real-time reversal: TLS spikes to 300ms + 40% loss (w=1.2), UDP recovers to 100ms + 5% loss (w=9.025)
	//     -> UDP should immediately jump to ~88% of packets!
	dpTLS.rttMs = 300
	setLoss(dpTLS, 4, 6) // 40% loss
	dpUDP.rttMs = 100
	setLoss(dpUDP, 1, 19) // 5% loss
	dpUDP.schedWeight = 0
	dpTLS.schedWeight = 0
	udpCount, tlsCount = 0, 0
	for i := 0; i < 100; i++ {
		prim, _, _ := eng.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
		if prim.transport == "udp" {
			udpCount++
		} else {
			tlsCount++
		}
	}
	if udpCount < 82 || udpCount > 94 {
		t.Fatalf("expected ~88%% UDP after real-time TLS degradation, got udp=%d tls=%d", udpCount, tlsCount)
	}

	// 3. Large-packet MTU blackhole on UDP -> 1400B packets go 100% to TLS while small 120B packets still share both.
	dpUDP.largeOK = false
	dpUDP.largeFailStreak = largeProbeFailThreshold
	for i := 0; i < 20; i++ {
		prim, _, _ := eng.selectOutboundDirectPathsForPacketLocked(ps, 1400, false, now)
		if prim.transport != "tls" {
			t.Fatalf("large 1400B packet must bypass MTU-broken UDP path, got %s", prim.transport)
		}
	}
	dpUDP.largeOK = true
	dpUDP.largeFailStreak = 0

	// 4. WireGuard handshake packet duplicates across BOTH UDP and TLS.
	primHS, dupHS, _ := eng.selectOutboundDirectPathsForPacketLocked(ps, 148, true, now)
	if primHS == nil || dupHS == nil || primHS.transport == dupHS.transport {
		t.Fatalf("expected WG handshake to duplicate across UDP and TLS, got prim=%v dup=%v", primHS, dupHS)
	}

	// 5. Spotless TLS (0% loss, 31ms) vs heavily degraded UDP (34% loss, 36ms) -> 100% on spotless TLS
	//    while keeping UDP live as spillover, and pickRelayHopTargetLocked also picks spotless TLS!
	dpTLS.rttMs = 31
	dpTLS.loss.reset()
	dpTLS.unstable = false
	dpTLS.failStreak = 0
	dpUDP.rttMs = 36
	setLoss(dpUDP, 17, 33) // 34% loss
	ps.directSession = udpSess // even if legacy mirror is still on degraded UDP!
	ps.rawWGCap = true
	for i := 0; i < 20; i++ {
		prim, _, spill := eng.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
		if prim == nil || prim.transport != "tls" || spill == nil || spill.transport != "udp" {
			t.Fatalf("spotless TLS vs 34%%-loss UDP should route 100%% via TLS with UDP spillover, got prim=%v spill=%v", prim, spill)
		}
	}
	_, hopTLS, hopOK := eng.pickRelayHopTargetLocked(ps, now)
	if !hopOK || hopTLS != tlsChan {
		t.Fatalf("expected pickRelayHopTargetLocked to choose clean TLS hop over 34%%-loss UDP, got ok=%v tls=%q", hopOK, hopTLS)
	}
	// Reconcile should also silently sync ps.directSession mirror to clean TLS without evicting UDP.
	ev2, _, _ := eng.reconcileDirectPathsLocked(ps, now)
	if len(ev2) != 0 || len(ps.directPaths) != 2 || ps.directSession.tlsChannelID != tlsChan {
		t.Fatalf("expected reconcile to sync mirror to clean TLS while retaining live UDP: ev=%v n=%d sess=%v",
			ev2, len(ps.directPaths), ps.directSession)
	}
}

// TestDualDirectStandbyUDPRedialAndBurstGrace verifies the 4 fixes from obs1-483583a:
//  1. installSessionWithModeOn switching from an unhealthy-probe (but WG-healthy) UDP path to TLS
//     does NOT stamp dataPlaneStalled=true on the UDP path, so UDP is NOT evicted when TLS graduates.
//  2. Non-expired UDP standby path survives a brief 16s burst loss (failStreak=4, lastPong=20s ago)
//     without eviction, and evicts cleanly once lastPong >= 45s.
//  3. dialCandidateAddress allows source="multipath-standby" to re-dial UDP even when direct-tls is healthy
//     (while still blocking noisy external discovery like "gossip"/"tracker:..." when direct-tls is healthy).
//  4. checkLoopbackDataPlaneStalledLocked does not spam stall for offline peers whose kernel WG only
//     retries 148B handshakes (~1332B < 1536B activeTxStall threshold).
func TestDualDirectStandbyUDPRedialAndBurstGrace(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "dual-direct-redial",
		Subnet:   "192.168.37.0/24",
		StateDir: t.TempDir(),
		DryRunWG: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	peerPK := crypto.Key{0x91, 0x92, 0x93}
	peerPQ := crypto.Key{0xA1, 0xA2, 0xA3}
	wanUDP := &net.UDPAddr{IP: net.ParseIP("74.211.104.103"), Port: 51831}
	tlsChan := "out:74.211.104.103:443"

	// 1. Start on UDP with directFailStreak=2 (brief probe hiccup, NOT WG data-plane stalled).
	udpRaw := &crypto.TransportSession{RemotePub: peerPK, RemotePQKeyID: peerPQ, LocalIndex: 401, IsPQFull: true, CreatedAt: now.Add(-2 * time.Minute)}
	if got := eng.installSessionWithModeOn(udpRaw, wanUDP, "", crypto.Key{}, false); got == nil {
		t.Fatal("failed to install initial UDP session")
	}
	eng.mu.Lock()
	ps := eng.peers[peerPK]
	ps.ip = "192.168.37.7"
	ps.wanEndpoint = wanUDP.String()
	ps.controlEndpoint = wanUDP.String()
	ps.directFailStreak = 2 // triggers !curHealthyDirect while curWGHealthy remains true!
	ps.lastDirectPong = now.Add(-5 * time.Second)
	ps.lastSeen = now
	eng.mu.Unlock()

	// Incoming TLS takes over primary: old UDP must be retained as unstable WITHOUT dataPlaneStalled!
	tlsRaw := &crypto.TransportSession{RemotePub: peerPK, RemotePQKeyID: peerPQ, LocalIndex: 402, IsPQFull: true, CreatedAt: now}
	if got := eng.installSessionWithModeOn(tlsRaw, nil, tlsChan, crypto.Key{}, false); got == nil {
		t.Fatal("failed to install TLS session")
	}
	eng.mu.Lock()
	dpUDP := ps.directPaths["udp:"+wanUDP.String()]
	dpTLS := ps.directPaths["tls:"+tlsChan]
	if dpUDP == nil || dpTLS == nil {
		eng.mu.Unlock()
		t.Fatalf("expected both UDP and TLS paths in ps.directPaths, got %d", len(ps.directPaths))
	}
	if dpUDP.dataPlaneStalled {
		eng.mu.Unlock()
		t.Fatal("UDP path must NOT be marked dataPlaneStalled when WG data plane was healthy")
	}
	// Make TLS proven and reconcile: live UDP must NOT be evicted!
	dpUDP.lastPongAt = now
	dpUDP.failStreak = 0
	dpUDP.rttMs = 135
	dpUDP.largeOK = true
	dpTLS.createdAt = now.Add(-2 * time.Minute)
	dpTLS.lastPongAt = now
	dpTLS.rttMs = 138
	dpTLS.largeOK = true
	dpTLS.consecDataBytes = eng.pathMinProvenBytes * 2
	dpTLS.consecDataPkts = eng.pathMinProvenPkts * 2
	eng.reconcileDirectPathsLocked(ps, now)
	if ps.directPaths["udp:"+wanUDP.String()] == nil {
		eng.mu.Unlock()
		t.Fatal("live UDP path must NOT be evicted when TLS graduates to PROVEN")
	}

	// 2. Brief 16s burst loss (failStreak=4, lastPong=20s ago): excluded from scheduling, NOT yet evicted.
	dpUDP.createdAt = now.Add(-2 * time.Minute)
	dpUDP.failStreak = 4
	dpUDP.lastPongAt = now.Add(-20 * time.Second)
	eng.reconcileDirectPathsLocked(ps, now)
	if ps.directPaths["udp:"+wanUDP.String()] == nil {
		eng.mu.Unlock()
		t.Fatal("non-expired UDP path should be retained during <45s burst grace window")
	}
	// Once silent >= 45s, evict cleanly as dead_or_expired.
	dpUDP.lastPongAt = now.Add(-50 * time.Second)
	eng.reconcileDirectPathsLocked(ps, now)
	if ps.directPaths["udp:"+wanUDP.String()] != nil {
		eng.mu.Unlock()
		t.Fatal("UDP path silent >=45s should be evicted cleanly")
	}

	// 3. dialCandidateAddress: external "gossip" is blocked while direct-tls is healthy,
	//    but "multipath-standby" MUST proceed to re-dial UDP when udpCnt == 0!
	ps.lastDirectPong = now
	ps.directFailStreak = 0
	ps.directLargeFailStreak = 0
	delete(eng.candidates, wanUDP.String())
	delete(eng.candidateFails, wanUDP.String())
	eng.mu.Unlock()

	eng.dialCandidateAddress(wanUDP.String(), "gossip")
	eng.mu.Lock()
	if _, dialed := eng.candidates[wanUDP.String()]; dialed {
		eng.mu.Unlock()
		t.Fatal("external gossip dial should still be suppressed while direct-tls is healthy")
	}
	eng.mu.Unlock()

	eng.dialCandidateAddress(wanUDP.String(), "multipath-standby")
	eng.mu.Lock()
	if _, dialed := eng.candidates[wanUDP.String()]; !dialed {
		eng.mu.Unlock()
		t.Fatal("multipath-standby MUST be allowed to re-dial UDP while direct-tls is healthy and udpCnt==0")
	}

	// 4. Offline peer with 1332B of WG handshake retries (<1536B activeTxStall) must NOT spam stall!
	eng.cfg.DryRunWG = false
	offPK := crypto.Key{0x99, 0x98, 0x97}
	offPS := &peerState{
		pubKey:                  offPK,
		ip:                      "192.168.37.30",
		linkMode:                "direct-nat",
		lastSeen:                now.Add(-10 * time.Minute),
		dataPlaneEnteredAt:      now.Add(-5 * time.Minute),
		dataPlaneLastProgressAt: now.Add(-50 * time.Second),
		dataPlaneInitRx:         1000,
		dataPlaneInitTx:         2000,
		dataPlaneInitHS:         now.Add(-5 * time.Minute),
	}
	eng.peers[offPK] = offPS
	wsRetry := wg.PeerRuntimeStats{
		RxBytes:         1000,
		TxBytes:         2000 + 1332, // 9x 148B WG handshake retries, below 1536B activeTxStall
		LatestHandshake: now.Add(-5 * time.Minute),
	}
	if eng.checkLoopbackDataPlaneStalledLocked(offPK, offPS, wsRetry, true, now) {
		eng.mu.Unlock()
		t.Fatal("offline peer with only 1332B WG handshake retries must not trigger stall spam")
	}
	eng.mu.Unlock()
}

// TestDualDirectNoLinkModeFlipAndExcessiveLatencyPromoteGuard verifies:
//  1. When dualDirectActive is true on a loopback direct-nat/direct-tls peer, reconciling primary
//     between UDP and TLS keeps linkMode stable without bumping linkSwitchCount or flipping modes.
//  2. An excessively slower path (e.g. 3564ms TLS) MUST NOT be promoted over a still-alive lower-RTT
//     UDP path (e.g. 154ms) when the UDP path is not large-packet blackholed (even if largeOK=false).
//  3. Short-lived relay -> direct-nat -> direct_nat_degraded -> relay cycles apply exponential
//     reclaim backoff (2m -> 5m -> 10m -> 20m) and reset after stable direct survival.
func TestDualDirectNoLinkModeFlipAndExcessiveLatencyPromoteGuard(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "dual-stability-guard",
		Subnet:   "192.168.37.0/24",
		StateDir: t.TempDir(),
		DryRunWG: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	eng.mu.Lock()
	defer eng.mu.Unlock()

	// 1. dualDirectActive loopback mode stability on PROMOTE
	peerA := makeTestKey(241)
	psA := eng.getOrCreatePeerLocked(peerA)
	psA.ip = "192.168.37.7"
	psA.linkMode = "direct-nat"
	psA.activeEndpoint = "127.0.0.1:36507"
	psA.udpLastUnstableAt = now.Add(-30 * time.Second)
	psA.tlsLastUnstableAt = now.Add(-30 * time.Second)

	udpAddrA := &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831}
	tlsChanA := "in:e5f0c9dce22968ba"
	udpSessA := &activeSession{
		sess:       &crypto.TransportSession{RemotePub: peerA, LocalIndex: 9601, IsPQFull: true, CreatedAt: now},
		remoteAddr: udpAddrA,
		isDirect:   true,
		lastUsed:   now,
	}
	tlsSessA := &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerA, LocalIndex: 9602, IsPQFull: true, CreatedAt: now},
		tlsChannelID: tlsChanA,
		isDirect:     true,
		lastUsed:     now,
	}
	dpUDPA, _ := eng.upsertDirectPathLocked(psA, udpSessA, now)
	dpTLSA, _ := eng.upsertDirectPathLocked(psA, tlsSessA, now)
	dpUDPA.createdAt = now.Add(-10 * time.Minute)
	dpUDPA.lastPongAt = now
	dpUDPA.rttMs = 66
	dpUDPA.largeOK = true
	dpUDPA.consecDataBytes = eng.pathMinProvenBytes * 2
	dpUDPA.consecDataPkts = eng.pathMinProvenPkts * 2

	dpTLSA.createdAt = now.Add(-10 * time.Minute)
	dpTLSA.lastPongAt = now
	dpTLSA.rttMs = 70
	dpTLSA.largeOK = true
	dpTLSA.consecDataBytes = eng.pathMinProvenBytes * 2
	dpTLSA.consecDataPkts = eng.pathMinProvenPkts * 2
	dpTLSA.failStreak = 3 // primary TLS momentarily unhealthy -> promotes UDP

	psA.directSession = tlsSessA
	psA.lastDirectPong = now
	psA.directFailStreak = 3
	swBefore := psA.linkSwitchCount
	_, promTLS, promUDP := eng.reconcileDirectPathsLocked(psA, now)
	if promTLS || promUDP {
		t.Fatalf("expected no loopback mode flip during dualDirectActive promote, got promTLS=%v promUDP=%v", promTLS, promUDP)
	}
	if psA.linkMode != "direct-nat" || psA.linkSwitchCount != swBefore {
		t.Fatalf("expected linkMode=direct-nat and linkSwitchCount=%d unchanged, got mode=%s sw=%d", swBefore, psA.linkMode, psA.linkSwitchCount)
	}
	if psA.directSession != udpSessA {
		t.Fatalf("expected primary mirror updated to udpSessA")
	}

	// 2. Excessively slow TLS (3564ms) MUST NOT beat alive 154ms UDP even when primary.largeOK=false
	peerB := makeTestKey(242)
	psB := eng.getOrCreatePeerLocked(peerB)
	psB.ip = "192.168.37.29"
	psB.linkMode = "direct-nat"
	psB.activeEndpoint = "127.0.0.1:41000"

	udpAddrB := &net.UDPAddr{IP: net.IPv4(219, 142, 146, 103), Port: 25989}
	tlsChanB := "in:24201e37b2ad6b48"
	udpSessB := &activeSession{
		sess:       &crypto.TransportSession{RemotePub: peerB, LocalIndex: 9611, IsPQFull: true, CreatedAt: now},
		remoteAddr: udpAddrB,
		isDirect:   true,
		lastUsed:   now,
	}
	tlsSessB := &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerB, LocalIndex: 9612, IsPQFull: true, CreatedAt: now},
		tlsChannelID: tlsChanB,
		isDirect:     true,
		lastUsed:     now,
	}
	dpUDPB, _ := eng.upsertDirectPathLocked(psB, udpSessB, now)
	dpTLSB, _ := eng.upsertDirectPathLocked(psB, tlsSessB, now)
	dpUDPB.createdAt = now.Add(-10 * time.Minute)
	dpUDPB.lastPongAt = now
	dpUDPB.rttMs = 154
	dpUDPB.largeOK = false
	dpUDPB.largeFailStreak = 0
	dpUDPB.failStreak = 2 // triggers !primaryHealthy while primaryAlive=true and not large-packet blackholed

	dpTLSB.createdAt = now.Add(-10 * time.Minute)
	dpTLSB.lastPongAt = now
	dpTLSB.rttMs = 3564
	dpTLSB.largeOK = true
	dpTLSB.consecDataBytes = eng.pathMinProvenBytes * 2
	dpTLSB.consecDataPkts = eng.pathMinProvenPkts * 2

	psB.directSession = udpSessB
	psB.lastDirectPong = now
	psB.directFailStreak = 2
	eng.reconcileDirectPathsLocked(psB, now)
	if psB.directSession != udpSessB {
		t.Fatalf("3564ms TLS must NOT preempt alive 154ms UDP path when not large-packet blackholed")
	}

	// If primary UDP becomes genuinely large-packet blackholed, TLS CAN take over.
	dpUDPB.largeFailStreak = largeProbeFailThreshold
	eng.reconcileDirectPathsLocked(psB, now)
	if psB.directSession != tlsSessB {
		t.Fatalf("expected large-packet-blackholed UDP to fail over to healthy TLS")
	}

	// 3. Direct degraded -> relay rapid-collapse exponential backoff (2m -> 5m -> 10m -> 20m)
	peerC := makeTestKey(243)
	psC := eng.getOrCreatePeerLocked(peerC)
	psC.ip = "192.168.37.24"
	cur := now
	eng.recordDirectDegradedToRelayLocked(psC, cur)
	if psC.relayBetterReclaimFails != 0 || !psC.directReclaimNotBefore.IsZero() {
		t.Fatalf("first non-reclaimed direct_nat_degraded must not apply backoff")
	}
	wantBackoffs := []time.Duration{2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 20 * time.Minute}
	for i, want := range wantBackoffs {
		cur = cur.Add(30 * time.Second)
		eng.recordDirectReclaimLocked(psC, cur)
		cur = cur.Add(24 * time.Second) // collapses in 24s like real SH<->JS P2P
		eng.recordDirectDegradedToRelayLocked(psC, cur)
		got := psC.directReclaimNotBefore.Sub(cur)
		if got != want {
			t.Fatalf("degrade step %d: expected backoff=%v, got %v (fails=%d)", i+1, want, got, psC.relayBetterReclaimFails)
		}
	}
	// Stable direct survival >= 6m resets backoff to 0
	cur = cur.Add(21 * time.Minute)
	eng.recordDirectReclaimLocked(psC, cur)
	cur = cur.Add(10 * time.Minute)
	eng.recordDirectDegradedToRelayLocked(psC, cur)
	if psC.relayBetterReclaimFails != 0 || !psC.directReclaimNotBefore.IsZero() {
		t.Fatalf("stable direct survival should reset direct_nat_degraded backoff")
	}
}
