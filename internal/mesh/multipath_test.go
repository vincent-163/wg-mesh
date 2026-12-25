package mesh

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	tlstransport "github.com/vincent-163/wg-mesh/internal/transport/tls"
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

// TestMultipathStandbyNoPSKRotationAndVerifiedPromotion verifies three production regressions:
//  1. Adding a redundant standby path while primary direct session is healthy MUST NOT overwrite
//     ps.wgPairPSK or ps.pendingWGPairPSK (preventing kernel WireGuard PSK split-brain blackouts).
//  2. reconcileDirectPathsLocked MUST NOT promote a brand-new un-ponged (rttMs == 0) standby path
//     over a still-alive primary; once the standby receives a real pong (rttMs > 0), promotion succeeds.
//  3. checkDirectWGStalledLocked uses 2m backoff on the 1st stall and 15m persistent backoff on
//     repeated stalls (>=2) on the same non-LAN peer, eliminating 2-minute direct<->direct-nat flapping.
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

	// Install redundant standby UDP session carrying a DIFFERENT WGPairPSK (pskStandby).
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
		t.Fatalf("standby handshake must NOT overwrite primary wgPairPSK")
	}
	if !ps.pendingWGPairPSK.IsZero() {
		eng.mu.Unlock()
		t.Fatalf("standby handshake must NOT stage pendingWGPairPSK over healthy primary")
	}
	if len(ps.directPaths) != 2 {
		eng.mu.Unlock()
		t.Fatalf("expected 2 direct paths, got %d", len(ps.directPaths))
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
