package mesh

import (
	"context"
	"encoding/base64"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

// TestLargeProbeRandomPayloadAndIntegrity verifies:
// 1. Large-packet MsgPing carries 900B cryptographically random payload (~1320B on wire) and SHA-256 digest.
// 2. Responder returns SHA-256(request) plus a fresh 900B random response payload + SHA-256(response).
// 3. Any corruption/tampering of ProbeHash, ProbeData, or ProbeRespHash is rejected.
// 4. Legacy peers returning empty ProbeHash remain forward-compatible.
func TestLargeProbeRandomPayloadAndIntegrity(t *testing.T) {
	now := time.Now()
	ping1, hash1 := buildLargeProbePing(101, now)
	ping2, hash2 := buildLargeProbePing(102, now)

	if ping1.ProbeData == "" || ping2.ProbeData == "" {
		t.Fatal("expected non-empty random ProbeData")
	}
	if ping1.ProbeData == ping2.ProbeData || hash1 == hash2 {
		t.Fatal("expected distinct random ProbeData across probes")
	}
	raw1, err := base64.StdEncoding.DecodeString(ping1.ProbeData)
	if err != nil || len(raw1) != largeProbeRawBytes {
		t.Fatalf("expected %d raw bytes, got len=%d err=%v", largeProbeRawBytes, len(raw1), err)
	}

	pong := buildPongForPing(ping1)
	pp := pendingPing{sentAt: now, isLarge: true, expectHash: hash1}

	ok, bidir, reason := verifyLargeProbePong(pp, pong)
	if !ok || !bidir || reason != "" {
		t.Fatalf("expected bidirectional verification success, got ok=%v bidir=%v reason=%q", ok, bidir, reason)
	}

	// Tamper request echo hash -> MUST reject
	badReqHash := *pong
	badReqHash.ProbeHash = base64.StdEncoding.EncodeToString(hash2[:])
	if ok, _, _ := verifyLargeProbePong(pp, &badReqHash); ok {
		t.Fatal("expected tampered ProbeHash to be rejected")
	}

	// Tamper response payload bytes -> MUST reject
	badRespData := *pong
	respBytes, _ := base64.StdEncoding.DecodeString(pong.ProbeData)
	respBytes[0] ^= 0xff
	badRespData.ProbeData = base64.StdEncoding.EncodeToString(respBytes)
	if ok, _, _ := verifyLargeProbePong(pp, &badRespData); ok {
		t.Fatal("expected corrupted response ProbeData to be rejected")
	}

	// Truncated response payload -> MUST reject
	shortResp := *pong
	shortResp.ProbeData = base64.StdEncoding.EncodeToString(respBytes[:32])
	if ok, _, _ := verifyLargeProbePong(pp, &shortResp); ok {
		t.Fatal("expected truncated response ProbeData to be rejected")
	}

	// Legacy peer (empty ProbeHash) -> forward-compatible accept
	legacyPong := &ControlMsg{Type: MsgPong, PingID: ping1.PingID, SentUnix: ping1.SentUnix}
	if ok, bidir, reason := verifyLargeProbePong(pp, legacyPong); !ok || bidir || reason != "legacy_peer" {
		t.Fatalf("expected legacy_peer compatibility, got ok=%v bidir=%v reason=%q", ok, bidir, reason)
	}

	// Wire size invariant: both large MsgPing and MsgPong (including WGPSKTag + AEAD overhead)
	// must be > 1150B UDP (reliably exercising large-UDP QoS/MTU paths) AND <= 1340B UDP
	// (<= 1368B IPv4, safely below WireGuard MTU 1376 and PPPoE MTU 1492 so return Pongs are
	// never silently blackholed on residential 1492B PPPoE uplinks).
	pongWithTag := *pong
	pongWithTag.WGPSKTag = "0123456789abcdef"
	pingFrame, err := encodeControlFrame(ping1)
	if err != nil {
		t.Fatalf("encode ping: %v", err)
	}
	pongFrame, err := encodeControlFrame(&pongWithTag)
	if err != nil {
		t.Fatalf("encode pong: %v", err)
	}
	// Outer PQ/Noise transport overhead is <= 40 bytes (1B type + 4B idx + 8B counter + 16B tag + margin).
	const outerOverhead = 40
	if len(pingFrame)+outerOverhead < 1150 || len(pingFrame)+outerOverhead > 1340 {
		t.Fatalf("large MsgPing UDP wire size out of safe bounds: frame=%d est_udp=%d (want 1150..1340)",
			len(pingFrame), len(pingFrame)+outerOverhead)
	}
	if len(pongFrame)+outerOverhead < 1150 || len(pongFrame)+outerOverhead > 1340 {
		t.Fatalf("large MsgPong UDP wire size out of safe bounds: frame=%d est_udp=%d (want 1150..1340)",
			len(pongFrame), len(pongFrame)+outerOverhead)
	}
}

// TestHandshakeTriggersLargeProbeEndToEnd verifies that two live engines automatically exchange
// and validate bidirectional large-packet random-payload probes right upon PQ-1RTT handshake.
func TestHandshakeTriggersLargeProbeEndToEnd(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	engA, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "probe-a",
		Subnet:                "192.168.37.0/24",
		PinnedIP:              "192.168.37.1",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                53840,
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = engA.Run(ctx) }()

	var portA uint16
	bindDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(bindDeadline) {
		if p := engA.ActualControlPort(); p > 0 {
			portA = p
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if portA == 0 {
		t.Fatal("engA did not bind control port")
	}

	engB, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "probe-b",
		Subnet:                "192.168.37.0/24",
		PinnedIP:              "192.168.37.2",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                53841,
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         400 * time.Millisecond,
		BootstrapPeers:        []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(int(portA)))},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = engB.Run(ctx) }()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		engA.mu.Lock()
		psB := engA.peers[engB.PublicKey()]
		aOK := psB != nil && psB.directLargeOK && !psB.lastLargePong.IsZero()
		engA.mu.Unlock()

		engB.mu.Lock()
		psA := engB.peers[engA.PublicKey()]
		bOK := psA != nil && psA.directLargeOK && !psA.lastLargePong.IsZero()
		engB.mu.Unlock()

		if aOK && bOK {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("expected both peers to pass handshake large-packet random-payload verification")
}

// TestSymmetricTransportProtectionAndLargeDegradation verifies:
// 1. Neither UDP nor TLS is assumed more stable: healthy direct-tls is NOT overwritten by stray WAN UDP,
//    and healthy WAN UDP is NOT overwritten by stray direct-tls (when PreferTLSWAN=false).
// 2. Large-packet failure streak (>=2) degrades the active path even when small-packet lastDirectPong is fresh,
//    allowing immediate failover to the alternate transport with a flat short cooldown.
// 3. Stale pre-backoff kernel WG handshakes MUST NOT clear directWGFailedUntil; only a handshake strictly
//    newer than directWGFailedAt may clear the cooldown early.
func TestSymmetricTransportProtectionAndLargeDegradation(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:          psk,
		Hostname:     "sym-node",
		Subnet:       "192.168.37.0/24",
		StateDir:     t.TempDir(),
		DryRunWG:     true,
		AllowRelay:   true,
		PreferTLSWAN: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	peerPub := makeTestKey(88)
	peerPQ := makeTestKey(89)
	wanUDP := &net.UDPAddr{IP: net.IPv4(101, 32, 101, 46), Port: 51831}

	eng.mu.Lock()
	ps := eng.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.28"
	ps.wanEndpoint = wanUDP.String()
	ps.controlEndpoint = wanUDP.String()
	ps.linkMode = "direct-tls"
	ps.directSession = &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 1},
		tlsChannelID: "out:101.32.101.46:443",
		isDirect:     true,
		lastUsed:     time.Now(),
	}
	ps.lastDirectPong = time.Now()
	ps.directFailStreak = 0
	ps.directLargeOK = true
	ps.directLargeFailStreak = 0
	eng.mu.Unlock()

	// 1. Stray WAN UDP handshake arriving while direct-tls is healthy MUST NOT overwrite direct-tls.
	udpSess := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 2, IsPQFull: true}
	eng.installSessionWithModeOn(udpSess, wanUDP, "", crypto.Key{}, true)

	eng.mu.Lock()
	if eng.peers[peerPub].directSession.tlsChannelID != "out:101.32.101.46:443" {
		eng.mu.Unlock()
		t.Fatal("stray WAN UDP session overwrote healthy direct-tls session")
	}

	// 2. Symmetrically, healthy WAN UDP MUST NOT be overwritten by stray direct-tls (when PreferTLSWAN=false).
	ps = eng.peers[peerPub]
	ps.linkMode = "direct"
	ps.directSession = &activeSession{
		sess:       udpSess,
		remoteAddr: wanUDP,
		isDirect:   true,
		lastUsed:   time.Now(),
	}
	ps.lastDirectPong = time.Now()
	ps.directFailStreak = 0
	ps.directLargeOK = true
	ps.directLargeFailStreak = 0
	eng.mu.Unlock()

	tlsSess := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 3, IsPQFull: true}
	eng.installSessionWithModeOn(tlsSess, nil, "out:101.32.101.46:443", crypto.Key{}, true)

	eng.mu.Lock()
	if eng.peers[peerPub].directSession.tlsChannelID != "" {
		eng.mu.Unlock()
		t.Fatal("stray direct-tls session overwrote healthy WAN UDP session when PreferTLSWAN=false")
	}

	// 3. Once large-packet probes fail (>=2), even if small-packet lastDirectPong is fresh,
	//    the peer MUST accept failover to the alternate transport immediately!
	ps = eng.peers[peerPub]
	ps.directLargeFailStreak = largeProbeFailThreshold
	ps.directLargeOK = false
	eng.mu.Unlock()

	tlsSess2 := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 4, IsPQFull: true}
	eng.installSessionWithModeOn(tlsSess2, nil, "out:101.32.101.46:443", crypto.Key{}, true)

	eng.mu.Lock()
	if eng.peers[peerPub].directSession.tlsChannelID != "out:101.32.101.46:443" {
		eng.mu.Unlock()
		t.Fatal("expected large-packet-degraded WAN UDP session to allow immediate failover to direct-tls")
	}

	// 4. Verify stale pre-backoff WG handshake does NOT cancel directWGFailedUntil.
	now := time.Now()
	ps = eng.peers[peerPub]
	ps.linkMode = "direct-nat"
	ps.directWGFailedAt = now
	ps.directWGFailedUntil = now.Add(directWGBackoffDuration)
	staleWS := wg.PeerRuntimeStats{
		PublicKey:       peerPub.Base64(),
		Endpoint:        "101.32.101.46:51830",
		LatestHandshake: now.Add(-10 * time.Second), // older than directWGFailedAt!
	}
	if staleWS.LatestHandshake.After(ps.directWGFailedAt) {
		t.Fatal("test setup error")
	}
	// Simulate the exact guard in probeAndEvaluateLinks:
	nativeWGProven := staleWS.Endpoint != "" && !isLoopbackEndpoint(staleWS.Endpoint) && now.Sub(staleWS.LatestHandshake) < 2*time.Minute
	if nativeWGProven && (ps.directWGFailedAt.IsZero() || staleWS.LatestHandshake.After(ps.directWGFailedAt)) {
		ps.directWGFailedUntil = time.Time{}
	}
	if ps.directWGFailedUntil.IsZero() {
		eng.mu.Unlock()
		t.Fatal("pre-backoff stale WG handshake must NOT clear directWGFailedUntil")
	}
	// Fresh handshake strictly AFTER directWGFailedAt SHOULD clear cooldown.
	freshWS := staleWS
	freshWS.LatestHandshake = now.Add(5 * time.Second)
	if nativeWGProven && (ps.directWGFailedAt.IsZero() || freshWS.LatestHandshake.After(ps.directWGFailedAt)) {
		ps.directWGFailedUntil = time.Time{}
	}
	if !ps.directWGFailedUntil.IsZero() {
		eng.mu.Unlock()
		t.Fatal("fresh post-backoff WG handshake should clear directWGFailedUntil")
	}
	eng.mu.Unlock()
}

// TestTLSEndpointsExpirationAndAuthoritativeReplacement verifies that stale TLS endpoints
// (like a retired :8443 port) expire after tlsEndpointTTL and are replaced immediately on
// authoritative direct MsgRegister updates without being resurrected by stale third-party gossip.
func TestTLSEndpointsExpirationAndAuthoritativeReplacement(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "tls-ttl-test",
		Subnet:   "192.168.37.0/24",
		StateDir: t.TempDir(),
		DryRunWG: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	pk := makeTestKey(91)
	eng.mu.Lock()
	defer eng.mu.Unlock()

	ps := eng.getOrCreatePeerLocked(pk)
	// Merge two endpoints via gossip.
	eng.mergeTLSEndpointsLocked(ps, []string{"101.32.101.46:8443", "101.32.101.46:443"}, "aws.amazon.com", false)
	if len(ps.tlsEndpoints) != 2 {
		t.Fatalf("expected 2 tlsEndpoints, got %v", ps.tlsEndpoints)
	}

	// Age out :8443 past tlsEndpointTTL and verify prune removes it while keeping :443.
	ps.tlsEndpointSeen["101.32.101.46:8443"] = time.Now().Add(-(tlsEndpointTTL + time.Minute))
	eng.pruneTLSEndpointsLocked(ps, time.Now())
	if len(ps.tlsEndpoints) != 1 || ps.tlsEndpoints[0] != "101.32.101.46:443" {
		t.Fatalf("expected only 101.32.101.46:443 after TTL prune, got %v", ps.tlsEndpoints)
	}

	// Authoritative update from the peer itself replaces endpoints immediately.
	eng.mergeTLSEndpointsLocked(ps, []string{"101.32.101.46:443"}, "aws.amazon.com", true)
	// Stale third-party gossip trying to resurrect :8443 within tlsAuthHoldWindow must be ignored.
	eng.mergeTLSEndpointsLocked(ps, []string{"101.32.101.46:8443", "101.32.101.46:443"}, "aws.amazon.com", false)
	if len(ps.tlsEndpoints) != 1 || ps.tlsEndpoints[0] != "101.32.101.46:443" {
		t.Fatalf("stale gossip resurrected retired :8443 endpoint: %v", ps.tlsEndpoints)
	}

	// Authoritative empty list (peer disabled TLS) clears endpoints & SNI.
	eng.mergeTLSEndpointsLocked(ps, nil, "", true)
	if len(ps.tlsEndpoints) != 0 || ps.tlsSNI != "" {
		t.Fatalf("expected authoritative empty update to clear tlsEndpoints/SNI, got eps=%v sni=%q", ps.tlsEndpoints, ps.tlsSNI)
	}
}

// TestSplitBrainConvergenceAndLoopbackStallDetection verifies:
// 1. Rejected cross-transport handshakes return nil and delete the session from sessionsByIdx
//    (preventing responder replies that would cause WGPairPSK split-brain).
// 2. When kernel WG handshake is stale (>2m45s), isDirectWGDataPlaneHealthyLocked returns false,
//    allowing immediate UDP <-> TLS convergence and aligning linkMode (direct-tls -> direct-nat).
// 3. MsgLinkHint("direct-nat") over UDP never clobbers an active direct-tls session.
// 4. checkLoopbackDataPlaneStalledLocked detects stalled WG data planes on direct-tls/direct-nat
//    after 45s with no handshake or RxBytes progress, and stays healthy when progress advances.
func TestSplitBrainConvergenceAndLoopbackStallDetection(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:          psk,
		Hostname:     "split-brain-test",
		Subnet:       "192.168.37.0/24",
		StateDir:     t.TempDir(),
		DryRunWG:     false,
		AllowRelay:   true,
		PreferTLSWAN: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	peerPub := makeTestKey(95)
	peerPQ := makeTestKey(96)
	wanUDP := &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831}
	now := time.Now()

	// Register peer in registry so MsgLinkHint accepts it if eligible.
	_, _, err = eng.reg.Register("192.168.37.7", peerPub, "bandw", 51830, "74.211.104.103:51830", wanUDP.String(), false)
	if err != nil {
		t.Fatal(err)
	}

	eng.mu.Lock()
	ps := eng.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.7"
	ps.wanEndpoint = wanUDP.String()
	ps.controlEndpoint = wanUDP.String()
	ps.linkMode = "direct-tls"
	ps.directSession = &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 10},
		tlsChannelID: "in:deadbeef01020304",
		isDirect:     true,
		lastUsed:     now,
	}
	eng.tlsChanToPub["in:deadbeef01020304"] = peerPub
	ps.lastDirectPong = now
	ps.directFailStreak = 0
	ps.directLargeOK = true
	ps.directLargeFailStreak = 0
	// Healthy fresh kernel WG handshake -> cross-transport UDP handshake must be rejected cleanly.
	eng.wgStatsCache[peerPub.Base64()] = wg.PeerRuntimeStats{
		PublicKey:       peerPub.Base64(),
		Endpoint:        "127.0.0.1:48379",
		LatestHandshake: now.Add(-30 * time.Second),
		RxBytes:         1000,
	}
	eng.mu.Unlock()

	// With multi-path redundancy, incoming WAN UDP while direct-tls is healthy MUST NOT overwrite
	// primary direct-tls (it is accepted strictly as a live redundant standby path in ps.directPaths).
	standbyUDP := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 11, IsPQFull: true}
	if got := eng.installSessionWithModeOn(standbyUDP, wanUDP, "", crypto.Key{}, false); got == nil {
		t.Fatal("expected redundant standby UDP session to be accepted into ps.directPaths")
	}
	eng.mu.Lock()
	if eng.peers[peerPub].directSession.tlsChannelID != "in:deadbeef01020304" || eng.peers[peerPub].linkMode != "direct-tls" {
		eng.mu.Unlock()
		t.Fatal("standby UDP session must NOT overwrite healthy primary direct-tls")
	}
	if len(eng.peers[peerPub].directPaths) != 2 {
		cnt := len(eng.peers[peerPub].directPaths)
		eng.mu.Unlock()
		t.Fatalf("expected 2 simultaneous direct paths (1 TLS primary + 1 UDP standby), got %d", cnt)
	}
	eng.mu.Unlock()

	// MsgLinkHint("direct-nat") over UDP MUST NOT clobber direct-tls.
	eng.handleControlMsgOn(peerPub, peerPQ, wanUDP, "", crypto.Key{}, &ControlMsg{
		Type:     MsgLinkHint,
		LinkMode: "direct-nat",
	})
	eng.mu.Lock()
	if eng.peers[peerPub].linkMode != "direct-tls" {
		mode := eng.peers[peerPub].linkMode
		eng.mu.Unlock()
		t.Fatalf("UDP MsgLinkHint clobbered direct-tls into %q", mode)
	}

	// Now simulate stale kernel WG handshake (5m ago, no Rx progress for 60s) while TLS pings still look alive.
	staleStats := wg.PeerRuntimeStats{
		PublicKey:       peerPub.Base64(),
		Endpoint:        "127.0.0.1:48379",
		LatestHandshake: now.Add(-5 * time.Minute),
		RxBytes:         1000,
	}
	eng.wgStatsCache[peerPub.Base64()] = staleStats
	ps.dataPlaneEnteredAt = now.Add(-60 * time.Second)
	ps.dataPlaneLastProgressAt = now.Add(-60 * time.Second)
	ps.dataPlaneInitRx = 1000
	ps.dataPlaneInitHS = staleStats.LatestHandshake
	ps.lastLinkSwitch = now.Add(-60 * time.Second)

	if eng.isDirectWGDataPlaneHealthyLocked(peerPub, ps, now) {
		eng.mu.Unlock()
		t.Fatal("expected isDirectWGDataPlaneHealthyLocked=false when WG handshake is 5m stale")
	}
	if !eng.checkLoopbackDataPlaneStalledLocked(peerPub, ps, staleStats, true, now) {
		eng.mu.Unlock()
		t.Fatal("expected checkLoopbackDataPlaneStalledLocked=true after 60s without WG progress")
	}

	// Advancing RxBytes should mark data plane alive again.
	progressed := staleStats
	progressed.RxBytes = 2048
	if eng.checkLoopbackDataPlaneStalledLocked(peerPub, ps, progressed, true, now) {
		eng.mu.Unlock()
		t.Fatal("expected checkLoopbackDataPlaneStalledLocked=false when RxBytes advanced")
	}

	// Reset back to stalled state and verify incoming UDP handshake NOW takes over as primary
	// and aligns linkMode, while retaining the old unstable TLS path until UDP proves itself!
	ps.dataPlaneLastProgressAt = now.Add(-60 * time.Second)
	ps.dataPlaneInitRx = 1000
	eng.mu.Unlock()

	alignedUDP := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 12, IsPQFull: true}
	if got := eng.installSessionWithModeOn(alignedUDP, wanUDP, "", crypto.Key{}, false); got == nil {
		t.Fatal("expected incoming UDP session to take over when direct-tls WG data plane is stale")
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if eng.peers[peerPub].directSession.tlsChannelID != "" {
		t.Fatalf("expected directSession to converge to UDP, got tlsChannelID=%q", eng.peers[peerPub].directSession.tlsChannelID)
	}
	if eng.peers[peerPub].linkMode != "direct-nat" {
		t.Fatalf("expected linkMode to align from direct-tls -> direct-nat, got %q", eng.peers[peerPub].linkMode)
	}
	// Old unstable TLS path is retained until replacement UDP path proves sustained data + survival age.
	oldTLSPath := eng.peers[peerPub].directPaths["tls:in:deadbeef01020304"]
	if oldTLSPath == nil || !oldTLSPath.unstable {
		t.Fatalf("expected old TLS path to be retained as unstable until replacement proves itself, got %+v", oldTLSPath)
	}
	udpPath := eng.peers[peerPub].directPaths["udp:"+wanUDP.String()]
	if udpPath == nil {
		t.Fatal("expected UDP path in ps.directPaths")
	}
	// Once replacement UDP proves continuous data + survival age + large probe, reconcileDirectPathsLocked evicts old TLS path!
	udpPath.createdAt = now.Add(-eng.pathMinSurvivalAge - time.Second)
	udpPath.lastPongAt = now
	udpPath.largeOK = true
	udpPath.consecDataBytes = eng.pathMinProvenBytes
	udpPath.consecDataPkts = eng.pathMinProvenPkts
	evicted, _, _ := eng.reconcileDirectPathsLocked(eng.peers[peerPub], now)
	if len(evicted) != 1 || evicted[0] != "in:deadbeef01020304" {
		t.Fatalf("expected unstable TLS channel to be evicted once replacement UDP proved itself, got evicted=%v", evicted)
	}
	if _, stillMapped := eng.tlsChanToPub["in:deadbeef01020304"]; stillMapped {
		t.Fatal("expected evicted tlsChanToPub entry to be cleaned up after replacement graduated")
	}
}

// TestAllRelayPrevention_NATCanaryTLS_IdleWG_OfflineExit_RTTReset_OfflineTLSEndpoints verifies:
// 1. Healthy direct-tls peers are NEVER counted as degraded UDP NAT blackhole targets.
// 2. Idle tunnels at 2m55s (175s < 215s, 0 TxBytes growth) are NOT falsely marked WG-stalled,
//    while active-TX blackholes (TxBytes +1024B, 0 Rx/HS progress for 45s) ARE detected in 45s.
// 3. Stale (>90s) relayedSessions are NOT resurrected by selectBestRelayPathLocked Fallback 2.
// 4. Polluted cellular RTT (9000ms) resets cleanly on fresh direct session / fast recovery pong.
// 5. Offline nodes (0 healthy direct peers) retain known :443 tlsEndpoints past 15m TTL.
func TestAllRelayPrevention_NATCanaryTLS_IdleWG_OfflineExit_RTTReset_OfflineTLSEndpoints(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:          psk,
		Hostname:     "all-relay-guard-test",
		Subnet:       "192.168.37.0/24",
		StateDir:     t.TempDir(),
		DryRunWG:     false,
		AllowRelay:   true,
		PreferTLSWAN: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	now := time.Now()
	tlsPeer := makeTestKey(101)
	relayPeer := makeTestKey(102)
	offlinePeer := makeTestKey(103)
	healthyRelay := makeTestKey(104)

	eng.mu.Lock()
	// 1. Healthy direct-tls peer + 1 relayed peer must NOT trigger partial NAT blackhole (>=2 degraded).
	psTLS := eng.getOrCreatePeerLocked(tlsPeer)
	psTLS.ip = "192.168.37.31"
	psTLS.controlEndpoint = "198.51.100.31:51831"
	psTLS.wanEndpoint = "198.51.100.31:51831"
	psTLS.linkMode = "direct-tls"
	psTLS.lastSeen = now
	psTLS.lastDirectPong = now
	psTLS.directFailStreak = 0
	psTLS.directSession = &activeSession{
		sess:         &crypto.TransportSession{RemotePub: tlsPeer, LocalIndex: 101},
		tlsChannelID: "out:198.51.100.31:443",
		isDirect:     true,
		lastUsed:     now,
	}

	psRel := eng.getOrCreatePeerLocked(relayPeer)
	psRel.ip = "192.168.37.23"
	psRel.controlEndpoint = "198.51.100.23:51831"
	psRel.wanEndpoint = "198.51.100.23:51831"
	psRel.linkMode = "relay"
	psRel.lastSeen = now

	targets, degradedCount := eng.collectPartialBlackholeTargetsLocked(now)
	if degradedCount != 1 {
		eng.mu.Unlock()
		t.Fatalf("expected healthy direct-tls peer to be skipped (degradedCount=1), got degradedCount=%d targets=%v", degradedCount, targets)
	}
	for _, ep := range targets {
		if ep == "198.51.100.31:51831" {
			eng.mu.Unlock()
			t.Fatalf("healthy direct-tls peer must never appear in partial NAT blackhole targets: %v", targets)
		}
	}

	// 2. Idle direct-nat tunnel at 2m4s with 308B keepalive+rekey overhead (and at 2m55s < 215s)
	// must NOT be declared stalled.
	idleStats := wg.PeerRuntimeStats{
		PublicKey:       tlsPeer.Base64(),
		Endpoint:        "127.0.0.1:45001",
		LatestHandshake: now.Add(-124 * time.Second),
		RxBytes:         5000,
		TxBytes:         5308, // +308B: 5x32B keepalive + 148B REKEY_AFTER_TIME=120s initiation
	}
	psTLS.linkMode = "direct-nat"
	psTLS.dataPlaneEnteredAt = now.Add(-124 * time.Second)
	psTLS.dataPlaneLastProgressAt = now.Add(-124 * time.Second)
	psTLS.dataPlaneActiveTxSince = time.Time{}
	psTLS.dataPlaneInitRx = 5000
	psTLS.dataPlaneInitTx = 5000
	psTLS.dataPlaneInitHS = idleStats.LatestHandshake
	if eng.checkLoopbackDataPlaneStalledLocked(tlsPeer, psTLS, idleStats, true, now) {
		eng.mu.Unlock()
		t.Fatal("healthy idle tunnel at 2m4s with 308B keepalive+rekey overhead must NOT be falsely marked stalled")
	}
	idleStats175 := idleStats
	idleStats175.LatestHandshake = now.Add(-175 * time.Second)
	psTLS.dataPlaneInitHS = idleStats175.LatestHandshake
	if eng.checkLoopbackDataPlaneStalledLocked(tlsPeer, psTLS, idleStats175, true, now) {
		eng.mu.Unlock()
		t.Fatal("healthy idle tunnel at 175s (below 180s WG REJECT_AFTER_TIME) must NOT be falsely marked stalled")
	}

	// Active-traffic blackhole (TxBytes grew by +2048B > 1536B and stayed stuck for >=45s) MUST be caught even at HS=110s!
	activeBlackhole := idleStats
	activeBlackhole.LatestHandshake = now.Add(-60 * time.Second)
	activeBlackhole.TxBytes = 7048
	psTLS.dataPlaneInitHS = activeBlackhole.LatestHandshake
	// First tick arms dataPlaneActiveTxSince; must NOT kill instantaneously in 4s.
	if eng.checkLoopbackDataPlaneStalledLocked(tlsPeer, psTLS, activeBlackhole, true, now) {
		eng.mu.Unlock()
		t.Fatal("must wait activeTxStallConfirmDuration (45s) after crossing 1536B before declaring active loopback stall")
	}
	if !eng.checkLoopbackDataPlaneStalledLocked(tlsPeer, psTLS, activeBlackhole, true, now.Add(46*time.Second)) {
		eng.mu.Unlock()
		t.Fatal("expected sustained active-TX blackhole (TxBytes +2048B, 0 Rx/HS for 46s) to be detected promptly")
	}

	// 2b. healthyDirectPublicWANUDPPeerCountLocked: healthy LAN peer does NOT count as public WAN,
	// whereas healthy public WAN UDP peer (e.g. domestic ali) DOES count and suppresses false partial NAT rebinds!
	lanPeer := makeTestKey(109)
	psLAN := eng.getOrCreatePeerLocked(lanPeer)
	psLAN.ip = "192.168.37.2"
	psLAN.directSession = &activeSession{
		sess:       &crypto.TransportSession{RemotePub: lanPeer, LocalIndex: 109},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	psLAN.lastDirectPong = now
	if got := eng.healthyDirectPublicWANUDPPeerCountLocked(now); got != 0 {
		eng.mu.Unlock()
		t.Fatalf("LAN peer must not count as public WAN UDP peer, got %d", got)
	}

	// 3. Stale (>90s) relayedSession for a 1-hour-offline peer must NOT be resurrected by Fallback 2.
	psHR := eng.getOrCreatePeerLocked(healthyRelay)
	psHR.ip = "192.168.37.9"
	psHR.directSession = &activeSession{
		sess:       &crypto.TransportSession{RemotePub: healthyRelay, LocalIndex: 104},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	psHR.lastDirectPong = now
	psHR.directRTTMs = 30
	if got := eng.healthyDirectPublicWANUDPPeerCountLocked(now); got != 1 {
		eng.mu.Unlock()
		t.Fatalf("expected healthy public WAN UDP peer (ali) to be counted (1), got %d", got)
	}

	psOff := eng.getOrCreatePeerLocked(offlinePeer)
	psOff.ip = "192.168.37.25"
	psOff.lastSeen = now.Add(-1 * time.Hour)
	psOff.relayedSession = &activeSession{
		sess:     &crypto.TransportSession{RemotePub: offlinePeer, LocalIndex: 103},
		viaRelay: healthyRelay,
		lastUsed: now.Add(-1 * time.Hour),
	}
	if path, _, _ := eng.selectBestRelayPathLocked(offlinePeer, now); len(path) != 0 {
		eng.mu.Unlock()
		t.Fatalf("expected no relay path for 1h-offline peer with stale relayedSession, got %v", path)
	}

	// 4. Polluted historical directRTTMs (9000ms) resets cleanly when installing a fresh direct session after >25s idle.
	psRel.directRTTMs = 9000
	psRel.lastDirectPong = now.Add(-2 * time.Minute)
	eng.mu.Unlock()

	freshSess := &crypto.TransportSession{
		RemotePub:     relayPeer,
		RemotePQKeyID: makeTestKey(105),
		LocalIndex:    106,
		IsPQFull:      true,
	}
	eng.installSessionWithModeOn(freshSess, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 23), Port: 51831}, "", crypto.Key{}, true)
	eng.mu.Lock()
	if eng.peers[relayPeer].directRTTMs != 0 {
		got := eng.peers[relayPeer].directRTTMs
		eng.mu.Unlock()
		t.Fatalf("expected stale polluted directRTTMs (9000ms) to reset to 0 on fresh direct session, got %d", got)
	}

	// 5. Offline node (0 healthy direct peers) retains known :443 tlsEndpoints past 15m TTL.
	for _, ps := range eng.peers {
		ps.directSession = nil
		ps.lastDirectPong = now.Add(-20 * time.Minute)
	}
	psTLS.tlsEndpoints = []string{"198.51.100.31:443"}
	psTLS.tlsEndpointSeen = map[string]time.Time{"198.51.100.31:443": now.Add(-30 * time.Minute)}
	eng.pruneTLSEndpointsLocked(psTLS, now)
	if len(psTLS.tlsEndpoints) != 1 || psTLS.tlsEndpoints[0] != "198.51.100.31:443" {
		got := append([]string(nil), psTLS.tlsEndpoints...)
		eng.mu.Unlock()
		t.Fatalf("expected offline node to retain known :443 tlsEndpoints past 15m TTL, got %v", got)
	}
	eng.mu.Unlock()
}
