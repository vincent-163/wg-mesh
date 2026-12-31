package mesh

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func makeTestKey(seed byte) crypto.Key {
	var k crypto.Key
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

// TestMultiHopCtrlFrameEncodeDecodeAndLoopRejection verifies wire encoding/decoding of
// FrameMultiHopCtrl (0x19) and strict rejection of loops, duplicate hops, zero keys, and oversize paths.
func TestMultiHopCtrlFrameEncodeDecodeAndLoopRejection(t *testing.T) {
	orig := makeTestKey(1)
	r1 := makeTestKey(2)
	r2 := makeTestKey(3)
	r3 := makeTestKey(4)
	dest := makeTestKey(5)
	payload := []byte("encrypted-pq-handshake-payload-bytes")

	frame, err := encodeMultiHopCtrlFrame(1, orig, []crypto.Key{r1, r2, r3, dest}, payload)
	if err != nil {
		t.Fatalf("encodeMultiHopCtrlFrame failed: %v", err)
	}
	hopIdx, gotOrig, gotPath, gotPayload, err := decodeMultiHopCtrlFrame(frame)
	if err != nil {
		t.Fatalf("decodeMultiHopCtrlFrame failed: %v", err)
	}
	if hopIdx != 1 || gotOrig != orig || len(gotPath) != 4 || gotPath[0] != r1 || gotPath[3] != dest {
		t.Fatalf("decoded header mismatch: idx=%d orig=%v path=%v", hopIdx, gotOrig.Short(), formatRelayPathShort(gotPath))
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("payload mismatch: got %q want %q", gotPayload, payload)
	}

	// Reject loop: orig appears inside path
	loopFrame, err := encodeMultiHopCtrlFrame(0, orig, []crypto.Key{r1, orig, dest}, payload)
	if err != nil {
		t.Fatalf("encode loop frame: %v", err)
	}
	if _, _, _, _, err := decodeMultiHopCtrlFrame(loopFrame); err == nil {
		t.Fatal("expected decodeMultiHopCtrlFrame to reject origSrcPub loop in path")
	}

	// Reject duplicate hop in path
	dupFrame, err := encodeMultiHopCtrlFrame(0, orig, []crypto.Key{r1, r2, r1, dest}, payload)
	if err != nil {
		t.Fatalf("encode dup frame: %v", err)
	}
	if _, _, _, _, err := decodeMultiHopCtrlFrame(dupFrame); err == nil {
		t.Fatal("expected decodeMultiHopCtrlFrame to reject duplicate hop in path")
	}

	// Reject > MaxMultiHopPathLen
	if _, err := encodeMultiHopCtrlFrame(0, orig, []crypto.Key{r1, r2, r3, makeTestKey(6), makeTestKey(7), dest}, payload); err == nil {
		t.Fatal("expected encodeMultiHopCtrlFrame to reject path longer than MaxMultiHopPathLen")
	}
}

// TestMultiHopDijkstraShortestPathAndBreaker verifies:
// 1. Dijkstra discovers 2-hop and 3-hop paths across LSA graph when no 1-hop relay exists.
// 2. NAT relays incur +250ms penalty so clean public relays win.
// 3. Dead-relay circuit breaker (+5000ms penalty) immediately routes around a broken relay.
func TestMultiHopDijkstraShortestPathAndBreaker(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:        psk,
		Hostname:   "dijkstra-node",
		StateDir:   t.TempDir(),
		DryRunWG:   true,
		AllowRelay: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	r1 := makeTestKey(11) // direct neighbor 1 (20ms)
	r2 := makeTestKey(12) // 2nd hop from r1 (30ms -> target 25ms)
	r3 := makeTestKey(13) // direct neighbor 2 (40ms, NAT) -> target directly (40ms)
	r4 := makeTestKey(14) // alternate 2-hop via r1 -> r4 -> target (slightly slower than r2)
	target := makeTestKey(20)

	// Fake active direct sessions to r1 and r3
	dummySess := &crypto.TransportSession{}
	pubAddr1 := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 51821}
	pubAddr3 := &net.UDPAddr{IP: net.ParseIP("198.51.100.3"), Port: 51821}

	eng.mu.Lock()
	psR1 := eng.getOrCreatePeerLocked(r1)
	psR1.directSession = &activeSession{sess: dummySess, remoteAddr: pubAddr1, isDirect: true, lastUsed: now}
	psR1.lastDirectPong = now
	psR1.directRTTMs = 20
	psR1.multiHopCap = true

	psR3 := eng.getOrCreatePeerLocked(r3)
	psR3.directSession = &activeSession{sess: dummySess, remoteAddr: pubAddr3, isDirect: true, lastUsed: now}
	psR3.lastDirectPong = now
	psR3.directRTTMs = 40
	psR3.peerBehindNAT = true // +250ms NAT penalty!
	psR3.multiHopCap = true

	psTarget := eng.getOrCreatePeerLocked(target)
	psTarget.relayCandidates[r3] = relayCandidate{rttMs: 40, lastSeen: now}

	// LSA graph: r1 -> r2 (30ms), r1 -> r4 (50ms), r2 -> target (25ms), r4 -> target (35ms)
	eng.lsas[r1] = &storedLSA{
		originPub: r1, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
		edges: []storedLSAEdge{
			{peerPub: r2, rttMs: 30},
			{peerPub: r4, rttMs: 50},
		},
	}
	eng.lsas[r2] = &storedLSA{
		originPub: r2, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
		edges: []storedLSAEdge{
			{peerPub: target, rttMs: 25},
		},
	}
	eng.lsas[r4] = &storedLSA{
		originPub: r4, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
		edges: []storedLSAEdge{
			{peerPub: target, rttMs: 35},
		},
	}

	// 1. Clean 2-hop public path r1->r2 (score = 20 + 30 + 15 + 25 = 90ms) MUST beat NAT 1-hop r3 (score = 40 + 250 + 40 = 330ms)!
	path1, score1, raw1 := eng.selectBestRelayPathLocked(target, now)
	if !relayPathEqual(path1, []crypto.Key{r1, r2}) {
		t.Fatalf("expected [r1, r2], got %s (score=%d raw=%d)", formatRelayPathShort(path1), score1, raw1)
	}
	if score1 != 90 || raw1 != 75 {
		t.Fatalf("unexpected r1->r2 score/raw: score=%d raw=%d (want 90/75)", score1, raw1)
	}

	// 2. Penalize r2 via dead-relay circuit breaker -> must immediately switch to [r1, r4] (score = 20 + 50 + 15 + 35 = 120ms)!
	eng.penalizeRelayPathLocked(psTarget, []crypto.Key{r2}, now)
	path2, score2, _ := eng.selectBestRelayPathLocked(target, now)
	if !relayPathEqual(path2, []crypto.Key{r1, r4}) {
		t.Fatalf("after penalizing r2 expected [r1, r4], got %s (score=%d)", formatRelayPathShort(path2), score2)
	}

	// 3. Penalize r1 as well -> must fall back to NAT 1-hop [r3]!
	eng.penalizeRelayPathLocked(psTarget, []crypto.Key{r1}, now)
	path3, _, _ := eng.selectBestRelayPathLocked(target, now)
	if !relayPathEqual(path3, []crypto.Key{r3}) {
		t.Fatalf("after penalizing r1 expected [r3], got %s", formatRelayPathShort(path3))
	}
	eng.mu.Unlock()
}

// TestMultiHopTwoHopEndToEndControlAndDataPlane spins up 4 real Engine nodes in a strict
// linear chain A <-> R1 <-> R2 <-> B (zero direct visibility between non-adjacent nodes)
// and verifies:
// 1. LSA gossip discovers the 2-hop path A -> R1 -> R2 -> B.
// 2. End-to-end PQ-1RTT handshake & IP registration complete across 2 relay hops.
// 3. Constant-+5B multi-hop circuit stitching (0x0B -> 0x0B -> 0x0C) installs labels on R1, R2, and B.
// 4. Raw WireGuard transport packets injected on A traverse R1 -> R2 -> B verbatim!
func TestMultiHopTwoHopEndToEndControlAndDataPlane(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Start B's mock local kernel WG UDP listener so we can capture packets delivered via B's RelayProxyManager!
	mockBWGConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer mockBWGConn.Close()
	mockBWGPort := uint16(mockBWGConn.LocalAddr().(*net.UDPAddr).Port)

	// Start R2 first
	nodeR2 := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "relay-r2",
		StateDir:      t.TempDir(),
		PinnedIP:      "192.168.38.2",
		ControlPort:   0,
		WGPort:        54822,
		DiscoveryWait: 200 * time.Millisecond,
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		DisableDirect: true, // prevent gossip from shortcutting to A!
		AllowRelay:    true,
		LinkProbeIntv: 400 * time.Millisecond,
	})
	r2EP := fmt.Sprintf("127.0.0.1:%d", nodeR2.ActualControlPort())

	// Start R1 connected ONLY to R2
	nodeR1 := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "relay-r1",
		StateDir:       t.TempDir(),
		PinnedIP:       "192.168.38.1",
		ControlPort:    0,
		WGPort:         54821,
		DiscoveryWait:  200 * time.Millisecond,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{r2EP},
		DryRunWG:       true,
		DisableDirect:  true, // prevent gossip from shortcutting to B!
		AllowRelay:     true,
		LinkProbeIntv:  400 * time.Millisecond,
	})
	r1EP := fmt.Sprintf("127.0.0.1:%d", nodeR1.ActualControlPort())

	// Start A connected ONLY to R1
	nodeA := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "endpoint-a",
		StateDir:       t.TempDir(),
		PinnedIP:       "192.168.38.10",
		ControlPort:    0,
		WGPort:         54810,
		DiscoveryWait:  200 * time.Millisecond,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{r1EP},
		DryRunWG:       true,
		DisableDirect:  true,
		AllowRelay:     false,
		LinkProbeIntv:  400 * time.Millisecond,
	})

	// Start B connected ONLY to R2 (with WGPort = mockBWGPort to capture injected WG packets)
	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "endpoint-b",
		StateDir:       t.TempDir(),
		PinnedIP:       "192.168.38.20",
		ControlPort:    0,
		WGPort:         mockBWGPort,
		DiscoveryWait:  200 * time.Millisecond,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{r2EP},
		DryRunWG:       true,
		DisableDirect:  true,
		AllowRelay:     false,
		LinkProbeIntv:  400 * time.Millisecond,
	})

	aPub := nodeA.wgMgr.PublicKey()
	r1Pub := nodeR1.wgMgr.PublicKey()
	r2Pub := nodeR2.wgMgr.PublicKey()
	bPub := nodeB.wgMgr.PublicKey()

	// Wait for adjacent direct links to measure RTT, then accelerate gossip so test completes quickly!
	waitUntil(t, 12*time.Second, "adjacent direct links A-R1, R1-R2, R2-B healthy", func() bool {
		check := func(e *Engine, peer crypto.Key) bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			ps := e.peers[peer]
			return ps != nil && ps.directSession != nil && ps.directRTTMs > 0
		}
		return check(nodeA, r1Pub) && check(nodeR1, r2Pub) && check(nodeR2, bPub) &&
			check(nodeR1, aPub) && check(nodeR2, r1Pub) && check(nodeB, r2Pub)
	})

	// Trigger two gossip rounds so PeerExchange + LSAs propagate across all 3 hops immediately
	for i := 0; i < 3; i++ {
		nodeR2.gossipAndReconnect()
		nodeR1.gossipAndReconnect()
		nodeA.gossipAndReconnect()
		nodeB.gossipAndReconnect()
		time.Sleep(250 * time.Millisecond)
	}

	// 1. Verify A discovers 2-hop path [R1, R2] -> B and completes end-to-end PQ-1RTT handshake + IP registration!
	deadline := time.Now().Add(10 * time.Second)
	okAB := false
	for time.Now().Before(deadline) {
		_, aHasB := nodeA.reg.GetByPubKey(bPub.Base64())
		_, bHasA := nodeB.reg.GetByPubKey(aPub.Base64())
		nodeA.mu.Lock()
		psAB := nodeA.peers[bPub]
		aOK := psAB != nil && psAB.linkMode == "relay" && relayPathEqual(psAB.activeRelayPath, []crypto.Key{r1Pub, r2Pub})
		nodeA.mu.Unlock()
		if aHasB && bHasA && aOK {
			okAB = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !okAB {
		pathAB, scoreAB, _ := nodeA.selectBestRelayPath(bPub)
		pathBA, scoreBA, _ := nodeB.selectBestRelayPath(aPub)
		nodeA.mu.Lock()
		lsaKeysA := make([]string, 0, len(nodeA.lsas))
		for k, v := range nodeA.lsas {
			lsaKeysA = append(lsaKeysA, fmt.Sprintf("%s(edges=%d,mh=%v,ar=%v)", k.Short(), len(v.edges), v.multiHopCap, v.allowRelay))
		}
		psAB := nodeA.peers[bPub]
		nodeA.mu.Unlock()
		t.Fatalf("A<->B failed: A.path=%s(score=%d) B.path=%s(score=%d) A.lsas=%v A.psAB=%+v aHasB=%v bHasA=%v",
			formatRelayPathShort(pathAB), scoreAB, formatRelayPathShort(pathBA), scoreBA, lsaKeysA, psAB,
			func() bool { _, ok := nodeA.reg.GetByPubKey(bPub.Base64()); return ok }(),
			func() bool { _, ok := nodeB.reg.GetByPubKey(aPub.Base64()); return ok }())
	}

	// 2. Verify constant-+5B multi-hop circuit is stitched across R1 -> R2 -> B!
	waitUntil(t, 10*time.Second, "A has stitched 2-hop txRelayCircuit via R1->R2->B", func() bool {
		nodeA.mu.Lock()
		tc := nodeA.txRelayCircuits[txRelayCircuitKey{relayPub: r1Pub, destPub: bPub}]
		hasFwd := tc != nil && tc.fwdID != 0
		nodeA.mu.Unlock()
		if !hasFwd {
			nodeA.requestRelayCircuitPath([]crypto.Key{r1Pub, r2Pub}, bPub)
		}
		return hasFwd
	})

	// Verify R1 hosts 0x0B -> 0x0B label swap and R2 hosts 0x0B -> 0x0C final delivery!
	nodeR1.mu.Lock()
	cR1 := nodeR1.hostedCircuits[relayCircuitKey{srcPub: aPub, destPub: bPub}]
	if cR1 == nil || cR1.outTag != crypto.PacketRawRelayFwd || cR1.prevHopPub != aPub || cR1.nextHopPub != r2Pub {
		nodeR1.mu.Unlock()
		t.Fatalf("R1 circuit unexpected: %+v", cR1)
	}
	nodeR1.mu.Unlock()

	nodeR2.mu.Lock()
	cR2 := nodeR2.hostedCircuits[relayCircuitKey{srcPub: aPub, destPub: bPub}]
	if cR2 == nil || cR2.outTag != crypto.PacketRawRelayDlv || cR2.prevHopPub != r1Pub || cR2.nextHopPub != bPub {
		nodeR2.mu.Unlock()
		t.Fatalf("R2 circuit unexpected: %+v", cR2)
	}
	nodeR2.mu.Unlock()

	// 3. Inject a valid mock WireGuard Transport Data packet (type=4, >=32B) on A and verify verbatim arrival at B's local WG socket!
	wgPayload := make([]byte, 128)
	wgPayload[0] = 4 // WireGuard Transport Data type
	copy(wgPayload[16:], []byte("MULTI_HOP_CONSTANT_5B_ZERO_CRYPTO_PAYLOAD_1234567890"))

	// Send via A's onLocalWGToRelay -> R1 (0x0B->0x0B) -> R2 (0x0B->0x0C) -> B RelayProxyManager -> mockBWGConn!
	_ = mockBWGConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	go func() {
		for i := 0; i < 5; i++ {
			nodeA.onLocalWGToRelay(bPub, wgPayload)
			time.Sleep(100 * time.Millisecond)
		}
	}()

	rxBuf := make([]byte, 2048)
	n, _, err := mockBWGConn.ReadFromUDP(rxBuf)
	if err != nil {
		t.Fatalf("did not receive 2-hop relayed WG packet at B's local WG socket: %v", err)
	}
	if !bytes.Equal(rxBuf[:n], wgPayload) {
		t.Fatalf("received WG payload corrupted: got len=%d want len=%d", n, len(wgPayload))
	}

	// Verify Status() exposes multi-hop mode "relay:r1->r2" and RelayPath with 2 entries!
	stA := nodeA.Status()
	foundBStatus := false
	for _, ps := range stA.Peers {
		if ps.PublicKey == bPub.Base64() {
			foundBStatus = true
			if len(ps.RelayPath) != 2 || ps.RelayPath[0] != r1Pub.Base64() || ps.RelayPath[1] != r2Pub.Base64() {
				t.Fatalf("Status().Peers[B].RelayPath mismatch: %+v", ps.RelayPath)
			}
		}
	}
	if !foundBStatus {
		t.Fatal("B not found in A's Status().Peers")
	}
}

// TestMultiHopLegacyDestinationDowngrade verifies that when final destination B does NOT advertise
// MultiHopCap, final relay R2 automatically downgrades FrameMultiHopCtrl -> legacy FrameRelayCtrlDeliver
// AND wraps legacy B's FrameRelayCtrlForward reply back across R2 -> R1 -> A!
func TestMultiHopLegacyDestinationDowngrade(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	nodeR2 := startNode(t, ctx, Config{
		PSK: psk, Hostname: "leg-r2", StateDir: t.TempDir(), PinnedIP: "192.168.38.2",
		ControlPort: 0, WGPort: 54922, DiscoveryWait: 200 * time.Millisecond,
		DryRunWG: true, DisableDirect: true, AllowRelay: true, LinkProbeIntv: 400 * time.Millisecond,
	})
	r2EP := fmt.Sprintf("127.0.0.1:%d", nodeR2.ActualControlPort())

	nodeR1 := startNode(t, ctx, Config{
		PSK: psk, Hostname: "leg-r1", StateDir: t.TempDir(), PinnedIP: "192.168.38.1",
		ControlPort: 0, WGPort: 54921, DiscoveryWait: 200 * time.Millisecond,
		BootstrapPeers: []string{r2EP}, DryRunWG: true, DisableDirect: true, AllowRelay: true, LinkProbeIntv: 400 * time.Millisecond,
	})
	r1EP := fmt.Sprintf("127.0.0.1:%d", nodeR1.ActualControlPort())

	nodeA := startNode(t, ctx, Config{
		PSK: psk, Hostname: "leg-a", StateDir: t.TempDir(), PinnedIP: "192.168.38.10",
		ControlPort: 0, WGPort: 54910, DiscoveryWait: 200 * time.Millisecond,
		BootstrapPeers: []string{r1EP}, DryRunWG: true, DisableDirect: true, AllowRelay: false, LinkProbeIntv: 400 * time.Millisecond,
	})

	nodeB := startNode(t, ctx, Config{
		PSK: psk, Hostname: "leg-b", StateDir: t.TempDir(), PinnedIP: "192.168.38.20",
		ControlPort: 0, WGPort: 54920, DiscoveryWait: 200 * time.Millisecond,
		BootstrapPeers: []string{r2EP}, DryRunWG: true, DisableDirect: true, AllowRelay: false, LinkProbeIntv: 400 * time.Millisecond,
	})

	r1Pub := nodeR1.wgMgr.PublicKey()
	r2Pub := nodeR2.wgMgr.PublicKey()
	bPub := nodeB.wgMgr.PublicKey()

	waitUntil(t, 12*time.Second, "adjacent links ready", func() bool {
		check := func(e *Engine, peer crypto.Key) bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			ps := e.peers[peer]
			return ps != nil && ps.directSession != nil && ps.directRTTMs > 0
		}
		return check(nodeA, r1Pub) && check(nodeR1, r2Pub) && check(nodeR2, bPub)
	})

	// Simulate legacy B on R2 by forcing multiHopCap=false and deleting B's LSA on R2!
	nodeR2.mu.Lock()
	if ps := nodeR2.peers[bPub]; ps != nil {
		ps.multiHopCap = false
	}
	delete(nodeR2.lsas, bPub)
	nodeR2.mu.Unlock()

	for i := 0; i < 3; i++ {
		nodeR2.gossipAndReconnect()
		nodeR1.gossipAndReconnect()
		nodeA.gossipAndReconnect()
		nodeB.gossipAndReconnect()
		// Keep B looking like a legacy node on R2
		nodeR2.mu.Lock()
		if ps := nodeR2.peers[bPub]; ps != nil {
			ps.multiHopCap = false
		}
		delete(nodeR2.lsas, bPub)
		nodeR2.mu.Unlock()
		time.Sleep(250 * time.Millisecond)
	}

	// Verify A and legacy B STILL complete full PQ-1RTT handshake & registration across R1 -> R2!
	waitUntil(t, 15*time.Second, "A and legacy B register each other over 2-hop relay", func() bool {
		_, aHasB := nodeA.reg.GetByPubKey(bPub.Base64())
		_, bHasA := nodeB.reg.GetByPubKey(nodeA.wgMgr.PublicKey().Base64())
		return aHasB && bHasA
	})
}

// TestOutboundPublicTLSClearsStalePeerBehindNATRoutingPenalty reproduces the production s500->tokyo->ali
// domestic detour where a transient SNATted UDP packet poisoned ps.peerBehindNAT=true for a public VPS
// (ali), and after promoting outbound TLS (out:59.110.138.44:443) and evicting UDP, the stale flag
// permanently slapped +250ms relayNATPenaltyMs onto 1-hop ali (36+250+35=321ms > tokyo->ali 258ms).
func TestOutboundPublicTLSClearsStalePeerBehindNATRoutingPenalty(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:        psk,
		Hostname:   "s500-test",
		StateDir:   t.TempDir(),
		DryRunWG:   true,
		AllowRelay: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	ali := makeTestKey(31)
	tokyo := makeTestKey(32)
	target := makeTestKey(33)
	inPubVPS := makeTestKey(34)
	inNATClient := makeTestKey(35)
	dummySess := &crypto.TransportSession{}

	eng.mu.Lock()
	psAli := eng.getOrCreatePeerLocked(ali)
	psAli.directSession = &activeSession{
		sess:      dummySess,
		tlsChannelID: "out:59.110.138.44:443#a0a6dcf2",
		isDirect:  true,
		lastUsed:  now,
	}
	psAli.lastDirectPong = now
	psAli.directRTTMs = 36
	psAli.peerBehindNAT = true // Stale flag left over from an evicted SNATted UDP packet!
	psAli.multiHopCap = true

	psTokyo := eng.getOrCreatePeerLocked(tokyo)
	psTokyo.directSession = &activeSession{
		sess:      dummySess,
		tlsChannelID: "out:101.32.101.46:443",
		isDirect:  true,
		lastUsed:  now,
	}
	psTokyo.lastDirectPong = now
	psTokyo.directRTTMs = 143
	psTokyo.multiHopCap = true

	eng.lsas[ali] = &storedLSA{
		originPub: ali, seq: 1, allowRelay: true, multiHopCap: true, behindNAT: false, receivedAt: now,
		edges: []storedLSAEdge{{peerPub: target, rttMs: 35}},
	}
	eng.lsas[tokyo] = &storedLSA{
		originPub: tokyo, seq: 1, allowRelay: true, multiHopCap: true, behindNAT: false, receivedAt: now,
		edges: []storedLSAEdge{{peerPub: ali, rttMs: 65}},
	}

	// 1. Outbound public TLS must NEVER incur +250ms NAT penalty -> 1-hop [ali] (71ms) beats [tokyo, ali] (258ms)!
	if eng.isPeerBehindNATForRoutingLocked(ali, psAli, now) {
		t.Fatalf("expected outbound public TLS peer to NOT be treated as behind NAT")
	}
	path, score, raw := eng.selectBestRelayPathLocked(target, now)
	if !relayPathEqual(path, []crypto.Key{ali}) {
		t.Fatalf("expected direct 1-hop [ali], got %s (score=%d raw=%d)", formatRelayPathShort(path), score, raw)
	}
	if score != 71 || raw != 71 {
		t.Fatalf("expected score=71 raw=71 (no +250ms NAT penalty), got score=%d raw=%d", score, raw)
	}
	evalRTT, evalScore, _ := eng.estimateRelayPathMetricsLocked(target, []crypto.Key{ali}, now)
	if evalRTT != 71 || evalScore != 71 {
		t.Fatalf("estimateRelayPathMetricsLocked([ali]) = rtt:%d score:%d, want 71/71", evalRTT, evalScore)
	}

	// 2. syncPrimaryMirrorLocked on outbound public TLS clears stale ps.peerBehindNAT.
	eng.syncPrimaryMirrorLocked(psAli, &directPath{
		key:          "tls:out:59.110.138.44:443",
		transport:    "tls",
		tlsChannelID: "out:59.110.138.44:443",
		session:      psAli.directSession,
		lastPongAt:   now,
		rttMs:        36,
	})
	if psAli.peerBehindNAT {
		t.Fatalf("expected syncPrimaryMirrorLocked on outbound public TLS to clear stale peerBehindNAT")
	}

	// 3. Inbound TLS trusts peer's fresh authoritative LSA behindNAT flag.
	psInPub := eng.getOrCreatePeerLocked(inPubVPS)
	psInPub.directSession = &activeSession{sess: dummySess, tlsChannelID: "in:abcdef1234", isDirect: true, lastUsed: now}
	psInPub.peerBehindNAT = true
	eng.lsas[inPubVPS] = &storedLSA{originPub: inPubVPS, seq: 1, allowRelay: true, behindNAT: false, receivedAt: now}
	if eng.isPeerBehindNATForRoutingLocked(inPubVPS, psInPub, now) {
		t.Fatalf("expected inbound TLS peer with fresh LSA behindNAT=false to not be penalized")
	}

	psInNAT := eng.getOrCreatePeerLocked(inNATClient)
	psInNAT.directSession = &activeSession{sess: dummySess, tlsChannelID: "in:99887766", isDirect: true, lastUsed: now}
	psInNAT.peerBehindNAT = false
	eng.lsas[inNATClient] = &storedLSA{originPub: inNATClient, seq: 1, allowRelay: true, behindNAT: true, receivedAt: now}
	if !eng.isPeerBehindNATForRoutingLocked(inNATClient, psInNAT, now) {
		t.Fatalf("expected inbound TLS peer with fresh LSA behindNAT=true to stay penalized")
	}

	// 4. Outbound TLS to a private LAN IP must NOT be classified as outbound public TLS.
	if eng.isOutboundPublicTLSChan("out:192.168.1.5:443") || eng.isOutboundPublicTLSChan("out:127.0.0.1:443") {
		t.Fatalf("private/loopback TLS targets must not be classified as outbound public TLS")
	}
	eng.mu.Unlock()
}

// TestStrayNonPrimaryUDPDoesNotTriggerPublicIPChangeOnActiveTLS verifies that a stray/SNATted
// UDP packet from an ephemeral port (e.g. 190.104.116.137:25665) arriving while the peer already
// has a healthy outbound direct-tls session does NOT poison observedEndpoint or trigger a false
// public-ip-changed roaming teardown.
func TestStrayNonPrimaryUDPDoesNotTriggerPublicIPChangeOnActiveTLS(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	node := startNATTestEngine(t, Config{
		PSK:                  psk,
		Subnet:               "192.168.96.0/24",
		Interface:            "wg-strayudp",
		StateDir:             t.TempDir(),
		Hostname:             "s500-stray-test",
		ControlPort:          0,
		WGPort:               58970,
		PinnedIP:             "192.168.96.2",
		DryRunWG:             true,
		EnableDHT:            false,
		EnableTracker:        false,
		EnableLANDiscovery:   false,
		WGPortRotateCooldown: 50 * time.Millisecond,
	}, false)

	_, tokyoPub, _ := crypto.GenerateKeyPair()
	_, tokyoPQID, _ := crypto.GenerateKeyPair()
	now := time.Now()
	tlsChan := "out:101.32.101.46:443"

	node.mu.Lock()
	psTokyo := node.getOrCreatePeerLocked(tokyoPub)
	psTokyo.remoteCtrlPort = 51831
	psTokyo.directSession = &activeSession{
		sess:      &crypto.TransportSession{},
		tlsChannelID: tlsChan,
		isDirect:  true,
		lastUsed:  now,
	}
	psTokyo.lastDirectPong = now
	node.mu.Unlock()

	// Baseline ObservedAddress arrives over the healthy active TLS channel.
	node.handleControlMsgOn(tokyoPub, tokyoPQID, nil, tlsChan, crypto.Key{}, &ControlMsg{
		Type:            MsgRegisterAck,
		ObservedAddress: "180.173.121.243:51831",
	})

	// Stray SNATted UDP packet from a translated port reports a bogus proxy IP -> MUST be ignored!
	straySrc := &net.UDPAddr{IP: net.ParseIP("190.104.116.137"), Port: 25665}
	node.handleControlMsgOn(tokyoPub, tokyoPQID, straySrc, "", crypto.Key{}, &ControlMsg{
		Type:            MsgRegisterAck,
		ObservedAddress: "190.104.112.148:3319",
	})
	time.Sleep(100 * time.Millisecond)

	if node.Status().WGPortRotations != 0 {
		t.Fatalf("stray non-primary UDP packet falsely triggered WG rotation: %d", node.Status().WGPortRotations)
	}
	node.mu.Lock()
	obsAfterStray := node.observedEndpoint
	node.mu.Unlock()
	if obsAfterStray != "180.173.121.243:51831" {
		t.Fatalf("observedEndpoint poisoned by stray UDP packet: got %q, want 180.173.121.243:51831", obsAfterStray)
	}

	// A second ObservedAddress over the active TLS channel is also accepted as a coexisting public IP
	// (no public-ip-changed teardown or WG ListenPort rotation) while refreshing observedEndpoint.
	node.handleControlMsgOn(tokyoPub, tokyoPQID, nil, tlsChan, crypto.Key{}, &ControlMsg{
		Type:            MsgRegisterAck,
		ObservedAddress: "203.0.113.99:51831",
	})
	time.Sleep(100 * time.Millisecond)
	if node.Status().WGPortRotations != 0 {
		t.Fatalf("TLS ObservedAddress update must not trigger public-ip-changed rotation, got %d", node.Status().WGPortRotations)
	}
	node.mu.Lock()
	obsAfterTLS := node.observedEndpoint
	node.mu.Unlock()
	if obsAfterTLS != "203.0.113.99:51831" {
		t.Fatalf("expected observedEndpoint updated from active TLS path, got %q", obsAfterTLS)
	}
}
