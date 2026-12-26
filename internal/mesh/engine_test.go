package mesh

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/discovery"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

func startNode(t *testing.T, ctx context.Context, cfg Config) *Engine {
	t.Helper()
	// Localhost multi-node integration tests run on 127.0.0.1; explicit production-mode tests can test AllowPrivateDiscovery=false directly.
	if cfg.DryRunWG && !cfg.AllowPrivateDiscovery {
		cfg.AllowPrivateDiscovery = true
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine(%s): %v", cfg.Hostname, err)
	}
	nodeCtx, nodeCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = eng.Run(nodeCtx)
	}()
	t.Cleanup(func() {
		nodeCancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		// Give any in-flight wgSyncLoop atomic write a moment to exit before TempDir cleanup.
		time.Sleep(40 * time.Millisecond)
	})
	// Wait until UDP socket is bound
	waitUntil(t, 3*time.Second, cfg.Hostname+" udp bind", func() bool {
		return eng.ActualControlPort() != 0
	})
	return eng
}

// TestZeroConfigMesh_SmallestIP_Gossip_WrongPSK_Conflict verifies:
// 1. Node A starts with ONLY a PSK -> auto-generates WG keypair & picks smallest free IP 192.168.38.1
// 2. Node B discovers Node A via a real BEP 3 HTTP BT Tracker -> picks 192.168.38.2 & registers to A
// 3. Node C starts knowing ONLY Node B (no tracker, no A) -> discovers Node A via Gossip Peer Discovery,
//    picks smallest free IP 192.168.38.3, Noise-authenticates BOTH A & B, registers to ALL peers!
// 4. Rogue node with wrong PSK is silently dropped (DroppedInvalidMAC > 0, never enters registry)
// 5. Strict attacker trying to claim 192.168.38.1 is rejected (FCFS immutable lock), while an auto node
//    resolves conflict automatically by taking the next smallest free IP (192.168.38.4).
func TestZeroConfigMesh_SmallestIP_Gossip_WrongPSK_Conflict(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Spin up an in-process BEP 3 HTTP BitTorrent Tracker!
	var trMu sync.Mutex
	trPeers := make(map[string]map[string]uint16) // info_hash_hex -> ip:port -> port
	trackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		ih := fmt.Sprintf("%x", []byte(q.Get("info_hash")))
		var port int
		_, _ = fmt.Sscanf(q.Get("port"), "%d", &port)
		trMu.Lock()
		if trPeers[ih] == nil {
			trPeers[ih] = make(map[string]uint16)
		}
		if port > 0 {
			trPeers[ih][fmt.Sprintf("127.0.0.1:%d", port)] = uint16(port)
		}
		var compact []byte
		for _, p := range trPeers[ih] {
			compact = append(compact, 127, 0, 0, 1)
			compact = binary.BigEndian.AppendUint16(compact, p)
		}
		trMu.Unlock()
		resp, _ := discovery.BencodeEncode(map[string]any{
			"interval": 30,
			"peers":    compact,
		})
		_, _ = w.Write(resp)
	}))
	defer trackerSrv.Close()

	// 1. Start Node A (first node in mesh, only PSK + tracker!)
	dirA := t.TempDir()
	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "node-a",
		StateDir:      dirA,
		ControlPort:   0, // ephemeral UDP port
		WGPort:        52821,
		DiscoveryWait: 400 * time.Millisecond,
		EnableDHT:     false,
		EnableTracker: true,
		Trackers:      []string{trackerSrv.URL + "/announce"},
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 1 * time.Second,
	})
	waitUntil(t, 5*time.Second, "nodeA picks 192.168.38.1", func() bool {
		return nodeA.LocalIP().IsValid() && nodeA.LocalIP().String() == "192.168.38.1"
	})

	// 2. Start Node B (discovers Node A purely via BT Tracker -> must auto-pick 192.168.38.2!)
	dirB := t.TempDir()
	nodeB := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "node-b",
		StateDir:      dirB,
		ControlPort:   0,
		WGPort:        52822,
		DiscoveryWait: 3 * time.Second,
		EnableDHT:     false,
		EnableTracker: true,
		Trackers:      []string{trackerSrv.URL + "/announce"},
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 1 * time.Second,
	})
	waitUntil(t, 8*time.Second, "nodeB discovers A via tracker and picks 192.168.38.2", func() bool {
		return nodeB.LocalIP().IsValid() && nodeB.LocalIP().String() == "192.168.38.2"
	})
	waitUntil(t, 5*time.Second, "nodeA registers nodeB as 192.168.38.2", func() bool {
		b, ok := nodeA.Registry().GetByIP("192.168.38.2")
		return ok && b.PublicKey == nodeB.PublicKey().Base64()
	})

	// 3. Start Node C knowing ONLY Node B (NO tracker, NO Node A!) -> must discover A via Gossip and pick .3!
	dirC := t.TempDir()
	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "node-c",
		StateDir:       dirC,
		ControlPort:    0,
		WGPort:         52823,
		DiscoveryWait:  3 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{fmt.Sprintf("127.0.0.1:%d", nodeB.ActualControlPort())},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  1 * time.Second,
	})
	waitUntil(t, 8*time.Second, "nodeC picks 192.168.38.3 and discovers A via Gossip", func() bool {
		if !nodeC.LocalIP().IsValid() || nodeC.LocalIP().String() != "192.168.38.3" {
			return false
		}
		_, hasA := nodeC.Registry().GetByIP("192.168.38.1")
		_, hasB := nodeC.Registry().GetByIP("192.168.38.2")
		_, aHasC := nodeA.Registry().GetByIP("192.168.38.3")
		return hasA && hasB && aHasC
	})

	// Verify wireguard.conf on Node A contains B, C, PrivateKey, and PresharedKey
	waitUntil(t, 4*time.Second, "nodeA wireguard.conf contains B, C, PrivateKey, and PresharedKey", func() bool {
		wgConfBytes, err := os.ReadFile(dirA + "/wireguard.conf")
		if err != nil {
			return false
		}
		wgConf := string(wgConfBytes)
		return strings.Contains(wgConf, "PrivateKey = ") && strings.Contains(wgConf, "PresharedKey = ") &&
			strings.Contains(wgConf, "AllowedIPs = 192.168.38.2/32") && strings.Contains(wgConf, "AllowedIPs = 192.168.38.3/32")
	})

	// 4. Rogue node with WRONG PSK dials Node A -> must be silently dropped!
	wrongPSK, _ := crypto.GeneratePSK()
	rogue := startNode(t, ctx, Config{
		PSK:            wrongPSK,
		Hostname:       "rogue",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         52829,
		DiscoveryWait:  200 * time.Millisecond,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())},
		DryRunWG:       true,
	})
	waitUntil(t, 4*time.Second, "nodeA silently drops wrong-PSK packets", func() bool {
		return nodeA.Status().DroppedInvalidMAC > 0
	})
	if _, found := nodeA.Registry().GetByPubKey(rogue.PublicKey().Base64()); found {
		t.Fatalf("rogue node with wrong PSK must NEVER be registered")
	}

	// 5. Attacker with valid PSK tries to steal 192.168.38.1 (StrictIP=true) -> MUST be rejected!
	attacker := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "hijacker",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         52828,
		PinnedIP:       "192.168.38.1",
		StrictIP:       true,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())},
		DryRunWG:       true,
	})
	waitUntil(t, 5*time.Second, "nodeA logs FCFS conflict rejecting hijacker", func() bool {
		return len(nodeA.Registry().Conflicts()) > 0
	})
	b1, _ := nodeA.Registry().GetByIP("192.168.38.1")
	if b1.PublicKey != nodeA.PublicKey().Base64() {
		t.Fatalf("192.168.38.1 was overwritten! owner=%s", b1.PublicKey)
	}
	if _, found := nodeA.Registry().GetByPubKey(attacker.PublicKey().Base64()); found {
		t.Fatalf("hijacker should not have been registered")
	}
}

// TestAutoRelayAndDataPlaneForwarding verifies:
// - Node B and Node C have DisableDirect=true (simulating strict double symmetric NAT)
// - Both connect to Relay Node A
// - B and C discover each other via A's Gossip, complete end-to-end Noise_XXpsk0 handshake RELAYED through A,
//   register each other's IP & PubKey, switch their WireGuard endpoints to 127.0.0.1:<local_relay_proxy>,
//   and real UDP packets sent into B's local relay proxy arrive at C's local WireGuard port (and reply returns)!
func TestAutoRelayAndDataPlaneForwarding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := crypto.GeneratePSK()

	// Create fake local WireGuard UDP listener for Node C to verify relayed data-plane delivery!
	fakeWGC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGC.Close()
	wgPortC := uint16(fakeWGC.LocalAddr().(*net.UDPAddr).Port)

	fakeWGB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGB.Close()
	wgPortB := uint16(fakeWGB.LocalAddr().(*net.UDPAddr).Port)

	// Start Relay Node A (publicly reachable)
	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "relay-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        53820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 1 * time.Second,
	})
	relayAddr := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	// Start NATed Node B (can ONLY reach Relay A directly)
	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "nat-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         wgPortB,
		DiscoveryWait:  2 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{relayAddr},
		DryRunWG:       true,
		DisableDirect:  true, // forces relay mode for B <-> C!
		AllowRelay:     true,
		LinkProbeIntv:  1 * time.Second,
	})
	waitUntil(t, 5*time.Second, "nodeB registers .2 on relay A", func() bool {
		return nodeB.LocalIP().IsValid() && nodeB.LocalIP().String() == "192.168.38.2"
	})

	// Start NATed Node C (can ONLY reach Relay A directly)
	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "nat-c",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         wgPortC,
		DiscoveryWait:  2 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{relayAddr},
		DryRunWG:       true,
		DisableDirect:  true, // forces relay mode for B <-> C!
		AllowRelay:     true,
		LinkProbeIntv:  1 * time.Second,
	})

	// Wait for B and C to discover each other via A, complete end-to-end relayed Noise handshake,
	// register each other, and auto-switch WireGuard link mode to relay:<relay-a>!
	var bRelayEndpointForC string
	waitUntil(t, 12*time.Second, "B and C complete relayed auth and switch to relay endpoint", func() bool {
		stB := nodeB.Status()
		stC := nodeC.Status()
		var bHasC, cHasB bool
		for _, p := range stB.Peers {
			if p.PublicKey == nodeC.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") && strings.HasPrefix(p.ActiveEndpoint, "127.0.0.1:") {
				bHasC = true
				bRelayEndpointForC = p.ActiveEndpoint
			}
		}
		for _, p := range stC.Peers {
			if p.PublicKey == nodeB.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") {
				cHasB = true
			}
		}
		return bHasC && cHasB
	})

	// Now verify actual WireGuard data-plane relay: send a datagram from fakeWGB -> bRelayEndpointForC -> Relay A -> fakeWGC,
	// then echo it from fakeWGC back to the proxy address -> Relay A -> fakeWGB!
	cDone := make(chan string, 1)
	go func() {
		buf := make([]byte, 1024)
		_ = fakeWGC.SetReadDeadline(time.Now().Add(4 * time.Second))
		n, src, err := fakeWGC.ReadFromUDP(buf)
		if err != nil {
			cDone <- "ERR:" + err.Error()
			return
		}
		msg := string(buf[:n])
		// Kernel WireGuard replies directly to the source loopback relay proxy address `src`!
		_, _ = fakeWGC.WriteToUDP([]byte("PONG:"+msg), src)
		cDone <- msg
	}()

	proxyAddr, err := net.ResolveUDPAddr("udp4", bRelayEndpointForC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakeWGB.WriteToUDP([]byte("WG-CIPHERTEXT-PING"), proxyAddr); err != nil {
		t.Fatal(err)
	}

	gotAtC := <-cDone
	if gotAtC != "WG-CIPHERTEXT-PING" {
		t.Fatalf("expected C to receive relayed WG datagram, got %q", gotAtC)
	}

	buf := make([]byte, 1024)
	_ = fakeWGB.SetReadDeadline(time.Now().Add(4 * time.Second))
	n, _, err := fakeWGB.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected B to receive relayed WG reply, err=%v", err)
	}
	if string(buf[:n]) != "PONG:WG-CIPHERTEXT-PING" {
		t.Fatalf("unexpected reply at B: %q", string(buf[:n]))
	}
	if nodeA.Status().RelayForwardedPkts == 0 {
		t.Fatalf("expected relay A to record forwarded packets")
	}
}

// TestAutomaticLinkSwitchDirectToRelayAndBack verifies that when a peer's direct control path
// becomes unhealthy while a relay path is healthy, the node automatically switches direct -> relay,
// and when direct recovers (PING/PONG succeeds), it automatically switches back relay -> direct!
func TestAutomaticLinkSwitchDirectToRelayAndBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := crypto.GeneratePSK()

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "switch-relay-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        54820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "switch-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         54821,
		DiscoveryWait:  1 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})
	waitUntil(t, 5*time.Second, "nodeB gets .2", func() bool {
		return nodeB.LocalIP().IsValid() && nodeB.LocalIP().String() == "192.168.38.2"
	})

	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "switch-c",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         54822,
		DiscoveryWait:  1 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})

	// 1. Wait for B <-> C direct link to be established via Gossip
	waitUntil(t, 8*time.Second, "B and C connect directly", func() bool {
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeC.PublicKey().Base64() && p.LinkMode == "direct" && p.DirectReachable {
				return true
			}
		}
		return false
	})

	// 2. Simulate direct path failure between B and C (e.g., transient firewall/NAT drop):
	//    mark direct pong stale + fail streak on B for C and clear active directSession so
	//    probeAndEvaluateLinks cannot receive a 1ms loopback Pong from C mid-evaluation,
	//    while relay A remains healthy!
	nodeB.mu.Lock()
	psC := nodeB.peers[nodeC.PublicKey()]
	savedDirectSess := psC.directSession
	psC.directSession = nil
	psC.directPaths = nil
	psC.lastDirectPong = time.Now().Add(-30 * time.Second)
	psC.directFailStreak = 4
	psC.directOKStreak = 0
	// Ensure relay candidate A is fresh
	psC.relayCandidates[nodeA.PublicKey()] = relayCandidate{rttMs: 10, lastSeen: time.Now()}
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	// Verify B switched C from direct -> relay:A!
	var switchedToRelay bool
	for _, p := range nodeB.Status().Peers {
		if p.PublicKey == nodeC.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") && p.LinkSwitchCount >= 1 {
			switchedToRelay = true
		}
	}
	if !switchedToRelay {
		t.Fatalf("expected nodeB to auto-switch C to relay on direct failure; status=%+v", nodeB.Status().Peers)
	}

	// 3. Simulate direct path recovery (fresh direct PONGs & cooldown elapsed) -> verify switch back to direct!
	nodeB.mu.Lock()
	psC = nodeB.peers[nodeC.PublicKey()]
	psC.directSession = savedDirectSess
	psC.directPaths = nil
	psC.lastDirectPong = time.Now()
	psC.directFailStreak = 0
	psC.directOKStreak = 3
	psC.directRTTMs = 2
	psC.lastLinkSwitch = time.Now().Add(-20 * time.Second)
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	var switchedBackToDirect bool
	for _, p := range nodeB.Status().Peers {
		if p.PublicKey == nodeC.PublicKey().Base64() && p.LinkMode == "direct" && p.LinkSwitchCount >= 2 {
			switchedBackToDirect = true
		}
	}
	if !switchedBackToDirect {
		t.Fatalf("expected nodeB to auto-switch C back to direct on recovery; status=%+v", nodeB.Status().Peers)
	}
}

func TestLANPriority_NoRehandshakeStorm_And_DirectNatRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "lan-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        53901,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	waitUntil(t, 3*time.Second, "nodeA local IP", func() bool { return nodeA.LocalIP().IsValid() })

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "lan-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         53902,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())},
		DryRunWG:       true,
		AllowRelay:        true,
		LinkProbeIntv:     500 * time.Millisecond,
		ExcludeLANSubnets: []string{"10.99.0.0/24"},
	})
	waitUntil(t, 5*time.Second, "nodeB connects to nodeA", func() bool {
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.DirectReachable {
				return true
			}
		}
		return false
	})

	// 1. Verify private LAN IP classifier excludes wg-mesh (192.168.38.x) and configured ExcludeLANSubnets (10.99.0.x)
	if !nodeB.isPrivateLANIP(net.ParseIP("192.168.1.10")) {
		t.Fatalf("expected 192.168.1.10 to be classified as private LAN IP")
	}
	if !nodeB.isPrivateLANIP(net.ParseIP("10.0.10.20")) {
		t.Fatalf("expected 10.0.10.20 to be classified as private LAN IP")
	}
	if nodeB.isPrivateLANIP(net.ParseIP("192.168.38.2")) {
		t.Fatalf("expected wg-mesh overlay 192.168.38.2 NOT to be classified as physical LAN IP")
	}
	if nodeB.isPrivateLANIP(net.ParseIP("10.99.0.2")) {
		t.Fatalf("expected excluded overlay 10.99.0.2 NOT to be classified as physical LAN IP")
	}
	if nodeB.isPrivateLANIP(net.ParseIP("203.0.113.10")) {
		t.Fatalf("expected public IP 203.0.113.10 NOT to be classified as private LAN IP")
	}

	// 2. Verify dialCandidateAddress does NOT trigger a redundant re-handshake for an already-healthy peer
	// Allow any initial LAN-upgrade handshake from MsgRegister to settle first (stable LocalIndex for 400ms).
	settleDeadline := time.Now().Add(3 * time.Second)
	stableStart := time.Now()
	var prevSettleIdx uint32
	for time.Now().Before(settleDeadline) {
		nodeB.mu.Lock()
		var curIdx uint32
		if ps := nodeB.peers[nodeA.PublicKey()]; ps != nil && ps.directSession != nil {
			curIdx = ps.directSession.sess.LocalIndex
		}
		nodeB.mu.Unlock()
		if curIdx == 0 || curIdx != prevSettleIdx {
			prevSettleIdx = curIdx
			stableStart = time.Now()
		} else if time.Since(stableStart) >= 400*time.Millisecond {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	nodeB.mu.Lock()
	psA := nodeB.peers[nodeA.PublicKey()]
	beforeIdx := psA.directSession.sess.LocalIndex
	targetEP := psA.directSession.remoteAddr.String()
	nodeB.candidates[targetEP] = time.Now().Add(-1 * time.Minute) // expire rate limit
	nodeB.mu.Unlock()

	nodeB.dialCandidateAddress(targetEP, "tracker:test")
	time.Sleep(150 * time.Millisecond)

	nodeB.mu.Lock()
	afterIdx := nodeB.peers[nodeA.PublicKey()].directSession.sess.LocalIndex
	nodeB.mu.Unlock()
	if afterIdx != beforeIdx {
		t.Fatalf("redundant re-handshake occurred for healthy peer: localIdx changed %d -> %d", beforeIdx, afterIdx)
	}

	// 3. Verify healthy LAN directSession is NOT overwritten by a WAN installSession
	lanAddr := &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 51821}
	wanAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 51821}
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	origSess := psA.directSession.sess
	psA.directSession.remoteAddr = lanAddr
	psA.controlEndpoint = lanAddr.String()
	psA.lastDirectPong = time.Now()
	psA.directFailStreak = 0
	nodeB.mu.Unlock()

	fakeWANSess := &crypto.TransportSession{LocalIndex: 999999, RemotePub: nodeA.PublicKey()}
	nodeB.installSession(fakeWANSess, wanAddr, crypto.Key{})

	nodeB.mu.Lock()
	gotAddr := nodeB.peers[nodeA.PublicKey()].directSession.remoteAddr.String()
	gotCtrl := nodeB.peers[nodeA.PublicKey()].controlEndpoint
	// Restore loopback remoteAddr for next check
	nodeB.peers[nodeA.PublicKey()].directSession.sess = origSess
	nodeB.peers[nodeA.PublicKey()].directSession.remoteAddr = &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(nodeA.ActualControlPort())}
	nodeB.peers[nodeA.PublicKey()].controlEndpoint = fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())
	nodeB.mu.Unlock()

	if gotAddr != lanAddr.String() || gotCtrl != lanAddr.String() {
		t.Fatalf("healthy LAN session was downgraded by WAN session: addr=%s ctrl=%s", gotAddr, gotCtrl)
	}

	// 4. Verify direct-nat recovers back to native direct once native WG is unblocked & cooldown passes
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	psA.linkMode = "direct-nat"
	psA.activeEndpoint = "127.0.0.1:44444"
	psA.directWGFailedUntil = time.Time{}
	psA.peerBehindNAT = false
	psA.directOKStreak = 3
	psA.lastDirectPong = time.Now()
	psA.lastLinkSwitch = time.Now().Add(-30 * time.Second)
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	var recoveredDirect bool
	for _, p := range nodeB.Status().Peers {
		if p.PublicKey == nodeA.PublicKey().Base64() && p.LinkMode == "direct" && p.ActiveEndpoint != "" {
			recoveredDirect = true
		}
	}
	if !recoveredDirect {
		t.Fatalf("expected direct-nat to upgrade back to native direct; peers=%+v", nodeB.Status().Peers)
	}
}

// TestPQ1RTT_32BytePin_CacheReload_And_Rekey verifies:
// 1. Cold start: PSK-authenticated Phase 0 bootstrap transfers 261 KB Classic McEliece PKs via upper-layer chunks,
//    verifies 32-byte SHA-512 PQKeyID, saves to disk cache, and upgrades to Phase 1 1-RTT single-MTU PQ handshake.
// 2. Both peers derive identical per-peer PQ WGPairPSK (distinct from static mesh WGPresharedKey) in wireguard.conf.
// 3. Restarting Node B with cached PKs reconnects via direct 1-RTT Phase 1 with ZERO Phase 0 bootstraps!
// 4. Periodic 1-RTT PQ rekey rotates both peers' WGPairPSK in lockstep.
// 5. 32-byte PinnedPQKeys config rejects a peer whose PQKeyID doesn't match the configured 32-byte fingerprint.
func TestPQ1RTT_32BytePin_CacheReload_And_Rekey(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	staticMeshPSK := crypto.DeriveNetworkKeys(psk, "192.168.38.0/24").WGPresharedKey.Base64()

	dirA := t.TempDir()
	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "pq-a",
		StateDir:      dirA,
		ControlPort:   0,
		WGPort:        55820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 400 * time.Millisecond,
		PQRekeyIntv:   1200 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	// Start Node B with its own cancellable context so we can test disk-cache reload on restart!
	ctxB1, cancelB1 := context.WithCancel(ctx)
	dirB := t.TempDir()
	nodeB1 := startNode(t, ctxB1, Config{
		PSK:            psk,
		Hostname:       "pq-b",
		StateDir:       dirB,
		ControlPort:    0,
		WGPort:         55821,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  400 * time.Millisecond,
		PQRekeyIntv:    1200 * time.Millisecond,
	})

	// 1. Wait for Phase 0 PK sync -> Phase 1 1-RTT PQ completion on BOTH sides
	waitUntil(t, 10*time.Second, "A and B complete PQ-1RTT handshake", func() bool {
		stA := nodeA.Status()
		stB := nodeB1.Status()
		var aOK, bOK bool
		for _, p := range stA.Peers {
			if p.PublicKey == nodeB1.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.PQKeyID == nodeB1.PQKeyID().Base64() {
				aOK = true
			}
		}
		for _, p := range stB.Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.PQKeyID == nodeA.PQKeyID().Base64() {
				bOK = true
			}
		}
		return aOK && bOK && stA.PQCachedPeers >= 1 && stB.PQCachedPeers >= 1
	})

	// 2. Verify both sides wrote the EXACT SAME per-peer PQ WGPairPSK (different from static mesh PSK)
	var firstPairPSK crypto.Key
	waitUntil(t, 4*time.Second, "matching per-peer PQ WGPairPSK on A and B", func() bool {
		nodeA.mu.Lock()
		pskA := nodeA.peers[nodeB1.PublicKey()].wgPairPSK
		nodeA.mu.Unlock()
		nodeB1.mu.Lock()
		pskB := nodeB1.peers[nodeA.PublicKey()].wgPairPSK
		nodeB1.mu.Unlock()
		if !pskA.IsZero() && pskA == pskB && pskA.Base64() != staticMeshPSK {
			firstPairPSK = pskA
			return true
		}
		return false
	})
	// Verify ephemeral rotated WGPairPSK is applied to live syncconf config AND NOT leaked to disk wireguard.conf!
	waitUntil(t, 4*time.Second, "nodeA live syncconf contains per-peer PQ PresharedKey while wireguard.conf keeps disk clean", func() bool {
		wgConfA, err := os.ReadFile(dirA + "/wireguard.conf")
		if err != nil {
			return false
		}
		liveConfA := nodeA.wgMgr.LastLiveConfig()
		nodeA.mu.Lock()
		curPSK := nodeA.peers[nodeB1.PublicKey()].wgPairPSK
		nodeA.mu.Unlock()
		inLive := strings.Contains(liveConfA, "PresharedKey = "+firstPairPSK.Base64()) ||
			(!curPSK.IsZero() && strings.Contains(liveConfA, "PresharedKey = "+curPSK.Base64()))
		notOnDisk := !strings.Contains(string(wgConfA), firstPairPSK.Base64()) &&
			(curPSK.IsZero() || !strings.Contains(string(wgConfA), curPSK.Base64()))
		return inLive && notOnDisk
	})

	// 3. Wait for automatic periodic 1-RTT PQ rekey and confirm WGPairPSK rotates identically on BOTH sides!
	waitUntil(t, 6*time.Second, "periodic 1-RTT PQ rekey rotates WGPairPSK", func() bool {
		nodeA.mu.Lock()
		pskA := nodeA.peers[nodeB1.PublicKey()].wgPairPSK
		hsA := nodeA.peers[nodeB1.PublicKey()].pqHandshakeCount
		nodeA.mu.Unlock()
		nodeB1.mu.Lock()
		pskB := nodeB1.peers[nodeA.PublicKey()].wgPairPSK
		nodeB1.mu.Unlock()
		return hsA >= 2 && pskA == pskB && !pskA.IsZero() && pskA != firstPairPSK
	})

	// 4. Stop Node B1 and restart Node B2 in the SAME StateDir -> MUST load cached PK & connect in 1 RTT with 0 bootstraps!
	cancelB1()
	time.Sleep(150 * time.Millisecond)

	nodeB2 := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "pq-b",
		StateDir:      dirB,
		ControlPort:   0,
		WGPort:        55821,
		PinnedIP:      "192.168.38.2",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 400 * time.Millisecond,
		PQRekeyIntv:   60 * time.Second,
	})
	waitUntil(t, 8*time.Second, "restarted nodeB2 connects via direct 1-RTT PQ with 0 bootstraps", func() bool {
		st := nodeB2.Status()
		if st.PQCachedPeers < 1 || st.PQHandshakes < 1 {
			return false
		}
		for _, p := range st.Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.PQState == "pq-1rtt" {
				return true
			}
		}
		return false
	})
	if stB2 := nodeB2.Status(); stB2.PQBootstraps != 0 {
		t.Fatalf("expected restarted nodeB2 with cached PK to perform 0 Phase 0 bootstraps, got %d", stB2.PQBootstraps)
	}

	// 5. Verify 32-byte PinnedPQKeys enforcement: Node C pins a WRONG 32-byte PQKeyID for 192.168.38.1 -> rejects Node A!
	wrongPin, _ := crypto.GeneratePSK()
	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "pq-c-pinned",
		StateDir:       t.TempDir(),
		PinnedPQKeys:   map[string]string{"192.168.38.1": wrongPin.Base64()},
		ControlPort:    0,
		WGPort:         55822,
		PinnedIP:       "192.168.38.3",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		LinkProbeIntv:  400 * time.Millisecond,
	})
	// Wait until C completes PQ handshake with A, then verify 192.168.38.1 was REJECTED from C's registry!
	waitUntil(t, 8*time.Second, "nodeC reaches PQ handshake with nodeA", func() bool {
		return nodeC.Status().PQHandshakes >= 1
	})
	time.Sleep(400 * time.Millisecond)
	if b, ok := nodeC.Registry().GetByIP("192.168.38.1"); ok {
		t.Fatalf("nodeC should have rejected 192.168.38.1 due to 32-byte PQKeyID pin mismatch, but registered %+v", b)
	}
}

// TestLinkRecoveryRegressions_DefectsAtoE verifies all 5 link-recovery fixes (Defects A–E):
//   - Defect A: Dead non-nil directSession re-dials in gossipAndReconnect & refreshes controlEndpoint on MsgPeerExchange.
//   - Defect B: Receiving FrameDirectWG transitions to direct-nat WITH lastLinkSwitch & 15m directWGFailedUntil backoff (no 12s ping-pong).
//   - Defect C: WAN peer with peerBehindNAT=true stays in direct-nat (never blindly switches to unreachable :51820).
//   - Defect D: MsgRegister resets peerBehindNAT=false once src.Port matches remoteCtrlPort again.
//   - Defect E: Dead activeRelay immediately fails back to healthy direct/direct-nat bypassing cooldown/streak/bestRelayRTT==0.
func TestLinkRecoveryRegressions_DefectsAtoE(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		time.Sleep(120 * time.Millisecond)
	}()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	nodeA := startNode(t, ctx, Config{
		PSK:               psk,
		Hostname:          "reg-a",
		StateDir:          t.TempDir(),
		ControlPort:       0,
		WGPort:            56820,
		PinnedIP:          "192.168.38.1",
		EnableDHT:         false,
		EnableTracker:     false,
		DryRunWG:          true,
		AllowRelay:        true,
		LinkProbeIntv:     500 * time.Millisecond,
		ExcludeLANSubnets: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:               psk,
		Hostname:          "reg-b",
		StateDir:          t.TempDir(),
		ControlPort:       0,
		WGPort:            56821,
		PinnedIP:          "192.168.38.2",
		EnableDHT:         false,
		EnableTracker:     false,
		BootstrapPeers:    []string{addrA},
		DryRunWG:          true,
		AllowRelay:        true,
		LinkProbeIntv:     500 * time.Millisecond,
		ExcludeLANSubnets: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
	})

	waitUntil(t, 10*time.Second, "A and B complete PQ-1RTT handshake", func() bool {
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.DirectReachable {
				return true
			}
		}
		return false
	})

	// --- Defect A: Dead non-nil directSession refreshes endpoint from MsgPeerExchange & re-dials ---
	newNatEP := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())
	nodeB.mu.Lock()
	psA := nodeB.peers[nodeA.PublicKey()]
	oldIdx := psA.directSession.sess.LocalIndex
	psA.directPaths = nil
	psA.directSession.remoteAddr = &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 44444}
	psA.controlEndpoint = "198.51.100.1:44444"
	psA.wanEndpoint = "198.51.100.1:44444"
	psA.lastDirectPong = time.Now().Add(-30 * time.Second)
	psA.directFailStreak = 4
	psA.lastDirectAttempt = time.Time{}
	delete(nodeB.candidates, newNatEP)
	nodeB.mu.Unlock()

	nodeB.handleControlMsg(nodeA.PublicKey(), nodeA.PQKeyID(), nil, crypto.Key{}, &ControlMsg{
		Type: MsgPeerExchange,
		Peers: []GossipPeer{{
			PublicKey:       nodeA.PublicKey().Base64(),
			IP:              "192.168.38.1",
			ControlEndpoint: newNatEP,
			WGPort:          56820,
			DirectReachable: true,
		}},
	})
	waitUntil(t, 5*time.Second, "Defect A: dead directSession refreshes endpoint and recovers via PQ-1RTT", func() bool {
		nodeB.mu.Lock()
		defer nodeB.mu.Unlock()
		ps := nodeB.peers[nodeA.PublicKey()]
		return ps.directSession != nil && ps.directSession.sess.LocalIndex != oldIdx && ps.controlEndpoint != "198.51.100.1:44444"
	})

	// --- Defect B: FrameDirectWG sets direct-nat + activeEndpoint + lastLinkSwitch + 15m directWGFailedUntil backoff ---
	wanAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 51821}
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	origAddr := psA.directSession.remoteAddr
	origCtrl := psA.controlEndpoint
	psA.directSession.remoteAddr = wanAddr
	psA.controlEndpoint = wanAddr.String()
	psA.linkMode = "direct"
	psA.directWGFailedUntil = time.Time{}
	psA.lastLinkSwitch = time.Now().Add(-1 * time.Minute)
	beforeSwitchCount := psA.linkSwitchCount
	nodeB.mu.Unlock()

	nodeB.handleTransportFrame(nodeA.PublicKey(), nodeA.PQKeyID(), wanAddr, crypto.Key{}, append([]byte{FrameDirectWG}, []byte("dummy-wg")...))

	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	modeAfterB := psA.linkMode
	epAfterB := psA.activeEndpoint
	backoffAfterB := psA.directWGFailedUntil
	swAfterB := psA.linkSwitchCount
	lastSwAfterB := psA.lastLinkSwitch
	nodeB.mu.Unlock()

	if modeAfterB != "direct-nat" || !strings.HasPrefix(epAfterB, "127.0.0.1:") || swAfterB < beforeSwitchCount+1 ||
		time.Until(backoffAfterB) < 30*time.Second || time.Since(lastSwAfterB) > 5*time.Second {
		t.Fatalf("Defect B regression: mode=%s ep=%s sw=%d backoff=%v lastSw=%v",
			modeAfterB, epAfterB, swAfterB, time.Until(backoffAfterB), time.Since(lastSwAfterB))
	}

	// --- Defect C: WAN peer with peerBehindNAT=true must NEVER blindly upgrade direct-nat -> :51820 ---
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	psA.directPaths = nil
	psA.linkMode = "direct-nat"
	psA.peerBehindNAT = true
	psA.directWGFailedUntil = time.Time{} // backoff expired
	psA.directOKStreak = 5
	psA.lastDirectPong = time.Now()
	psA.directFailStreak = 0
	psA.lastLinkSwitch = time.Now().Add(-1 * time.Minute)
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	nodeB.mu.Lock()
	modeAfterC := nodeB.peers[nodeA.PublicKey()].linkMode
	nodeB.mu.Unlock()
	if modeAfterC != "direct-nat" {
		t.Fatalf("Defect C regression: WAN NAT peer was switched out of direct-nat to %s", modeAfterC)
	}

	// --- Defect D: MsgRegister clears sticky peerBehindNAT when WAN src.Port == remoteCtrlPort ---
	nodeB.handleControlMsg(nodeA.PublicKey(), nodeA.PQKeyID(), wanAddr, crypto.Key{}, &ControlMsg{
		Type:        MsgRegister,
		IP:          "192.168.38.1",
		Hostname:    "reg-a",
		WGPort:      56820,
		ControlPort: 51821, // matches wanAddr.Port!
	})
	nodeB.mu.Lock()
	behindAfterD := nodeB.peers[nodeA.PublicKey()].peerBehindNAT
	nodeB.mu.Unlock()
	if behindAfterD {
		t.Fatalf("Defect D regression: peerBehindNAT stayed true despite src.Port == remoteCtrlPort")
	}

	// --- Defect E: Dead activeRelay immediately falls back to healthy direct (ignoring streak/cooldown/bestRelayRTT==0) ---
	deadRelayPub, _, _ := crypto.GenerateKeyPair()
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	psA.directSession.remoteAddr = origAddr
	psA.controlEndpoint = origCtrl
	psA.linkMode = "relay"
	psA.activeRelay = deadRelayPub
	psA.directOKStreak = 0               // streak NOT met
	psA.lastLinkSwitch = time.Now()      // cooldown NOT passed
	psA.lastDirectPong = time.Now()      // direct IS healthy
	psA.directFailStreak = 0
	psA.directWGFailedUntil = time.Time{}
	psA.peerBehindNAT = false
	psA.relayCandidates = map[crypto.Key]relayCandidate{} // no healthy relay -> bestRelayRTT == 0
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	nodeB.mu.Lock()
	modeAfterE := nodeB.peers[nodeA.PublicKey()].linkMode
	relayAfterE := nodeB.peers[nodeA.PublicKey()].activeRelay
	nodeB.mu.Unlock()
	if modeAfterE != "direct" || !relayAfterE.IsZero() {
		t.Fatalf("Defect E regression: failed to exit dead relay immediately -> mode=%s relay=%s", modeAfterE, relayAfterE.Short())
	}
}

// TestStressHardening_HolePunchLoopProof_And_LostPQRespNoSplitBrain verifies:
// 1. MsgHolePunch never triggers a triangle forwarding amplification storm (strict 1-hop + legacy drop + rate limit).
// 2. WireGuard §6.1 two-stage responder activation: if PacketPQResp is lost on the wire, responder keeps its
//    existing active session and WGPairPSK intact (zero split-brain/blackhole), and only activates on first
//    authenticated PacketTransportData frame from the initiator.
func TestStressHardening_HolePunchLoopProof_And_LostPQRespNoSplitBrain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "hard-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        57820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
		PQRekeyIntv:   60 * time.Second,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "hard-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         57821,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
		PQRekeyIntv:    60 * time.Second,
	})

	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "hard-c",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         57822,
		PinnedIP:       "192.168.38.3",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
		PQRekeyIntv:    60 * time.Second,
	})

	waitUntil(t, 10*time.Second, "3-node mesh PQ-1RTT full connectivity", func() bool {
		return len(nodeA.Status().Peers) == 2 && len(nodeB.Status().Peers) == 2 && len(nodeC.Status().Peers) == 2 &&
			nodeA.Status().PQHandshakes >= 2 && nodeB.Status().PQHandshakes >= 2 && nodeC.Status().PQHandshakes >= 2
	})

	// --- 1. HolePunch triangle loop test ---
	// Reset relay rate maps after initial bootstrap convergence, then send BOTH a new 1-hop relay request
	// AND a legacy unflagged MsgHolePunch; verify B forwards strictly once to C and neither C nor A re-forwards!
	for _, n := range []*Engine{nodeA, nodeB, nodeC} {
		n.mu.Lock()
		n.holePunchRelayRate = make(map[string]time.Time)
		n.mu.Unlock()
	}
	nodeA.sendControlToPeer(nodeB.PublicKey(), &ControlMsg{
		Type:              MsgHolePunch,
		TargetPubKey:      nodeC.PublicKey().Base64(),
		TargetEndpoint:    addrA,
		HolePunchRelayReq: true,
	})
	nodeA.sendControlToPeer(nodeB.PublicKey(), &ControlMsg{
		Type:           MsgHolePunch,
		TargetPubKey:   nodeC.PublicKey().Base64(),
		TargetEndpoint: addrA,
	})
	time.Sleep(400 * time.Millisecond)

	nodeA.mu.Lock()
	aRate := len(nodeA.holePunchRelayRate)
	nodeA.mu.Unlock()
	nodeB.mu.Lock()
	bRate := len(nodeB.holePunchRelayRate)
	nodeB.mu.Unlock()
	nodeC.mu.Lock()
	cRate := len(nodeC.holePunchRelayRate)
	nodeC.mu.Unlock()
	if bRate != 1 || cRate != 0 || aRate != 0 {
		t.Fatalf("MsgHolePunch loop detected! expected relay counts A=0 B=1 C=0, got A=%d B=%d C=%d", aRate, bRate, cRate)
	}

	// --- 2. Lost PacketPQResp split-brain protection test (WireGuard §6.1) ---
	nodeB.mu.Lock()
	psAonB := nodeB.peers[nodeA.PublicKey()]
	oldIdxOnB := psAonB.directSession.sess.LocalIndex
	oldPSKOnB := psAonB.wgPairPSK
	nodeB.mu.Unlock()

	cachedBOnA, ok := nodeA.PQKeyStore().GetByWGPub(nodeB.PublicKey())
	if !ok {
		t.Fatalf("nodeA missing cached PQ key for nodeB")
	}
	hsInit, pqInitPkt, err := crypto.NewPQInitiatorHandshake(nodeA.pqID, cachedBOnA, nodeA.netKeys, 777777)
	if err != nil {
		t.Fatalf("NewPQInitiatorHandshake: %v", err)
	}
	// Deliver PacketPQInit directly to nodeB's handler with src=nil so replyFn drops PacketPQResp (simulating wire loss!)
	nodeB.handleNoisePacket(nil, crypto.Key{}, crypto.Key{}, pqInitPkt)

	nodeB.mu.Lock()
	psAonB = nodeB.peers[nodeA.PublicKey()]
	afterLostIdx := psAonB.directSession.sess.LocalIndex
	afterLostPSK := psAonB.wgPairPSK
	var stagedAS *activeSession
	for _, as := range nodeB.sessionsByIdx {
		if as.pendingConfirm && as.sess.RemotePub == nodeA.PublicKey() {
			stagedAS = as
			break
		}
	}
	nodeB.mu.Unlock()

	if afterLostIdx != oldIdxOnB || afterLostPSK != oldPSKOnB {
		t.Fatalf("split-brain regression! Responder prematurely switched session/PSK before confirmation: idx %d->%d pskChanged=%v",
			oldIdxOnB, afterLostIdx, afterLostPSK != oldPSKOnB)
	}
	if stagedAS == nil {
		t.Fatalf("expected responder to stage new session with pendingConfirm=true in sessionsByIdx")
	}

	// Now verify a second handshake that completes full confirmation (PacketPQInit -> PacketPQResp -> TransportData) DOES promote & rotate PSK!
	_, msg2, err := func() (uint32, []byte, error) {
		// Create another valid initiator handshake and run responder through ConsumePQInitAndCreateResp to get msg2
		hs2, init2, err := crypto.NewPQInitiatorHandshake(nodeA.pqID, cachedBOnA, nodeA.netKeys, 777778)
		if err != nil {
			return 0, nil, err
		}
		resp2, respSess, _, initTS2, err := crypto.ConsumePQInitAndCreateResp(nodeB.pqID, nodeB.pqStore, nodeB.netKeys, 888888, init2)
		if err != nil {
			return 0, nil, err
		}
		nodeB.mu.Lock()
		srcA := nodeB.peers[nodeA.PublicKey()].directSession.remoteAddr
		nodeB.mu.Unlock()
		nodeB.stageResponderSession(respSess, srcA, crypto.Key{}, initTS2)
		initSess, _, err := hs2.ConsumePQResp(resp2)
		if err != nil {
			return 0, nil, err
		}
		confirmFrame, _ := encodeControlFrame(&ControlMsg{Type: MsgPing, PingID: 99999})
		confirmPkt := initSess.Encrypt(confirmFrame)
		nodeB.handleNoisePacket(srcA, crypto.Key{}, crypto.Key{}, confirmPkt)
		_ = hsInit
		return respSess.LocalIndex, resp2, nil
	}()
	if err != nil || len(msg2) != crypto.PQRespSize {
		t.Fatalf("confirmation handshake failed: err=%v", err)
	}
	nodeB.mu.Lock()
	promotedIdx := nodeB.peers[nodeA.PublicKey()].directSession.sess.LocalIndex
	promotedPSK := nodeB.peers[nodeA.PublicKey()].wgPairPSK
	nodeB.mu.Unlock()
	if promotedIdx != 888888 || promotedPSK == oldPSKOnB {
		t.Fatalf("responder failed to promote confirmed PQ session: idx=%d (want 888888) pskRotated=%v", promotedIdx, promotedPSK != oldPSKOnB)
	}
}

// TestSingleLayerRawWG_DirectNAT_Relay_And_ConeNAT verifies:
// 1. Single-layer raw WireGuard direct-nat (0x0A, +1B, 0 double crypto) delivers valid WG datagrams
//    and silently drops spoofed packets from unauthenticated source addresses.
// 2. Single-layer raw WireGuard relay (0x0B -> 0x0C, +5B, 0 relay crypto) forwards valid WG datagrams
//    between B and C via Relay A with zero outer decryption/re-encryption.
// 3. Public node talking to WAN NAT peer omits unreachable <nat>:51820 (passive roaming),
//    and Cone NAT vs Symmetric NAT classification works accurately from multi-observer WG endpoints.
func TestSingleLayerRawWG_DirectNAT_Relay_And_ConeNAT(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	fakeWGB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGB.Close()
	fakeWGC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGC.Close()

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "sl-relay-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        58820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "sl-nat-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         uint16(fakeWGB.LocalAddr().(*net.UDPAddr).Port),
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		DisableDirect:  true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})
	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "sl-nat-c",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         uint16(fakeWGC.LocalAddr().(*net.UDPAddr).Port),
		PinnedIP:       "192.168.38.3",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		DisableDirect:  true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})

	var bProxyForC string
	waitUntil(t, 12*time.Second, "B and C negotiate RawWGCap and secret relay circuits via A", func() bool {
		var bReady, cReady bool
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeC.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") && strings.HasPrefix(p.ActiveEndpoint, "127.0.0.1:") {
				bProxyForC = p.ActiveEndpoint
				bReady = true
			}
		}
		for _, p := range nodeC.Status().Peers {
			if p.PublicKey == nodeB.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") {
				cReady = true
			}
		}
		nodeB.mu.Lock()
		capC := nodeB.peers[nodeC.PublicKey()] != nil && nodeB.peers[nodeC.PublicKey()].rawWGCap
		capA := nodeB.peers[nodeA.PublicKey()] != nil && nodeB.peers[nodeA.PublicKey()].rawWGCap
		tcB := nodeB.txRelayCircuits[txRelayCircuitKey{relayPub: nodeA.PublicKey(), destPub: nodeC.PublicKey()}]
		hasCircuitB := tcB != nil && tcB.fwdID != 0
		nodeB.mu.Unlock()
		nodeC.mu.Lock()
		tcC := nodeC.txRelayCircuits[txRelayCircuitKey{relayPub: nodeA.PublicKey(), destPub: nodeB.PublicKey()}]
		hasCircuitC := tcC != nil && tcC.fwdID != 0
		nodeC.mu.Unlock()
		return bReady && cReady && capC && capA && hasCircuitB && hasCircuitC
	})

	// 1. Construct a valid WireGuard Transport Data packet (type=4, len>=32) -> must traverse 1-layer 0x0B -> 0x0C!
	wgTransportPkt := make([]byte, 48)
	wgTransportPkt[0] = 4 // WireGuard Transport Data
	copy(wgTransportPkt[16:], []byte("SINGLE-LAYER-WG-RELAY-TEST-OK!!"))

	cDone := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 1024)
		_ = fakeWGC.SetReadDeadline(time.Now().Add(4 * time.Second))
		n, src, err := fakeWGC.ReadFromUDP(buf)
		if err != nil {
			cDone <- nil
			return
		}
		got := append([]byte(nil), buf[:n]...)
		// Echo back a valid WG Transport Data packet
		reply := make([]byte, 48)
		reply[0] = 4
		copy(reply[16:], []byte("SINGLE-LAYER-WG-REPLY-BACK-OK!!"))
		_, _ = fakeWGC.WriteToUDP(reply, src)
		cDone <- got
	}()

	proxyAddr, _ := net.ResolveUDPAddr("udp4", bProxyForC)
	if _, err := fakeWGB.WriteToUDP(wgTransportPkt, proxyAddr); err != nil {
		t.Fatal(err)
	}
	gotC := <-cDone
	if string(gotC) != string(wgTransportPkt) {
		t.Fatalf("1-layer raw relay B->A->C failed: got %x want %x", gotC, wgTransportPkt)
	}
	buf := make([]byte, 1024)
	_ = fakeWGB.SetReadDeadline(time.Now().Add(4 * time.Second))
	n, _, err := fakeWGB.ReadFromUDP(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "SINGLE-LAYER-WG-REPLY-BACK-OK!!") {
		t.Fatalf("1-layer raw relay C->A->B reply failed: err=%v got=%q", err, string(buf[:n]))
	}
	if nodeA.Status().RelayForwardedPkts < 2 {
		t.Fatalf("expected relay A to forward >=2 single-layer packets, got %d", nodeA.Status().RelayForwardedPkts)
	}

	// 2. Verify unauthenticated spoofed 0x0A packet is silently dropped (even with valid WG header!)
	beforeRx := nodeB.Status().RelayRxPackets
	spoofSrc := &net.UDPAddr{IP: net.ParseIP("198.51.100.99"), Port: 12345}
	spoofRaw0A := make([]byte, crypto.RawDirectWGHdrSize+len(wgTransportPkt))
	spoofRaw0A[0] = crypto.PacketRawDirectWG
	copy(spoofRaw0A[crypto.RawDirectWGHdrSize:], wgTransportPkt)
	nodeB.handleRawDirectWG(spoofSrc, spoofRaw0A)
	if nodeB.Status().RelayRxPackets != beforeRx {
		t.Fatalf("spoofed unauthenticated 0x0A packet must be silently dropped")
	}

	// 3. Verify Public->NAT passive roaming omits unreachable <nat>:51820 AND Cone vs Symmetric NAT detection
	obs1, _, _ := crypto.GenerateKeyPair()
	obs2, _, _ := crypto.GenerateKeyPair()
	portA := nodeA.ActualControlPort()
	nodeA.mu.Lock()
	psB := nodeA.peers[nodeB.PublicKey()]
	psB.directSession.remoteAddr = &net.UDPAddr{IP: net.ParseIP("192.0.2.41"), Port: 5581}
	psB.controlEndpoint = "192.0.2.41:5581"
	psB.peerBehindNAT = true
	nodeA.observedEndpoint = fmt.Sprintf("203.0.113.10:%d", portA) // public non-NAT
	epPublicToNAT := nodeA.computeDirectWGEndpointLocked(psB)
	nodeA.mu.Unlock()

	// Cone NAT: two observers see same external :51820 port
	nodeB.mu.Lock()
	nodeB.recordSelfObservedWGEPLocked(obs1, "192.0.2.41:41234")
	nodeB.recordSelfObservedWGEPLocked(obs2, "192.0.2.41:41234")
	coneSym := nodeB.selfWGSymmetricNAT
	coneEP := nodeB.selfObservedWGEP
	nodeB.mu.Unlock()

	// Symmetric NAT: two observers see different external :51820 ports
	nodeC.mu.Lock()
	nodeC.recordSelfObservedWGEPLocked(obs1, "203.0.113.55:12968")
	nodeC.recordSelfObservedWGEPLocked(obs2, "203.0.113.55:12992")
	symFlag := nodeC.selfWGSymmetricNAT
	symEP := nodeC.selfObservedWGEP
	nodeC.mu.Unlock()

	if epPublicToNAT != "" {
		t.Fatalf("public node must omit Endpoint for WAN NAT peer (passive roaming), got %q", epPublicToNAT)
	}
	if coneSym || coneEP != "192.0.2.41:41234" {
		t.Fatalf("Cone NAT detection failed: sym=%v ep=%q", coneSym, coneEP)
	}
	if !symFlag || symEP != "" {
		t.Fatalf("Symmetric NAT detection failed: sym=%v ep=%q", symFlag, symEP)
	}
}

// TestSecurityHardening_AllAuditFixes validates all P0/P1/P2/P3 security audit fixes at the Engine layer:
//   - P0 #2: Rejects Hostname/Endpoint INI newline injection at ingress and registry layers.
//   - P1 #3: Rejects spoofed 0x0A/0x0B/0x0C packets even from exact victim src IP:Port (8B session MAC + zero state mutation).
//   - P1 #4: Drops loopback/private external discovery candidates when AllowPrivateDiscovery=false.
//   - P1 #5: Isolates Phase 0 bootstrap from Engine.peers (never overwrites ps.pqKeyID/endpoints),
//            enforces CheckIPPin even for zero PQKeyID, and validates PacketPQNeedBootstrap responderPQID & src.
//   - P2 #6: RelayProxyManager strictly enforces src.Port == localWGPort (local non-privileged user cannot hijack).
//   - P2 #7: Enforces per-peer strictly monotonic TAI64N and >=5m seenEph retention.
//   - P2 #8: Strict LANEndpoints (private IPv4 only, <=8), forbids DNS/loopback in Gossip & HolePunch,
//            and defeats single-peer OccupiedIPs subnet exhaustion.
//   - P3 #11: Socket is 0600 inside 0700 StateDir.
func TestSecurityHardening_AllAuditFixes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	fakeWGA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGA.Close()
	wgPortA := uint16(fakeWGA.LocalAddr().(*net.UDPAddr).Port)

	dirA := t.TempDir()
	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "sec-a",
		StateDir:      dirA,
		ControlPort:   0,
		WGPort:        wgPortA,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeBCtx, cancelNodeB := context.WithCancel(ctx)
	defer cancelNodeB()
	nodeB := startNode(t, nodeBCtx, Config{
		PSK:            psk,
		Hostname:       "sec-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         59821,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})

	waitUntil(t, 10*time.Second, "sec-a and sec-b complete PQ-1RTT handshake", func() bool {
		for _, p := range nodeA.Status().Peers {
			if p.PublicKey == nodeB.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.DirectReachable {
				return true
			}
		}
		return false
	})
	// Stop nodeB after initial handshake so background MsgRegister/MsgPong packets cannot race
	// the deterministic spoofed-raw-WG lastSeen invariance check below.
	cancelNodeB()
	time.Sleep(150 * time.Millisecond)

	// --- P3 #11: Verify StateDir 0700 and Unix socket 0600 (POSIX filesystems) ---
	if runtime.GOOS != "windows" {
		if stDir, err := os.Stat(dirA); err == nil {
			if stDir.Mode().Perm() != 0o700 {
				t.Fatalf("expected StateDir mode 0700, got %o", stDir.Mode().Perm())
			}
		}
		if stSock, err := os.Stat(dirA + "/wg-mesh.sock"); err == nil {
			if stSock.Mode().Perm() != 0o600 {
				t.Fatalf("expected socket mode 0600, got %o", stSock.Mode().Perm())
			}
		}
	}

	// --- P0 #2: Hostname & Endpoint INI injection rejected at ingress ---
	_, evilPub, _ := crypto.GenerateKeyPair()
	evilPQID, _ := crypto.GeneratePSK()
	nodeA.handleControlMsg(evilPub, evilPQID, &net.UDPAddr{IP: net.ParseIP("198.51.100.44"), Port: 51821}, crypto.Key{}, &ControlMsg{
		Type:     MsgRegister,
		IP:       "192.168.38.44",
		Hostname: "bad\n[Peer]\nAllowedIPs = 0.0.0.0/0",
		WGPort:   51820,
	})
	if _, ok := nodeA.Registry().GetByIP("192.168.38.44"); ok {
		t.Fatalf("P0 #2 regression: newline-injected Hostname must be rejected from registration")
	}
	// Endpoint with port-trailing newline must fail isPublicWANEndpoint
	if nodeA.isPublicWANEndpoint("198.51.100.44:51820\nAllowedIPs = 0.0.0.0/0") {
		t.Fatalf("P0 #2 regression: isPublicWANEndpoint accepted trailing newline")
	}

	// --- P1 #3: Explicit Relay Circuit + Secret Rotating 32-bit CircuitID (+5B zero-MAC) & Strict src IP:Port ---
	nodeA.mu.Lock()
	psB := nodeA.peers[nodeB.PublicKey()]
	realSrcB := psB.directSession.remoteAddr
	psB.linkMode = "direct"
	psB.directWGFailedUntil = time.Time{}
	psB.activeRelay = crypto.Key{}
	oldLastSeenB := psB.lastSeen
	nodeA.mu.Unlock()

	wgDummy := make([]byte, 48)
	wgDummy[0] = 4 // WG transport
	copy(wgDummy[16:], []byte("SPOOFED-WG-DATA-PACKET-BAD-CID!"))

	beforeDroppedMAC := nodeA.Status().DroppedInvalidMAC
	beforeRx := nodeA.Status().RelayRxPackets
	beforeFwd := nodeA.Status().RelayForwardedPkts
	unknownSrc := &net.UDPAddr{IP: net.ParseIP("198.51.100.88"), Port: 44444}

	// 1. Spoofed 0x0A (+1B) from unknown source must be dropped; from realSrcB must NEVER mutate linkMode/backoff/lastSeen!
	spoof0A := make([]byte, crypto.RawDirectWGHdrSize+len(wgDummy))
	spoof0A[0] = crypto.PacketRawDirectWG
	copy(spoof0A[crypto.RawDirectWGHdrSize:], wgDummy)
	nodeA.handleRawDirectWG(unknownSrc, spoof0A)
	if nodeA.Status().RelayRxPackets != beforeRx {
		t.Fatalf("P1 #3 regression: 0x0A from unknown source must be dropped")
	}
	nodeA.handleRawDirectWG(realSrcB, spoof0A)

	// 2. Spoofed 0x0B (+5B) with unknown/guessed CircuitID even from exact authenticated peer src IP:Port MUST fail!
	forged0B := make([]byte, crypto.RawRelayWGHdrSize+len(wgDummy))
	forged0B[0] = crypto.PacketRawRelayFwd
	binary.LittleEndian.PutUint32(forged0B[1:5], 0xDEADBEEF)
	copy(forged0B[crypto.RawRelayWGHdrSize:], wgDummy)
	nodeA.handleRawRelayFwd(realSrcB, forged0B)

	// 3. Even with a real hosted CircuitID, 0x0B from a MISMATCHED source IP:Port MUST fail (strict src IP:Port binding)!
	_, dummyDestPub, _ := crypto.GenerateKeyPair()
	nodeA.mu.Lock()
	testHosted := &hostedRelayCircuit{
		srcPub:     nodeB.PublicKey(),
		destPub:    dummyDestPub,
		prevHopPub: nodeB.PublicKey(),
		nextHopPub: dummyDestPub,
		outTag:     crypto.PacketRawRelayDlv,
		fwdID:      0x12345678,
		outID:      0x87654321,
		createdAt:  time.Now(),
		rotatedAt:  time.Now(),
		expiresAt:  time.Now().Add(time.Minute),
	}
	nodeA.hostedCircuits[relayCircuitKey{srcPub: nodeB.PublicKey(), destPub: dummyDestPub}] = testHosted
	nodeA.hostedCircuitByFwdID[0x12345678] = testHosted
	nodeA.mu.Unlock()

	wrongSrc0B := make([]byte, crypto.RawRelayWGHdrSize+len(wgDummy))
	wrongSrc0B[0] = crypto.PacketRawRelayFwd
	binary.LittleEndian.PutUint32(wrongSrc0B[1:5], 0x12345678)
	copy(wrongSrc0B[crypto.RawRelayWGHdrSize:], wgDummy)
	nodeA.handleRawRelayFwd(unknownSrc, wrongSrc0B)

	// 4. Burst of relayCircuitMissLimit invalid 0x0B guesses from realSrcB triggers forced secret CircuitID rotation!
	for i := 0; i < relayCircuitMissLimit; i++ {
		nodeA.handleRawRelayFwd(realSrcB, forged0B)
	}
	nodeA.mu.Lock()
	rotatedFwdID := testHosted.fwdID
	delete(nodeA.hostedCircuits, relayCircuitKey{srcPub: nodeB.PublicKey(), destPub: dummyDestPub})
	delete(nodeA.hostedCircuitByFwdID, rotatedFwdID)
	delete(nodeA.hostedCircuitByFwdID, 0x12345678)
	nodeA.mu.Unlock()
	if rotatedFwdID == 0x12345678 {
		t.Fatalf("P1 #3 regression: burst of %d invalid 0x0B CircuitID misses must trigger forced rotation", relayCircuitMissLimit)
	}

	// 5. Spoofed 0x0C (+5B) with unbound dlvCircuitID must be dropped and NEVER mutate relay state!
	spoof0C := make([]byte, crypto.RawRelayWGHdrSize+len(wgDummy))
	spoof0C[0] = crypto.PacketRawRelayDlv
	binary.LittleEndian.PutUint32(spoof0C[1:5], 0xCAFEBABE)
	copy(spoof0C[crypto.RawRelayWGHdrSize:], wgDummy)
	rxBefore0C := nodeA.Status().RelayRxPackets
	nodeA.handleRawRelayDlv(unknownSrc, spoof0C)
	nodeA.handleRawRelayDlv(realSrcB, spoof0C)
	if nodeA.Status().RelayRxPackets != rxBefore0C {
		t.Fatalf("P1 #3 regression: 0x0C with unbound dlvCircuitID must be silently dropped")
	}

	nodeA.mu.Lock()
	modeAfterSpoof := nodeA.peers[nodeB.PublicKey()].linkMode
	backoffAfterSpoof := nodeA.peers[nodeB.PublicKey()].directWGFailedUntil
	relayAfterSpoof := nodeA.peers[nodeB.PublicKey()].activeRelay
	lastSeenAfterSpoof := nodeA.peers[nodeB.PublicKey()].lastSeen
	nodeA.mu.Unlock()

	if nodeA.Status().DroppedInvalidMAC < beforeDroppedMAC+2 {
		t.Fatalf("P1 #3 regression: invalid 0x0B CircuitID/src must increment DroppedInvalidMAC (before=%d after=%d)",
			beforeDroppedMAC, nodeA.Status().DroppedInvalidMAC)
	}
	if nodeA.Status().RelayForwardedPkts != beforeFwd {
		t.Fatalf("P1 #3 regression: forged 0x0B relay packet must NEVER be forwarded")
	}
	if modeAfterSpoof != "direct" || !backoffAfterSpoof.IsZero() || !relayAfterSpoof.IsZero() || !lastSeenAfterSpoof.Equal(oldLastSeenB) {
		t.Fatalf("P1 #3 regression: spoofed raw WG mutated peer state: mode=%s backoff=%v relay=%s lastSeenChanged=%v",
			modeAfterSpoof, backoffAfterSpoof, relayAfterSpoof.Short(), !lastSeenAfterSpoof.Equal(oldLastSeenB))
	}

	// --- P1 #4: External discovery rejects loopback & private IPs when AllowPrivateDiscovery=false ---
	prodNode, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "prod-strict",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                59829,
		PinnedIP:              "192.168.38.9",
		DryRunWG:              true,
		AllowPrivateDiscovery: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	prodNode.onCandidateDiscovered(netip.MustParseAddrPort("127.0.0.1:51821"), "dht")
	prodNode.onCandidateDiscovered(netip.MustParseAddrPort("192.168.1.50:51821"), "dht")
	prodNode.onCandidateDiscovered(netip.MustParseAddrPort("10.0.0.5:51821"), "tracker:test")
	prodNode.mu.Lock()
	candLen := len(prodNode.candidates)
	prodNode.mu.Unlock()
	if candLen != 0 {
		t.Fatalf("P1 #4 regression: production discovery must filter loopback/private IPs, got %d candidates", candLen)
	}

	// --- P1 #5: Phase 0 isolation (must NOT overwrite Engine.peers[victim].pqKeyID) & PacketPQNeedBootstrap check ---
	origBPQID := nodeB.PQKeyID()
	fakeSpoofPQID, _ := crypto.GeneratePSK()
	fakeBootSess := &crypto.TransportSession{
		LocalIndex:    919191,
		RemoteIndex:   919192,
		RemotePub:     nodeB.PublicKey(), // claiming victim B's WGPub!
		RemotePQKeyID: fakeSpoofPQID,     // bogus PQKeyID!
		IsBootstrap:   true,
		CreatedAt:     time.Now(),
	}
	nodeA.installBootstrapSession(fakeBootSess, &net.UDPAddr{IP: net.ParseIP("198.51.100.77"), Port: 51821}, crypto.Key{})
	nodeA.mu.Lock()
	afterBootPQID := nodeA.peers[nodeB.PublicKey()].pqKeyID
	afterBootCtrl := nodeA.peers[nodeB.PublicKey()].controlEndpoint
	_, hasIsolatedBoot := nodeA.bootSessions[919191]
	nodeA.mu.Unlock()
	if afterBootPQID != origBPQID {
		t.Fatalf("P1 #5 regression: Phase 0 bootstrap overwrote peer pqKeyID! got=%s want=%s", afterBootPQID.Short(), origBPQID.Short())
	}
	if afterBootCtrl == "198.51.100.77:51821" {
		t.Fatalf("P1 #5 regression: Phase 0 bootstrap overwrote peer controlEndpoint!")
	}
	if !hasIsolatedBoot {
		t.Fatalf("expected Phase 0 bootstrap session to live in isolated bootSessions map")
	}

	// Verify CheckIPPin rejects zero PQKeyID when IP pin is set
	pinKey, _ := crypto.GeneratePSK()
	nodeA.PQKeyStore().PinIP("192.168.38.77", pinKey)
	_, pinAttackerPub, _ := crypto.GenerateKeyPair()
	nodeA.handleControlMsg(pinAttackerPub, crypto.Key{}, &net.UDPAddr{IP: net.ParseIP("198.51.100.78"), Port: 51821}, crypto.Key{}, &ControlMsg{
		Type:     MsgRegister,
		IP:       "192.168.38.77",
		Hostname: "pin-bypass",
		WGPort:   51820,
	})
	if _, ok := nodeA.Registry().GetByIP("192.168.38.77"); ok {
		t.Fatalf("P1 #5 regression: zero PQKeyID bypassed --peer-pq-key IP pin!")
	}

	// Verify PacketPQNeedBootstrap with wrong responderPQID is rejected and keeps pendingPQFull intact!
	cachedB, _ := nodeA.PQKeyStore().GetByWGPub(nodeB.PublicKey())
	hsTest, _, err := crypto.NewPQInitiatorHandshake(nodeA.pqID, cachedB, nodeA.netKeys, 777123)
	if err != nil {
		t.Fatal(err)
	}
	nodeA.mu.Lock()
	nodeA.pendingPQFull[777123] = &pendingPQHandshake{
		hs:         hsTest,
		remoteAddr: realSrcB,
		targetPub:  nodeB.PublicKey(),
		createdAt:  time.Now(),
	}
	nodeA.mu.Unlock()
	wrongResponderID, _ := crypto.GeneratePSK()
	spoofNeedBoot := crypto.BuildPQNeedBootstrap(777123, wrongResponderID, nodeA.netKeys.MAC1Key)
	nodeA.handleNoisePacket(realSrcB, crypto.Key{}, crypto.Key{}, spoofNeedBoot)
	nodeA.mu.Lock()
	_, stillPending := nodeA.pendingPQFull[777123]
	delete(nodeA.pendingPQFull, 777123)
	nodeA.mu.Unlock()
	if !stillPending {
		t.Fatalf("P1 #5 regression: PacketPQNeedBootstrap with mismatched responderPQID aborted pending Phase 1 handshake!")
	}

	// --- P2 #6: RelayProxyManager strictly enforces src.Port == localWGPort ---
	proxyEP, err := nodeA.relays.GetOrCreate(nodeB.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr, _ := net.ResolveUDPAddr("udp4", proxyEP)
	unprivConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer unprivConn.Close()
	beforeDropSrc := nodeA.relays.DroppedInvalidSource.Load()
	beforeTx := nodeA.relays.TxPackets.Load()
	_, _ = unprivConn.WriteToUDP(wgDummy, proxyAddr)
	waitUntil(t, 2*time.Second, "RelayProxyManager drops non-WG local port packet", func() bool {
		return nodeA.relays.DroppedInvalidSource.Load() > beforeDropSrc
	})
	if nodeA.relays.TxPackets.Load() != beforeTx {
		t.Fatalf("P2 #6 regression: unprivileged local port hijacked RelayProxyManager outbound traffic!")
	}

	// --- P2 #7: seenEph retained at 4m (inside 4m TAI64N window) and cleaned at >5m ---
	ephKey, _ := crypto.GeneratePSK()
	nodeA.mu.Lock()
	nodeA.seenEph[ephKey] = time.Now().Add(-4 * time.Minute)
	nodeA.mu.Unlock()
	nodeA.cleanupExpired()
	nodeA.mu.Lock()
	_, stillSeenAt4m := nodeA.seenEph[ephKey]
	nodeA.seenEph[ephKey] = time.Now().Add(-6 * time.Minute)
	nodeA.mu.Unlock()
	if !stillSeenAt4m {
		t.Fatalf("P2 #7 regression: seenEph expired before 5 minutes (replay window gap!)")
	}
	nodeA.cleanupExpired()
	nodeA.mu.Lock()
	_, seenAt6m := nodeA.seenEph[ephKey]
	nodeA.mu.Unlock()
	if seenAt6m {
		t.Fatalf("expected seenEph older than 5m to be cleaned up")
	}

	// --- P2 #8: LANEndpoints validation (private IPv4 only, max 8) & OccupiedIPs single-peer flood defense ---
	nodeA.mu.Lock()
	psTest := &peerState{}
	badAndMany := []string{
		"evil.example.com:51821",
		"127.0.0.1:51821",
		"203.0.113.10:51821",
		"192.168.38.5:51821", // overlay subnet excluded
		"192.168.1.10:51821", "192.168.1.11:51821", "192.168.1.12:51821", "192.168.1.13:51821",
		"192.168.1.14:51821", "192.168.1.15:51821", "192.168.1.16:51821", "192.168.1.17:51821",
		"192.168.1.18:51821", "192.168.1.19:51821",
	}
	nodeA.mergeLANEndpointsLocked(psTest, badAndMany)
	lanCount := len(psTest.lanEndpoints)
	lanCopy := append([]string(nil), psTest.lanEndpoints...)
	nodeA.mu.Unlock()
	if lanCount != maxLANEndpointsPerPeer {
		t.Fatalf("P2 #8 regression: expected exactly %d valid private LAN endpoints, got %d (%v)", maxLANEndpointsPerPeer, lanCount, lanCopy)
	}
	for _, ep := range lanCopy {
		if !strings.HasPrefix(ep, "192.168.1.") {
			t.Fatalf("P2 #8 regression: invalid LAN endpoint accepted: %q", ep)
		}
	}

	// Single-peer OccupiedIPs flood must NOT starve assignSmallestFreeLocalIP!
	floodNode, err := NewEngine(Config{
		PSK:         psk,
		Hostname:    "flood-victim",
		StateDir:    t.TempDir(),
		ControlPort: 0,
		WGPort:      59830,
		DryRunWG:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	allHostIPs := make([]string, 0, 254)
	for i := 1; i <= 254; i++ {
		allHostIPs = append(allHostIPs, fmt.Sprintf("192.168.38.%d", i))
	}
	floodNode.mu.Lock()
	floodNode.recordOccupiedIPsLocked(evilPub, allHostIPs)
	floodNode.mu.Unlock()
	if err := floodNode.assignSmallestFreeLocalIP(); err != nil {
		t.Fatalf("P2 #8 regression: single malicious peer OccupiedIPs flood starved IP assignment: %v", err)
	}
}

func TestSecurityHardening_ReauditRound1Fixes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := crypto.GeneratePSK()
	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "ra-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        59911,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "ra-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         59912,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})
	waitUntil(t, 12*time.Second, "ra-a and ra-b complete PQ-1RTT handshake", func() bool {
		aOK, bOK := false, false
		for _, p := range nodeA.Status().Peers {
			if p.PublicKey == nodeB.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.DirectReachable {
				aOK = true
			}
		}
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.DirectReachable {
				bOK = true
			}
		}
		return aOK && bOK
	})

	// =========================================================================
	// 1. [P1 #1] Gossip flood of 512 random pubkeys must NOT starve new peers,
	//    stale unregistered gossip peers must expire in cleanupExpired(),
	//    and FrameRelayWGDeliver / FrameDirectWG must NEVER nil-panic even when
	//    e.peers is completely full of non-evictable peers!
	// =========================================================================
	srcA := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(nodeA.ActualControlPort())}
	for batch := 0; batch < 18; batch++ {
		gpList := make([]GossipPeer, 0, 32)
		for i := 0; i < 32; i++ {
			_, randPub, _ := crypto.GenerateKeyPair()
			gpList = append(gpList, GossipPeer{
				PublicKey: randPub.Base64(),
				Hostname:  fmt.Sprintf("gossip-%d-%d", batch, i),
			})
		}
		nodeB.handleControlMsg(nodeA.PublicKey(), nodeA.pqID.PQKeyID, srcA, crypto.Key{}, &ControlMsg{
			Type:  MsgPeerExchange,
			Peers: gpList,
		})
	}
	nodeB.mu.Lock()
	peersAfterFlood := len(nodeB.peers)
	nodeB.mu.Unlock()
	if peersAfterFlood > maxPeers {
		t.Fatalf("e.peers exceeded maxPeers (%d > %d)", peersAfterFlood, maxPeers)
	}

	// Even with e.peers full at 512, a brand-new legitimate peer MUST still get a slot by evicting
	// an unregistered session-less gossip peer!
	_, legitNewPub, _ := crypto.GenerateKeyPair()
	nodeB.mu.Lock()
	psLegit := nodeB.getOrCreatePeerLocked(legitNewPub)
	nodeB.mu.Unlock()
	if psLegit == nil {
		t.Fatalf("P1 #1 regression: malicious Gossip permanently blocked new legitimate peer from e.peers")
	}

	// Age all unregistered gossip peers past unregisteredPeerTTL and verify cleanupExpired() removes them.
	nodeB.mu.Lock()
	for pk, ps := range nodeB.peers {
		if pk != nodeA.PublicKey() {
			ps.createdAt = time.Now().Add(-10 * time.Minute)
			ps.lastSeen = time.Time{}
		}
	}
	nodeB.mu.Unlock()
	nodeB.cleanupExpired()
	nodeB.mu.Lock()
	remainingAfterCleanup := len(nodeB.peers)
	nodeB.mu.Unlock()
	if remainingAfterCleanup != 1 {
		t.Fatalf("expected cleanupExpired to purge all stale unregistered gossip peers, remaining=%d", remainingAfterCleanup)
	}

	// Test nil-safety of FrameRelayWGDeliver and FrameDirectWG when e.peers is FULL of non-evictable peers!
	fullNode, err := NewEngine(Config{
		PSK:         psk,
		Hostname:    "full-node",
		StateDir:    t.TempDir(),
		ControlPort: 0,
		WGPort:      59915,
		DryRunWG:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Pre-register a legitimate peer in reg (NOT yet in fullNode.peers)
	_, targetPub, _ := crypto.GenerateKeyPair()
	_, _, _ = fullNode.reg.Register("192.168.38.99", targetPub, "target-peer", 51820, "", "", false)
	// Fill fullNode.peers with maxPeers non-evictable (ip != "") entries so getOrCreatePeerLocked(targetPub) returns nil!
	fullNode.mu.Lock()
	for i := 0; i < maxPeers; i++ {
		_, rp, _ := crypto.GenerateKeyPair()
		fullNode.peers[rp] = &peerState{
			pubKey:          rp,
			ip:              fmt.Sprintf("10.0.%d.%d", i/250, (i%250)+1),
			createdAt:       time.Now(),
			pendingPings:    make(map[uint64]time.Time),
			relayCandidates: make(map[crypto.Key]relayCandidate),
			observedWGEPBy:  make(map[crypto.Key]observedWGEPEntry),
		}
	}
	fullNode.mu.Unlock()

	wgPayload := make([]byte, 32)
	wgPayload[0] = 0x04
	// Must NOT panic on FrameRelayWGDeliver when getOrCreatePeerLocked returns nil!
	relayDeliverFrame := encodeRelayFrame(FrameRelayWGDeliver, targetPub, wgPayload)
	fullNode.handleTransportFrame(nodeA.PublicKey(), nodeA.pqID.PQKeyID, srcA, crypto.Key{}, relayDeliverFrame)
	// Must NOT panic on FrameDirectWG when getOrCreatePeerLocked returns nil!
	directWGFrame := append([]byte{FrameDirectWG}, wgPayload...)
	fullNode.handleTransportFrame(targetPub, crypto.Key{}, srcA, crypto.Key{}, directWGFrame)

	// Verify FrameDirectWG arriving via relay (non-zero viaRelay) is strictly ignored and does NOT mutate linkMode!
	nodeB.mu.Lock()
	nodeB.peers[nodeA.PublicKey()].linkMode = "direct"
	nodeB.mu.Unlock()
	_, dummyRelayPub, _ := crypto.GenerateKeyPair()
	nodeB.handleTransportFrame(nodeA.PublicKey(), nodeA.pqID.PQKeyID, nil, dummyRelayPub, directWGFrame)
	nodeB.mu.Lock()
	modeAfterRelayedDirectWG := nodeB.peers[nodeA.PublicKey()].linkMode
	nodeB.mu.Unlock()
	if modeAfterRelayedDirectWG != "direct" {
		t.Fatalf("P1 #1 regression: FrameDirectWG with non-zero viaRelay mutated linkMode to %q", modeAfterRelayedDirectWG)
	}

	// =========================================================================
	// 2. [P1 #2] Forged PacketPQInit with now+115s claiming nodeA's PQKeyID
	//    MUST NOT advance lastHandshakeTS[nodeA] or block nodeA's real handshake;
	//    once nodeA confirms a real handshake, <= committedTS replay IS rejected!
	// =========================================================================
	cachedBOnA, ok := nodeA.pqStore.GetByWGPub(nodeB.PublicKey())
	if !ok {
		t.Fatalf("nodeA missing cached PQ PK for nodeB")
	}
	// Attacker knows mesh PSK and nodeA's public 32B PQKeyID, but NOT nodeA's McEliece SK or X25519 WGPriv!
	atkPriv, atkPub, _ := crypto.GenerateKeyPair()
	spoofedIdentity := &crypto.PQIdentity{
		WGPriv:  atkPriv,
		WGPub:   atkPub,
		PQKeyID: nodeA.pqID.PQKeyID, // impersonating victim nodeA!
	}
	futureTS := crypto.TAI64N(time.Now().Add(115 * time.Second))
	_, forgedInit, err := crypto.NewPQInitiatorHandshakeAt(spoofedIdentity, cachedBOnA, nodeB.netKeys, 991001, futureTS)
	if err != nil {
		t.Fatalf("build forged future PacketPQInit: %v", err)
	}
	nodeB.mu.Lock()
	beforeTS := nodeB.lastHandshakeTS[nodeA.pqID.PQKeyID]
	nodeB.mu.Unlock()

	nodeB.handleNoisePacket(srcA, crypto.Key{}, crypto.Key{}, forgedInit)

	nodeB.mu.Lock()
	afterForgedTS := nodeB.lastHandshakeTS[nodeA.pqID.PQKeyID]
	nodeB.mu.Unlock()
	if afterForgedTS == futureTS || afterForgedTS != beforeTS {
		t.Fatalf("P1 #2 regression: unconfirmed forged PacketPQInit(+115s) poisoned lastHandshakeTS!")
	}

	// Now real nodeA performs a legitimate Phase 1 handshake at current time (strictly < futureTS) and confirms it!
	legitTS := crypto.NextTAI64N()
	hsLegit, legitInit, err := crypto.NewPQInitiatorHandshakeAt(nodeA.pqID, cachedBOnA, nodeA.netKeys, 991002, legitTS)
	if err != nil {
		t.Fatalf("build legit PacketPQInit: %v", err)
	}
	respLegit, respSessLegit, _, gotLegitTS, err := crypto.ConsumePQInitAndCreateResp(nodeB.pqID, nodeB.pqStore, nodeB.netKeys, 991003, legitInit)
	if err != nil {
		t.Fatalf("ConsumePQInitAndCreateResp: %v", err)
	}
	nodeB.mu.Lock()
	validBeforeCommit := nodeB.isHandshakeTSValidLocked(nodeA.pqID.PQKeyID, gotLegitTS)
	nodeB.mu.Unlock()
	if !validBeforeCommit {
		t.Fatalf("P1 #2 regression: forged +115s PacketPQInit blocked victim's legitimate Phase 1 handshake!")
	}
	nodeB.stageResponderSession(respSessLegit, srcA, crypto.Key{}, gotLegitTS)
	initSessLegit, _, err := hsLegit.ConsumePQResp(respLegit)
	if err != nil {
		t.Fatalf("ConsumePQResp: %v", err)
	}
	confirmFrame, _ := encodeControlFrame(&ControlMsg{Type: MsgPing, PingID: 77777})
	nodeB.handleNoisePacket(srcA, crypto.Key{}, crypto.Key{}, initSessLegit.Encrypt(confirmFrame))

	nodeB.mu.Lock()
	committedTS := nodeB.lastHandshakeTS[nodeA.pqID.PQKeyID]
	nodeB.mu.Unlock()
	if committedTS != gotLegitTS {
		t.Fatalf("expected confirmed handshake to commit lastHandshakeTS")
	}

	// Now a subsequent PacketPQInit with timestamp <= committedTS (and fresh ephemeral key!) MUST be rejected!
	_, staleTSInit, err := crypto.NewPQInitiatorHandshakeAt(nodeA.pqID, cachedBOnA, nodeA.netKeys, 991004, gotLegitTS)
	if err != nil {
		t.Fatal(err)
	}
	beforeReplayDrop := nodeB.droppedReplay.Load()
	nodeB.handleNoisePacket(srcA, crypto.Key{}, crypto.Key{}, staleTSInit)
	if nodeB.droppedReplay.Load() <= beforeReplayDrop {
		t.Fatalf("expected confirmed monotonic lastHandshakeTS to reject <= timestamp PacketPQInit")
	}

	// =========================================================================
	// 3. [P2 #3] Forged MAC1-valid PacketPQResp & PacketPQBootstrapResp arriving
	//    first MUST NOT delete pendingPQFull/pendingPQBoot or break the real response,
	//    and cleanupExpired() MUST Zero() timed-out pending handshakes!
	// =========================================================================
	realSrcB := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(nodeB.ActualControlPort())}
	// If nodeA already upgraded nodeB to a healthy LAN endpoint, reuse that endpoint so
	// installSessionWithModeOn does not legitimately reject a LAN->loopback downgrade.
	nodeA.mu.Lock()
	if psB := nodeA.peers[nodeB.PublicKey()]; psB != nil && psB.directSession != nil && psB.directSession.remoteAddr != nil {
		realSrcB = &net.UDPAddr{
			IP:   append(net.IP(nil), psB.directSession.remoteAddr.IP...),
			Port: psB.directSession.remoteAddr.Port,
		}
	}
	nodeA.mu.Unlock()

	// 3a. Phase 0 (pendingPQBoot)
	bsA, bootInit, err := crypto.NewPQBootstrapInitiator(nodeA.pqID, nodeA.netKeys, 992001)
	if err != nil {
		t.Fatal(err)
	}
	realBootResp, _, _, err := crypto.ConsumePQBootstrapInit(nodeB.pqID, nodeB.netKeys, 992002, bootInit)
	if err != nil {
		t.Fatal(err)
	}
	forgedBootResp := append([]byte(nil), realBootResp...)
	forgedBootResp[len(forgedBootResp)-crypto.MAC1Size-1] ^= 0xAA
	macBoot := crypto.ComputePQMAC1(nodeA.netKeys.MAC1Key, forgedBootResp[:len(forgedBootResp)-crypto.MAC1Size])
	copy(forgedBootResp[len(forgedBootResp)-crypto.MAC1Size:], macBoot[:])

	nodeA.mu.Lock()
	nodeA.pendingPQBoot[992001] = &pendingPQBootstrap{
		bs:         bsA,
		remoteAddr: realSrcB,
		targetPub:  nodeB.PublicKey(),
		createdAt:  time.Now(),
	}
	nodeA.mu.Unlock()
	// Forged response arrives first -> must be dropped WITHOUT removing pendingPQBoot[992001]
	nodeA.handleNoisePacket(realSrcB, crypto.Key{}, crypto.Key{}, forgedBootResp)
	nodeA.mu.Lock()
	_, bootStillPending := nodeA.pendingPQBoot[992001]
	nodeA.mu.Unlock()
	if !bootStillPending {
		t.Fatalf("P2 #3 regression: forged MAC1-valid PacketPQBootstrapResp deleted pendingPQBoot entry!")
	}
	// Real response arrives next -> must succeed and remove pendingPQBoot[992001]
	nodeA.handleNoisePacket(realSrcB, crypto.Key{}, crypto.Key{}, realBootResp)
	nodeA.mu.Lock()
	_, bootAfterReal := nodeA.pendingPQBoot[992001]
	nodeA.mu.Unlock()
	if bootAfterReal {
		t.Fatalf("expected real PacketPQBootstrapResp to succeed and clean up pendingPQBoot[992001]")
	}

	// 3b. Phase 1 (pendingPQFull)
	hsA, pqInit2, err := crypto.NewPQInitiatorHandshake(nodeA.pqID, cachedBOnA, nodeA.netKeys, 993001)
	if err != nil {
		t.Fatal(err)
	}
	realPQResp2, _, _, _, err := crypto.ConsumePQInitAndCreateResp(nodeB.pqID, nodeB.pqStore, nodeB.netKeys, 993002, pqInit2)
	if err != nil {
		t.Fatal(err)
	}
	forgedPQResp2 := append([]byte(nil), realPQResp2...)
	forgedPQResp2[len(forgedPQResp2)-crypto.MAC1Size-1] ^= 0x55
	macFull := crypto.ComputePQMAC1(nodeA.netKeys.MAC1Key, forgedPQResp2[:len(forgedPQResp2)-crypto.MAC1Size])
	copy(forgedPQResp2[len(forgedPQResp2)-crypto.MAC1Size:], macFull[:])

	nodeA.mu.Lock()
	if psB := nodeA.peers[nodeB.PublicKey()]; psB != nil && psB.directSession != nil && psB.directSession.remoteAddr != nil {
		realSrcB = &net.UDPAddr{
			IP:   append(net.IP(nil), psB.directSession.remoteAddr.IP...),
			Port: psB.directSession.remoteAddr.Port,
		}
	}
	nodeA.pendingPQFull[993001] = &pendingPQHandshake{
		hs:         hsA,
		remoteAddr: realSrcB,
		targetPub:  nodeB.PublicKey(),
		createdAt:  time.Now(),
	}
	nodeA.mu.Unlock()
	// Forged response arrives first -> must NOT delete or corrupt pendingPQFull[993001]
	nodeA.handleNoisePacket(realSrcB, crypto.Key{}, crypto.Key{}, forgedPQResp2)
	nodeA.mu.Lock()
	_, fullStillPending := nodeA.pendingPQFull[993001]
	nodeA.mu.Unlock()
	if !fullStillPending {
		t.Fatalf("P2 #3 regression: forged MAC1-valid PacketPQResp deleted pendingPQFull entry!")
	}
	// Real response arrives next -> must succeed and install session!
	nodeA.handleNoisePacket(realSrcB, crypto.Key{}, crypto.Key{}, realPQResp2)
	nodeA.mu.Lock()
	_, fullAfterReal := nodeA.pendingPQFull[993001]
	_, hasSession := nodeA.sessionsByIdx[993001]
	nodeA.mu.Unlock()
	if fullAfterReal || !hasSession {
		t.Fatalf("expected real PacketPQResp to succeed after forged response (stillPending=%v hasSession=%v)", fullAfterReal, hasSession)
	}

	// 3c. Expired pendingPQBoot / pendingPQFull are Zero()'d by cleanupExpired()
	bsExp, _, err := crypto.NewPQBootstrapInitiator(nodeA.pqID, nodeA.netKeys, 994001)
	if err != nil {
		t.Fatal(err)
	}
	hsExp, _, err := crypto.NewPQInitiatorHandshake(nodeA.pqID, cachedBOnA, nodeA.netKeys, 994002)
	if err != nil {
		t.Fatal(err)
	}
	nodeA.mu.Lock()
	nodeA.pendingPQBoot[994001] = &pendingPQBootstrap{bs: bsExp, createdAt: time.Now().Add(-1 * time.Minute)}
	nodeA.pendingPQFull[994002] = &pendingPQHandshake{hs: hsExp, createdAt: time.Now().Add(-1 * time.Minute)}
	nodeA.mu.Unlock()
	nodeA.cleanupExpired()
	if _, _, err := bsExp.ConsumePQBootstrapResp(realBootResp); err == nil {
		t.Fatalf("expected timed-out pendingPQBoot to be zeroed by cleanupExpired()")
	}
	if _, _, err := hsExp.ConsumePQResp(realPQResp2); err == nil {
		t.Fatalf("expected timed-out pendingPQFull to be zeroed by cleanupExpired()")
	}
}

func TestTransportAndDiscoveryOptimizations_P0P1P2(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := crypto.GeneratePSK()
	nodeA := startNode(t, ctx, Config{
		PSK:                   psk,
		Hostname:              "opt-a",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                56820,
		PinnedIP:              "192.168.38.1",
		EnableDHT:             false,
		EnableTracker:         false,
		DryRunWG:              true,
		AllowRelay:            true,
		LinkProbeIntv:         500 * time.Millisecond,
		PQRekeyIntv:           10 * time.Minute,
		AllowPrivateDiscovery: true,
		ExtraLANIPs:           []string{"192.168.125.103"},
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:                   psk,
		Hostname:              "opt-b",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                56821,
		PinnedIP:              "192.168.38.2",
		EnableDHT:             false,
		EnableTracker:         false,
		BootstrapPeers:        []string{addrA},
		DryRunWG:              true,
		AllowRelay:            true,
		LinkProbeIntv:         500 * time.Millisecond,
		PQRekeyIntv:           10 * time.Minute,
		AllowPrivateDiscovery: true,
	})

	waitUntil(t, 8*time.Second, "A and B complete PQ-1RTT and commit WGPairPSK", func() bool {
		nodeA.mu.Lock()
		psB := nodeA.peers[nodeB.PublicKey()]
		var pskA crypto.Key
		if psB != nil {
			pskA = psB.wgPairPSK
		}
		nodeA.mu.Unlock()
		nodeB.mu.Lock()
		psA := nodeB.peers[nodeA.PublicKey()]
		var pskB crypto.Key
		if psA != nil {
			pskB = psA.wgPairPSK
		}
		nodeB.mu.Unlock()
		return !pskA.IsZero() && pskA == pskB
	})

	// 1. ExtraLANIPs must be advertised in localLANEndpoints().
	hasExtraLAN := false
	wantExtra := fmt.Sprintf("192.168.125.103:%d", nodeA.ActualControlPort())
	for _, ep := range nodeA.localLANEndpoints() {
		if ep == wantExtra {
			hasExtraLAN = true
			break
		}
	}
	if !hasExtraLAN {
		t.Fatalf("expected ExtraLANIPs %s in localLANEndpoints(), got %v", wantExtra, nodeA.localLANEndpoints())
	}

	// 2. Two-phase WGPairPSK commit: staging a deferred initiator session MUST NOT clobber live wgPairPSK
	//    until a verified PacketTransportData reply arrives on pendingWGPSKIdx!
	//    Use an isolated peer entry so background LAN-upgrade handshakes on Windows CI runners cannot race with pendingWGPSKIdx.
	isoPub := makeTestKey(240)
	isoPQ := makeTestKey(241)
	oldPSK, _ := crypto.GeneratePSK()
	newPSK, _ := crypto.GeneratePSK()
	nodeA.mu.Lock()
	psIso := nodeA.getOrCreatePeerLocked(isoPub)
	psIso.wgPairPSK = oldPSK
	nodeA.mu.Unlock()
	fakeSess := &crypto.TransportSession{
		LocalIndex:    887766,
		RemotePub:     isoPub,
		RemotePQKeyID: isoPQ,
		IsPQFull:      true,
		WGPairPSK:     newPSK,
	}
	nodeA.installSessionWithMode(fakeSess, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77), Port: 51831}, crypto.Key{}, true)
	nodeA.mu.Lock()
	psIso = nodeA.peers[isoPub]
	liveAfterDefer := psIso.wgPairPSK
	pendingAfterDefer := psIso.pendingWGPairPSK
	pendingIdx := psIso.pendingWGPSKIdx
	nodeA.mu.Unlock()
	if liveAfterDefer != oldPSK {
		t.Fatalf("deferred initiator handshake clobbered live WGPairPSK before responder confirmed!")
	}
	if pendingAfterDefer != newPSK || pendingIdx != 887766 {
		t.Fatalf("expected pendingWGPairPSK staged for idx 887766")
	}

	var psB *peerState

	// 3. LAN direct protection: healthy LAN peer with high Wi-Fi bufferbloat RTT MUST NOT be kicked onto WAN relay
	//    by relay_faster, YET if LAN actually drops (!directCtrlHealthy — e.g. AP isolation/disconnect), it MUST
	//    immediately fail over to the public WAN relay!
	_, fakeRelay1, _ := crypto.GenerateKeyPair()
	_, fakeRelay2, _ := crypto.GenerateKeyPair()
	lanAddrB := &net.UDPAddr{IP: net.IPv4(192, 168, 125, 102), Port: 56127}
	now := time.Now()
	nodeA.mu.Lock()
	psB = nodeA.peers[nodeB.PublicKey()]
	psB.directSession = &activeSession{
		sess:       &crypto.TransportSession{RemotePub: nodeB.PublicKey()},
		remoteAddr: lanAddrB,
		isDirect:   true,
		lastUsed:   now,
	}
	psB.controlEndpoint = lanAddrB.String()
	psB.remoteCtrlPort = 51831
	psB.lanBehindNAT = true
	psB.linkMode = "direct"
	psB.lastDirectPong = now
	psB.directFailStreak = 0
	psB.directRTTMs = 600 // severe Wi-Fi bufferbloat
	psB.lastLinkSwitch = now.Add(-5 * time.Minute)
	psB.relayCandidates[fakeRelay1] = relayCandidate{rttMs: 25, lastSeen: now}
	r1 := nodeA.getOrCreatePeerLocked(fakeRelay1)
	r1.directSession = &activeSession{sess: &crypto.TransportSession{RemotePub: fakeRelay1}, remoteAddr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 44), Port: 51831}, isDirect: true, lastUsed: now}
	r1.lastDirectPong = now
	r1.directRTTMs = 20
	nodeA.mu.Unlock()

	for i := 0; i < 10; i++ {
		nodeA.probeAndEvaluateLinks()
	}
	nodeA.mu.Lock()
	modeOnHealthyLAN := nodeA.peers[nodeB.PublicKey()].linkMode
	streakOnHealthyLAN := nodeA.peers[nodeB.PublicKey()].relayBetterStreak
	nodeA.mu.Unlock()
	if modeOnHealthyLAN != "direct" || streakOnHealthyLAN != 0 {
		t.Fatalf("healthy LAN peer must NOT be kicked to relay by bufferbloat (mode=%s streak=%d)", modeOnHealthyLAN, streakOnHealthyLAN)
	}

	// 4. LAN NAT passive roaming protection: once kernel WG shows a live non-loopback handshake for lanBehindNAT peer,
	//    syncWireGuardNow() MUST omit Endpoint in live config so kernel WG keeps the roamed WSL2/NAT port!
	nodeA.mu.Lock()
	nodeA.wgStatsCache[nodeB.PublicKey().Base64()] = wg.PeerRuntimeStats{
		PublicKey:       nodeB.PublicKey().Base64(),
		Endpoint:        "192.168.125.102:56126",
		LatestHandshake: time.Now().Add(-20 * time.Second),
	}
	nodeA.mu.Unlock()
	nodeA.syncWireGuardNow()
	if strings.Contains(nodeA.wgMgr.LastLiveConfig(), "Endpoint = 192.168.125.102:") {
		t.Fatalf("syncWireGuardNow must omit Endpoint for live lanBehindNAT peer to preserve roamed port:\n%s", nodeA.wgMgr.LastLiveConfig())
	}

	// 5. Public relay fallback MUST STILL work immediately if LAN fails (or same public IP under CGNAT/AP isolation),
	//    and failing over from dead fakeRelay1 -> healthy fakeRelay2 MUST clear stale relayedSession on fakeRelay1!
	nodeA.mu.Lock()
	psB = nodeA.peers[nodeB.PublicKey()]
	psB.directPaths = nil
	psB.lastDirectPong = now.Add(-30 * time.Second)
	psB.directFailStreak = 5
	psB.relayedSession = &activeSession{
		sess:     &crypto.TransportSession{RemotePub: nodeB.PublicKey()},
		viaRelay: fakeRelay1,
		lastUsed: now.Add(-2 * time.Minute),
	}
	nodeA.mu.Unlock()
	nodeA.probeAndEvaluateLinks()

	nodeA.mu.Lock()
	modeAfterLANDrop := nodeA.peers[nodeB.PublicKey()].linkMode
	relayAfterLANDrop := nodeA.peers[nodeB.PublicKey()].activeRelay
	nodeA.mu.Unlock()
	if modeAfterLANDrop != "relay" || relayAfterLANDrop != fakeRelay1 {
		t.Fatalf("expected immediate failover to public relay1 on LAN loss, got mode=%s relay=%s", modeAfterLANDrop, relayAfterLANDrop.Short())
	}

	// Now kill fakeRelay1 and introduce healthy fakeRelay2 -> failover MUST clear stale relayedSession!
	nodeA.mu.Lock()
	nodeA.peers[fakeRelay1].lastDirectPong = now.Add(-30 * time.Second)
	nodeA.peers[fakeRelay1].directFailStreak = 5
	r2 := nodeA.getOrCreatePeerLocked(fakeRelay2)
	r2.directSession = &activeSession{sess: &crypto.TransportSession{RemotePub: fakeRelay2}, remoteAddr: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 46), Port: 51831}, isDirect: true, lastUsed: now}
	r2.lastDirectPong = now
	r2.directRTTMs = 30
	nodeA.peers[nodeB.PublicKey()].relayCandidates[fakeRelay2] = relayCandidate{rttMs: 30, lastSeen: now}
	nodeA.mu.Unlock()
	nodeA.probeAndEvaluateLinks()

	nodeA.mu.Lock()
	relayAfterFailover := nodeA.peers[nodeB.PublicKey()].activeRelay
	staleRelayedCleared := nodeA.peers[nodeB.PublicKey()].relayedSession == nil
	nodeA.mu.Unlock()
	if relayAfterFailover != fakeRelay2 || !staleRelayedCleared {
		t.Fatalf("expected relay failover to fakeRelay2 and stale relayedSession cleared (relay=%s cleared=%v)", relayAfterFailover.Short(), staleRelayedCleared)
	}
}

// TestPQStormPreventionBackoffAndRelayStability verifies all fixes for mobile/NAT PQ-1RTT CPU storms:
//  1. Healthy relayedSession via R1 while local activeRelay == R2 MUST NOT trigger a relayed PQ-1RTT ping-pong storm.
//  2. Installing a new directSession MUST clear stale pendingPings so old pings cannot blow up directFailStreak.
//  3. Failed direct-recovery / bootstrap / cross-site LAN probes MUST back off beyond 12s instead of hammering PQ KEM.
//  4. Stale MsgLinkHint("direct-nat") MUST NOT yank a degraded relay peer back to direct-nat.
func TestPQStormPreventionBackoffAndRelayStability(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := crypto.GeneratePSK()
	nodeA := startNode(t, ctx, Config{
		PSK:                   psk,
		Hostname:              "storm-a",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                56920,
		PinnedIP:              "192.168.38.1",
		EnableDHT:             false,
		EnableTracker:         false,
		DryRunWG:              true,
		AllowRelay:            true,
		LinkProbeIntv:         10 * time.Second,
		PQRekeyIntv:           10 * time.Minute,
		AllowPrivateDiscovery: true,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:                   psk,
		Hostname:              "storm-b",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                56921,
		PinnedIP:              "192.168.38.2",
		EnableDHT:             false,
		EnableTracker:         false,
		BootstrapPeers:        []string{addrA},
		DryRunWG:              true,
		AllowRelay:            true,
		LinkProbeIntv:         10 * time.Second,
		PQRekeyIntv:           10 * time.Minute,
		AllowPrivateDiscovery: true,
	})

	waitUntil(t, 12*time.Second, "A and B complete initial PQ-1RTT handshake", func() bool {
		return nodeA.Status().PQHandshakes >= 1 && nodeB.Status().PQHandshakes >= 1
	})

	// 1. Relay Ping-Pong prevention: peer B is in relay mode with healthy relayedSession via fakeRelay1,
	//    while nodeA's activeRelay is fakeRelay2. probeAndEvaluateLinks() MUST NOT initiate a new relayed handshake!
	now := time.Now()
	var fakeRelay1, fakeRelay2 crypto.Key
	fakeRelay1[0], fakeRelay2[0] = 0xA1, 0xA2
	nodeA.mu.Lock()
	r1 := nodeA.getOrCreatePeerLocked(fakeRelay1)
	r1.directSession = &activeSession{
		sess:       &crypto.TransportSession{RemotePub: fakeRelay1},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 11), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	r1.lastDirectPong = now
	r1.directRTTMs = 60

	r2 := nodeA.getOrCreatePeerLocked(fakeRelay2)
	r2.directSession = &activeSession{
		sess:       &crypto.TransportSession{RemotePub: fakeRelay2},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 12), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	r2.lastDirectPong = now
	r2.directRTTMs = 20

	psB := nodeA.peers[nodeB.PublicKey()]
	psB.lastDirectPong = now.Add(-45 * time.Second)
	psB.directFailStreak = 5
	psB.linkMode = "relay"
	psB.activeRelay = fakeRelay2
	psB.relayCandidates[fakeRelay1] = relayCandidate{rttMs: 60, lastSeen: now}
	psB.relayCandidates[fakeRelay2] = relayCandidate{rttMs: 20, lastSeen: now}
	psB.relayedSession = &activeSession{
		sess:     &crypto.TransportSession{RemotePub: nodeB.PublicKey()},
		viaRelay: fakeRelay1,
		lastUsed: now,
	}
	psB.lastRelayedAttempt = time.Time{}
	pendingBefore := len(nodeA.pendingPQFull) + len(nodeA.pendingPQBoot)
	nodeA.mu.Unlock()

	nodeA.probeAndEvaluateLinks()

	nodeA.mu.Lock()
	psB = nodeA.peers[nodeB.PublicKey()]
	relayedAttempted := !psB.lastRelayedAttempt.IsZero()
	pendingAfter := len(nodeA.pendingPQFull) + len(nodeA.pendingPQBoot)
	nodeA.mu.Unlock()
	if relayedAttempted || pendingAfter > pendingBefore {
		t.Fatalf("healthy relayedSession via R1 with activeRelay==R2 triggered redundant relayed PQ handshake (attempted=%v pending %d->%d)",
			relayedAttempted, pendingBefore, pendingAfter)
	}

	// 2. Stale MsgLinkHint("direct-nat") MUST NOT override degraded relay mode when !directCtrlHealthy.
	nodeA.mu.Lock()
	psB = nodeA.peers[nodeB.PublicKey()]
	psB.lastDirectPong = time.Now().Add(-45 * time.Second)
	psB.directFailStreak = 5
	psB.linkMode = "relay"
	psB.lastLinkSwitch = time.Now()
	pqIDB := psB.pqKeyID
	nodeA.mu.Unlock()
	nodeA.handleControlMsg(nodeB.PublicKey(), pqIDB, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 50), Port: 51831}, crypto.Key{}, &ControlMsg{
		Type:     MsgLinkHint,
		LinkMode: "direct-nat",
	})
	nodeA.mu.Lock()
	modeAfterStaleHint := nodeA.peers[nodeB.PublicKey()].linkMode
	nodeA.mu.Unlock()
	if modeAfterStaleHint != "relay" {
		t.Fatalf("stale MsgLinkHint overrode degraded relay mode to %q", modeAfterStaleHint)
	}

	// 3. Stale pendingPings MUST be cleared when installing a fresh direct session so they cannot expire
	//    on the next probe tick and kill the new direct session.
	nodeA.mu.Lock()
	psB = nodeA.peers[nodeB.PublicKey()]
	psB.pendingPings[9001] = now.Add(-20 * time.Second)
	psB.pendingPings[9002] = now.Add(-18 * time.Second)
	psB.pendingPings[9003] = now.Add(-15 * time.Second)
	nodeA.mu.Unlock()

	freshSess := &crypto.TransportSession{
		LocalIndex:    77777,
		RemoteIndex:   88888,
		RemotePub:     nodeB.PublicKey(),
		RemotePQKeyID: psB.pqKeyID,
		IsPQFull:      true,
	}
	nodeA.installSessionWithMode(freshSess, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(nodeB.ActualControlPort())}, crypto.Key{}, false)

	nodeA.mu.Lock()
	remainingPending := len(nodeA.peers[nodeB.PublicKey()].pendingPings)
	nodeA.mu.Unlock()
	if remainingPending != 0 {
		t.Fatalf("expected installSessionWithMode(direct) to clear stale pendingPings, got %d remaining", remainingPending)
	}

	// 4. Exponential backoff for unreachable direct-recovery & bootstrap endpoints MUST exceed 12s!
	deadEP := "198.51.100.250:51831"
	nodeA.mu.Lock()
	nodeA.candidates[deadEP] = now.Add(-20 * time.Second) // 20s ago (> old 12s cap!)
	nodeA.candidateFails[deadEP] = 5                      // expects 160s backoff
	pendingBeforeBackoff := len(nodeA.pendingPQFull) + len(nodeA.pendingPQBoot)
	nodeA.mu.Unlock()

	nodeA.dialCandidateAddress(deadEP, "direct-recovery")
	nodeA.dialCandidateAddress(deadEP, "hole-punch")
	nodeA.dialCandidateAddress(deadEP, "bootstrap")

	nodeA.mu.Lock()
	pendingAfterBackoff := len(nodeA.pendingPQFull) + len(nodeA.pendingPQBoot)
	failsAfterBackoff := nodeA.candidateFails[deadEP]
	nodeA.mu.Unlock()
	if pendingAfterBackoff > pendingBeforeBackoff || failsAfterBackoff != 5 {
		t.Fatalf("expected direct-recovery/hole-punch/bootstrap to honor >12s exponential backoff (pending %d->%d, fails=%d)",
			pendingBeforeBackoff, pendingAfterBackoff, failsAfterBackoff)
	}

	// 5. Cross-site private RFC1918 LAN IP (outside local subnets and different public IP) MUST be skipped
	//    with zero PQ handshake attempts when AllowPrivateDiscovery is false.
	// Stop live background workers before mutating cfg.AllowPrivateDiscovery on nodeA.
	cancel()
	time.Sleep(150 * time.Millisecond)
	nodeA.mu.Lock()
	nodeA.cfg.AllowPrivateDiscovery = false
	nodeA.localLANPrefixes = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
	nodeA.observedEndpoint = "203.0.113.9:51821"
	pendingBeforeCrossLAN := len(nodeA.pendingPQFull) + len(nodeA.pendingPQBoot)
	nodeA.mu.Unlock()

	nodeA.dialCandidateAddress("192.168.1.4:51821", "gossip")
	nodeA.dialCandidateAddress("192.168.1.8:51821", "lan-probe")

	nodeA.mu.Lock()
	pendingAfterCrossLAN := len(nodeA.pendingPQFull) + len(nodeA.pendingPQBoot)
	_, crossLANTouched := nodeA.candidates["192.168.1.4:51821"]
	nodeA.cfg.AllowPrivateDiscovery = true
	nodeA.mu.Unlock()
	if pendingAfterCrossLAN != pendingBeforeCrossLAN || crossLANTouched {
		t.Fatalf("expected cross-site private LAN IP to be skipped completely (pending %d->%d, touched=%v)",
			pendingBeforeCrossLAN, pendingAfterCrossLAN, crossLANTouched)
	}
}
