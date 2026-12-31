package mesh

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

// simulatedNATBlackholeProxy forwards UDP datagrams between a NAT client (nodeB) and a
// remote peer (nodeA), with programmable per-client-port blackholing (simulating a stale
// [ASSURED] upstream NAT conntrack entry pinned to an old public egress IP) or full drop.
type simulatedNATBlackholeProxy struct {
	frontConn *net.UDPConn
	target    *net.UDPAddr

	mu             sync.Mutex
	dropAll        bool
	blackholedPort map[int]bool
	clientByBack   map[int]*net.UDPAddr
	backByClient   map[string]*net.UDPConn
	closed         bool
}

func newSimulatedNATBlackholeProxy(t *testing.T, targetAddr string) *simulatedNATBlackholeProxy {
	t.Helper()
	ua, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		t.Fatalf("resolve target: %v", err)
	}
	fc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen nat proxy: %v", err)
	}
	p := &simulatedNATBlackholeProxy{
		frontConn:      fc,
		target:         ua,
		blackholedPort: make(map[int]bool),
		clientByBack:   make(map[int]*net.UDPAddr),
		backByClient:   make(map[string]*net.UDPConn),
	}
	go p.frontLoop()
	t.Cleanup(p.Close)
	return p
}

func (p *simulatedNATBlackholeProxy) Addr() string {
	return p.frontConn.LocalAddr().String()
}

func (p *simulatedNATBlackholeProxy) BlackholeClientPort(port uint16, blackholed bool) {
	p.mu.Lock()
	p.blackholedPort[int(port)] = blackholed
	p.mu.Unlock()
}

func (p *simulatedNATBlackholeProxy) SetDropAll(drop bool) {
	p.mu.Lock()
	p.dropAll = drop
	p.mu.Unlock()
}

func (p *simulatedNATBlackholeProxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	backs := make([]*net.UDPConn, 0, len(p.backByClient))
	for _, bc := range p.backByClient {
		backs = append(backs, bc)
	}
	p.mu.Unlock()
	_ = p.frontConn.Close()
	for _, bc := range backs {
		_ = bc.Close()
	}
}

func (p *simulatedNATBlackholeProxy) frontLoop() {
	buf := make([]byte, 65535)
	for {
		n, src, err := p.frontConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		p.mu.Lock()
		if p.closed || p.dropAll || p.blackholedPort[src.Port] {
			p.mu.Unlock()
			continue
		}
		key := src.String()
		bc, ok := p.backByClient[key]
		if !ok {
			var lerr error
			bc, lerr = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if lerr != nil {
				p.mu.Unlock()
				continue
			}
			p.backByClient[key] = bc
			backPort := bc.LocalAddr().(*net.UDPAddr).Port
			p.clientByBack[backPort] = src
			go p.backLoop(bc, src)
		}
		p.mu.Unlock()
		_, _ = bc.WriteToUDP(buf[:n], p.target)
	}
}

func (p *simulatedNATBlackholeProxy) backLoop(bc *net.UDPConn, client *net.UDPAddr) {
	buf := make([]byte, 65535)
	for {
		n, _, err := bc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		p.mu.Lock()
		drop := p.closed || p.dropAll || p.blackholedPort[client.Port]
		p.mu.Unlock()
		if drop {
			continue
		}
		_, _ = p.frontConn.WriteToUDP(buf[:n], client)
	}
}

func startNATTestEngine(t *testing.T, cfg Config, hasPublicIPv4 bool) *Engine {
	t.Helper()
	eng := startNode(t, context.Background(), cfg)
	eng.mu.Lock()
	eng.hasPublicIPv4Fn = func() bool { return hasPublicIPv4 }
	eng.mu.Unlock()
	return eng
}

func TestNATBlackholeCanaryRebindsSocketAndSelfHeals(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// nodeA acts as the stable public bootstrap node (StaticPort=true).
	nodeA := startNATTestEngine(t, Config{
		PSK:                   psk,
		Subnet:                "192.168.92.0/24",
		Interface:             "wg-nat-a",
		StateDir:              t.TempDir(),
		Hostname:              "node-a",
		ControlPort:           0,
		WGPort:                58910,
		PinnedIP:              "192.168.92.1",
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		ExcludeLANSubnets:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowPrivateDiscovery: true,
		StaticPort:            true,
		LinkProbeIntv:         300 * time.Millisecond,
	}, true)

	proxy := newSimulatedNATBlackholeProxy(t, fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort()))

	// nodeB sits behind the simulated NAT proxy.
	nodeB := startNATTestEngine(t, Config{
		PSK:                   psk,
		Subnet:                "192.168.92.0/24",
		Interface:             "wg-nat-b",
		StateDir:              t.TempDir(),
		Hostname:              "node-b",
		ControlPort:           0,
		WGPort:                58911,
		PinnedIP:              "192.168.92.2",
		BootstrapPeers:        []string{proxy.Addr()},
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		ExcludeLANSubnets:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         250 * time.Millisecond,
		NATBlackholeTimeout:   600 * time.Millisecond,
		NATRebindCooldown:     1 * time.Second,
		NATCanaryTimeout:      1500 * time.Millisecond,
		WGPortRotateCooldown:  500 * time.Millisecond,
	}, false)

	// Wait until nodeA and nodeB are mutually connected via PQ-1RTT through the NAT proxy.
	waitUntil(t, 12*time.Second, "nodeB reaches nodeA via NAT proxy", func() bool {
		st := nodeB.Status()
		for _, p := range st.Peers {
			if p.IP == "192.168.92.1" && p.DirectReachable && p.PQState == "pq-1rtt" {
				return true
			}
		}
		return false
	})

	origCtrlPort := nodeB.ActualControlPort()
	origWGPort := nodeB.wgMgr.ListenPort()
	if origCtrlPort == 0 || origWGPort != 58911 {
		t.Fatalf("unexpected initial ports ctrl=%d wg=%d", origCtrlPort, origWGPort)
	}

	// Simulate NAT egress IP drift conntrack blackhole on nodeB's original UDP port ONLY!
	// Packets from origCtrlPort are permanently dropped, while any new ephemeral port passes through.
	proxy.BlackholeClientPort(origCtrlPort, true)

	// Wait until any pre-blackhole in-flight async PQ handshake workers (hsCh) have fully drained
	// (no direct RX activity for 400ms), then age peer timestamps to cross the 20s health window immediately.
	quietStart := time.Now()
	lastRx := nodeB.lastDirectCtrlRx.Load()
	for time.Since(quietStart) < 400*time.Millisecond {
		time.Sleep(50 * time.Millisecond)
		if cur := nodeB.lastDirectCtrlRx.Load(); cur != lastRx {
			lastRx = cur
			quietStart = time.Now()
		}
	}

	nodeB.mu.Lock()
	if ps := nodeB.peers[nodeA.PublicKey()]; ps != nil {
		ps.lastDirectPong = time.Now().Add(-30 * time.Second)
		ps.directFailStreak = 5
	}
	nodeB.lastDirectCtrlRx.Store(time.Now().Add(-2 * time.Second).UnixNano())
	nodeB.mu.Unlock()

	// nodeB must detect the blackhole, verify via A/B canary, atomically rebind UDP socket,
	// rotate WG ListenPort (+ sync RelayProxyManager), and restore direct PQ-1RTT connectivity!
	waitUntil(t, 10*time.Second, "nodeB auto-rebinds UDP socket, rotates WG port & recovers", func() bool {
		st := nodeB.Status()
		if st.ControlPort == origCtrlPort || st.UDPRebinds < 1 {
			return false
		}
		if st.WGPort == origWGPort || st.WGPortRotations < 1 {
			return false
		}
		for _, p := range st.Peers {
			if p.IP == "192.168.92.1" && p.DirectReachable && p.PQState == "pq-1rtt" {
				return true
			}
		}
		return false
	})

	stB := nodeB.Status()
	if stB.ControlPort == origCtrlPort {
		t.Fatalf("expected ControlPort to change from %d, still %d", origCtrlPort, stB.ControlPort)
	}
	if stB.WGPort == origWGPort || stB.WGPortRotations < 1 {
		t.Fatalf("expected WG ListenPort to rotate from %d, got wg_port=%d rotations=%d", origWGPort, stB.WGPort, stB.WGPortRotations)
	}
	if got := nodeB.relays.LocalWGPort(); got != stB.WGPort {
		t.Fatalf("RelayProxyManager localWGPort out of sync: got %d want %d", got, stB.WGPort)
	}
	if nodeA.Status().UDPRebinds != 0 {
		t.Fatalf("StaticPort nodeA must never rebind, got %d", nodeA.Status().UDPRebinds)
	}
}

func TestNATBlackholeCanaryAbortsWhenOldSocketStillAlive(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	nodeA := startNATTestEngine(t, Config{
		PSK:                   psk,
		Subnet:                "192.168.93.0/24",
		Interface:             "wg-abort-a",
		StateDir:              t.TempDir(),
		Hostname:              "node-a",
		ControlPort:           0,
		WGPort:                58920,
		PinnedIP:              "192.168.93.1",
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		StaticPort:            true,
		LinkProbeIntv:         300 * time.Millisecond,
	}, true)

	nodeB := startNATTestEngine(t, Config{
		PSK:                   psk,
		Subnet:                "192.168.93.0/24",
		Interface:             "wg-abort-b",
		StateDir:              t.TempDir(),
		Hostname:              "node-b",
		ControlPort:           0,
		WGPort:                58921,
		PinnedIP:              "192.168.93.2",
		BootstrapPeers:        []string{fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())},
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         10 * time.Second, // drive canary directly
		NATBlackholeTimeout:   200 * time.Millisecond,
		NATRebindCooldown:     100 * time.Millisecond,
		NATCanaryTimeout:      1200 * time.Millisecond,
	}, false)

	waitUntil(t, 12*time.Second, "initial connect", func() bool {
		st := nodeB.Status()
		for _, p := range st.Peers {
			if p.IP == "192.168.93.1" && p.DirectReachable {
				return true
			}
		}
		return false
	})

	origPort := nodeB.ActualControlPort()
	// Run A/B canary directly while the old socket is STILL reachable:
	// Both Probe A (old socket) and Probe B (canary) receive replies -> MUST abort rebind!
	nodeB.runNATBlackholeCanary(context.Background(), []string{fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())})

	if nodeB.ActualControlPort() != origPort || nodeB.Status().UDPRebinds != 0 {
		t.Fatalf("canary MUST abort when old socket is alive: origPort=%d nowPort=%d rebinds=%d",
			origPort, nodeB.ActualControlPort(), nodeB.Status().UDPRebinds)
	}
}

func TestNATBlackholeCanaryDoesNotThrashWhenOffline(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Open a blackhole sink socket that never responds to anything.
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	nodeB := startNATTestEngine(t, Config{
		PSK:                   psk,
		Subnet:                "192.168.94.0/24",
		Interface:             "wg-off-b",
		StateDir:              t.TempDir(),
		Hostname:              "node-offline",
		ControlPort:           0,
		WGPort:                58931,
		PinnedIP:              "192.168.94.2",
		BootstrapPeers:        []string{sink.LocalAddr().String()},
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         10 * time.Second,
		NATBlackholeTimeout:   100 * time.Millisecond,
		NATRebindCooldown:     100 * time.Millisecond,
		NATCanaryTimeout:      400 * time.Millisecond,
	}, false)

	origPort := nodeB.ActualControlPort()
	nodeB.runNATBlackholeCanary(context.Background(), []string{sink.LocalAddr().String()})

	if nodeB.ActualControlPort() != origPort || nodeB.Status().UDPRebinds != 0 {
		t.Fatalf("offline canary MUST NOT rebind socket: origPort=%d nowPort=%d rebinds=%d",
			origPort, nodeB.ActualControlPort(), nodeB.Status().UDPRebinds)
	}
}

func TestPublicAndStaticPortNodesNeverAutoRebind(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: StaticPort=true
	staticNode := startNATTestEngine(t, Config{
		PSK:                   psk,
		Subnet:                "192.168.95.0/24",
		Interface:             "wg-stat",
		StateDir:              t.TempDir(),
		Hostname:              "static-bootstrap",
		ControlPort:           0,
		WGPort:                58941,
		PinnedIP:              "192.168.95.1",
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		StaticPort:            true,
	}, false)

	staticNode.mu.Lock()
	if staticNode.canAutoRebindNATLocked() {
		staticNode.mu.Unlock()
		t.Fatalf("StaticPort=true node must NOT be eligible for auto-rebind")
	}
	staticNode.mu.Unlock()
	staticNode.maybeRotateWGListenPort("test-static")
	if staticNode.wgMgr.ListenPort() != 58941 || staticNode.Status().WGPortRotations != 0 {
		t.Fatalf("StaticPort node rotated WG port unexpectedly: port=%d rotations=%d",
			staticNode.wgMgr.ListenPort(), staticNode.Status().WGPortRotations)
	}

	// Case 2: Host holds a direct public IPv4 (hasPublicIPv4Fn=true)
	pubNode := startNATTestEngine(t, Config{
		PSK:                   psk,
		Subnet:                "192.168.95.0/24",
		Interface:             "wg-pub",
		StateDir:              t.TempDir(),
		Hostname:              "public-vps",
		ControlPort:           0,
		WGPort:                58942,
		PinnedIP:              "192.168.95.2",
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		StaticPort:            false,
	}, true)

	pubNode.mu.Lock()
	if pubNode.canAutoRebindNATLocked() {
		pubNode.mu.Unlock()
		t.Fatalf("public IPv4 node must NOT be eligible for auto-rebind")
	}
	pubNode.mu.Unlock()
	pubNode.maybeRotateWGListenPort("test-public")
	if pubNode.wgMgr.ListenPort() != 58942 || pubNode.Status().WGPortRotations != 0 {
		t.Fatalf("public IPv4 node rotated WG port unexpectedly: port=%d rotations=%d",
			pubNode.wgMgr.ListenPort(), pubNode.Status().WGPortRotations)
	}
}

func TestMultipleObservedPublicIPsDoNotTriggerTeardownOrWGRotation(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	node := startNATTestEngine(t, Config{
		PSK:                  psk,
		Subnet:               "192.168.96.0/24",
		Interface:            "wg-ipdrift",
		StateDir:             t.TempDir(),
		Hostname:             "nat-phone",
		ControlPort:          0,
		WGPort:               58950,
		PinnedIP:             "192.168.96.25",
		DryRunWG:             true,
		EnableDHT:            false,
		EnableTracker:        false,
		EnableLANDiscovery:   false,
		WGPortRotateCooldown: 200 * time.Millisecond,
	}, false)

	_, peerPub, _ := crypto.GenerateKeyPair()
	_, peerPQID, _ := crypto.GenerateKeyPair()
	wanSrc := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 46), Port: 51821}

	// First ObservedAddress establishes baseline public IP (no rotation).
	node.handleControlMsg(peerPub, peerPQID, wanSrc, crypto.Key{}, &ControlMsg{
		Type:            MsgRegisterAck,
		ObservedAddress: "203.0.113.41:51821",
	})
	// Second distinct public IP from the same peer (e.g. dual-WAN, CGNAT, or transparent UDP forwarder)
	// MUST be recorded cleanly in observedPublicIPs WITHOUT triggering public-ip-changed teardown or WG rotation!
	node.handleControlMsg(peerPub, peerPQID, wanSrc, crypto.Key{}, &ControlMsg{
		Type:            MsgRegisterAck,
		ObservedAddress: "192.0.2.33:45123",
	})
	time.Sleep(100 * time.Millisecond)

	if node.wgMgr.ListenPort() != 58950 || node.Status().WGPortRotations != 0 {
		t.Fatalf("multi-public-IP ObservedAddress must NOT rotate WG ListenPort: port=%d rot=%d",
			node.wgMgr.ListenPort(), node.Status().WGPortRotations)
	}
	node.mu.Lock()
	_, hasIP1 := node.observedPublicIPs["203.0.113.41"]
	_, hasIP2 := node.observedPublicIPs["192.0.2.33"]
	node.mu.Unlock()
	if !hasIP1 || !hasIP2 {
		t.Fatalf("expected both observed public IPs recorded, got ip1=%v ip2=%v", hasIP1, hasIP2)
	}
}

func TestMultiEgressPolicyRoutingDoesNotRotateWGListenPort(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	node := startNATTestEngine(t, Config{
		PSK:                  psk,
		Subnet:               "192.168.97.0/24",
		Interface:            "wg-pbr",
		StateDir:             t.TempDir(),
		Hostname:             "nat-pbr-lan",
		ControlPort:          0,
		WGPort:               58960,
		PinnedIP:             "192.168.97.25",
		DryRunWG:             true,
		EnableDHT:            false,
		EnableTracker:        false,
		EnableLANDiscovery:   false,
		WGPortRotateCooldown: 50 * time.Millisecond,
	}, false)

	_, peerDomestic, _ := crypto.GenerateKeyPair()
	_, pqDomestic, _ := crypto.GenerateKeyPair()
	srcDomestic := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 51821}

	_, peerOverseas, _ := crypto.GenerateKeyPair()
	_, pqOverseas, _ := crypto.GenerateKeyPair()
	srcOverseas := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 51821}

	// Simulate policy-based routing: domestic peer sees egress A, overseas peer sees egress B.
	for i := 0; i < 6; i++ {
		node.handleControlMsg(peerDomestic, pqDomestic, srcDomestic, crypto.Key{}, &ControlMsg{
			Type:            MsgRegisterAck,
			ObservedAddress: "203.0.113.10:50001",
		})
		node.handleControlMsg(peerOverseas, pqOverseas, srcOverseas, crypto.Key{}, &ControlMsg{
			Type:            MsgRegisterAck,
			ObservedAddress: "198.51.100.77:30002",
		})
		time.Sleep(15 * time.Millisecond)
	}
	// Even if one observer transiently flips to the OTHER already-known coexisting egress IP, still no rotation!
	node.handleControlMsg(peerDomestic, pqDomestic, srcDomestic, crypto.Key{}, &ControlMsg{
		Type:            MsgRegisterAck,
		ObservedAddress: "198.51.100.77:30009",
	})
	time.Sleep(80 * time.Millisecond)

	if node.wgMgr.ListenPort() != 58960 || node.Status().WGPortRotations != 0 {
		t.Fatalf("multi-egress policy routing must NOT rotate WG ListenPort, got port=%d rotations=%d",
			node.wgMgr.ListenPort(), node.Status().WGPortRotations)
	}

	// A 3rd observed public IP (multi-WAN / CGNAT / transparent forwarder) ALSO must NOT trigger
	// public-ip-changed teardown or WG ListenPort rotation!
	node.handleControlMsg(peerDomestic, pqDomestic, srcDomestic, crypto.Key{}, &ControlMsg{
		Type:            MsgRegisterAck,
		ObservedAddress: "192.0.2.88:41234",
	})
	time.Sleep(80 * time.Millisecond)
	if node.wgMgr.ListenPort() != 58960 || node.Status().WGPortRotations != 0 {
		t.Fatalf("additional observed public IP must NOT rotate WG ListenPort, got port=%d rotations=%d",
			node.wgMgr.ListenPort(), node.Status().WGPortRotations)
	}
	node.mu.Lock()
	cntIPs := len(node.observedPublicIPs)
	node.mu.Unlock()
	if cntIPs != 3 {
		t.Fatalf("expected 3 coexisting observed public IPs, got %d", cntIPs)
	}
}

func TestRelayProxyManagerDynamicLocalWGPort(t *testing.T) {
	wg1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wg1.Close()
	wg2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wg2.Close()

	port1 := uint16(wg1.LocalAddr().(*net.UDPAddr).Port)
	port2 := uint16(wg2.LocalAddr().(*net.UDPAddr).Port)

	gotCh := make(chan []byte, 4)
	rpm := NewRelayProxyManager(port1, func(_ crypto.Key, pkt []byte) {
		cp := append([]byte(nil), pkt...)
		gotCh <- cp
	})
	defer rpm.Close()

	_, peerPub, _ := crypto.GenerateKeyPair()
	proxyEP, err := rpm.GetOrCreate(peerPub)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr, _ := net.ResolveUDPAddr("udp4", proxyEP)

	// Rotate local WG port from port1 -> port2!
	rpm.SetLocalWGPort(port2)
	if rpm.LocalWGPort() != port2 {
		t.Fatalf("expected LocalWGPort=%d got %d", port2, rpm.LocalWGPort())
	}

	// Packets from old port1 must now be dropped as invalid source.
	_, _ = wg1.WriteToUDP([]byte("from-old-wg-port"), proxyAddr)
	waitUntil(t, 2*time.Second, "old WG port dropped", func() bool {
		return rpm.DroppedInvalidSource.Load() >= 1
	})

	// Packets from new port2 must be accepted and forwarded!
	_, _ = wg2.WriteToUDP([]byte("from-new-wg-port"), proxyAddr)
	select {
	case got := <-gotCh:
		if string(got) != "from-new-wg-port" {
			t.Fatalf("unexpected payload %q", string(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packet from rotated WG port")
	}

	// InjectFromRelay must deliver into new port2 (not old port1).
	if err := rpm.InjectFromRelay(peerPub, []byte("to-new-wg-port")); err != nil {
		t.Fatalf("InjectFromRelay: %v", err)
	}
	_ = wg2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := wg2.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "to-new-wg-port" {
		t.Fatalf("expected injected packet on port2, got n=%d data=%q err=%v", n, string(buf[:n]), err)
	}
}
