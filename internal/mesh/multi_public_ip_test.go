package mesh

import (
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func newMultiIPTestEngine(t *testing.T, pinnedIP string) *Engine {
	t.Helper()
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	e, err := NewEngine(Config{
		PSK:                  psk,
		Hostname:             "multi-ip-node",
		Subnet:               "192.168.37.0/24",
		PinnedIP:             pinnedIP,
		StateDir:             t.TempDir(),
		DryRunWG:             true,
		AllowRelay:           true,
		EnableDHT:            false,
		EnableTracker:        false,
		EnableLANDiscovery:   false,
		WGPortRotateCooldown: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() {
		if e.relays != nil {
			e.relays.Close()
		}
	})
	return e
}

func makeTestDirectPath(key, tr string, addr *net.UDPAddr, tlsChan string, rttMs int64, largeOK bool, now time.Time) *directPath {
	sess := &crypto.TransportSession{CreatedAt: now.Add(-1 * time.Minute)}
	as := &activeSession{
		sess:         sess,
		remoteAddr:   addr,
		tlsChannelID: tlsChan,
		isDirect:     true,
		lastUsed:     now,
	}
	return &directPath{
		key:              key,
		transport:        tr,
		session:          as,
		remoteAddr:       addr,
		tlsChannelID:     tlsChan,
		createdAt:        now.Add(-1 * time.Minute),
		lastPongAt:       now,
		lastLargePongAt:  now,
		rttMs:            rttMs,
		largeOK:          largeOK,
		okStreak:         10,
		consecDataBytes:  64 * 1024,
		consecDataPkts:   40,
		pendingPings:     make(map[uint64]time.Time),
		pendingLarge:     make(map[uint64]pendingPing),
		lossCountedPings: make(map[uint64]struct{}),
	}
}

// TestHighLatencyRouteAutoIgnoredAndFreeFastForwarderUsed verifies:
//  1. A slow transparent UDP forwarder/route (e.g. 550ms) alongside a fast direct/TLS path (75ms)
//     is automatically ignored in per-packet SWRR, warmup, handshake backup, and dual-active mode.
//  2. If the slow route won cold-start primary, reconcileDirectPathsLocked immediately promotes
//     the faster healthy path to primary and syncs wanEndpoint away from the slow route.
//  3. If a free transparent forwarder is FASTER than direct (e.g. 110ms vs 180ms, OR 350ms 0%-loss
//     while direct has 50% loss -> 600ms effective cost), it is NOT ignored and actively carries traffic!
//  4. If all fast routes die, the 550ms route automatically serves as emergency fallback.
func TestHighLatencyRouteAutoIgnoredAndFreeFastForwarderUsed(t *testing.T) {
	e := newMultiIPTestEngine(t, "192.168.37.2")
	_, peerPub, _ := crypto.GenerateKeyPair()
	now := time.Now()

	fastUDPAddr := &net.UDPAddr{IP: net.ParseIP("101.32.101.46"), Port: 51831}
	slowMitmAddr := &net.UDPAddr{IP: net.ParseIP("190.104.116.48"), Port: 11591}
	fastMitmAddr := &net.UDPAddr{IP: net.ParseIP("190.104.116.99"), Port: 12000}
	tlsChan := "out:101.32.101.46:443"

	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.28"
	ps.linkMode = "direct-nat"
	ps.udpLastUnstableAt = now // force instability window active

	dpFastTLS := makeTestDirectPath("tls:"+tlsChan, "tls", nil, tlsChan, 75, true, now)
	dpSlowMITM := makeTestDirectPath("udp:"+slowMitmAddr.String(), "udp", slowMitmAddr, "", 550, true, now)
	ps.directPaths = map[string]*directPath{
		dpFastTLS.key:  dpFastTLS,
		dpSlowMITM.key: dpSlowMITM,
	}
	// Simulate cold-start race where slow 550ms MITM initially became primary!
	e.syncPrimaryMirrorLocked(ps, dpSlowMITM)

	// 1. High-latency detector MUST flag 550ms vs 75ms as excessive, and NOT enable dual-active SWRR.
	if !e.isDirectPathExcessiveLatencyLocked(ps, dpSlowMITM, now) {
		e.mu.Unlock()
		t.Fatalf("expected 550ms path vs 75ms healthy path to be flagged excessive latency")
	}
	if e.isDualDirectActiveLocked(ps, now) {
		e.mu.Unlock()
		t.Fatalf("dual-active mode must ignore excessively high-latency UDP path (550ms vs 75ms)")
	}

	// 2. Per-packet selector MUST route 100% packets over fast 75ms TLS (0 packets & 0 dupBackup on 550ms).
	for i := 0; i < 20; i++ {
		p, dup, spill := e.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
		if p != dpFastTLS {
			e.mu.Unlock()
			t.Fatalf("pkt %d routed to %v instead of fast 75ms path", i, p)
		}
		if dup == dpSlowMITM || spill == dpSlowMITM {
			e.mu.Unlock()
			t.Fatalf("slow 550ms path must not be used for dup=%v or spill=%v", dup, spill)
		}
	}

	// 3. reconcileDirectPathsLocked MUST immediately promote 75ms TLS over healthy 550ms primary!
	_, promTLS, _ := e.reconcileDirectPathsLocked(ps, now)
	if !promTLS || ps.directSession != dpFastTLS.session {
		e.mu.Unlock()
		t.Fatalf("expected immediate promotion from 550ms primary to 75ms TLS, promTLS=%v", promTLS)
	}

	// 4. Add a fast 110ms direct/free-forwarder UDP path alongside 75ms TLS:
	//    110ms vs 75ms (+35ms < 150ms) is NOT excessive -> BOTH enter dual-active per-packet SWRR!
	dpFastMITM := makeTestDirectPath("udp:"+fastMitmAddr.String(), "udp", fastMitmAddr, "", 110, true, now)
	ps.directPaths[dpFastMITM.key] = dpFastMITM
	if e.isDirectPathExcessiveLatencyLocked(ps, dpFastMITM, now) {
		e.mu.Unlock()
		t.Fatalf("fast 110ms forwarder vs 75ms TLS must NOT be flagged excessive")
	}
	if !e.isDualDirectActiveLocked(ps, now) {
		e.mu.Unlock()
		t.Fatalf("expected dual-active SWRR enabled with 75ms TLS + 110ms forwarder")
	}
	mitmHits, tlsHits := 0, 0
	for i := 0; i < 40; i++ {
		p, _, _ := e.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
		if p == dpFastMITM {
			mitmHits++
		} else if p == dpFastTLS {
			tlsHits++
		}
	}
	if mitmHits == 0 || tlsHits == 0 {
		e.mu.Unlock()
		t.Fatalf("expected both fast forwarder and TLS to carry traffic in SWRR, got mitm=%d tls=%d", mitmHits, tlsHits)
	}

	// 5. Even a 350ms forwarder (0% loss) beats a severely lossy 150ms direct path (50% loss -> 600ms effCost)!
	delete(ps.directPaths, dpFastTLS.key)
	delete(ps.directPaths, dpFastMITM.key)
	dpLossyDirect := makeTestDirectPath("udp:"+fastUDPAddr.String(), "udp", fastUDPAddr, "", 150, true, now)
	for i := 0; i < 20; i++ {
		dpLossyDirect.loss.observe(i%2 == 0, 1.0, now)
	}
	dpMedMITM := makeTestDirectPath("udp:"+fastMitmAddr.String(), "udp", fastMitmAddr, "", 350, true, now)
	ps.directPaths[dpLossyDirect.key] = dpLossyDirect
	ps.directPaths[dpMedMITM.key] = dpMedMITM
	e.syncPrimaryMirrorLocked(ps, dpLossyDirect)
	if e.isDirectPathExcessiveLatencyLocked(ps, dpMedMITM, now) {
		e.mu.Unlock()
		t.Fatalf("350ms 0%%-loss forwarder must NOT be excessive vs 150ms 50%%-loss direct (eff~600ms)")
	}
	// Multi-IP dual-UDP SWRR should actively send packets on the cleaner 350ms forwarder too!
	medHits := 0
	for i := 0; i < 20; i++ {
		p, _, _ := e.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
		if p == dpMedMITM {
			medHits++
		}
	}
	if medHits == 0 {
		e.mu.Unlock()
		t.Fatalf("expected cleaner 350ms forwarder to carry packets when 150ms direct has 50%% loss")
	}

	// 6. Emergency fallback: if all faster paths die, the 550ms route automatically resumes carrying traffic!
	dpLossyDirect.failStreak = 4
	dpMedMITM.failStreak = 4
	if e.isDirectPathExcessiveLatencyLocked(ps, dpSlowMITM, now) {
		e.mu.Unlock()
		t.Fatalf("550ms route must NOT be excessive when all faster paths are dead")
	}
	pFallback, _, _ := e.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
	if pFallback != dpSlowMITM {
		e.mu.Unlock()
		t.Fatalf("expected 550ms route to act as emergency fallback, got %v", pFallback)
	}
	e.mu.Unlock()
}

// TestMultiPublicIPPeerCapPreservesFastPaths verifies that a peer can maintain up to 4 UDP public IP
// paths simultaneously and that a 5th unproven/high-RTT path evicts slow paths rather than proven fast ones.
func TestMultiPublicIPPeerCapPreservesFastPaths(t *testing.T) {
	e := newMultiIPTestEngine(t, "192.168.37.2")
	_, peerPub, _ := crypto.GenerateKeyPair()
	now := time.Now()

	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.7"
	ps.directPaths = make(map[string]*directPath)

	a1 := &net.UDPAddr{IP: net.ParseIP("74.211.104.103"), Port: 51831}
	a2 := &net.UDPAddr{IP: net.ParseIP("74.211.104.104"), Port: 51831}
	a3 := &net.UDPAddr{IP: net.ParseIP("190.104.116.10"), Port: 11111}
	a4 := &net.UDPAddr{IP: net.ParseIP("190.104.116.20"), Port: 22222}
	a5 := &net.UDPAddr{IP: net.ParseIP("190.104.116.30"), Port: 33333}

	dp1 := makeTestDirectPath("udp:"+a1.String(), "udp", a1, "", 150, true, now)
	dp2 := makeTestDirectPath("udp:"+a2.String(), "udp", a2, "", 165, true, now)
	dp3 := makeTestDirectPath("udp:"+a3.String(), "udp", a3, "", 580, true, now)
	dp4 := makeTestDirectPath("udp:"+a4.String(), "udp", a4, "", 610, true, now)
	ps.directPaths[dp1.key] = dp1
	ps.directPaths[dp2.key] = dp2
	ps.directPaths[dp3.key] = dp3
	ps.directPaths[dp4.key] = dp4
	e.syncPrimaryMirrorLocked(ps, dp1)

	if len(ps.directPaths) != 4 {
		e.mu.Unlock()
		t.Fatalf("expected 4 coexisting UDP public IP paths, got %d", len(ps.directPaths))
	}

	// Upsert a 5th UDP path -> cap=4 must evict one of the 580/610ms slow paths, preserving both fast 150/165ms paths!
	as5 := &activeSession{
		sess:       &crypto.TransportSession{CreatedAt: now},
		remoteAddr: a5,
		isDirect:   true,
		lastUsed:   now,
	}
	_, _ = e.upsertDirectPathLocked(ps, as5, now)
	if len(ps.directPaths) != 4 {
		e.mu.Unlock()
		t.Fatalf("expected cap=4 after 5th UDP path, got %d", len(ps.directPaths))
	}
	if ps.directPaths[dp1.key] == nil || ps.directPaths[dp2.key] == nil {
		e.mu.Unlock()
		t.Fatalf("fast proven UDP paths must NEVER be evicted when slow 580-610ms paths exist")
	}
	e.mu.Unlock()
}

// TestSatelliteHighRTTPathsUsePureRelativeShortestPath verifies there is NO absolute RTT floor
// that would hurt high-latency satellite links (e.g. 700ms GEO UDP + 850ms GEO TLS coexist and
// share traffic cleanly, while an 1850ms double-hop detour is auto-ignored relative to 700ms).
func TestSatelliteHighRTTPathsUsePureRelativeShortestPath(t *testing.T) {
	e := newMultiIPTestEngine(t, "192.168.37.2")
	_, peerPub, _ := crypto.GenerateKeyPair()
	now := time.Now()

	satUDP := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 51831}
	detourUDP := &net.UDPAddr{IP: net.ParseIP("190.104.116.50"), Port: 15000}
	satTLS := "out:198.51.100.10:443"

	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.40"
	ps.linkMode = "direct-nat"
	ps.udpLastUnstableAt = now

	dpSatUDP := makeTestDirectPath("udp:"+satUDP.String(), "udp", satUDP, "", 700, true, now)
	dpSatTLS := makeTestDirectPath("tls:"+satTLS, "tls", nil, satTLS, 850, true, now)
	dpDetour := makeTestDirectPath("udp:"+detourUDP.String(), "udp", detourUDP, "", 1850, true, now)
	ps.directPaths = map[string]*directPath{
		dpSatUDP.key: dpSatUDP,
		dpSatTLS.key: dpSatTLS,
		dpDetour.key: dpDetour,
	}
	e.syncPrimaryMirrorLocked(ps, dpSatUDP)

	if e.isDirectPathExcessiveLatencyLocked(ps, dpSatTLS, now) {
		e.mu.Unlock()
		t.Fatalf("850ms satellite TLS vs 700ms satellite UDP (1.21x) must NOT be ignored")
	}
	if !e.isDirectPathExcessiveLatencyLocked(ps, dpDetour, now) {
		e.mu.Unlock()
		t.Fatalf("1850ms detour vs 700ms satellite UDP (2.64x) MUST be auto-ignored")
	}
	if !e.isDualDirectActiveLocked(ps, now) {
		e.mu.Unlock()
		t.Fatalf("expected 700ms UDP + 850ms TLS satellite pair to enable dual-active SWRR")
	}

	udpHits, tlsHits, detourHits := 0, 0, 0
	for i := 0; i < 40; i++ {
		p, dup, _ := e.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now)
		if p == dpSatUDP {
			udpHits++
		} else if p == dpSatTLS {
			tlsHits++
		} else if p == dpDetour {
			detourHits++
		}
		if dup == dpDetour {
			e.mu.Unlock()
			t.Fatalf("1850ms detour must not receive duplicate packets")
		}
	}
	if udpHits == 0 || tlsHits == 0 || detourHits != 0 {
		e.mu.Unlock()
		t.Fatalf("expected satellite UDP+TLS SWRR with 0 detour hits, got udp=%d tls=%d detour=%d", udpHits, tlsHits, detourHits)
	}
	e.mu.Unlock()
}

// TestHighLatencyStandbyDoesNotStarveOrPingPong guards against three regressions observed on Plane 37:
//  1. highLatencyStandbyProbe must stay strictly below baseDirectPongTimeout()/2 + 5s so throttled
//     standby paths never falsely expire as dead_or_expired and loop every ~31s/48s.
//  2. Cross-transport UDP vs TLS RTT spreads of 2.5x-3.9x (e.g. 66ms UDP vs 214ms TLS on netcup-us<->bandw,
//     31ms UDP vs 120ms TLS on ali<->zxc) must NOT evict/ignore TLS or trigger PROMOTE primary tls->udp ping-pong,
//     while >=4x cross-transport detours (e.g. 75ms TLS vs 550ms UDP) remain auto-ignored.
//  3. peerPowerSave peers (e.g. mobile leaves probed every 30s) must honor peerDirectPongTimeoutLocked (~98s)
//     inside isDirectPathAliveLocked so standby paths are not falsely evicted after 25s.
func TestHighLatencyStandbyDoesNotStarveOrPingPong(t *testing.T) {
	e := newMultiIPTestEngine(t, "192.168.37.7")
	_, peerPub, _ := crypto.GenerateKeyPair()
	now := time.Now()

	// 1. Probe interval MUST be safely below direct pong alive window (prevents 31s/48s EVICT loops).
	if aliveWin := e.baseDirectPongTimeout() + 5*time.Second; highLatencyStandbyProbe*2 >= aliveWin {
		t.Fatalf("highLatencyStandbyProbe (%v) must stay < aliveWin/2 (%v) to prevent dead_or_expired loops",
			highLatencyStandbyProbe, aliveWin/2)
	}

	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.32"
	ps.linkMode = "direct-tls"
	ps.udpLastUnstableAt = now

	udpAddr := &net.UDPAddr{IP: net.ParseIP("62.83.234.123"), Port: 51831}
	tlsChan := "out:62.83.234.123:443"
	dpUDP := makeTestDirectPath("udp:"+udpAddr.String(), "udp", udpAddr, "", 66, true, now)
	dpTLS := makeTestDirectPath("tls:"+tlsChan, "tls", nil, tlsChan, 214, true, now) // 3.24x cross-transport
	ps.directPaths = map[string]*directPath{
		dpUDP.key: dpUDP,
		dpTLS.key: dpTLS,
	}
	e.syncPrimaryMirrorLocked(ps, dpTLS)

	// 2. 214ms TLS vs 66ms UDP (3.24x cross-transport) MUST NOT be flagged excessive or evicted/demoted.
	if e.isDirectPathExcessiveLatencyLocked(ps, dpTLS, now) {
		e.mu.Unlock()
		t.Fatalf("214ms TLS vs 66ms UDP (3.24x cross-transport) must NOT be treated as excessive latency")
	}
	if !e.isDualDirectActiveLocked(ps, now) {
		e.mu.Unlock()
		t.Fatalf("expected 66ms UDP + 214ms TLS to coexist in dual-active SWRR")
	}
	closeTLS, _, promUDP := e.reconcileDirectPathsLocked(ps, now)
	if len(closeTLS) != 0 || promUDP {
		e.mu.Unlock()
		t.Fatalf("3.24x cross-transport TLS must NOT be demoted/evicted: closeTLS=%v promUDP=%v", closeTLS, promUDP)
	}

	// Same-transport 3.24x (66ms UDP vs 214ms slow UDP detour) MUST still be auto-ignored!
	detourAddr := &net.UDPAddr{IP: net.ParseIP("190.104.116.51"), Port: 16000}
	dpDetourUDP := makeTestDirectPath("udp:"+detourAddr.String(), "udp", detourAddr, "", 214, true, now)
	ps.directPaths[dpDetourUDP.key] = dpDetourUDP
	if !e.isDirectPathExcessiveLatencyLocked(ps, dpDetourUDP, now) {
		e.mu.Unlock()
		t.Fatalf("214ms slow UDP detour vs 66ms direct UDP (3.24x same-transport) MUST be auto-ignored")
	}

	// 3. peerPowerSave peer: standby path lastPong 35s ago MUST stay alive (pong timeout ~98s, not 25s).
	_, psPub, _ := crypto.GenerateKeyPair()
	psLeaf := e.getOrCreatePeerLocked(psPub)
	psLeaf.ip = "192.168.37.25"
	psLeaf.peerPowerSave = true
	leafUDP := &net.UDPAddr{IP: net.ParseIP("219.142.146.144"), Port: 31353}
	dpLeaf := makeTestDirectPath("udp:"+leafUDP.String(), "udp", leafUDP, "", 35, true, now)
	dpLeaf.lastPongAt = now.Add(-35 * time.Second)
	psLeaf.directPaths = map[string]*directPath{dpLeaf.key: dpLeaf}
	if !e.isDirectPathAliveLocked(psLeaf, dpLeaf, now) {
		e.mu.Unlock()
		t.Fatalf("peerPowerSave standby path 35s since lastPong must stay alive (timeout=%v)",
			e.peerDirectPongTimeoutLocked(psLeaf))
	}
	e.mu.Unlock()
}
