package mesh

import (
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func makeValidWGDataPacket(size int, seq byte) []byte {
	if size < 32 {
		size = 32
	}
	pkt := make([]byte, size)
	pkt[0] = 4 // WireGuard Transport Data
	pkt[4] = seq
	return pkt
}

// TestBaselineMinRTTAndRelativeCongestion verifies:
//  1. Purely relative RTT inflation detection works identically on a 20ms fiber link
//     and a 600ms satellite link (ZERO absolute millisecond threshold!).
//  2. Baseline minRTT slowly decays upward after 2 minutes so stale minimums expire cleanly.
//  3. Congestion weight scaling smoothly reduces weight on inflated/congested legs.
func TestBaselineMinRTTAndRelativeCongestion(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "agg-baseline",
		Subnet:   "192.168.37.0/24",
		StateDir: t.TempDir(),
		DryRunWG: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()

	// Fiber path: baseline 20ms
	fiber := &directPath{key: "udp:1.1.1.1:51831", transport: "udp", rttMs: 20}
	fiber.observeBaselineRTT(20, now)
	if fiber.minRTTMs != 20 {
		t.Fatalf("expected fiber minRTT=20, got %d", fiber.minRTTMs)
	}
	inf, _, cong, sev := eng.directPathCongestionLocked(fiber)
	if cong || sev || inf != 1.0 {
		t.Fatalf("uncongested fiber should have inflate=1.0 cong=false sev=false, got inf=%.2f cong=%v sev=%v", inf, cong, sev)
	}

	// Fiber inflates to 26ms (1.30x) -> mild congestion; 32ms (1.60x) -> severe congestion
	fiber.rttMs = 26
	inf, _, cong, sev = eng.directPathCongestionLocked(fiber)
	if !cong || sev || inf < 1.25 {
		t.Fatalf("expected mild congestion at 26/20ms (1.30x), got inf=%.2f cong=%v sev=%v", inf, cong, sev)
	}
	fiber.rttMs = 32
	inf, _, cong, sev = eng.directPathCongestionLocked(fiber)
	if !cong || !sev {
		t.Fatalf("expected severe congestion at 32/20ms (1.60x), got inf=%.2f cong=%v sev=%v", inf, cong, sev)
	}

	// Satellite path: baseline 600ms -> 680ms (+80ms, 1.13x) must NOT falsely trigger congestion!
	sat := &directPath{key: "udp:2.2.2.2:51831", transport: "udp", rttMs: 600}
	sat.observeBaselineRTT(600, now)
	sat.rttMs = 680
	inf, _, cong, sev = eng.directPathCongestionLocked(sat)
	if cong || sev {
		t.Fatalf("680ms on 600ms satellite (1.13x) must NOT trigger congestion: inf=%.2f cong=%v sev=%v", inf, cong, sev)
	}
	// Satellite inflates to 780ms (1.30x) -> mild congestion; 900ms (1.50x) -> severe congestion
	sat.rttMs = 780
	_, _, cong, sev = eng.directPathCongestionLocked(sat)
	if !cong || sev {
		t.Fatalf("780ms on 600ms satellite (1.30x) should trigger mild congestion: cong=%v sev=%v", cong, sev)
	}
	sat.rttMs = 900
	_, _, cong, sev = eng.directPathCongestionLocked(sat)
	if !cong || !sev {
		t.Fatalf("900ms on 600ms satellite (1.50x) should trigger severe congestion: cong=%v sev=%v", cong, sev)
	}

	// Baseline aging after >= 2 minutes moves minRTT gradually toward sustained higher RTT
	sat.observeBaselineRTT(900, now.Add(2*time.Minute+time.Second))
	if sat.minRTTMs <= 600 || sat.minRTTMs >= 900 {
		t.Fatalf("expected aged minRTT in (600, 900), got %d", sat.minRTTMs)
	}

	// Weight scaling: congested leg gets strictly smaller weight than uncongested equal-RTT leg
	sClean := congestionWeightScale(1.0, 0.0)
	sInflated := congestionWeightScale(1.8, 0.0)
	sQueue := congestionWeightScale(1.0, 0.80)
	if sClean != 1.0 || !(sInflated < 0.50) || !(sQueue < 0.45) {
		t.Fatalf("unexpected congestion scales: clean=%.2f inflated=%.2f queue=%.2f", sClean, sInflated, sQueue)
	}
}

// TestSelectAggregateRelayPathsNodeDisjoint verifies iterative node-disjoint K-shortest relay discovery:
//   - Returns up to maxAggRelayPaths (3) strictly node-disjoint relay paths (even with 2-hop chains).
//   - Rejects relays >3x worse than best effective cost (relative, zero absolute threshold).
//   - Skips penalized relays and PowerSave peers.
func TestSelectAggregateRelayPathsNodeDisjoint(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "agg-disjoint",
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

	dest := makeTestKey(10)
	r1 := makeTestKey(11) // fast 1-hop: 35ms + 45ms = 80ms
	r2 := makeTestKey(12) // fast 1-hop: 45ms + 50ms = 95ms
	r3 := makeTestKey(13) // 2-hop via r3->r4: 30 + 30 + 30 + 15 = 105ms
	r4 := makeTestKey(14)
	r5 := makeTestKey(15) // shares r4 (r5->r4->dest) -> MUST NOT collide with r3->r4!
	rSlow := makeTestKey(16) // 400ms (>3x of 80ms) -> auto-ignored
	rPS := makeTestKey(17)   // PowerSave -> excluded

	addDirectNeighbor := func(pk crypto.Key, ip string, rtt int64, powerSave bool) {
		ps := eng.getOrCreatePeerLocked(pk)
		ps.ip = ip
		ps.rawWGCap = true
		ps.multiHopCap = true
		ps.peerPowerSave = powerSave
		ps.linkMode = "direct-nat"
		ps.directRTTMs = rtt
		ps.directLargeOK = true
		ps.lastDirectPong = now
		ps.directSession = &activeSession{
			sess:       &crypto.TransportSession{RemotePub: pk, LocalIndex: 100, IsPQFull: true, CreatedAt: now},
			remoteAddr: &net.UDPAddr{IP: net.ParseIP("198.51.100." + ip[len(ip)-2:]), Port: 51831},
			isDirect:   true,
			lastUsed:   now,
		}
		dp, _ := eng.upsertDirectPathLocked(ps, ps.directSession, now)
		dp.rttMs = rtt
		dp.largeOK = true
		dp.lastPongAt = now
	}

	destPS := eng.getOrCreatePeerLocked(dest)
	destPS.ip = "192.168.37.50"
	destPS.rawWGCap = true

	addDirectNeighbor(r1, "192.168.37.11", 35, false)
	addDirectNeighbor(r2, "192.168.37.12", 45, false)
	addDirectNeighbor(r3, "192.168.37.13", 30, false)
	addDirectNeighbor(r5, "192.168.37.15", 32, false)
	addDirectNeighbor(rSlow, "192.168.37.16", 350, false)
	addDirectNeighbor(rPS, "192.168.37.17", 20, true)

	eng.lsas = map[crypto.Key]*storedLSA{
		r1: {
			originPub: r1, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
			edges: []storedLSAEdge{{peerPub: dest, rttMs: 45}},
		},
		r2: {
			originPub: r2, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
			edges: []storedLSAEdge{{peerPub: dest, rttMs: 50}},
		},
		r3: {
			originPub: r3, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
			edges: []storedLSAEdge{{peerPub: r4, rttMs: 30}},
		},
		r4: {
			originPub: r4, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
			edges: []storedLSAEdge{{peerPub: dest, rttMs: 30}},
		},
		r5: {
			originPub: r5, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
			edges: []storedLSAEdge{{peerPub: r4, rttMs: 40}},
		},
		rSlow: {
			originPub: rSlow, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
			edges: []storedLSAEdge{{peerPub: dest, rttMs: 50}},
		},
		rPS: {
			originPub: rPS, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
			edges: []storedLSAEdge{{peerPub: dest, rttMs: 20}},
		},
	}

	paths := eng.selectAggregateRelayPathsLocked(dest, 4, now)
	if len(paths) != 3 {
		t.Fatalf("expected exactly 3 node-disjoint viable relay paths (r1, r2, r3->r4), got %d: %+v", len(paths), paths)
	}
	seenRelays := make(map[crypto.Key]bool)
	for _, p := range paths {
		for _, r := range p.path {
			if seenRelays[r] {
				t.Fatalf("relay node %s appeared in multiple aggregate paths (violates node-disjointness)", r.Short())
			}
			if r == rSlow || r == rPS {
				t.Fatalf("unexpected excluded relay %s selected", r.Short())
			}
			seenRelays[r] = true
		}
	}
	if paths[0].firstHop != r1 || paths[1].firstHop != r2 || paths[2].firstHop != r3 {
		t.Fatalf("expected order [r1, r2, r3->r4], got [%s, %s, %s]",
			paths[0].firstHop.Short(), paths[1].firstHop.Short(), paths[2].firstHop.Short())
	}

	// Penalizing r1 immediately removes it from aggregate pool without affecting r2/r3.
	eng.penalizeRelayPathLocked(destPS, []crypto.Key{r1}, now)
	paths2 := eng.selectAggregateRelayPathsLocked(dest, 3, now)
	for _, p := range paths2 {
		if p.firstHop == r1 {
			t.Fatalf("penalized relay r1 should not be preferred while r2/r3 are healthy")
		}
	}
}

// TestAggregateNearRTTSWRRAndCongestionShift verifies:
//  1. Healthy 0%-loss UDP+TLS direct paths aggregate via SWRR when active bandwidth >= aggDirectBwThreshold
//     (breaking the old single-path limitation on spotless links).
//  2. Two near-RTT node-disjoint relays (e.g. bandw 130ms + tokyo 145ms) aggregate via SWRR in relay mode.
//  3. When one relay's first hop suffers RTT inflation (e.g. ali 3Mbps saturation: 35ms -> 70ms = 2.0x),
//     SWRR immediately shifts the majority of packets to the uncongested relay!
func TestAggregateNearRTTSWRRAndCongestionShift(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "agg-swrr",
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

	// Part 1: Healthy 0%-loss UDP + TLS direct aggregation under active throughput
	peerA := makeTestKey(21)
	psA := eng.getOrCreatePeerLocked(peerA)
	psA.ip = "192.168.37.7"
	psA.rawWGCap = true
	psA.linkMode = "direct-nat"
	udpSess := &activeSession{
		sess:       &crypto.TransportSession{RemotePub: peerA, LocalIndex: 201, IsPQFull: true, CreatedAt: now},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	tlsSess := &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerA, LocalIndex: 202, IsPQFull: true, CreatedAt: now},
		tlsChannelID: "out:74.211.104.103:443",
		isDirect:     true,
		lastUsed:     now,
	}
	dpU, _ := eng.upsertDirectPathLocked(psA, udpSess, now)
	dpT, _ := eng.upsertDirectPathLocked(psA, tlsSess, now)
	dpU.rttMs = 130
	dpU.minRTTMs = 130
	dpU.largeOK = true
	dpU.lastPongAt = now
	dpT.rttMs = 140
	dpT.minRTTMs = 140
	dpT.largeOK = true
	dpT.lastPongAt = now
	psA.directSession = udpSess
	psA.lastDirectPong = now

	// Idle/light spotless traffic stays on single primary (no unnecessary dual-path splitting)
	planIdle := eng.selectAggregateOutboundLocked(peerA, psA, "direct-nat", nil, 1200, false, now)
	if planIdle.schedMode != "single" {
		t.Fatalf("expected idle spotless link to stay single, got %s", planIdle.schedMode)
	}

	// Sustained active throughput (500 KiB/s) activates SWRR across both 0%-loss near-RTT UDP & TLS!
	psA.wgTxBw.observeDelta(500*1024, 1.0, now)
	psA.wgTxBw.observeDelta(500*1024, 1.0, now.Add(time.Second))
	psA.wgTxBw.observeDelta(500*1024, 1.0, now.Add(2*time.Second))
	uCnt, tCnt := 0, 0
	for i := 0; i < 100; i++ {
		p := eng.selectAggregateOutboundLocked(peerA, psA, "direct-nat", nil, 1200, false, now.Add(2*time.Second))
		if p.schedMode != "swrr" || p.primary == nil || p.spillover == nil {
			t.Fatalf("pkt %d: expected active healthy near-RTT UDP+TLS SWRR, got mode=%s prim=%v spill=%v", i, p.schedMode, p.primary, p.spillover)
		}
		if p.primary.dp == dpU {
			uCnt++
		} else {
			tCnt++
		}
	}
	if uCnt < 45 || uCnt > 58 || tCnt < 42 || tCnt > 55 {
		t.Fatalf("expected near-balanced SWRR split on 130ms UDP vs 140ms TLS, got udp=%d tls=%d", uCnt, tCnt)
	}

	// Part 2: Two near-RTT node-disjoint relays (R1=130ms, R2=140ms) in relay mode + congestion shift
	peerB := makeTestKey(22)
	r1 := makeTestKey(23)
	r2 := makeTestKey(24)
	psB := eng.getOrCreatePeerLocked(peerB)
	psB.ip = "192.168.37.32"
	psB.rawWGCap = true
	psB.linkMode = "relay"
	psB.activeRelay = r1
	psB.activeRelayPath = []crypto.Key{r1}

	setupRelayNeighbor := func(rPub crypto.Key, ip string, hopRTT int64, fwdID uint32) *directPath {
		rps := eng.getOrCreatePeerLocked(rPub)
		rps.ip = ip
		rps.rawWGCap = true
		rps.linkMode = "direct-nat"
		rps.directRTTMs = hopRTT
		rps.directLargeOK = true
		rps.lastDirectPong = now
		sess := &activeSession{
			sess:       &crypto.TransportSession{RemotePub: rPub, LocalIndex: 300, IsPQFull: true, CreatedAt: now},
			remoteAddr: &net.UDPAddr{IP: net.ParseIP("198.51.100." + ip[len(ip)-2:]), Port: 51831},
			isDirect:   true,
			lastUsed:   now,
		}
		rps.directSession = sess
		dp, _ := eng.upsertDirectPathLocked(rps, sess, now)
		dp.rttMs = hopRTT
		dp.minRTTMs = hopRTT
		dp.largeOK = true
		dp.lastPongAt = now
		eng.txRelayCircuits[txRelayCircuitKey{relayPub: rPub, destPub: peerB}] = &txRelayCircuit{
			fwdID:     fwdID,
			updatedAt: now,
		}
		return dp
	}
	dpR1 := setupRelayNeighbor(r1, "192.168.37.23", 50, 0x11112222)
	_ = setupRelayNeighbor(r2, "192.168.37.24", 55, 0x33334444)

	psB.aggRelayPaths = []*aggRelayPath{
		{path: []crypto.Key{r1}, firstHop: r1, key: "relay:" + r1.Short(), scoreMs: 130, rawRTTMs: 130},
		{path: []crypto.Key{r2}, firstHop: r2, key: "relay:" + r2.Short(), scoreMs: 140, rawRTTMs: 140},
	}

	r1Cnt, r2Cnt := 0, 0
	for i := 0; i < 100; i++ {
		p := eng.selectAggregateOutboundLocked(peerB, psB, "relay", []crypto.Key{r1}, 1200, false, now)
		if p.schedMode != "swrr" || p.primary == nil || p.spillover == nil {
			t.Fatalf("expected dual-relay SWRR, got mode=%s", p.schedMode)
		}
		if p.primary.relayPub == r1 {
			r1Cnt++
		} else if p.primary.relayPub == r2 {
			r2Cnt++
		}
	}
	if r1Cnt < 45 || r2Cnt < 40 {
		t.Fatalf("expected balanced multi-relay SWRR before congestion, got r1=%d r2=%d", r1Cnt, r2Cnt)
	}

	// Now saturate R1 first hop (RTT inflates 50ms -> 110ms = 2.2x, simulating 3Mbps shaper bufferbloat)
	dpR1.rttMs = 110
	psB.aggRelayPaths[0].schedWeight = 0
	psB.aggRelayPaths[1].schedWeight = 0
	r1Cnt, r2Cnt = 0, 0
	for i := 0; i < 100; i++ {
		p := eng.selectAggregateOutboundLocked(peerB, psB, "relay", []crypto.Key{r1}, 1200, false, now)
		if p.primary.relayPub == r1 {
			r1Cnt++
		} else if p.primary.relayPub == r2 {
			r2Cnt++
		}
	}
	if r2Cnt < 65 {
		t.Fatalf("expected congested R1 (2.2x RTT inflation) to shift >=65%% traffic to uncongested R2, got r1=%d r2=%d", r1Cnt, r2Cnt)
	}
}

// TestAggregateFarRTTFlowletAndSpillover verifies:
//  1. When primary (40ms direct) and backup (110ms relay) have a large RTT gap (>1.35x),
//     tight bursts (1ms inter-packet gap < flowletGap) stay strictly pinned to one leg (zero reordering!).
//  2. Across flowlet gaps (>= 35ms), new flowlets distribute across both legs to aggregate multi-flow bandwidth.
//  3. When primary becomes severely congested (RTT inflation >= 1.45x), immediate spillover activates even
//     without waiting for a flowlet gap.
//  4. Healthy LAN peers and PowerSave peers NEVER warm up or use extra relay circuits.
func TestAggregateFarRTTFlowletAndSpillover(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "agg-flowlet",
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

	dest := makeTestKey(31)
	r1 := makeTestKey(32)
	ps := eng.getOrCreatePeerLocked(dest)
	ps.ip = "192.168.37.28"
	ps.rawWGCap = true
	ps.linkMode = "direct-nat"
	ps.lastWGDataAt = now

	dSess := &activeSession{
		sess:       &crypto.TransportSession{RemotePub: dest, LocalIndex: 401, IsPQFull: true, CreatedAt: now},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 28), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	dpDirect, _ := eng.upsertDirectPathLocked(ps, dSess, now)
	dpDirect.rttMs = 40
	dpDirect.minRTTMs = 40
	dpDirect.largeOK = true
	dpDirect.lastPongAt = now
	ps.directSession = dSess
	ps.lastDirectPong = now

	rps := eng.getOrCreatePeerLocked(r1)
	rps.ip = "192.168.37.7"
	rps.rawWGCap = true
	rps.linkMode = "direct-nat"
	rps.directRTTMs = 55
	rps.directLargeOK = true
	rps.lastDirectPong = now
	rSess := &activeSession{
		sess:       &crypto.TransportSession{RemotePub: r1, LocalIndex: 402, IsPQFull: true, CreatedAt: now},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	rps.directSession = rSess
	dpR, _ := eng.upsertDirectPathLocked(rps, rSess, now)
	dpR.rttMs = 55
	dpR.minRTTMs = 55
	dpR.largeOK = true
	dpR.lastPongAt = now
	eng.txRelayCircuits[txRelayCircuitKey{relayPub: r1, destPub: dest}] = &txRelayCircuit{
		fwdID:     0xAABBCCDD,
		updatedAt: now,
	}
	ps.aggRelayPaths = []*aggRelayPath{
		{path: []crypto.Key{r1}, firstHop: r1, key: "relay:" + r1.Short(), scoreMs: 110, rawRTTMs: 110},
	}

	// Push sustained high throughput (400 KiB/s across 20s so 15s EWMA exceeds aggCrossRelayBwThreshold=256 KiB/s).
	tCur := now
	for s := 0; s < 20; s++ {
		tCur = tCur.Add(time.Second)
		ps.wgTxBw.observeDelta(400*1024, 1.0, tCur)
	}
	ps.lastWGDataAt = tCur

	// 1. Continuous burst of 200 packets separated by 1ms (< flowletGap=35ms): MUST stay strictly pinned
	//    to 1 leg for the entire continuous stream (zero mid-burst reordering / zero 3-DupACK collapse!).
	firstPlan := eng.selectAggregateOutboundLocked(dest, ps, "direct-nat", nil, 1200, false, tCur)
	if firstPlan.schedMode != "flowlet" || firstPlan.primary == nil {
		t.Fatalf("expected flowlet mode for 40ms direct vs 110ms relay, got %s", firstPlan.schedMode)
	}
	pinnedKey := firstPlan.primary.key
	for i := 1; i < 200; i++ {
		tCur = tCur.Add(1 * time.Millisecond)
		p := eng.selectAggregateOutboundLocked(dest, ps, "direct-nat", nil, 1200, false, tCur)
		if p.primary.key != pinnedKey {
			t.Fatalf("continuous burst pkt %d switched leg mid-stream (%s -> %s), risking TCP reordering!", i, pinnedKey, p.primary.key)
		}
	}

	// 2. Across 20 distinct flowlet gaps (60ms apart > 35ms gap), BOTH direct and relay must receive flowlets!
	directFlowlets, relayFlowlets := 0, 0
	for i := 0; i < 20; i++ {
		tCur = tCur.Add(60 * time.Millisecond)
		p := eng.selectAggregateOutboundLocked(dest, ps, "direct-nat", nil, 1200, false, tCur)
		if p.primary.kind == aggLegDirect {
			directFlowlets++
		} else if p.primary.kind == aggLegRelay {
			relayFlowlets++
		}
	}
	if directFlowlets == 0 || relayFlowlets == 0 {
		t.Fatalf("expected both direct and relay to receive flowlets across 60ms gaps, got direct=%d relay=%d", directFlowlets, relayFlowlets)
	}

	// 3. Severe congestion on primary direct (RTT inflates 40ms -> 70ms = 1.75x): immediate whole-flowlet
	//    spillover to uncongested relay WITHOUT per-packet interleaving across the large RTT gap!
	dpDirect.rttMs = 70
	pSpill := eng.selectAggregateOutboundLocked(dest, ps, "direct-nat", nil, 1200, false, tCur.Add(1*time.Millisecond))
	if pSpill.schedMode != "spillover" || pSpill.primary == nil || pSpill.primary.kind != aggLegRelay {
		t.Fatalf("expected immediate whole-flowlet congestion spillover onto uncongested relay, got mode=%s prim=%v", pSpill.schedMode, pSpill.primary)
	}
	// Subsequent tight packets in the same burst stay pinned on that uncongested relay (zero reordering!).
	for i := 0; i < 10; i++ {
		tCur = tCur.Add(1 * time.Millisecond)
		pFollow := eng.selectAggregateOutboundLocked(dest, ps, "direct-nat", nil, 1200, false, tCur)
		if pFollow.primary == nil || pFollow.primary.key != pSpill.primary.key {
			t.Fatalf("spillover burst pkt %d unexpectedly interleaved (%s -> %v)", i, pSpill.primary.key, pFollow.primary)
		}
	}

	// 3b. If the extra relay itself becomes congested (e.g. 3Mbps ali saturated: 55ms -> 80ms = 1.45x),
	//     it MUST NOT be borrowed as an extra aggregation leg for other peers!
	dpR.rttMs = 80
	if rl := eng.buildRelayAggLegLocked(dest, ps.aggRelayPaths[0], 1200, false, true, tCur); rl != nil {
		t.Fatalf("congested extra relay must NOT be borrowed as an aggregation leg, got %+v", rl)
	}
	dpR.rttMs = 55
	// Same-LAN / behind-NAT peer must also NOT be borrowed as an extra aggregation relay!
	rps.peerBehindNAT = true
	if rl := eng.buildRelayAggLegLocked(dest, ps.aggRelayPaths[0], 1200, false, true, tCur); rl != nil {
		t.Fatalf("behind-NAT relay must NOT be borrowed as an extra aggregation leg, got %+v", rl)
	}
	rps.peerBehindNAT = false

	// 4. LAN healthy peer & PowerSave peer must NOT warm extra relay circuits
	ps.peerPowerSave = true
	if eng.shouldWarmupAggregateRelaysLocked(ps, tCur) {
		t.Fatal("PowerSave peer must NOT warm extra aggregate relay circuits")
	}
	ps.peerPowerSave = false
	dpDirect.remoteAddr = &net.UDPAddr{IP: net.IPv4(192, 168, 1, 28), Port: 51831}
	dpDirect.rttMs = 1
	dpDirect.minRTTMs = 1
	if eng.shouldWarmupAggregateRelaysLocked(ps, tCur) {
		t.Fatal("healthy private LAN peer must NOT warm public WAN relay circuits")
	}
}

// TestAggregateMultiRelayEndToEndPacketDelivery exercises the full data plane:
//   Origin A (onLocalWGToRelay) -> 2 independent live relays R1 & R2 (handleRawRelayFwdOrigin)
//   -> Destination B (handleRawRelayDlvOrigin) -> B's local RelayProxyManager loopback WG socket!
// Verifies BOTH relays carry packets concurrently in-flight and B receives 100% of all packets
// with zero hostedCircuits collisions and zero protocol header changes.
func TestAggregateMultiRelayEndToEndPacketDelivery(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Create 4 real UDP sockets for A, R1, R2, B plus a fake local WG receiver socket for B.
	newEngineWithUDP := func(name string) (*Engine, *net.UDPAddr) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		eng, err := NewEngine(Config{
			PSK:                   psk,
			Hostname:              name,
			Subnet:                "192.168.37.0/24",
			StateDir:              t.TempDir(),
			AllowRelay:            true,
			AllowPrivateDiscovery: true,
			DryRunWG:              true,
		})
		if err != nil {
			t.Fatal(err)
		}
		eng.udpConn.Store(conn)
		return eng, conn.LocalAddr().(*net.UDPAddr)
	}

	engA, addrA := newEngineWithUDP("node-a")
	engR1, addrR1 := newEngineWithUDP("relay-1")
	engR2, addrR2 := newEngineWithUDP("relay-2")
	engB, addrB := newEngineWithUDP("node-b")

	// Bind a fake kernel WireGuard UDP socket on B to verify InjectFromRelay delivers every packet!
	wgSinkB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wgSinkB.Close()
	wgSinkPortB := uint16(wgSinkB.LocalAddr().(*net.UDPAddr).Port)
	engB.relays.SetLocalWGPort(wgSinkPortB)

	pubA := engA.wgMgr.PublicKey()
	pubR1 := engR1.wgMgr.PublicKey()
	pubR2 := engR2.wgMgr.PublicKey()
	pubB := engB.wgMgr.PublicKey()
	now := time.Now()

	// Register all nodes in registries so sender/receiver checks pass.
	registerAll := func(eng *Engine) {
		_, _, _ = eng.reg.Register("192.168.37.10", pubA, "node-a", 51820, "", "", false)
		_, _, _ = eng.reg.Register("192.168.37.11", pubR1, "relay-1", 51820, "", "", false)
		_, _, _ = eng.reg.Register("192.168.37.12", pubR2, "relay-2", 51820, "", "", false)
		_, _, _ = eng.reg.Register("192.168.37.13", pubB, "node-b", 51820, "", "", false)
	}
	registerAll(engA)
	registerAll(engR1)
	registerAll(engR2)
	registerAll(engB)

	wireDirect := func(e *Engine, peerPub crypto.Key, peerAddr *net.UDPAddr, rtt int64) {
		e.mu.Lock()
		defer e.mu.Unlock()
		ps := e.getOrCreatePeerLocked(peerPub)
		ps.rawWGCap = true
		ps.linkMode = "direct-nat"
		ps.directRTTMs = rtt
		ps.directLargeOK = true
		ps.lastDirectPong = now
		sess := &activeSession{
			sess:       &crypto.TransportSession{RemotePub: peerPub, LocalIndex: 500, IsPQFull: true, CreatedAt: now},
			remoteAddr: peerAddr,
			isDirect:   true,
			lastUsed:   now,
		}
		ps.directSession = sess
		dp, _ := e.upsertDirectPathLocked(ps, sess, now)
		dp.rttMs = rtt
		dp.minRTTMs = rtt
		dp.largeOK = true
		dp.lastPongAt = now
		e.addrToPub[peerAddr.String()] = peerPub
	}

	// Direct control links: A <-> R1, A <-> R2, R1 <-> B, R2 <-> B
	wireDirect(engA, pubR1, addrR1, 40)
	wireDirect(engA, pubR2, addrR2, 42)
	wireDirect(engR1, pubA, addrA, 40)
	wireDirect(engR1, pubB, addrB, 40)
	wireDirect(engR2, pubA, addrA, 42)
	wireDirect(engR2, pubB, addrB, 42)
	wireDirect(engB, pubR1, addrR1, 40)
	wireDirect(engB, pubR2, addrR2, 42)

	// Install independent +5B relay circuits on R1 (fwd=0x1001 -> dlv=0x2001) and R2 (fwd=0x1002 -> dlv=0x2002)
	installCircuit := func(engR *Engine, pubR crypto.Key, fwdID, dlvID uint32) {
		engA.mu.Lock()
		engA.txRelayCircuits[txRelayCircuitKey{relayPub: pubR, destPub: pubB}] = &txRelayCircuit{
			fwdID:     fwdID,
			updatedAt: now,
		}
		engA.mu.Unlock()

		engR.mu.Lock()
		hc := &hostedRelayCircuit{
			srcPub:     pubA,
			destPub:    pubB,
			prevHopPub: pubA,
			nextHopPub: pubB,
			outTag:     crypto.PacketRawRelayDlv,
			fwdID:      fwdID,
			outID:      dlvID,
			createdAt:  now,
			rotatedAt:  now,
			expiresAt:  now.Add(relayCircuitTTL),
		}
		engR.hostedCircuits[relayCircuitKey{srcPub: pubA, destPub: pubB}] = hc
		engR.hostedCircuitByFwdID[fwdID] = hc
		engR.mu.Unlock()

		engB.mu.Lock()
		engB.rxRelayCircuits[rxRelayCircuitKey{relayPub: pubR, dlvID: dlvID}] = &rxRelayCircuit{
			origSrcPub: pubA,
			expiresAt:  now.Add(relayCircuitTTL),
		}
		engB.mu.Unlock()
	}
	installCircuit(engR1, pubR1, 0x1001, 0x2001)
	installCircuit(engR2, pubR2, 0x1002, 0x2002)

	// Configure A's peerState for B in relay mode with BOTH R1 and R2 in aggRelayPaths
	engA.mu.Lock()
	psB := engA.getOrCreatePeerLocked(pubB)
	psB.rawWGCap = true
	psB.linkMode = "relay"
	psB.activeRelay = pubR1
	psB.activeRelayPath = []crypto.Key{pubR1}
	psB.aggRelayPaths = []*aggRelayPath{
		{path: []crypto.Key{pubR1}, firstHop: pubR1, key: "relay:" + pubR1.Short(), scoreMs: 80, rawRTTMs: 80},
		{path: []crypto.Key{pubR2}, firstHop: pubR2, key: "relay:" + pubR2.Short(), scoreMs: 84, rawRTTMs: 84},
	}
	engA.mu.Unlock()

	// Start minimal packet read loops on R1, R2, and B
	stopCh := make(chan struct{})
	defer close(stopCh)
	startPump := func(eng *Engine) {
		conn := eng.currentUDPConn()
		go func() {
			buf := make([]byte, 4096)
			for {
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				n, src, err := conn.ReadFromUDP(buf)
				if err != nil {
					select {
					case <-stopCh:
						return
					default:
						continue
					}
				}
				if n > 0 {
					pkt := append([]byte(nil), buf[:n]...)
					switch pkt[0] {
					case crypto.PacketRawRelayFwd:
						eng.handleRawRelayFwd(src, pkt)
					case crypto.PacketRawRelayDlv:
						eng.handleRawRelayDlv(src, pkt)
					}
				}
			}
		}()
	}
	startPump(engR1)
	startPump(engR2)
	startPump(engB)

	// Send 40 WG data packets from A -> B through onLocalWGToRelay
	const totalPkts = 40
	for i := 0; i < totalPkts; i++ {
		engA.onLocalWGToRelay(pubB, makeValidWGDataPacket(1200, byte(i)))
	}

	// Collect all delivered packets from B's fake kernel WG socket
	gotSeq := make(map[byte]bool, totalPkts)
	buf := make([]byte, 4096)
	deadline := time.Now().Add(3 * time.Second)
	for len(gotSeq) < totalPkts && time.Now().Before(deadline) {
		_ = wgSinkB.SetReadDeadline(deadline)
		n, _, err := wgSinkB.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if n == 1200 && buf[0] == 4 {
			gotSeq[buf[4]] = true
		}
	}
	if len(gotSeq) != totalPkts {
		t.Fatalf("expected B to receive all %d packets across parallel relays, got %d", totalPkts, len(gotSeq))
	}

	// Confirm BOTH R1 and R2 forwarded a substantial share of packets concurrently!
	fwd1 := engR1.relayForwarded.Load()
	fwd2 := engR2.relayForwarded.Load()
	if fwd1 < 12 || fwd2 < 12 || fwd1+fwd2 != totalPkts {
		t.Fatalf("expected balanced concurrent forwarding on BOTH R1 and R2 (sum=%d), got R1=%d R2=%d", totalPkts, fwd1, fwd2)
	}

	// Confirm A's /status exposes agg_paths with non-zero tx_pkts on both relay legs.
	engA.mu.Lock()
	aggStatus := engA.buildPeerAggPathStatusesLocked(pubB, psB, time.Now())
	engA.mu.Unlock()
	if len(aggStatus) != 2 || aggStatus[0].TxPkts == 0 || aggStatus[1].TxPkts == 0 {
		t.Fatalf("expected 2 active agg_paths with non-zero TxPkts, got %+v", aggStatus)
	}
}

// TestAggregateViableSingleLegNeverPanics is a regression test for the netcup-us panic where
// len(legs)>=2 and dualDirectActive=true, but filtering out a near-blackhole leg (<5% of best weight)
// leaves len(viable)==1 and len(farPool)==0; selectAggregateOutboundLocked MUST fall back cleanly
// to single-leg dispatch with spillover without indexing farPool[0].
func TestAggregateViableSingleLegNeverPanics(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "agg-single-viable",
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

	peer := makeTestKey(77)
	ps := eng.getOrCreatePeerLocked(peer)
	ps.ip = "192.168.37.9"
	ps.rawWGCap = true
	ps.linkMode = "direct-nat"
	ps.udpLastUnstableAt = now.Add(-10 * time.Second)
	ps.tlsLastUnstableAt = now.Add(-10 * time.Second)

	udpSess := &activeSession{
		sess:       &crypto.TransportSession{RemotePub: peer, LocalIndex: 701, IsPQFull: true, CreatedAt: now},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(59, 110, 138, 44), Port: 51831},
		isDirect:   true,
		lastUsed:   now,
	}
	tlsSess := &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peer, LocalIndex: 702, IsPQFull: true, CreatedAt: now},
		tlsChannelID: "out:59.110.138.44:443",
		isDirect:     true,
		lastUsed:     now,
	}
	dpUDP, _ := eng.upsertDirectPathLocked(ps, udpSess, now)
	dpTLS, _ := eng.upsertDirectPathLocked(ps, tlsSess, now)
	dpUDP.rttMs = 220
	dpUDP.minRTTMs = 220
	dpUDP.largeOK = true
	dpUDP.lastPongAt = now
	dpUDP.loss.observe(true, 1.0, now)
	dpUDP.loss.observe(false, 9.0, now) // 10% loss (not spotless, so skips spotless early return!)

	dpTLS.rttMs = 350
	dpTLS.minRTTMs = 220
	dpTLS.largeOK = true
	dpTLS.lastPongAt = now
	dpTLS.failStreak = 3 // clamps loss >= 85% -> weight < 5% of UDP -> filtered out of viable!
	ps.directSession = udpSess
	ps.lastDirectPong = now

	plan := eng.selectAggregateOutboundLocked(peer, ps, "direct-nat", nil, 1200, false, now)
	if plan.primary == nil || plan.primary.dp != dpUDP || plan.spillover == nil || plan.spillover.dp != dpTLS || plan.schedMode != "single" {
		t.Fatalf("expected clean single-leg fallback with spillover, got %+v", plan)
	}
}
