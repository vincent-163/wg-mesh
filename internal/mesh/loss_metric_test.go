package mesh

import (
	"encoding/json"
	"math"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func TestLossTracker_DualWindowEWMA(t *testing.T) {
	var lt lossTracker
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	// 0 samples -> 0 loss
	if lt.rate() != 0 || lt.hasSamples() {
		t.Fatalf("expected 0 loss on empty tracker, got rate=%v hasSamples=%v", lt.rate(), lt.hasSamples())
	}

	// Cold-start single loss should be damped by minEffectiveSamples (1.0 / 2.0 = 0.50, not 1.00)
	var cold lossTracker
	cold.observe(true, smallProbeLossWeight, t0)
	if math.Abs(cold.fastRate()-0.5) > 0.02 || math.Abs(cold.slowRate()-0.5) > 0.02 {
		t.Fatalf("expected cold-start single loss damped near 0.5, got fast=%.3f slow=%.3f", cold.fastRate(), cold.slowRate())
	}

	// Warm up with 20 clean 4s probes (80s steady clean baseline)
	cur := t0
	for i := 0; i < 20; i++ {
		lt.observe(false, smallProbeLossWeight, cur)
		cur = cur.Add(4 * time.Second)
	}
	if lt.rate() != 0 {
		t.Fatalf("expected 0 loss after 20 clean probes, got %.4f", lt.rate())
	}

	// Single isolated packet drop should raise fast slightly (~23%) and slow gently (~6.5%),
	// staying far below severe outage and decaying smoothly on subsequent clean probes.
	lt.observe(true, smallProbeLossWeight, cur)
	cur = cur.Add(4 * time.Second)
	if lt.fastRate() <= lt.slowRate() {
		t.Fatalf("expected fast window (%.3f) > slow window (%.3f) right after fresh loss", lt.fastRate(), lt.slowRate())
	}
	if lt.rate() > 0.30 || lt.rate() < 0.10 {
		t.Fatalf("unexpected blended rate after 1 isolated drop: %.3f (fast=%.3f slow=%.3f)", lt.rate(), lt.fastRate(), lt.slowRate())
	}

	// Burst degradation: 4 consecutive drops (2 small + 2 large) -> rapid escalation
	lt.observe(true, largeProbeLossWeight, cur)
	cur = cur.Add(4 * time.Second)
	lt.observe(true, smallProbeLossWeight, cur)
	cur = cur.Add(4 * time.Second)
	lt.observe(true, largeProbeLossWeight, cur)
	cur = cur.Add(4 * time.Second)
	burstRate := lt.rate()
	if burstRate < 0.55 {
		t.Fatalf("expected burst loss >= 0.55, got %.3f (fast=%.3f slow=%.3f)", burstRate, lt.fastRate(), lt.slowRate())
	}

	// Recovery hysteresis: 5 clean probes (20s) drop fast window sharply, while slow window keeps
	// effective rate elevated so routing does not prematurely flap back onto an intermittent link.
	for i := 0; i < 5; i++ {
		lt.observe(false, smallProbeLossWeight, cur)
		cur = cur.Add(4 * time.Second)
	}
	if lt.fastRate() >= lt.slowRate() {
		t.Fatalf("expected slow window (%.3f) > fast window (%.3f) during early recovery", lt.slowRate(), lt.fastRate())
	}
	if lt.rate() < lt.slowRate()-1e-9 {
		t.Fatalf("effective rate (%.3f) must be >= slow window (%.3f) during recovery", lt.rate(), lt.slowRate())
	}

	// Sustained clean recovery (40 more probes = 160s) brings loss below 5%
	for i := 0; i < 40; i++ {
		lt.observe(false, smallProbeLossWeight, cur)
		cur = cur.Add(4 * time.Second)
	}
	if lt.rate() >= 0.05 {
		t.Fatalf("expected loss < 5%% after sustained recovery, got %.3f", lt.rate())
	}
}

func TestEffectiveEdgeCostMs_MonotonicAndZeroLossCompat(t *testing.T) {
	// Zero or sub-noise-floor loss reduces identically to raw RTT.
	for _, rtt := range []int64{1, 15, 50, 140, 300} {
		if got := effectiveEdgeCostMs(rtt, 0); got != rtt {
			t.Fatalf("zero loss cost(%d, 0) = %d, want %d", rtt, got, rtt)
		}
		if got := effectiveEdgeCostMs(rtt, 0.004); got != rtt {
			t.Fatalf("sub-floor loss cost(%d, 0.004) = %d, want %d", rtt, got, rtt)
		}
	}

	// Strictly monotonic in lossRate and bounded/overflow-free up to 100% loss.
	prev := effectiveEdgeCostMs(140, 0)
	for _, p := range []float64{0.01, 0.05, 0.10, 0.20, 0.30, 0.50, 0.80, 0.95, 1.0} {
		cur := effectiveEdgeCostMs(140, p)
		if cur < prev {
			t.Fatalf("non-monotonic edge cost at p=%.2f: %d < %d", p, cur, prev)
		}
		if p <= 0.95 && cur <= prev {
			t.Fatalf("expected strictly increasing edge cost at p=%.2f: %d <= %d", p, cur, prev)
		}
		prev = cur
	}

	// Practical sanity check: 140ms @ 20% loss (~256ms) must be worse than 200ms @ 0% loss.
	lossy := effectiveEdgeCostMs(140, 0.20)
	clean := effectiveEdgeCostMs(200, 0.0)
	if lossy <= clean {
		t.Fatalf("expected 140ms@20%%loss (%dms) > 200ms@0%%loss (%dms)", lossy, clean)
	}

	// Low-RTT high-loss link (20ms @ 20% loss) must be penalized above clean 50ms path.
	lowRTTLossy := effectiveEdgeCostMs(20, 0.20)
	if lowRTTLossy <= 50 {
		t.Fatalf("expected 20ms@20%%loss (%dms) > 50ms", lowRTTLossy)
	}
}

func TestLSAWireCompatibility_WithAndWithoutLossBP(t *testing.T) {
	// 0-loss edge must omit "l" on the wire for backwards compatibility and zero overhead.
	cleanEdge := LSAEdge{PeerPub: "AAAA", RTTMs: 42, LossBP: 0}
	bClean, err := json.Marshal(cleanEdge)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bClean), `"l"`) {
		t.Fatalf("expected 0-loss LSAEdge to omit 'l', got %s", string(bClean))
	}

	// Non-zero loss edge encodes compact integer basis points.
	lossyEdge := LSAEdge{PeerPub: "BBBB", RTTMs: 120, LossBP: 1850}
	bLossy, err := json.Marshal(lossyEdge)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bLossy), `"l":1850`) {
		t.Fatalf("expected lossy LSAEdge to contain '\"l\":1850', got %s", string(bLossy))
	}
	var decoded LSAEdge
	if err := json.Unmarshal(bLossy, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.LossBP != 1850 || decoded.RTTMs != 120 {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}

	// Old peer JSON without "l" decodes cleanly with LossBP=0.
	var fromLegacy LSAEdge
	if err := json.Unmarshal([]byte(`{"p":"CCCC","r":55}`), &fromLegacy); err != nil {
		t.Fatal(err)
	}
	if fromLegacy.LossBP != 0 || fromLegacy.RTTMs != 55 {
		t.Fatalf("legacy decode mismatch: %+v", fromLegacy)
	}
}

func TestMultiHopDijkstra_LossAwarePrefersCleanPath(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:        psk,
		Hostname:   "loss-dijkstra",
		StateDir:   t.TempDir(),
		DryRunWG:   true,
		AllowRelay: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	rLossy := makeTestKey(41) // 1-hop: self->rLossy (50ms, 0%) -> target (60ms, 25% loss) => raw 110ms, eff ~50 + 157 = 207ms
	rClean1 := makeTestKey(42)
	rClean2 := makeTestKey(43) // 2-hop: self->rClean1 (40ms, 0%) -> rClean2 (50ms, 0%, +15ms hop) -> target (55ms, 0%) => raw 145ms, eff 160ms
	target := makeTestKey(50)

	dummySess := &crypto.TransportSession{}
	pub1 := &net.UDPAddr{IP: net.ParseIP("198.51.100.11"), Port: 51821}
	pub2 := &net.UDPAddr{IP: net.ParseIP("198.51.100.12"), Port: 51821}

	eng.mu.Lock()
	psLossy := eng.getOrCreatePeerLocked(rLossy)
	psLossy.directSession = &activeSession{sess: dummySess, remoteAddr: pub1, isDirect: true, lastUsed: now}
	psLossy.lastDirectPong = now
	psLossy.directRTTMs = 50
	psLossy.multiHopCap = true

	psClean1 := eng.getOrCreatePeerLocked(rClean1)
	psClean1.directSession = &activeSession{sess: dummySess, remoteAddr: pub2, isDirect: true, lastUsed: now}
	psClean1.lastDirectPong = now
	psClean1.directRTTMs = 40
	psClean1.multiHopCap = true

	_ = eng.getOrCreatePeerLocked(target)

	eng.lsas[rLossy] = &storedLSA{
		originPub: rLossy, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
		edges: []storedLSAEdge{
			{peerPub: target, rttMs: 60, lossBP: 2500}, // 25% loss on 2nd hop!
		},
	}
	eng.lsas[rClean1] = &storedLSA{
		originPub: rClean1, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
		edges: []storedLSAEdge{
			{peerPub: rClean2, rttMs: 50, lossBP: 0},
		},
	}
	eng.lsas[rClean2] = &storedLSA{
		originPub: rClean2, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
		edges: []storedLSAEdge{
			{peerPub: target, rttMs: 55, lossBP: 0},
		},
	}

	path, score, rawRTT, pathLoss := eng.selectBestRelayPathWithLossLocked(target, now)
	if !relayPathEqual(path, []crypto.Key{rClean1, rClean2}) {
		t.Fatalf("expected clean 2-hop [rClean1, rClean2] to beat lossy 1-hop [rLossy], got %s (score=%d raw=%d loss=%.3f)",
			formatRelayPathShort(path), score, rawRTT, pathLoss)
	}
	if score != 160 || rawRTT != 145 || pathLoss != 0 {
		t.Fatalf("unexpected clean path metrics: score=%d raw=%d loss=%.4f (want 160/145/0)", score, rawRTT, pathLoss)
	}

	// Now suppose rClean1 -> rClean2 develops 35% loss -> should switch back to rLossy (25% loss)
	// and report end-to-end loss ~25%.
	eng.lsas[rClean1].edges[0].lossBP = 3500
	path2, score2, raw2, loss2 := eng.selectBestRelayPathWithLossLocked(target, now)
	if !relayPathEqual(path2, []crypto.Key{rLossy}) {
		t.Fatalf("expected fallback to [rLossy] when rClean1->rClean2 has 35%% loss, got %s (score=%d)",
			formatRelayPathShort(path2), score2)
	}
	if raw2 != 110 || math.Abs(loss2-0.25) > 0.001 {
		t.Fatalf("expected rawRTT=110 and end-to-end loss=0.25, got raw=%d loss=%.4f", raw2, loss2)
	}
	eng.mu.Unlock()
}

func TestLossAwareLinkSwitch_DirectToRelayAndRelayOptimize(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:        psk,
		Hostname:   "loss-switcher",
		StateDir:   t.TempDir(),
		DryRunWG:   true,
		AllowRelay: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	target := makeTestKey(61)
	rGood := makeTestKey(62)
	rBad := makeTestKey(63)

	dummySess := &crypto.TransportSession{IsPQFull: true}
	pubTarget := &net.UDPAddr{IP: net.ParseIP("198.51.100.61"), Port: 51821}
	pubGood := &net.UDPAddr{IP: net.ParseIP("198.51.100.62"), Port: 51821}
	pubBad := &net.UDPAddr{IP: net.ParseIP("198.51.100.63"), Port: 51821}

	eng.mu.Lock()
	// Relay rGood: 0% loss, 90ms + 80ms = 170ms effective
	psGood := eng.getOrCreatePeerLocked(rGood)
	psGood.ip = "192.168.37.9"
	psGood.directSession = &activeSession{sess: dummySess, remoteAddr: pubGood, isDirect: true, lastUsed: now}
	psGood.lastDirectPong = now
	psGood.directRTTMs = 90
	psGood.multiHopCap = true

	// Relay rBad: 0% loss initially on hop1 (60ms), 30% loss on hop2 (70ms -> eff ~207ms; total ~267ms)
	psBad := eng.getOrCreatePeerLocked(rBad)
	psBad.ip = "192.168.37.28"
	psBad.directSession = &activeSession{sess: dummySess, remoteAddr: pubBad, isDirect: true, lastUsed: now}
	psBad.lastDirectPong = now
	psBad.directRTTMs = 60
	psBad.multiHopCap = true

	// Target: direct WAN RTT=130ms, but sustained ~25% packet loss (eff ~281ms > 170ms relay!)
	psT := eng.getOrCreatePeerLocked(target)
	psT.ip = "192.168.37.7"
	psT.linkMode = "direct"
	psT.directSession = &activeSession{sess: dummySess, remoteAddr: pubTarget, isDirect: true, lastUsed: now}
	psT.lastDirectPong = now
	psT.directRTTMs = 130
	psT.directLargeOK = true
	psT.lastLinkSwitch = now.Add(-2 * time.Minute)
	// Feed steady 25% loss (3 clean, 1 lost repeated 5 times) into directLoss
	ts := now.Add(-80 * time.Second)
	for i := 0; i < 20; i++ {
		psT.directLoss.observe(i%4 == 3, smallProbeLossWeight, ts)
		ts = ts.Add(4 * time.Second)
	}
	eng.ensureDirectPathsMapLocked(psT, now)

	eng.lsas[rGood] = &storedLSA{
		originPub: rGood, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
		edges: []storedLSAEdge{{peerPub: target, rttMs: 80, lossBP: 0}},
	}
	eng.lsas[rBad] = &storedLSA{
		originPub: rBad, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
		edges: []storedLSAEdge{{peerPub: target, rttMs: 70, lossBP: 3000}},
	}
	eng.mu.Unlock()

	// Run 4 probeAndEvaluateLinks ticks: because directLoss >= 8% and rGood is 0% loss & cheaper,
	// relayBetterStreak increments by +2 per tick -> reaches 8 in 4 ticks and switches direct -> relay:rGood!
	for i := 0; i < 4; i++ {
		eng.mu.Lock()
		// Keep lastDirectPong fresh & avoid newly queued pings expiring in this unit test
		psT.lastDirectPong = time.Now()
		for _, dp := range psT.directPaths {
			dp.lastPongAt = time.Now()
			clear(dp.pendingPings)
			clear(dp.pendingLarge)
		}
		psGood.lastDirectPong = time.Now()
		for _, dp := range psGood.directPaths {
			dp.lastPongAt = time.Now()
			clear(dp.pendingPings)
			clear(dp.pendingLarge)
		}
		psBad.lastDirectPong = time.Now()
		for _, dp := range psBad.directPaths {
			dp.lastPongAt = time.Now()
			clear(dp.pendingPings)
			clear(dp.pendingLarge)
		}
		eng.mu.Unlock()
		eng.probeAndEvaluateLinks()
	}

	eng.mu.Lock()
	if psT.linkMode != "relay" || psT.activeRelay != rGood {
		t.Fatalf("expected lossy direct (130ms@~25%%) to switch to relay:rGood (170ms@0%%), got mode=%s relay=%s streak=%d loss=%.2f",
			psT.linkMode, psT.activeRelay.Short(), psT.relayBetterStreak, eng.peerDirectLossRateLocked(psT))
	}

	// Verify it does NOT flap back to direct while direct still has ~25% loss, even after cooldown.
	psT.directOKStreak = 10
	psT.lastLinkSwitch = time.Now().Add(-2 * time.Minute)
	eng.mu.Unlock()
	eng.probeAndEvaluateLinks()

	eng.mu.Lock()
	if psT.linkMode != "relay" || psT.activeRelay != rGood {
		t.Fatalf("must not flap back to lossy direct while relay:rGood is healthy, got mode=%s", psT.linkMode)
	}

	// Now test relay -> better relay OPTIMIZE: put psT on rBad (30% loss, eff ~267ms) while rGood is 170ms@0%.
	psT.activeRelay = rBad
	psT.activeRelayPath = []crypto.Key{rBad}
	psT.lastLinkSwitch = time.Now().Add(-2 * time.Minute)
	psT.betterRelayPathStreak = 0
	eng.mu.Unlock()

	for i := 0; i < relayOptimizeStreakRequired; i++ {
		eng.mu.Lock()
		psT.lastDirectPong = time.Now()
		psGood.lastDirectPong = time.Now()
		psBad.lastDirectPong = time.Now()
		for _, p := range []*peerState{psT, psGood, psBad} {
			for _, dp := range p.directPaths {
				dp.lastPongAt = time.Now()
				clear(dp.pendingPings)
				clear(dp.pendingLarge)
			}
		}
		eng.mu.Unlock()
		eng.probeAndEvaluateLinks()
	}

	eng.mu.Lock()
	if psT.linkMode != "relay" || psT.activeRelay != rGood {
		t.Fatalf("expected relay OPTIMIZE from lossy rBad -> clean rGood, got mode=%s relay=%s streak=%d",
			psT.linkMode, psT.activeRelay.Short(), psT.betterRelayPathStreak)
	}
	eng.mu.Unlock()
}

func TestTopologySnapshot_LossAwareShortestPath(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:        psk,
		Hostname:   "topo-loss-node",
		Subnet:     "192.168.37.0/24",
		StateDir:   t.TempDir(),
		DryRunWG:   true,
		AllowRelay: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	pubRelay := makeTestKey(71)
	pubTarget := makeTestKey(72)

	_, _, _ = eng.reg.Register("192.168.37.9", pubRelay, "ali", 51830, "59.110.138.44:51830", "59.110.138.44:51831", true)
	_, _, _ = eng.reg.Register("192.168.37.7", pubTarget, "bandw", 51830, "74.211.104.103:51830", "74.211.104.103:51831", true)

	dummySess := &crypto.TransportSession{IsPQFull: true}
	addrRelay := &net.UDPAddr{IP: net.ParseIP("59.110.138.44"), Port: 51831}
	addrTarget := &net.UDPAddr{IP: net.ParseIP("74.211.104.103"), Port: 51831}

	eng.mu.Lock()
	eng.localIP = netip.MustParseAddr("192.168.37.25")
	psR := eng.getOrCreatePeerLocked(pubRelay)
	psR.ip = "192.168.37.9"
	psR.hostname = "ali"
	psR.linkMode = "direct"
	psR.directRTTMs = 30
	psR.lastDirectPong = now
	psR.lastSeen = now
	psR.directSession = &activeSession{sess: dummySess, remoteAddr: addrRelay, isDirect: true, lastUsed: now}
	psR.multiHopCap = true

	// Direct to target: lower raw RTT (130ms) than via relay (30+140=170ms),
	// BUT direct has 25% packet loss (effective ~281ms) while relay path has 0% loss (effective 170ms).
	psT := eng.getOrCreatePeerLocked(pubTarget)
	psT.ip = "192.168.37.7"
	psT.hostname = "bandw"
	psT.linkMode = "direct"
	psT.directRTTMs = 130
	psT.lastDirectPong = now
	psT.lastSeen = now
	psT.directSession = &activeSession{sess: dummySess, remoteAddr: addrTarget, isDirect: true, lastUsed: now}
	ts := now.Add(-80 * time.Second)
	for i := 0; i < 20; i++ {
		psT.directLoss.observe(i%4 == 3, smallProbeLossWeight, ts)
		ts = ts.Add(4 * time.Second)
	}

	eng.lsas = map[crypto.Key]*storedLSA{
		pubRelay: {
			originPub: pubRelay, seq: 1, allowRelay: true, multiHopCap: true, receivedAt: now,
			edges: []storedLSAEdge{{peerPub: pubTarget, rttMs: 140, lossBP: 0}},
		},
	}
	eng.mu.Unlock()

	snap := eng.Topology()
	byIP := map[string]PeerRouteInfo{}
	for _, r := range snap.PeerRoutes {
		byIP[r.IP] = r
	}
	rt := byIP["192.168.37.7"]
	if rt.ShortestType != "relay" || rt.ShortestRTTMs != 170 || rt.ShortestEffRTTMs != 170 || rt.ShortestLossPct != 0 {
		t.Fatalf("expected loss-aware shortest route to pick clean relay (170ms/0%%) over lossy direct (130ms/25%%), got: %+v", rt)
	}
	if rt.CurrentLossPct < 20.0 || rt.CurrentEffRTTMs <= 200 {
		t.Fatalf("expected current direct route to expose loss >=20%% and effRTT >200ms, got: %+v", rt)
	}
}
