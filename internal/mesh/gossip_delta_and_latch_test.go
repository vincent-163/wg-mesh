package mesh

import (
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func newGossipTestEngine(t *testing.T, seed byte) *Engine {
	t.Helper()
	eng, err := NewEngine(Config{
		PSK:           makeTestKey(seed),
		StateDir:      t.TempDir(),
		DryRunWG:      true,
		EnableDHT:     false,
		EnableTracker: false,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() {
		_ = eng.wgMgr.Close()
	})
	return eng
}

func TestDeltaLSAGossipAndSmartRefresh(t *testing.T) {
	eng := newGossipTestEngine(t, 240)
	eng.cfg.AllowRelay = true

	peerA := makeTestKey(241)
	peerB := makeTestKey(242)
	peerC := makeTestKey(243)

	now := time.Now().Truncate(time.Second)
	sessA := &crypto.TransportSession{RemotePub: peerA, CreatedAt: now, IsPQFull: true}
	sessB := &crypto.TransportSession{RemotePub: peerB, CreatedAt: now, IsPQFull: true}
	psA := &peerState{
		pubKey:         peerA,
		ip:             "192.168.37.2",
		directSession:  &activeSession{sess: sessA, remoteAddr: &net.UDPAddr{IP: net.ParseIP("180.173.121.243"), Port: 51831}, isDirect: true, lastUsed: now},
		lastDirectPong: now,
		directRTTMs:    30,
	}
	psB := &peerState{
		pubKey:         peerB,
		ip:             "192.168.37.7",
		directSession:  &activeSession{sess: sessB, remoteAddr: &net.UDPAddr{IP: net.ParseIP("74.211.104.103"), Port: 51831}, isDirect: true, lastUsed: now},
		lastDirectPong: now,
		directRTTMs:    150,
	}
	eng.peers[peerA] = psA
	eng.peers[peerB] = psB

	// Seed peerA and peerC LSAs in LSDB.
	eng.lsas = map[crypto.Key]*storedLSA{
		peerA: {
			originPub:  peerA,
			seq:        100,
			allowRelay: true,
			edges:      []storedLSAEdge{{peerPub: eng.wgMgr.PublicKey(), rttMs: 30}},
			receivedAt: now,
		},
		peerC: {
			originPub:  peerC,
			seq:        200,
			allowRelay: true,
			edges:      []storedLSAEdge{{peerPub: peerB, rttMs: 65}},
			receivedAt: now,
		},
	}

	// 1. First call populates self LSA and bumps seq.
	lsa1 := eng.refreshLocalLSASmartLocked(now)
	if lsa1 == nil || lsa1.seq == 0 {
		t.Fatalf("expected initial local LSA with non-zero seq, got %+v", lsa1)
	}
	seq1 := lsa1.seq

	// 2. Minor RTT jitter (+3ms) within 10s must NOT bump lsaSeq.
	psA.directRTTMs = 33
	lsa2 := eng.refreshLocalLSASmartLocked(now.Add(10 * time.Second))
	if lsa2.seq != seq1 {
		t.Fatalf("minor +3ms RTT jitter must not bump lsaSeq: got %d want %d", lsa2.seq, seq1)
	}

	// 3. First delta sync to peerA must include self + peerC, and MUST omit peerA's own LSA (split-horizon).
	batches := eng.buildLSABatchesForPeerLocked(peerA, psA, now.Add(10*time.Second), false)
	gotOrigins := map[string]uint64{}
	for _, b := range batches {
		for _, l := range b.LSAs {
			gotOrigins[l.OriginPub] = l.Seq
		}
	}
	if _, echoed := gotOrigins[peerA.Base64()]; echoed {
		t.Fatalf("split-horizon violated: echoed peerA's own LSA back to peerA")
	}
	if gotOrigins[eng.wgMgr.PublicKey().Base64()] != seq1 || gotOrigins[peerC.Base64()] != 200 {
		t.Fatalf("expected self(%d) and peerC(200) LSAs, got %+v", seq1, gotOrigins)
	}

	// 4. Subsequent delta sync 10s later with no changes must emit ZERO LSA batches!
	psA.lastDirectPong = now.Add(20 * time.Second)
	psB.lastDirectPong = now.Add(20 * time.Second)
	batchesEmpty := eng.buildLSABatchesForPeerLocked(peerA, psA, now.Add(20*time.Second), false)
	if len(batchesEmpty) != 0 {
		t.Fatalf("expected 0 delta LSA batches when nothing changed, got %d", len(batchesEmpty))
	}

	// 5. Significant RTT shift (30ms -> 80ms) bumps self LSA immediately and emits ONLY self LSA delta!
	psA.directRTTMs = 80
	batchesDelta := eng.buildLSABatchesForPeerLocked(peerA, psA, now.Add(25*time.Second), false)
	gotDelta := map[string]uint64{}
	for _, b := range batchesDelta {
		for _, l := range b.LSAs {
			gotDelta[l.OriginPub] = l.Seq
		}
	}
	if len(gotDelta) != 1 || gotDelta[eng.wgMgr.PublicKey().Base64()] <= seq1 {
		t.Fatalf("expected only bumped self LSA in delta, got %+v (prev seq=%d)", gotDelta, seq1)
	}
	seq2 := gotDelta[eng.wgMgr.PublicKey().Base64()]

	// 6. Heartbeat after lsaHeartbeatInterval (35s) bumps self LSA even with zero metric change.
	tHB := now.Add(25*time.Second + lsaHeartbeatInterval + time.Second)
	psA.lastDirectPong = tHB
	psB.lastDirectPong = tHB
	lsaHB := eng.refreshLocalLSASmartLocked(tHB)
	if lsaHB.seq <= seq2 {
		t.Fatalf("expected heartbeat after %v to bump lsaSeq beyond %d, got %d", lsaHeartbeatInterval, seq2, lsaHB.seq)
	}

	// 7. Full-sync safety refresh (fullSync=true) re-emits all fresh non-self-peer LSAs.
	batchesFull := eng.buildLSABatchesForPeerLocked(peerA, psA, tHB, true)
	gotFull := map[string]uint64{}
	for _, b := range batchesFull {
		for _, l := range b.LSAs {
			gotFull[l.OriginPub] = l.Seq
		}
	}
	if _, echoed := gotFull[peerA.Base64()]; echoed {
		t.Fatalf("split-horizon violated on fullSync")
	}
	if len(gotFull) != 2 {
		t.Fatalf("expected 2 LSAs (self + peerC) on fullSync, got %+v", gotFull)
	}
}

func TestDualDirectActiveLatchPreventsBounce(t *testing.T) {
	eng := newGossipTestEngine(t, 244)
	now := time.Now()
	peerB := makeTestKey(245)
	udpAddr := &net.UDPAddr{IP: net.ParseIP("74.211.104.103"), Port: 51831}
	udpSess := &activeSession{sess: &crypto.TransportSession{RemotePub: peerB, CreatedAt: now, IsPQFull: true}, remoteAddr: udpAddr, isDirect: true, lastUsed: now}
	tlsSess := &activeSession{sess: &crypto.TransportSession{RemotePub: peerB, CreatedAt: now, IsPQFull: true}, tlsChannelID: "in:abcd1234", isDirect: true, lastUsed: now}

	udpDP := &directPath{
		key:        directPathKey(udpAddr, ""),
		transport:  "udp",
		remoteAddr: udpAddr,
		session:    udpSess,
		createdAt:  now.Add(-10 * time.Minute),
		lastPongAt: now,
		rttMs:      66,
		largeOK:    true,
	}
	tlsDP := &directPath{
		key:          directPathKey(nil, "in:abcd1234"),
		transport:    "tls",
		tlsChannelID: "in:abcd1234",
		session:      tlsSess,
		createdAt:    now.Add(-10 * time.Minute),
		lastPongAt:   now,
		rttMs:        70,
		largeOK:      true,
	}
	ps := &peerState{
		pubKey:        peerB,
		ip:            "192.168.37.7",
		directSession: udpSess,
		directPaths: map[string]*directPath{
			udpDP.key: udpDP,
			tlsDP.key: tlsDP,
		},
	}

	// Clean paths -> dualDirectActive initially false.
	if eng.isDualDirectActiveLocked(ps, now) {
		t.Fatal("expected dualDirectActive=false when both paths are clean and never unstable")
	}

	// One brief loss pulse engages dualDirectActive and sets 5-minute hysteresis latch.
	udpDP.loss.observe(true, 1.0, now)
	if !eng.isDualDirectActiveLocked(ps, now) {
		t.Fatal("expected dualDirectActive=true on loss pulse")
	}

	// Clear loss immediately (simulating fast-window decay below lossNoiseFloor 15s later):
	// latch MUST keep dualDirectActive=true for 5m so linkMode does not bounce direct-nat <-> direct.
	udpDP.loss.reset()
	tMid := now.Add(2 * time.Minute)
	udpDP.lastPongAt = tMid
	tlsDP.lastPongAt = tMid
	if !eng.isDualDirectActiveLocked(ps, tMid) {
		t.Fatal("expected dualDirectActive latch to hold true at +2m after fast-window loss decayed")
	}

	// After 5m clean, latch expires cleanly and returns false.
	tAfter := now.Add(5*time.Minute + time.Second)
	udpDP.lastPongAt = tAfter
	tlsDP.lastPongAt = tAfter
	if eng.isDualDirectActiveLocked(ps, tAfter) {
		t.Fatal("expected dualDirectActive latch to release cleanly after 5m with zero loss")
	}
}

func TestPeerDirectNATBackoffEscalation(t *testing.T) {
	eng := newGossipTestEngine(t, 246)
	ps := &peerState{ip: "192.168.37.25"}
	now := time.Now()

	want := []time.Duration{
		directWGBackoffDuration,
		5 * time.Minute,
		10 * time.Minute,
		20 * time.Minute,
		20 * time.Minute,
	}
	for i, d := range want {
		tCur := now.Add(time.Duration(i) * time.Hour)
		eng.recordPeerDirectNATBackoffLocked(ps, "direct", tCur)
		got := ps.directWGFailedUntil.Sub(tCur)
		if got != d {
			t.Fatalf("demotion #%d: got backoff %v, want %v", i+1, got, d)
		}
	}

	// Non-"direct" transition (e.g. relay -> direct-nat) must NOT escalate peerDirectNATBackoffCount.
	ps2 := &peerState{ip: "192.168.37.25"}
	eng.recordPeerDirectNATBackoffLocked(ps2, "relay", now)
	if ps2.peerDirectNATBackoffCount != 0 || ps2.directWGFailedUntil.Sub(now) != directWGBackoffDuration {
		t.Fatalf("relay->direct-nat should keep count=0 and flat %v, got count=%d dur=%v",
			directWGBackoffDuration, ps2.peerDirectNATBackoffCount, ps2.directWGFailedUntil.Sub(now))
	}
}
