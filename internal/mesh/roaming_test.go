package mesh

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	tlstransport "github.com/vincent-163/wg-mesh/internal/transport/tls"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

func newTestEngineForMultipath(t *testing.T, psk crypto.Key, pinnedIP string) *Engine {
	t.Helper()
	e, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "roam-node",
		Subnet:                "192.168.37.0/24",
		PinnedIP:              pinnedIP,
		StateDir:              t.TempDir(),
		DryRunWG:              true,
		AllowRelay:            true,
		AllowPrivateDiscovery: true,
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

// TestCheckDirectWGStalledDoesNotArmWhileOffline verifies that prolonged offline periods
// (e.g. phone losing connectivity for 30m during network switch) never arm or age
// directEnteredAt/directLastProgressAt, so returning online does not immediately slap
// a false 2-minute native-WG backoff on every recovering peer.
func TestCheckDirectWGStalledDoesNotArmWhileOffline(t *testing.T) {
	psk, _ := crypto.GeneratePSK()
	e := newTestEngineForMultipath(t, psk, "192.168.37.25")
	e.mu.Lock()
	e.localLANPrefixes = nil // ensure old 192.168.1.x is NOT in current local LAN subnet
	e.mu.Unlock()

	_, peerPub, _ := crypto.GenerateKeyPair()
	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.7"
	ps.linkMode = "direct"

	tOffline := time.Now().Add(-30 * time.Minute)
	ws := wg.PeerRuntimeStats{
		Endpoint:        "74.211.104.103:51830",
		LatestHandshake: tOffline.Add(-1 * time.Minute),
		RxBytes:         1024,
		TxBytes:         1024,
	}

	// During the 30-minute outage (directCtrlHealthy=false, hasRelay=false), stall detector must NOT arm.
	if e.checkDirectWGStalledLocked(peerPub, ps, ws, true, false, false, false, tOffline) {
		t.Fatalf("must not stall while peer is completely offline")
	}
	if !ps.directEnteredAt.IsZero() {
		t.Fatalf("directEnteredAt should remain zero while offline, got %v", ps.directEnteredAt)
	}

	// 30 minutes later, connectivity returns (directCtrlHealthy=true): must start a fresh 60s grace window!
	tRecover := time.Now()
	if e.checkDirectWGStalledLocked(peerPub, ps, ws, true, false, true, false, tRecover) {
		t.Fatalf("must not immediately stall on the tick connectivity returns")
	}
	if !ps.directWGFailedUntil.IsZero() {
		t.Fatalf("must not set directWGFailedUntil immediately on recovery, got %v", ps.directWGFailedUntil)
	}
	if ps.directEnteredAt.Before(tRecover.Add(-time.Second)) {
		t.Fatalf("expected fresh directEnteredAt around recovery time, got %v", ps.directEnteredAt)
	}
	e.mu.Unlock()
}

// TestNetworkSwitchClearsBackoffsClosesOutboundTLSAndResetsStallClocks verifies that:
//   - Local interface/IP changes (Wi-Fi <-> 5G) trigger handleNetworkSwitch immediately,
//   - Observed public IP changes (including A -> B -> A return to Wi-Fi) trigger handleNetworkSwitch,
//   - All stale transport backoffs, relay penalties, candidate fails, RTT EWMA, and WG stall clocks are cleared,
//   - Dead outbound TLS channels from the old uplink are closed immediately via CloseAllOutbound,
//   - Stale unreachable LAN controlEndpoints fall back to public wanEndpoint.
func TestNetworkSwitchClearsBackoffsClosesOutboundTLSAndResetsStallClocks(t *testing.T) {
	psk, _ := crypto.GeneratePSK()
	netKeys := crypto.DeriveNetworkKeys(psk, "192.168.37.0/24")

	// Spin up a real local TLS REALITY-PSK server & client manager to verify CloseAllOutbound().
	fallbackLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fallback: %v", err)
	}
	defer fallbackLn.Close()
	go func() {
		for {
			c, err := fallbackLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	srvMgr, err := tlstransport.NewManager(tlstransport.ManagerConfig{
		ListenAddr:  "127.0.0.1:0",
		DestAddr:    fallbackLn.Addr().String(),
		ServerName:  "roam.example.test",
		RealityPriv: netKeys.TLSRealityPriv,
		RealityPub:  netKeys.TLSRealityPub,
		ShortID:     netKeys.TLSShortID,
		DataLanes:   1,
		OnPacket:    func(string, net.Addr, []byte) {},
	})
	if err != nil {
		t.Fatalf("srvMgr: %v", err)
	}
	defer srvMgr.Close()

	cliMgr, err := tlstransport.NewManager(tlstransport.ManagerConfig{
		ServerName:  "roam.example.test",
		RealityPriv: netKeys.TLSRealityPriv,
		RealityPub:  netKeys.TLSRealityPub,
		ShortID:     netKeys.TLSShortID,
		DataLanes:   1,
		OnPacket:    func(string, net.Addr, []byte) {},
	})
	if err != nil {
		t.Fatalf("cliMgr: %v", err)
	}
	defer cliMgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	chID, err := cliMgr.EnsureOutbound(ctx, srvMgr.ListenAddr(), "roam.example.test")
	if err != nil {
		t.Fatalf("EnsureOutbound: %v", err)
	}
	if !cliMgr.HasActiveChannel(chID) {
		t.Fatalf("expected active outbound TLS channel %s", chID)
	}

	e := newTestEngineForMultipath(t, psk, "192.168.37.25")
	e.mu.Lock()
	e.localLANPrefixes = nil // ensure old 192.168.1.x is NOT in current local LAN subnet
	e.mu.Unlock()
	e.tlsMgr.Store(cliMgr)

	curFP := "wlan0:192.168.1.25/24"
	e.mu.Lock()
	e.localNetFingerprintFn = func() string { return curFP }
	e.localNetFingerprint = curFP
	e.mu.Unlock()

	_, peerPub, _ := crypto.GenerateKeyPair()
	_, relayPub, _ := crypto.GenerateKeyPair()
	now := time.Now()
	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.2"
	ps.wanEndpoint = "180.173.121.243:51831"
	ps.controlEndpoint = "192.168.99.10:51831" // old home LAN IP not present on current uplink!
	ps.directWGFailedUntil = now.Add(2 * time.Minute)
	ps.directTLSFailedUntil = now.Add(2 * time.Minute)
	ps.directUDPFailedUntil = now.Add(2 * time.Minute)
	ps.relayPenalties = map[crypto.Key]time.Time{relayPub: now.Add(5 * time.Minute)}
	ps.directRecoveryFails = 7
	ps.directFailStreak = 5
	ps.directLargeFailStreak = 3
	ps.directRTTMs = 4500
	ps.directEnteredAt = now.Add(-28 * time.Minute)
	ps.directLastProgressAt = now.Add(-28 * time.Minute)
	ps.dataPlaneEnteredAt = now.Add(-28 * time.Minute)
	ps.dataPlaneLastProgressAt = now.Add(-28 * time.Minute)
	e.candidateFails["180.173.121.243:51831"] = 9
	e.tlsChanToPub[chID] = peerPub
	ps.directSession = &activeSession{tlsChannelID: chID}
	ps.directPaths = map[string]*directPath{
		"tls:" + chID: {key: "tls:" + chID, transport: "tls", tlsChannelID: chID, session: ps.directSession},
	}
	e.mu.Unlock()

	// Simulate switching from home Wi-Fi to 5G cellular interface!
	curFP = "rmnet_data2:10.131.148.204/30"
	e.checkLocalNetworkChange()

	if e.networkSwitches.Load() != 1 {
		t.Fatalf("expected networkSwitches=1, got %d", e.networkSwitches.Load())
	}
	if cliMgr.HasActiveChannel(chID) {
		t.Fatalf("expected old outbound TLS channel %s to be closed immediately on network switch", chID)
	}

	e.mu.Lock()
	if !ps.directWGFailedUntil.IsZero() || !ps.directTLSFailedUntil.IsZero() || !ps.directUDPFailedUntil.IsZero() {
		t.Fatalf("expected all transport backoffs cleared on network switch")
	}
	if len(ps.relayPenalties) != 0 {
		t.Fatalf("expected relayPenalties cleared on network switch")
	}
	if ps.directRTTMs != 0 || ps.directFailStreak != 0 || ps.directRecoveryFails != 0 {
		t.Fatalf("expected stale RTT/fail counters reset, got rtt=%d fail=%d rec=%d", ps.directRTTMs, ps.directFailStreak, ps.directRecoveryFails)
	}
	if !ps.directEnteredAt.IsZero() || !ps.directLastProgressAt.IsZero() || !ps.dataPlaneEnteredAt.IsZero() || !ps.dataPlaneLastProgressAt.IsZero() {
		t.Fatalf("expected all WG stall timers reset on network switch")
	}
	if ps.controlEndpoint != "180.173.121.243:51831" {
		t.Fatalf("expected unreachable old LAN controlEndpoint to fall back to wanEndpoint, got %q", ps.controlEndpoint)
	}
	if ps.directSession != nil || len(ps.directPaths) != 0 {
		t.Fatalf("expected closed outbound TLS session/path removed from peer state")
	}
	e.mu.Unlock()

	// Also verify trackUplinkOfflineStateLocked detects total-outage -> recovery transition!
	e.mu.Lock()
	e.allPeersOfflineSince = time.Now().Add(-2 * time.Minute)
	ps.directSession = &activeSession{lastUsed: time.Now()}
	ps.lastDirectPong = time.Now()
	ps.directFailStreak = 0
	recovered, dur := e.trackUplinkOfflineStateLocked(time.Now())
	e.mu.Unlock()
	if !recovered || dur < time.Minute {
		t.Fatalf("expected uplink recovery detection after 2m outage, got recovered=%v dur=%v", recovered, dur)
	}

	// Verify transient same-network uplink-recovered (egressChanged=false) preserves proven directWGStallCount
	// while still clearing stall timers and TLS/UDP backoffs.
	e.mu.Lock()
	e.lastNetworkSwitchAt = time.Time{}
	ps.directWGStallCount = 2
	ps.directWGFailedUntil = time.Now().Add(10 * time.Minute)
	ps.directTLSFailedUntil = time.Now().Add(2 * time.Minute)
	ps.directEnteredAt = time.Now().Add(-30 * time.Second)
	e.mu.Unlock()

	e.handleNetworkSwitch("uplink-recovered", false)

	e.mu.Lock()
	if ps.directWGStallCount != 2 || ps.directWGFailedUntil.IsZero() {
		e.mu.Unlock()
		t.Fatalf("same-network uplink-recovered must preserve directWGStallCount=2 & directWGFailedUntil, got stalls=%d until=%v",
			ps.directWGStallCount, ps.directWGFailedUntil)
	}
	if !ps.directTLSFailedUntil.IsZero() || !ps.directEnteredAt.IsZero() {
		e.mu.Unlock()
		t.Fatalf("same-network uplink-recovered must still clear TLS backoff and stall clocks")
	}
	e.mu.Unlock()
}

// TestWrongPlaneTLSEndpointBackedOffAndPruned verifies that a TLS endpoint belonging to a
// different PSK plane (REALITY certificate binding verification failure) is backed off and
// pruned from non-authoritative peer records instead of spamming dials every 20s.
func TestWrongPlaneTLSEndpointBackedOffAndPruned(t *testing.T) {
	psk, _ := crypto.GeneratePSK()
	e := newTestEngineForMultipath(t, psk, "192.168.38.25")

	_, peerPub, _ := crypto.GenerateKeyPair()
	wrongEP := "101.32.101.46:443"
	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(peerPub)
	ps.tlsEndpoints = []string{wrongEP}
	ps.tlsEndpointSeen = map[string]time.Time{wrongEP: time.Now().Add(-10 * time.Minute)}
	e.mu.Unlock()

	e.recordTLSEndpointBackoff(wrongEP, tlsCertBindingBackoff, true)

	e.mu.Lock()
	until := e.tlsEndpointBackoff[wrongEP]
	remaining := len(ps.tlsEndpoints)
	e.mu.Unlock()

	if time.Until(until) < 10*time.Minute {
		t.Fatalf("expected ~15m backoff on wrong-plane TLS endpoint, got %v", time.Until(until))
	}
	if remaining != 0 {
		t.Fatalf("expected non-authoritative wrong-plane TLS endpoint pruned, remaining=%d", remaining)
	}
}
