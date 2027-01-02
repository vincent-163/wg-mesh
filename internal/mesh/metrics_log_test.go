package mesh

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func TestMetricsLoggerConfigDefaultsAndPowerSave(t *testing.T) {
	dir := t.TempDir()
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	cfg := Config{PSK: psk, StateDir: dir, DryRunWG: true}
	cfg.applyDefaults()
	if cfg.MetricsLogDir != filepath.Join(dir, "metrics-history") {
		t.Fatalf("unexpected default MetricsLogDir: %q", cfg.MetricsLogDir)
	}
	if cfg.MetricsLogInterval != 30*time.Second {
		t.Fatalf("expected 30s default interval, got %v", cfg.MetricsLogInterval)
	}
	if cfg.MetricsLogRetention != 24*time.Hour {
		t.Fatalf("expected 24h default retention, got %v", cfg.MetricsLogRetention)
	}
	if cfg.MetricsLogMaxBytes != 16*1024*1024 {
		t.Fatalf("expected 16MiB default max bytes, got %d", cfg.MetricsLogMaxBytes)
	}

	psCfg := Config{PSK: psk, StateDir: dir, PowerSave: true, DryRunWG: true}
	psCfg.applyDefaults()
	if psCfg.MetricsLogInterval != 60*time.Second {
		t.Fatalf("expected 60s PowerSave interval, got %v", psCfg.MetricsLogInterval)
	}

	offCfg := Config{PSK: psk, StateDir: dir, MetricsLogDir: "off", DryRunWG: true}
	offCfg.applyDefaults()
	if !offCfg.DisableMetricsLog {
		t.Fatalf("expected MetricsLogDir=off to set DisableMetricsLog=true")
	}
}

func TestMetricsLoggerRollingRotationRetentionAndCap(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "metrics-history")
	base := time.Date(2026, 12, 29, 0, 15, 0, 0, time.UTC)
	curTime := base

	ml, err := newMetricsLogger(dir, 30*time.Second, 24*time.Hour, 16*1024*1024)
	if err != nil {
		t.Fatalf("newMetricsLogger: %v", err)
	}
	ml.nowFn = func() time.Time { return curTime }
	defer ml.Close()

	// Write 1 sample per hour across 30 hours (0..29)
	for h := 0; h < 30; h++ {
		curTime = base.Add(time.Duration(h) * time.Hour)
		ml.RecordSample(StatusSnapshot{
			Hostname:      "s500",
			Interface:     "wg-mesh37",
			LocalIP:       "192.168.37.2",
			Version:       "dev-test",
			Commit:        "abc1234",
			UptimeSeconds: int64(h * 3600),
			Peers: []PeerStatus{
				{
					PublicKey:         "DHRr7+LTrtHD1234567890123456789012345678901=",
					IP:                "192.168.37.9",
					Hostname:          "ali",
					LinkMode:          "direct-tls",
					ActiveEndpoint:    "127.0.0.1:44386",
					PQState:           "pq-1rtt",
					DirectReachable:   true,
					DirectRTTMs:       int64(30 + h),
					DirectEffRTTMs:    int64(30 + h),
					DirectLossFastPct: 0.5,
					DirectLossSlowPct: 0.2,
					LinkBwFastBps:     12000,
					LinkBwSlowBps:     8000,
					WGHandshakeAgeSec: 15,
					LastSeenAgeSec:    2,
				},
			},
		})
	}

	stats := InspectMetricsDir(dir, 30*time.Second, 24*time.Hour, 16*1024*1024)
	// Hours 0..4 should be pruned (cutoff = hour 29 - 24h = hour 5), leaving hours 5..29 = 25 files.
	if stats.FileCount != 25 {
		t.Fatalf("expected 25 rolling hourly files (hours 5..29), got %d: %+v", stats.FileCount, stats.Files)
	}
	if stats.OldestHour != "20261229-05" || stats.NewestHour != "20261230-05" {
		t.Fatalf("unexpected hour span: oldest=%s newest=%s", stats.OldestHour, stats.NewestHour)
	}
	// All past hours (0..23) must be gzipped; newest active hour must be plain .jsonl
	for i, f := range stats.Files {
		if i < len(stats.Files)-1 && !f.Compressed {
			t.Fatalf("expected past hour file %s to be gzipped", f.Name)
		}
		if i == len(stats.Files)-1 && f.Compressed {
			t.Fatalf("expected active hour file %s to be uncompressed", f.Name)
		}
	}

	// Stream last 10 hours as gzip and verify chronological order and filtering
	since := curTime.Add(-10 * time.Hour).Unix()
	var gzBuf bytes.Buffer
	n, err := ReadMetricsHistory(dir, since, true, &gzBuf)
	if err != nil {
		t.Fatalf("ReadMetricsHistory gzip: %v", err)
	}
	if n != 11 { // inclusive of -10h .. 0h
		t.Fatalf("expected 11 records in last 10h, got %d", n)
	}
	gr, err := gzip.NewReader(&gzBuf)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()

	sc := bufio.NewScanner(gr)
	var prevTS int64
	readCount := 0
	for sc.Scan() {
		var rec MetricsRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal record: %v", err)
		}
		if rec.TS < since {
			t.Fatalf("record ts %d < since %d", rec.TS, since)
		}
		if rec.TS < prevTS {
			t.Fatalf("records out of order: %d < %d", rec.TS, prevTS)
		}
		prevTS = rec.TS
		readCount++
	}
	if readCount != 11 {
		t.Fatalf("expected 11 decoded records, got %d", readCount)
	}

	// Now verify hard disk cap eviction when maxBytes is very small
	ml.mu.Lock()
	ml.maxBytes = 700
	ml.pruneLocked(curTime)
	ml.mu.Unlock()

	cappedStats := InspectMetricsDir(dir, 30*time.Second, 24*time.Hour, 700)
	if cappedStats.FileCount >= stats.FileCount {
		t.Fatalf("expected disk cap to evict old files: before=%d after=%d totalBytes=%d",
			stats.FileCount, cappedStats.FileCount, cappedStats.TotalBytes)
	}
	if cappedStats.FileCount < 1 {
		t.Fatalf("active hour file must never be evicted")
	}
}

func TestMetricsLoggerSampleFieldsAndTransitionDedup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "metrics-history")
	now := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)

	ml, err := newMetricsLogger(dir, 30*time.Second, 24*time.Hour, 16*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	ml.nowFn = func() time.Time { return now }
	defer ml.Close()

	aliPub := "DHRr7+LTrtHD1234567890123456789012345678901="
	winPub := "v0u9EFCBoxWs1234567890123456789012345678901="

	snap1 := StatusSnapshot{
		Hostname: "s500",
		LocalIP:  "192.168.37.2",
		Version:  "dev-test",
		Commit:   "cafebabe",
		Peers: []PeerStatus{
			{
				PublicKey:         aliPub,
				IP:                "192.168.37.9",
				Hostname:          "ali",
				LinkMode:          "direct-tls",
				PQState:           "pq-1rtt",
				DirectReachable:   true,
				DirectRTTMs:       32,
				DirectEffRTTMs:    32,
				WGHandshakeAgeSec: 12,
				LastSeenAgeSec:    1,
			},
			{
				PublicKey:         winPub,
				IP:                "192.168.37.14",
				Hostname:          "legion2-win",
				LinkMode:          "relay-tls:DHRr7+LTrtHD...",
				RelayPath:         []string{aliPub},
				PQState:           "pq-1rtt",
				RelayRTTMs:        65,
				RelayEffRTTMs:     68,
				RelayLossFastPct:  1.2,
				RelayLossSlowPct:  0.8,
				DirectRTTMs:       180,
				DirectLossFastPct: 24.5,
				DirectLossSlowPct: 19.0,
				WGHandshakeAgeSec: 20,
				LastSeenAgeSec:    3,
				LinkSwitchCount:   1,
			},
		},
	}
	ml.RecordSample(snap1)

	// Explicit event updates tracked mode to "direct-nat", so next sample should NOT duplicate link_switch
	now = now.Add(10 * time.Second)
	ml.writeQueuedEvent(queuedMetricEvent{
		ts: now.Unix(),
		ev: MetricsEvent{
			Kind:     "link_switch",
			PeerIP:   "192.168.37.14",
			PeerHost: "legion2-win",
			PeerPub:  winPub[:12],
			From:     "relay-tls:DHRr7+LTrtHD...",
			To:       "direct-nat",
			Reason:   "direct_recovered",
		},
	})

	now = now.Add(20 * time.Second)
	snap2 := snap1
	snap2.Peers = append([]PeerStatus(nil), snap1.Peers...)
	snap2.Peers[1].LinkMode = "direct-nat"
	snap2.Peers[1].RelayPath = nil
	snap2.Peers[1].PQState = "pending" // PQ transition without explicit event -> should emit pq_change
	snap2.Peers[1].LinkSwitchCount = 2
	ml.RecordSample(snap2)

	var buf bytes.Buffer
	if _, err := ReadMetricsHistory(dir, 0, false, &buf); err != nil {
		t.Fatal(err)
	}
	var records []MetricsRecord
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var r MetricsRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
	}

	linkSwitches := 0
	pqChanges := 0
	foundRelayResolved := false
	for _, r := range records {
		if r.Type == "sample" {
			for _, p := range r.Peers {
				if p.IP == "192.168.37.14" && strings.HasPrefix(p.Mode, "relay") && len(p.RelayPath) == 1 && p.RelayPath[0] == "192.168.37.9(ali)" {
					if p.RTTMs != 65 || p.DirectLossF != 24.5 || p.WGHandshakeS != 20 {
						t.Fatalf("unexpected relay peer sample fields: %+v", p)
					}
					foundRelayResolved = true
				}
			}
		} else if r.Type == "event" && r.Event != nil {
			if r.Event.Kind == "link_switch" {
				linkSwitches++
			}
			if r.Event.Kind == "pq_change" && r.Event.From == "pq-1rtt" && r.Event.To == "pending" {
				pqChanges++
			}
		}
	}
	if !foundRelayResolved {
		t.Fatalf("expected resolved relay_path 192.168.37.9(ali) in sample")
	}
	if linkSwitches != 1 {
		t.Fatalf("expected exactly 1 link_switch event (no duplicate from snapshot diff), got %d", linkSwitches)
	}
	if pqChanges != 1 {
		t.Fatalf("expected 1 auto-detected pq_change event, got %d", pqChanges)
	}
}

func TestMetricsHistoryLocalAPI(t *testing.T) {
	dir := t.TempDir()
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	sockDir := dir
	if runtime.GOOS == "darwin" {
		shortDir, err := os.MkdirTemp("/tmp", "wgm-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		sockDir = shortDir
	}
	sockPath := filepath.Join(sockDir, "m.sock")
	e, err := NewEngine(Config{
		PSK:          psk,
		StateDir:     dir,
		SocketPath:   sockPath,
		Hostname:     "api-test-node",
		PinnedIP:     "192.168.37.99",
		DryRunWG:     true,
		BuildVersion: "dev-unit",
		BuildCommit:  "deadbeef",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer e.metricsLog.Close()

	e.metricsLog.RecordSample(e.Status())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := e.startLocalAPI(ctx); err != nil {
		t.Fatalf("startLocalAPI: %v", err)
	}

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.DialTimeout("unix", sockPath, 2*time.Second)
			},
		},
	}

	// /metrics/files
	resp, err := client.Get("http://unix/metrics/files")
	if err != nil {
		t.Fatalf("GET /metrics/files: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("unexpected /metrics/files status %d: %s", resp.StatusCode, string(body))
	}
	var st MetricsDirStats
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode /metrics/files: %v", err)
	}
	if st.FileCount != 1 || st.TotalBytes <= 0 {
		t.Fatalf("unexpected metrics dir stats: %+v", st)
	}

	// /metrics/history?hours=24&gzip=1
	resp2, err := client.Get("http://unix/metrics/history?hours=24&gzip=1")
	if err != nil {
		t.Fatalf("GET /metrics/history: %v", err)
	}
	gzData, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("unexpected /metrics/history status %d", resp2.StatusCode)
	}
	gr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		t.Fatalf("gzip decode /metrics/history: %v", err)
	}
	plain, _ := io.ReadAll(gr)
	_ = gr.Close()
	if !strings.Contains(string(plain), `"host":"api-test-node"`) || !strings.Contains(string(plain), `"commit":"deadbeef"`) {
		t.Fatalf("unexpected history payload: %s", string(plain))
	}
}

func TestRelayedRegisterDoesNotHijackHealthyOptimizedRelay(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(Config{
		PSK:               psk,
		Subnet:            "192.168.37.0/24",
		StateDir:          t.TempDir(),
		PinnedIP:          "192.168.37.2",
		Hostname:          "s500-test",
		DryRunWG:          true,
		DisableMetricsLog: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	aliPub := crypto.Key{9, 9, 9}
	tokyoPub := crypto.Key{28, 28, 28}
	winPub := crypto.Key{14, 14, 14}

	e.mu.Lock()
	// Healthy fast relay: ali (30ms, 0% loss)
	e.peers[aliPub] = &peerState{
		pubKey:         aliPub,
		ip:             "192.168.37.9",
		hostname:       "ali",
		directSession:  &activeSession{sess: &crypto.TransportSession{IsPQFull: true}, isDirect: true, lastUsed: now},
		lastDirectPong: now,
		directRTTMs:    30,
		lastSeen:       now,
	}
	// Slow relay: tokyo (250ms)
	e.peers[tokyoPub] = &peerState{
		pubKey:         tokyoPub,
		ip:             "192.168.37.28",
		hostname:       "tokyo",
		directSession:  &activeSession{sess: &crypto.TransportSession{IsPQFull: true}, isDirect: true, lastUsed: now},
		lastDirectPong: now,
		directRTTMs:    250,
		lastSeen:       now,
	}
	// Peer .14 already optimized onto healthy ali relay
	e.peers[winPub] = &peerState{
		pubKey:          winPub,
		ip:              "192.168.37.14",
		hostname:        "legion2-win",
		linkMode:        "relay",
		activeRelay:     aliPub,
		activeRelayPath: []crypto.Key{aliPub},
		relayCandidates: map[crypto.Key]relayCandidate{
			aliPub:   {rttMs: 35, lastSeen: now},
			tokyoPub: {rttMs: 280, lastSeen: now},
		},
		relayEnteredAt: now.Add(-30 * time.Second),
		lastSeen:       now,
	}
	e.mu.Unlock()

	// Periodic MsgRegister from .14 arrives via the older tokyo relayed control session
	e.handleControlMsgOn(winPub, crypto.Key{}, nil, "", tokyoPub, &ControlMsg{
		Type:     MsgRegister,
		IP:       "192.168.37.14",
		Hostname: "legion2-win",
		WGPort:   51832,
	})

	e.mu.Lock()
	gotRelay := e.peers[winPub].activeRelay
	gotPath := cloneKeySlice(e.peers[winPub].activeRelayPath)
	e.mu.Unlock()

	if gotRelay != aliPub || len(gotPath) != 1 || gotPath[0] != aliPub {
		t.Fatalf("periodic MsgRegister via slow relay hijacked healthy optimized relay: got activeRelay=%s path=%v, want ali=%s",
			gotRelay.Short(), gotPath, aliPub.Short())
	}
}

func TestMetricsLoggerSuppressesRelayLabelFlipAndFallsBackToGz(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC)
	ml, err := newMetricsLogger(dir, 30*time.Second, 24*time.Hour, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	ml.nowFn = func() time.Time { return now }
	defer ml.Close()

	snap1 := StatusSnapshot{
		Hostname: "netcup-us",
		LocalIP:  "192.168.37.32",
		Peers: []PeerStatus{
			{
				PublicKey:       "peer1pubkey123456",
				IP:              "192.168.37.21",
				Hostname:        "opi21",
				LinkMode:        "relay:0MqjNPC0L9TH...",
				PQState:         "pq-1rtt",
				LinkSwitchCount: 5,
			},
		},
	}
	ml.RecordSample(snap1)

	// Cosmetic flip relay:<pub> -> relay-tls:<pub> with sw_delta==0 MUST NOT emit link_switch!
	now = now.Add(30 * time.Second)
	snap2 := snap1
	snap2.Peers = append([]PeerStatus(nil), snap1.Peers...)
	snap2.Peers[0].LinkMode = "relay-tls:0MqjNPC0L9TH..."
	ml.RecordSample(snap2)

	// Real relay change with sw_delta==0 MUST still emit link_switch!
	now = now.Add(30 * time.Second)
	snap3 := snap2
	snap3.Peers = append([]PeerStatus(nil), snap2.Peers...)
	snap3.Peers[0].LinkMode = "relay-tls:DHRr7+LTrtHD..."
	ml.RecordSample(snap3)

	// Test streamMetricsFile .gz fallback when .jsonl is rotated into .jsonl.gz concurrently.
	hourName := "metrics-20270102-01.jsonl"
	rawPath := filepath.Join(dir, hourName)
	ml.Close()
	if err := compressFileToGzip(rawPath); err != nil {
		t.Fatalf("compressFileToGzip: %v", err)
	}
	var out bytes.Buffer
	n, err := streamMetricsFile(metricsFileEntry{
		name:       hourName,
		path:       rawPath,
		hourStr:    "20270102-01",
		hourTime:   time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC),
		compressed: false,
	}, 0, &out, false)
	if err != nil {
		t.Fatalf("streamMetricsFile gz fallback err: %v", err)
	}
	if n == 0 {
		t.Fatalf("expected streamMetricsFile .gz fallback to stream records, got 0")
	}

	linkSwitches := 0
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var r MetricsRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Type == "event" && r.Event != nil && r.Event.Kind == "link_switch" {
			linkSwitches++
			if r.Event.From == "relay:0MqjNPC0L9TH..." && r.Event.To == "relay-tls:0MqjNPC0L9TH..." {
				t.Fatalf("cosmetic relay<->relay-tls flip for identical chain should have been suppressed")
			}
		}
	}
	if linkSwitches != 1 {
		t.Fatalf("expected exactly 1 real relay link_switch event, got %d", linkSwitches)
	}
}
