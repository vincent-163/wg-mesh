package mesh

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultMetricsLogInterval          = 30 * time.Second
	defaultMetricsLogPowerSaveInterval = 60 * time.Second
	defaultMetricsLogRetention         = 24 * time.Hour
	defaultMetricsLogMaxBytes          = int64(16 * 1024 * 1024) // 16 MiB hard cap per node/plane
	metricsEventChanCap                = 256
	metricsEventRateMaxPerMin          = 120
	metricsFilePrefix                  = "metrics-"
	metricsHourLayout                  = "20060102-15"
)

// MetricsRecord is one newline-delimited JSON record in the 24h rolling telemetry log.
type MetricsRecord struct {
	TS    int64                `json:"ts"`
	Type  string               `json:"type"` // "sample" or "event"
	Node  *MetricsNodeSnapshot `json:"node,omitempty"`
	Peers []MetricsPeerSample  `json:"peers,omitempty"`
	Event *MetricsEvent        `json:"event,omitempty"`
}

// MetricsNodeSnapshot holds compact node-level telemetry counters at sample time.
type MetricsNodeSnapshot struct {
	Host            string `json:"host"`
	IP              string `json:"ip"`
	Iface           string `json:"iface"`
	Version         string `json:"ver,omitempty"`
	Commit          string `json:"commit,omitempty"`
	UptimeS         int64  `json:"uptime_s"`
	ObsEP           string `json:"obs_ep,omitempty"`
	PowerSave       bool   `json:"ps,omitempty"`
	DropMAC         uint64 `json:"drop_mac,omitempty"`
	DropReplay      uint64 `json:"drop_replay,omitempty"`
	Rebinds         uint64 `json:"rebinds,omitempty"`
	WGRotations     uint64 `json:"wg_rot,omitempty"`
	NetSwitches     uint64 `json:"net_sw,omitempty"`
	PQHandshakes    uint64 `json:"pq_hs,omitempty"`
	RelayFwd        uint64 `json:"relay_fwd,omitempty"`
	TLSCh           int    `json:"tls_ch,omitempty"`
	TLSConns        int    `json:"tls_cn,omitempty"`
	TLSTailDrop     uint64 `json:"tls_tail_drop,omitempty"`
	TLSStaleDrop    uint64 `json:"tls_stale_drop,omitempty"`
	Conflicts       int    `json:"conflicts,omitempty"`
	DroppedEvents   uint64 `json:"dropped_ev,omitempty"`
}

// MetricsPeerSample holds compact per-peer RTT, EWMA loss, bandwidth, and link path telemetry.
type MetricsPeerSample struct {
	IP           string              `json:"ip"`
	Host         string              `json:"host,omitempty"`
	Pub          string              `json:"pub"`
	Mode         string              `json:"mode"`
	EP           string              `json:"ep,omitempty"`
	RelayPath    []string            `json:"relay_path,omitempty"`
	PQ           string              `json:"pq"`
	DirectOK     bool                `json:"dr,omitempty"`
	RTTMs        int64               `json:"rtt_ms"`
	EffRTTMs     int64               `json:"eff_rtt_ms,omitempty"`
	DirectRTTMs  int64               `json:"d_rtt_ms,omitempty"`
	RelayRTTMs   int64               `json:"r_rtt_ms,omitempty"`
	LossFast     float64             `json:"loss_f,omitempty"`
	LossSlow     float64             `json:"loss_s,omitempty"`
	DirectLossF  float64             `json:"d_loss_f,omitempty"`
	DirectLossS  float64             `json:"d_loss_s,omitempty"`
	BwFastBps    uint64              `json:"bw_f,omitempty"`
	BwSlowBps    uint64              `json:"bw_s,omitempty"`
	RxBytes      uint64              `json:"rx_b,omitempty"`
	TxBytes      uint64              `json:"tx_b,omitempty"`
	WGHandshakeS int64               `json:"wg_hs_s"`
	SeenS        int64               `json:"seen_s"`
	Switches     int                 `json:"sw,omitempty"`
	PowerSave    bool                `json:"ps,omitempty"`
	Paths        []MetricsPathSample `json:"paths,omitempty"`
}

// MetricsPathSample captures one direct UDP/TLS candidate path in the multi-path pool.
type MetricsPathSample struct {
	Transport  string  `json:"t"` // "udp" or "tls"
	EP         string  `json:"ep"`
	Primary    bool    `json:"pri,omitempty"`
	Proven     bool    `json:"ok,omitempty"`
	Unstable   bool    `json:"unst,omitempty"`
	LargeOK    bool    `json:"lg,omitempty"`
	RTTMs      int64   `json:"rtt,omitempty"`
	LossFast   float64 `json:"lf,omitempty"`
	LossSlow   float64 `json:"ls,omitempty"`
	FailStreak int     `json:"fail,omitempty"`
}

// MetricsEvent records an instantaneous link transition or anomaly event.
type MetricsEvent struct {
	Kind     string `json:"kind"` // "start", "stop", "link_switch", "circuit_breaker", "optimize_relay", "relay_failover", "exit_relay", "nat_rebind", "wg_port_rotate", "net_switch", "pq_change"
	PeerIP   string `json:"peer_ip,omitempty"`
	PeerHost string `json:"peer_host,omitempty"`
	PeerPub  string `json:"peer_pub,omitempty"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// MetricsDirStats summarizes the current rolling telemetry files on disk.
type MetricsDirStats struct {
	Dir          string              `json:"dir"`
	FileCount    int                 `json:"file_count"`
	TotalBytes   int64               `json:"total_bytes"`
	OldestHour   string              `json:"oldest_hour,omitempty"`
	NewestHour   string              `json:"newest_hour,omitempty"`
	RetentionSec int64               `json:"retention_sec,omitempty"`
	IntervalSec  int64               `json:"interval_sec,omitempty"`
	MaxBytes     int64               `json:"max_bytes,omitempty"`
	Files        []MetricsFileDetail `json:"files,omitempty"`
}

type MetricsFileDetail struct {
	Name       string `json:"name"`
	HourUTC    string `json:"hour_utc"`
	Bytes      int64  `json:"bytes"`
	Compressed bool   `json:"compressed"`
}

type queuedMetricEvent struct {
	ts int64
	ev MetricsEvent
}

type lastPeerMetricState struct {
	mode string
	pq   string
	ep   string
	sw   int
}

// MetricsLogger maintains an hourly-rotated, gzip-archived, disk-bounded 24h rolling JSONL telemetry log.
type MetricsLogger struct {
	dir       string
	interval  time.Duration
	retention time.Duration
	maxBytes  int64
	nowFn     func() time.Time

	eventCh chan queuedMetricEvent

	mu           sync.Mutex
	curHour      string
	curFile      *os.File
	curPath      string
	closed       bool
	rateWinStart time.Time
	rateCount    int
	droppedEv    uint64
	lastPeers    map[string]lastPeerMetricState // peer pub short -> last observed state
}

func newMetricsLogger(dir string, interval, retention time.Duration, maxBytes int64) (*MetricsLogger, error) {
	if strings.TrimSpace(dir) == "" || retention <= 0 || interval <= 0 {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = defaultMetricsLogMaxBytes
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir metrics-history %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)

	ml := &MetricsLogger{
		dir:       dir,
		interval:  interval,
		retention: retention,
		maxBytes:  maxBytes,
		nowFn:     time.Now,
		eventCh:   make(chan queuedMetricEvent, metricsEventChanCap),
		lastPeers: make(map[string]lastPeerMetricState),
	}
	now := ml.now()
	ml.compressPastHoursLocked(now)
	ml.pruneLocked(now)
	return ml, nil
}

func (ml *MetricsLogger) now() time.Time {
	if ml.nowFn != nil {
		return ml.nowFn()
	}
	return time.Now()
}

// EmitEvent enqueues an instantaneous telemetry event without blocking the caller or touching disk.
func (ml *MetricsLogger) EmitEvent(ev MetricsEvent) {
	if ml == nil {
		return
	}
	q := queuedMetricEvent{
		ts: ml.now().Unix(),
		ev: ev,
	}
	select {
	case ml.eventCh <- q:
	default:
		ml.mu.Lock()
		ml.droppedEv++
		ml.mu.Unlock()
	}
}

// Run executes the passive periodic sampling and event writer loop until ctx cancels.
func (ml *MetricsLogger) Run(ctx context.Context, snapFn func() StatusSnapshot) {
	if ml == nil {
		return
	}
	defer ml.Close()

	// Record startup event + initial sample once engine is ready
	initSnap := snapFn()
	ml.writeEventRecord(ml.now(), MetricsEvent{
		Kind:   "start",
		Reason: "daemon_start",
		Detail: fmt.Sprintf("ip=%s ver=%s commit=%s ps=%v interval=%s retention=%s",
			initSnap.LocalIP, initSnap.Version, initSnap.Commit, initSnap.PowerSave, ml.interval, ml.retention),
	}, &initSnap)
	ml.RecordSample(initSnap)

	ticker := time.NewTicker(ml.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			ml.drainPendingEvents()
			stopSnap := snapFn()
			ml.writeEventRecord(ml.now(), MetricsEvent{
				Kind:   "stop",
				Reason: "daemon_stop",
				Detail: fmt.Sprintf("uptime_s=%d", stopSnap.UptimeSeconds),
			}, &stopSnap)
			return
		case q := <-ml.eventCh:
			ml.writeQueuedEvent(q)
		case <-ticker.C:
			ml.drainPendingEvents()
			ml.RecordSample(snapFn())
		}
	}
}

func (ml *MetricsLogger) drainPendingEvents() {
	for {
		select {
		case q := <-ml.eventCh:
			ml.writeQueuedEvent(q)
		default:
			return
		}
	}
}

// Close flushes and closes the active hourly log file.
func (ml *MetricsLogger) Close() {
	if ml == nil {
		return
	}
	ml.mu.Lock()
	defer ml.mu.Unlock()
	ml.closed = true
	if ml.curFile != nil {
		_ = ml.curFile.Close()
		ml.curFile = nil
	}
}

// RecordSample converts a StatusSnapshot into a compact MetricsRecord, emits any
// undetected state-transition events (mode/PQ changes), and appends to the hourly JSONL file.
func (ml *MetricsLogger) RecordSample(snap StatusSnapshot) {
	if ml == nil {
		return
	}
	now := ml.now()
	ml.mu.Lock()
	defer ml.mu.Unlock()
	if ml.closed {
		return
	}

	rec := buildMetricsSample(snap, now.Unix(), ml.droppedEv)
	ml.droppedEv = 0

	// Detect any link-mode / PQ transitions that occurred without an explicit event hook
	for _, p := range rec.Peers {
		prev, seen := ml.lastPeers[p.Pub]
		if seen {
			if prev.mode != p.Mode {
				// Suppress noisy observed_transition events caused solely by dual-active UDP+TLS
				// primary mirror label flips (sw_delta==0 between two direct WAN modes, or
				// between relay:<chain> and relay-tls:<chain> for the exact same relay chain).
				isDirectWAN := func(m string) bool {
					return m == "direct" || m == "direct-nat" || m == "direct-tls"
				}
				sameRelayChainLabelFlip := func(a, b string) bool {
					stripRelay := func(s string) (string, bool) {
						if strings.HasPrefix(s, "relay-tls:") {
							return strings.TrimPrefix(s, "relay-tls:"), true
						}
						if strings.HasPrefix(s, "relay:") {
							return strings.TrimPrefix(s, "relay:"), true
						}
						return "", false
					}
					ca, oka := stripRelay(a)
					cb, okb := stripRelay(b)
					return oka && okb && ca != "" && ca == cb
				}
				swDelta := p.Switches - prev.sw
				if !(swDelta == 0 && ((isDirectWAN(prev.mode) && isDirectWAN(p.Mode)) || sameRelayChainLabelFlip(prev.mode, p.Mode))) {
					_ = ml.writeRecordLocked(now, MetricsRecord{
						TS:   now.Unix(),
						Type: "event",
						Event: &MetricsEvent{
							Kind:     "link_switch",
							PeerIP:   p.IP,
							PeerHost: p.Host,
							PeerPub:  p.Pub,
							From:     prev.mode,
							To:       p.Mode,
							Reason:   "observed_transition",
							Detail:   fmt.Sprintf("rtt=%dms loss_f=%.1f%% sw_delta=%d", p.RTTMs, p.LossFast, swDelta),
						},
					})
				}
			}
			if prev.pq != p.PQ {
				_ = ml.writeRecordLocked(now, MetricsRecord{
					TS:   now.Unix(),
					Type: "event",
					Event: &MetricsEvent{
						Kind:     "pq_change",
						PeerIP:   p.IP,
						PeerHost: p.Host,
						PeerPub:  p.Pub,
						From:     prev.pq,
						To:       p.PQ,
						Detail:   fmt.Sprintf("mode=%s", p.Mode),
					},
				})
			}
		}
		ml.lastPeers[p.Pub] = lastPeerMetricState{
			mode: p.Mode,
			pq:   p.PQ,
			ep:   p.EP,
			sw:   p.Switches,
		}
	}

	if err := ml.writeRecordLocked(now, rec); err != nil {
		log.Printf("[metrics-log] write sample error: %v", err)
	}
}

func (ml *MetricsLogger) writeQueuedEvent(q queuedMetricEvent) {
	ts := time.Unix(q.ts, 0)
	ml.mu.Lock()
	defer ml.mu.Unlock()
	if ml.closed {
		return
	}
	if ml.rateWinStart.IsZero() || ts.Sub(ml.rateWinStart) >= time.Minute {
		ml.rateWinStart = ts
		ml.rateCount = 0
	}
	if ml.rateCount >= metricsEventRateMaxPerMin {
		ml.droppedEv++
		return
	}
	ml.rateCount++

	// Keep lastPeers mode in sync for explicit link events so RecordSample does not emit duplicate diffs
	if q.ev.PeerPub != "" && q.ev.To != "" && (q.ev.Kind == "link_switch" || q.ev.Kind == "circuit_breaker" || q.ev.Kind == "relay_failover" || q.ev.Kind == "optimize_relay" || q.ev.Kind == "exit_relay") {
		st := ml.lastPeers[q.ev.PeerPub]
		st.mode = q.ev.To
		ml.lastPeers[q.ev.PeerPub] = st
	}

	rec := MetricsRecord{
		TS:    q.ts,
		Type:  "event",
		Event: &q.ev,
	}
	if err := ml.writeRecordLocked(ts, rec); err != nil {
		log.Printf("[metrics-log] write event error: %v", err)
	}
}

func (ml *MetricsLogger) writeEventRecord(now time.Time, ev MetricsEvent, snap *StatusSnapshot) {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	if ml.closed {
		return
	}
	rec := MetricsRecord{
		TS:    now.Unix(),
		Type:  "event",
		Event: &ev,
	}
	if snap != nil {
		ns := buildMetricsNodeSnapshot(*snap, 0)
		rec.Node = &ns
	}
	if err := ml.writeRecordLocked(now, rec); err != nil {
		log.Printf("[metrics-log] write lifecycle event error: %v", err)
	}
}

func (ml *MetricsLogger) writeRecordLocked(now time.Time, rec MetricsRecord) error {
	hourKey := now.UTC().Format(metricsHourLayout)
	if ml.curFile == nil || ml.curHour != hourKey {
		if err := ml.rotateToHourLocked(now, hourKey); err != nil {
			return err
		}
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	_, err = ml.curFile.Write(line)
	return err
}

func (ml *MetricsLogger) rotateToHourLocked(now time.Time, hourKey string) error {
	prevPath := ml.curPath
	prevHour := ml.curHour
	if ml.curFile != nil {
		_ = ml.curFile.Close()
		ml.curFile = nil
	}
	if prevPath != "" && prevHour != "" && prevHour != hourKey {
		_ = compressFileToGzip(prevPath)
	}
	ml.compressPastHoursLocked(now)
	ml.pruneLocked(now)

	nextPath := filepath.Join(ml.dir, metricsFilePrefix+hourKey+".jsonl")
	f, err := os.OpenFile(nextPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	ml.curFile = f
	ml.curPath = nextPath
	ml.curHour = hourKey
	return nil
}

func (ml *MetricsLogger) compressPastHoursLocked(now time.Time) {
	curHour := now.UTC().Format(metricsHourLayout)
	entries, err := os.ReadDir(ml.dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		hourStr, compressed, ok := parseMetricsFileName(name)
		if !ok || compressed || hourStr >= curHour {
			continue
		}
		_ = compressFileToGzip(filepath.Join(ml.dir, name))
	}
}

func (ml *MetricsLogger) pruneLocked(now time.Time) {
	cutoffHour := now.UTC().Add(-ml.retention).Truncate(time.Hour)
	curHourStr := now.UTC().Format(metricsHourLayout)

	files := listMetricsFiles(ml.dir)
	var kept []metricsFileEntry
	var totalBytes int64
	for _, f := range files {
		if f.hourTime.Before(cutoffHour) && f.hourStr != curHourStr {
			_ = os.Remove(f.path)
			continue
		}
		kept = append(kept, f)
		totalBytes += f.bytes
	}

	// Enforce hard disk cap by evicting oldest non-active files first
	for totalBytes > ml.maxBytes && len(kept) > 1 {
		victim := kept[0]
		if victim.hourStr == curHourStr {
			break
		}
		_ = os.Remove(victim.path)
		totalBytes -= victim.bytes
		kept = kept[1:]
	}
}

func compressFileToGzip(srcPath string) error {
	if strings.HasSuffix(srcPath, ".gz") {
		return nil
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	gzPath := srcPath + ".gz"
	tmpPath := gzPath + ".tmp"

	// If a .gz already exists for the same hour (e.g., daemon restarted mid-hour earlier),
	// append the new raw lines into a combined gzip stream so zero records are lost!
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		_ = in.Close()
		return err
	}
	gw := gzip.NewWriter(out)
	if prevGz, err := os.Open(gzPath); err == nil {
		if gr, err := gzip.NewReader(prevGz); err == nil {
			_, _ = io.Copy(gw, gr)
			_ = gr.Close()
		}
		_ = prevGz.Close()
	}
	_, copyErr := io.Copy(gw, in)
	_ = in.Close()
	closeGwErr := gw.Close()
	closeOutErr := out.Close()
	if copyErr != nil || closeGwErr != nil || closeOutErr != nil {
		_ = os.Remove(tmpPath)
		if copyErr != nil {
			return copyErr
		}
		if closeGwErr != nil {
			return closeGwErr
		}
		return closeOutErr
	}
	if err := os.Rename(tmpPath, gzPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Remove(srcPath)
	return nil
}

type metricsFileEntry struct {
	name       string
	path       string
	hourStr    string
	hourTime   time.Time
	bytes      int64
	compressed bool
}

func parseMetricsFileName(name string) (hourStr string, compressed bool, ok bool) {
	if !strings.HasPrefix(name, metricsFilePrefix) {
		return "", false, false
	}
	rest := strings.TrimPrefix(name, metricsFilePrefix)
	switch {
	case strings.HasSuffix(rest, ".jsonl.gz"):
		hourStr = strings.TrimSuffix(rest, ".jsonl.gz")
		compressed = true
	case strings.HasSuffix(rest, ".jsonl"):
		hourStr = strings.TrimSuffix(rest, ".jsonl")
		compressed = false
	default:
		return "", false, false
	}
	if _, err := time.Parse(metricsHourLayout, hourStr); err != nil {
		return "", false, false
	}
	return hourStr, compressed, true
}

func listMetricsFiles(dir string) []metricsFileEntry {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []metricsFileEntry
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		hourStr, compressed, ok := parseMetricsFileName(ent.Name())
		if !ok {
			continue
		}
		ht, err := time.Parse(metricsHourLayout, hourStr)
		if err != nil {
			continue
		}
		fullPath := filepath.Join(dir, ent.Name())
		// Use os.Stat rather than ent.Info() because Windows FindFirstFile caches
		// stale Size=0 on actively written NTFS files.
		info, err := os.Stat(fullPath)
		if err != nil {
			continue
		}
		out = append(out, metricsFileEntry{
			name:       ent.Name(),
			path:       fullPath,
			hourStr:    hourStr,
			hourTime:   ht.UTC(),
			bytes:      info.Size(),
			compressed: compressed,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].hourTime.Equal(out[j].hourTime) {
			return out[i].hourTime.Before(out[j].hourTime)
		}
		// Within the same hour bucket, archived .gz precedes active .jsonl
		if out[i].compressed != out[j].compressed {
			return out[i].compressed
		}
		return out[i].name < out[j].name
	})
	return out
}

// InspectMetricsDir returns metadata about rolling telemetry files in dir.
func InspectMetricsDir(dir string, interval, retention time.Duration, maxBytes int64) MetricsDirStats {
	files := listMetricsFiles(dir)
	st := MetricsDirStats{
		Dir:          dir,
		FileCount:    len(files),
		RetentionSec: int64(retention.Seconds()),
		IntervalSec:  int64(interval.Seconds()),
		MaxBytes:     maxBytes,
	}
	for _, f := range files {
		st.TotalBytes += f.bytes
		st.Files = append(st.Files, MetricsFileDetail{
			Name:       f.name,
			HourUTC:    f.hourStr,
			Bytes:      f.bytes,
			Compressed: f.compressed,
		})
	}
	if len(files) > 0 {
		st.OldestHour = files[0].hourStr
		st.NewestHour = files[len(files)-1].hourStr
	}
	return st
}

// ReadMetricsHistory streams chronological NDJSON records from dir with ts >= sinceUnix into w.
// If compress is true, output is gzip-compressed.
func ReadMetricsHistory(dir string, sinceUnix int64, compress bool, w io.Writer) (int, error) {
	files := listMetricsFiles(dir)
	var out io.Writer = w
	var gw *gzip.Writer
	if compress {
		gw = gzip.NewWriter(w)
		out = gw
	}

	written := 0
	streamedGzHours := make(map[string]bool)
	for _, f := range files {
		if sinceUnix > 0 {
			hourEnd := f.hourTime.Add(time.Hour).Unix()
			if hourEnd < sinceUnix {
				continue
			}
		}
		if f.compressed {
			streamedGzHours[f.hourStr] = true
		}
		n, err := streamMetricsFile(f, sinceUnix, out, streamedGzHours[f.hourStr])
		written += n
		if err != nil {
			if gw != nil {
				_ = gw.Close()
			}
			return written, err
		}
	}
	if gw != nil {
		if err := gw.Close(); err != nil {
			return written, err
		}
	}
	return written, nil
}

func streamMetricsFile(f metricsFileEntry, sinceUnix int64, w io.Writer, gzAlreadyStreamed bool) (int, error) {
	compressed := f.compressed
	fp, err := os.Open(f.path)
	if err != nil {
		// Handle concurrent :00:00 UTC hourly rotation where active .jsonl was just
		// compressed into .jsonl.gz and removed between listMetricsFiles and os.Open.
		if !compressed && os.IsNotExist(err) && !gzAlreadyStreamed {
			if gzFP, gzErr := os.Open(f.path + ".gz"); gzErr == nil {
				fp = gzFP
				compressed = true
				err = nil
			}
		}
		if err != nil {
			if os.IsNotExist(err) {
				return 0, nil // pruned concurrently
			}
			return 0, err
		}
	}
	defer fp.Close()

	var r io.Reader = fp
	if compressed {
		gr, err := gzip.NewReader(fp)
		if err != nil {
			return 0, nil // tolerate partially rotated file gracefully
		}
		defer gr.Close()
		r = gr
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	count := 0
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		if sinceUnix > 0 {
			var hdr struct {
				TS int64 `json:"ts"`
			}
			if err := json.Unmarshal(line, &hdr); err != nil {
				continue
			}
			if hdr.TS < sinceUnix {
				continue
			}
		}
		if _, err := w.Write(line); err != nil {
			return count, err
		}
		if _, err := w.Write([]byte{'\n'}); err != nil {
			return count, err
		}
		count++
	}
	return count, sc.Err()
}

func buildMetricsNodeSnapshot(snap StatusSnapshot, droppedEv uint64) MetricsNodeSnapshot {
	return MetricsNodeSnapshot{
		Host:          snap.Hostname,
		IP:            snap.LocalIP,
		Iface:         snap.Interface,
		Version:       snap.Version,
		Commit:        snap.Commit,
		UptimeS:       snap.UptimeSeconds,
		ObsEP:         snap.ObservedEndpoint,
		PowerSave:     snap.PowerSave,
		DropMAC:       snap.DroppedInvalidMAC,
		DropReplay:    snap.DroppedReplay,
		Rebinds:       snap.UDPRebinds,
		WGRotations:   snap.WGPortRotations,
		NetSwitches:   snap.NetworkSwitches,
		PQHandshakes:  snap.PQHandshakes,
		RelayFwd:      snap.RelayForwardedPkts,
		TLSCh:         snap.TLSActiveChannels,
		TLSConns:      snap.TLSActiveConns,
		TLSTailDrop:   snap.TLSDroppedTailPkts,
		TLSStaleDrop:  snap.TLSDroppedStalePkts,
		Conflicts:     snap.Conflicts,
		DroppedEvents: droppedEv,
	}
}

func buildMetricsSample(snap StatusSnapshot, tsUnix int64, droppedEv uint64) MetricsRecord {
	pubLabel := make(map[string]string, len(snap.Peers)+1)
	if snap.PublicKey != "" {
		lbl := snap.LocalIP
		if snap.Hostname != "" {
			lbl = snap.LocalIP + "(" + snap.Hostname + ")"
		}
		pubLabel[snap.PublicKey] = lbl
	}
	for _, p := range snap.Peers {
		if p.PublicKey == "" {
			continue
		}
		lbl := p.IP
		if p.Hostname != "" {
			lbl = p.IP + "(" + p.Hostname + ")"
		}
		pubLabel[p.PublicKey] = lbl
	}

	peers := make([]MetricsPeerSample, 0, len(snap.Peers))
	for _, p := range snap.Peers {
		pubShort := p.PublicKey
		if len(pubShort) > 12 {
			pubShort = pubShort[:12]
		}
		isRelay := strings.HasPrefix(p.LinkMode, "relay:") || strings.HasPrefix(p.LinkMode, "relay-tls:")

		activeRTT := p.DirectRTTMs
		activeEff := p.DirectEffRTTMs
		activeLossF := p.DirectLossFastPct
		activeLossS := p.DirectLossSlowPct
		if isRelay {
			activeRTT = p.RelayRTTMs
			activeEff = p.RelayEffRTTMs
			activeLossF = p.RelayLossFastPct
			activeLossS = p.RelayLossSlowPct
		}

		var relayPath []string
		if len(p.RelayPath) > 0 {
			relayPath = make([]string, len(p.RelayPath))
			for i, rk := range p.RelayPath {
				if lbl, ok := pubLabel[rk]; ok {
					relayPath[i] = lbl
				} else if len(rk) > 12 {
					relayPath[i] = rk[:12]
				} else {
					relayPath[i] = rk
				}
			}
		}

		var paths []MetricsPathSample
		if len(p.DirectPaths) > 0 {
			paths = make([]MetricsPathSample, 0, len(p.DirectPaths))
			for _, dp := range p.DirectPaths {
				paths = append(paths, MetricsPathSample{
					Transport:  dp.Transport,
					EP:         dp.Endpoint,
					Primary:    dp.Primary,
					Proven:     dp.Proven,
					Unstable:   dp.Unstable,
					LargeOK:    dp.LargeOK,
					RTTMs:      dp.RTTMs,
					LossFast:   dp.FastLossPct,
					LossSlow:   dp.SlowLossPct,
					FailStreak: dp.FailStreak,
				})
			}
		}

		mp := MetricsPeerSample{
			IP:           p.IP,
			Host:         p.Hostname,
			Pub:          pubShort,
			Mode:         p.LinkMode,
			EP:           p.ActiveEndpoint,
			RelayPath:    relayPath,
			PQ:           p.PQState,
			DirectOK:     p.DirectReachable,
			RTTMs:        activeRTT,
			EffRTTMs:     activeEff,
			DirectRTTMs:  p.DirectRTTMs,
			RelayRTTMs:   p.RelayRTTMs,
			LossFast:     activeLossF,
			LossSlow:     activeLossS,
			BwFastBps:    p.LinkBwFastBps,
			BwSlowBps:    p.LinkBwSlowBps,
			RxBytes:      p.WGRxBytes,
			TxBytes:      p.WGTxBytes,
			WGHandshakeS: p.WGHandshakeAgeSec,
			SeenS:        p.LastSeenAgeSec,
			Switches:     p.LinkSwitchCount,
			PowerSave:    p.PowerSave,
			Paths:        paths,
		}
		if isRelay {
			mp.DirectLossF = p.DirectLossFastPct
			mp.DirectLossS = p.DirectLossSlowPct
		}
		peers = append(peers, mp)
	}

	nodeSnap := buildMetricsNodeSnapshot(snap, droppedEv)
	return MetricsRecord{
		TS:    tsUnix,
		Type:  "sample",
		Node:  &nodeSnap,
		Peers: peers,
	}
}
