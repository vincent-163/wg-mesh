package mesh

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// StatusSnapshot is returned by the local Unix domain socket API (`/status`).
type StatusSnapshot struct {
	Hostname           string       `json:"hostname"`
	Interface          string       `json:"interface"`
	Subnet             string       `json:"subnet"`
	LocalIP            string       `json:"local_ip"`
	Version            string       `json:"version,omitempty"`
	Commit             string       `json:"commit,omitempty"`
	PublicKey          string       `json:"public_key"`
	PQKeyID            string       `json:"pq_key_id"`
	PQSuite            string       `json:"pq_suite"`
	PQCachedPeers      int          `json:"pq_cached_peers"`
	PQHandshakes       uint64       `json:"pq_handshakes"`
	PQBootstraps       uint64       `json:"pq_bootstraps"`
	InfoHash           string       `json:"info_hash"`
	ControlPort        uint16       `json:"control_port"`
	WGPort             uint16       `json:"wg_port"`
	ObservedEndpoint   string       `json:"observed_endpoint,omitempty"`
	WireGuardConfPath  string       `json:"wireguard_conf"`
	UptimeSeconds      int64        `json:"uptime_seconds"`
	DroppedInvalidMAC  uint64       `json:"dropped_invalid_mac"`
	DroppedReplay      uint64       `json:"dropped_replay"`
	DHTKnownNodes      int          `json:"dht_known_nodes"`
	DHTAnnouncedNodes  int          `json:"dht_announced_nodes"`
	DHTDiscoveredPeers int          `json:"dht_discovered_peers"`
	TrackersHealthy    int          `json:"trackers_healthy"`
	TrackersTotal      int          `json:"trackers_total"`
	RelayTxPackets     uint64       `json:"relay_tx_packets"`
	RelayRxPackets     uint64       `json:"relay_rx_packets"`
	RelayForwardedPkts uint64       `json:"relay_forwarded_packets"`
	UDPRebinds         uint64       `json:"udp_rebinds,omitempty"`
	WGPortRotations    uint64       `json:"wg_port_rotations,omitempty"`
	NetworkSwitches    uint64       `json:"network_switches,omitempty"`
	WSL2Mirrored         bool         `json:"wsl2_mirrored,omitempty"`
	PowerSave            bool         `json:"power_save,omitempty"`
	ProxyLoopbackIP      string       `json:"proxy_loopback_ip,omitempty"`
	TLSListening       bool         `json:"tls_listening,omitempty"`
	TLSListenAddr      string       `json:"tls_listen_addr,omitempty"`
	TLSDestAddr        string       `json:"tls_dest_addr,omitempty"`
	TLSActiveChannels  int          `json:"tls_active_channels,omitempty"`
	TLSActiveConns     int          `json:"tls_active_conns,omitempty"`
	TLSAcceptedConns   uint64       `json:"tls_accepted_conns,omitempty"`
	TLSFallbackConns   uint64       `json:"tls_fallback_conns,omitempty"`
	TLSDroppedTailPkts   uint64       `json:"tls_dropped_tail_packets,omitempty"`
	TLSDroppedStalePkts  uint64       `json:"tls_dropped_stale_packets,omitempty"`
	MetricsFastWindowSec int          `json:"metrics_fast_window_sec,omitempty"`
	MetricsSlowWindowSec int          `json:"metrics_slow_window_sec,omitempty"`
	Peers                []PeerStatus `json:"peers"`
	Conflicts            int          `json:"conflicts"`
}

type DirectPathStatus struct {
	Key             string  `json:"key"`
	Transport       string  `json:"transport"` // "udp" or "tls"
	Endpoint        string  `json:"endpoint"`
	Primary         bool    `json:"primary"`
	Proven          bool    `json:"proven"`
	Unstable        bool    `json:"unstable,omitempty"`
	LargeOK         bool    `json:"large_ok"`
	AgeSeconds      int64   `json:"age_seconds"`
	RTTMs           int64   `json:"rtt_ms"`
	MinRTTMs        int64   `json:"min_rtt_ms,omitempty"`
	LossPct         float64 `json:"loss_pct,omitempty"`
	FastLossPct     float64 `json:"fast_loss_pct,omitempty"`
	SlowLossPct     float64 `json:"slow_loss_pct,omitempty"`
	EffRTTMs        int64   `json:"eff_rtt_ms,omitempty"`
	BwFastBps       uint64  `json:"bw_fast_bps,omitempty"`
	BwSlowBps       uint64  `json:"bw_slow_bps,omitempty"`
	TxBytes         uint64  `json:"tx_bytes"`
	RxBytes         uint64  `json:"rx_bytes"`
	ConsecDataBytes uint64  `json:"consec_data_bytes"`
	ConsecDataPkts  uint64  `json:"consec_data_pkts"`
	FailStreak      int     `json:"fail_streak,omitempty"`
}

// AggPathStatus summarizes one path participating in Option-A multipath bandwidth aggregation.
type AggPathStatus struct {
	Kind         string  `json:"kind"` // "direct-udp", "direct-tls", or "relay"
	Key          string  `json:"key"`
	RTTMs        int64   `json:"rtt_ms"`
	MinRTTMs     int64   `json:"min_rtt_ms,omitempty"`
	LossPct      float64 `json:"loss_pct,omitempty"`
	Weight       float64 `json:"weight,omitempty"`
	Congested    bool    `json:"congested,omitempty"`
	InflateRatio float64 `json:"inflate_ratio,omitempty"`
	TLSQueueFill float64 `json:"tls_queue_fill,omitempty"`
	CircuitReady bool    `json:"circuit_ready,omitempty"`
	TxBytes      uint64  `json:"tx_bytes,omitempty"`
	TxPkts       uint64  `json:"tx_pkts,omitempty"`
}

type PeerStatus struct {
	PublicKey       string             `json:"public_key"`
	PQKeyID         string             `json:"pq_key_id,omitempty"`
	PQState         string             `json:"pq_state,omitempty"` // "pq-1rtt", "bootstrap", or "pending"
	PQHandshakes    int                `json:"pq_handshakes,omitempty"`
	IP              string             `json:"ip"`
	Hostname        string             `json:"hostname,omitempty"`
	LinkMode        string             `json:"link_mode"` // "direct", "direct-nat", "direct-tls", "relay:<path>", or "relay-tls:<path>"
	ActiveEndpoint  string             `json:"active_endpoint,omitempty"`
	DirectEndpoint  string             `json:"direct_endpoint,omitempty"`
	ControlEndpoint string             `json:"control_endpoint,omitempty"`
	TLSEndpoints    []string           `json:"tls_endpoints,omitempty"`
	TLSSNI          string             `json:"tls_sni,omitempty"`
	DirectPaths     []DirectPathStatus `json:"direct_paths,omitempty"`
	AggMode         string             `json:"agg_mode,omitempty"`
	AggPaths        []AggPathStatus    `json:"agg_paths,omitempty"`
	DirectReachable   bool     `json:"direct_reachable"`
	DirectRTTMs       int64    `json:"direct_rtt_ms"`
	DirectLossPct     float64  `json:"direct_loss_pct,omitempty"`
	DirectLossFastPct float64  `json:"direct_loss_fast_pct,omitempty"`
	DirectLossSlowPct float64  `json:"direct_loss_slow_pct,omitempty"`
	DirectEffRTTMs    int64    `json:"direct_eff_rtt_ms,omitempty"`
	RelayVia          string   `json:"relay_via,omitempty"`
	RelayPath         []string `json:"relay_path,omitempty"`
	RelayRTTMs        int64    `json:"relay_rtt_ms,omitempty"`
	RelayLossPct      float64  `json:"relay_loss_pct,omitempty"`
	RelayLossFastPct  float64  `json:"relay_loss_fast_pct,omitempty"`
	RelayLossSlowPct  float64  `json:"relay_loss_slow_pct,omitempty"`
	RelayEffRTTMs     int64    `json:"relay_eff_rtt_ms,omitempty"`
	WGHandshakeAgo    string   `json:"wg_handshake_ago,omitempty"`
	WGHandshakeAgeSec int64    `json:"wg_handshake_age_sec"`
	WGRxBytes         uint64   `json:"wg_rx_bytes"`
	WGTxBytes         uint64   `json:"wg_tx_bytes"`
	WGRxBwFastBps     uint64   `json:"wg_rx_bw_fast_bps,omitempty"`
	WGTxBwFastBps     uint64   `json:"wg_tx_bw_fast_bps,omitempty"`
	WGRxBwSlowBps     uint64   `json:"wg_rx_bw_slow_bps,omitempty"`
	WGTxBwSlowBps     uint64   `json:"wg_tx_bw_slow_bps,omitempty"`
	LinkBwFastBps     uint64   `json:"link_bw_fast_bps,omitempty"`
	LinkBwSlowBps     uint64   `json:"link_bw_slow_bps,omitempty"`
	LinkSwitchCount   int      `json:"link_switch_count"`
	PowerSave         bool     `json:"power_save,omitempty"`
	LastSeenAgo       string   `json:"last_seen_ago"`
	LastSeenAgeSec    int64    `json:"last_seen_age_sec"`
}

func (e *Engine) startLocalAPI(ctx context.Context) error {
	if e.cfg.SocketPath == "" {
		return nil
	}
	ln, err := listenLocalAPISocket(e.cfg.SocketPath)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(e.Status())
	})
	mux.HandleFunc("/topology", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(e.Topology())
	})
	mux.HandleFunc("/registry", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subnet":    e.reg.Prefix().String(),
			"bindings":  e.reg.ListBindings(),
			"conflicts": e.reg.Conflicts(),
		})
	})
	mux.HandleFunc("/metrics/files", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if e.metricsLog == nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false})
			return
		}
		st := InspectMetricsDir(e.cfg.MetricsLogDir, e.cfg.MetricsLogInterval, e.cfg.MetricsLogRetention, e.cfg.MetricsLogMaxBytes)
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/metrics/history", func(w http.ResponseWriter, r *http.Request) {
		if e.metricsLog == nil {
			http.Error(w, "metrics log disabled", http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		var sinceUnix int64
		if s := strings.TrimSpace(q.Get("since")); s != "" {
			if v, err := strconv.ParseInt(s, 10, 64); err == nil && v > 0 {
				sinceUnix = v
			}
		} else {
			hours := 24.0
			if h := strings.TrimSpace(q.Get("hours")); h != "" {
				if v, err := strconv.ParseFloat(h, 64); err == nil && v >= 0 {
					hours = v
				}
			}
			if hours > 0 {
				sinceUnix = time.Now().Add(-time.Duration(hours * float64(time.Hour))).Unix()
			}
		}
		wantGzip := q.Get("gzip") == "1" || strings.EqualFold(q.Get("gzip"), "true")
		if wantGzip {
			w.Header().Set("Content-Type", "application/gzip")
		} else {
			w.Header().Set("Content-Type", "application/x-ndjson")
		}
		_, _ = ReadMetricsHistory(e.cfg.MetricsLogDir, sinceUnix, wantGzip, w)
	})

	srv := &http.Server{Handler: mux}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = os.Remove(e.cfg.SocketPath)
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}
