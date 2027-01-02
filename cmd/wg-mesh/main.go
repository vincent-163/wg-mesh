package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/discovery"
	"github.com/vincent-163/wg-mesh/internal/mesh"
	tlstransport "github.com/vincent-163/wg-mesh/internal/transport/tls"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "gen-psk":
		cmdGenPSK(os.Args[2:])
	case "info-hash":
		cmdInfoHash(os.Args[2:])
	case "run":
		cmdRun(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "registry":
		cmdRegistry(os.Args[2:])
	case "metrics-log":
		cmdMetricsLog(os.Args[2:])
	case "tls-probe":
		cmdTLSProbe(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("wg-mesh %s (commit=%s built=%s %s/%s %s)\n",
			version, commit, buildDate, runtime.GOOS, runtime.GOARCH, runtime.Version())
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `wg-mesh - Zero-config automatic WireGuard mesh with BitTorrent DHT, BT Tracker, Gossip Peer Discovery, PQ-1RTT Hybrid Auth & Auto-Relay

Usage:
  wg-mesh gen-psk [--out /etc/wg-mesh/psk.key]
      Generate a high-entropy 256-bit random PSK (mode 0600 if --out is given).

  wg-mesh run --psk <PSK> | --psk-file <path> [options]
      Join/start the mesh with ONLY a single PSK!
      Automatically generates local WireGuard private key, discovers peers via DHT/Tracker/Gossip,
      selects the smallest free IP in 192.168.38.0/24, registers to all peers, syncs wireguard.conf,
      and enables automatic relay & direct/relay link switching.

  wg-mesh status [--socket /etc/wg-mesh/wg-mesh.sock] [--json]
      Show live node, discovery, peer, and link-switching status.

  wg-mesh registry [--socket /etc/wg-mesh/wg-mesh.sock]
      Show immutable FCFS IP->PublicKey registry and conflict log.

  wg-mesh metrics-log [--state-dir /etc/wg-mesh] [--dir <path>] [--socket <path>] [--hours 24] [--since <unix_s>] [--gzip] [--out <file>] [--stats]
      Stream the node's 24-hour rolling RTT/loss/link telemetry JSONL log (or print file stats).

  wg-mesh info-hash --psk <PSK> | --psk-file <path> [--subnet 192.168.38.0/24] [--static]
      Display the derived 20-byte BitTorrent info_hash (without revealing the PSK).

  wg-mesh tls-probe [--sni <hostname>] [--json] <dest:443> [dest2:443 ...]
      Probe candidate REALITY fallback destinations from this host using Chrome uTLS
      (measures TCP/TLS RTT, TLS 1.3, h2 ALPN, X25519MLKEM768, and certificate chain).

  wg-mesh version
      Print build version, commit, and target platform.
`)
}

func loadPSK(pskStr, pskFile string) (crypto.Key, error) {
	if pskStr == "" {
		pskStr = os.Getenv("WG_MESH_PSK")
	}
	if pskStr == "" && pskFile != "" {
		b, err := os.ReadFile(pskFile)
		if err != nil {
			return crypto.Key{}, fmt.Errorf("read psk file %s: %w", pskFile, err)
		}
		pskStr = strings.TrimSpace(string(b))
	}
	if pskStr == "" {
		return crypto.Key{}, fmt.Errorf("PSK is required: pass --psk, --psk-file, or WG_MESH_PSK env")
	}
	return crypto.ParseKey(pskStr)
}

func cmdGenPSK(args []string) {
	fs := flag.NewFlagSet("gen-psk", flag.ExitOnError)
	outPath := fs.String("out", "", "Write PSK to file with mode 0600 instead of stdout")
	_ = fs.Parse(args)

	psk, err := crypto.GeneratePSK()
	if err != nil {
		log.Fatalf("gen-psk: %v", err)
	}
	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o700); err != nil {
			log.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(*outPath, []byte(psk.Base64()+"\n"), 0o600); err != nil {
			log.Fatalf("write %s: %v", *outPath, err)
		}
		d := crypto.DeriveNetworkKeys(psk, "192.168.38.0/24")
		fmt.Printf("Generated PSK saved to %s (mode 0600)\nDerived DHT/Tracker info_hash (192.168.38.0/24): %s\n",
			*outPath, discovery.FormatInfoHash(d.InfoHash))
		return
	}
	fmt.Println(psk.Base64())
}

func cmdInfoHash(args []string) {
	fs := flag.NewFlagSet("info-hash", flag.ExitOnError)
	pskStr := fs.String("psk", "", "Master PSK (base64 or hex)")
	pskFile := fs.String("psk-file", "", "File containing master PSK")
	subnet := fs.String("subnet", "192.168.38.0/24", "Mesh subnet CIDR")
	staticIH := fs.Bool("static", false, "Print legacy static InfoHash instead of current rotating daily InfoHash")
	_ = fs.Parse(args)

	psk, err := loadPSK(*pskStr, *pskFile)
	if err != nil {
		log.Fatal(err)
	}
	d := crypto.DeriveNetworkKeys(psk, *subnet)
	if *staticIH {
		fmt.Println(discovery.FormatInfoHash(d.InfoHash))
		return
	}
	cur, _ := d.RotatingInfoHash(time.Now(), crypto.DefaultInfoHashRotationWindow)
	fmt.Println(discovery.FormatInfoHash(cur))
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	pskStr := fs.String("psk", "", "Master PSK (base64 or hex; or set WG_MESH_PSK)")
	pskFile := fs.String("psk-file", "", "Path to file containing master PSK (e.g. /etc/wg-mesh/psk.key)")
	subnet := fs.String("subnet", "192.168.38.0/24", "Mesh IPv4 CIDR subnet")
	iface := fs.String("iface", wg.DefaultInterfaceName(), "WireGuard network interface name")
	stateDir := fs.String("state-dir", defaultCLIStateDir(), "State directory for wireguard.conf, ip-registry.json, socket")
	logFile := fs.String("log-file", "", "Optional log file path (useful when running as a Windows Service)")
	hostname := fs.String("hostname", "", "Node hostname (default: system hostname)")
	ctrlPort := fs.Int("control-port", 51821, "UDP port for Noise control plane + BEP 5 DHT")
	wgPort := fs.Int("wg-port", 51820, "UDP ListenPort for WireGuard data plane")
	pinnedIP := fs.String("ip", "", "Optional pinned IP (default: auto-select smallest free IP)")
	strictIP := fs.Bool("strict-ip", false, "Never auto-reselect IP on conflict")
	discoveryWait := fs.Duration("discovery-wait", 5*time.Second, "Initial peer discovery wait before picking smallest free IP")
	enableDHT := fs.Bool("dht", true, "Enable global BitTorrent Mainline DHT (BEP 5)")
	dhtBootstrap := fs.String("dht-bootstrap", "", "Comma-separated custom DHT bootstrap routers")
	enableTracker := fs.Bool("tracker", true, "Enable public BitTorrent Trackers (BEP 3/15)")
	trackers := fs.String("trackers", "", "Comma-separated custom BT tracker URLs")
	bootstrap := fs.String("bootstrap", "", "Comma-separated optional seed peer control endpoints (host:port or tls://host:port?sni=...)")
	dryRunWG := fs.Bool("no-wg", false, "Write wireguard.conf without configuring kernel WireGuard interface")
	disableDirect := fs.Bool("disable-direct", false, "Force relay mode (testing/NAT simulation)")
	allowRelay := fs.Bool("allow-relay", true, "Allow acting as an encrypted relay for other authenticated peers")
	powerSave := fs.Bool("power-save", false, "Low-power battery-saver leaf mode for mobile/tablet devices (no relay, minimal handshakes, relaxed probes, no DHT/tracker/multipath standby)")
	probeIntv := fs.Duration("probe-interval", 4*time.Second, "Link health probe & auto-switch interval")
	pqRekeyIntv := fs.Duration("pq-rekey-interval", 10*time.Minute, "Periodic 1-RTT post-quantum rekey interval")
	peerPQKeys := fs.String("peer-pq-key", "", "Optional comma-separated 32-byte PQKeyID pins (<ip>=<base64_or_hex>)")
	excludeLANSubnets := fs.String("exclude-lan-subnet", "", "Optional comma-separated private CIDRs to exclude from LAN-first discovery (e.g. other overlay VPN subnets)")
	extraLANIPs := fs.String("extra-lan-ip", "", "Optional comma-separated extra physical LAN IPv4s to advertise (e.g. host Wi-Fi IP for WSL2/containers)")
	enableLANDisc := fs.Bool("lan-discovery", true, "Enable PSK-authenticated LAN multicast/broadcast beacon discovery")
	lanDiscPort := fs.Int("lan-discovery-port", discovery.DefaultLANDiscoveryPort, "UDP port for LAN discovery multicast/broadcast beacon")
	staticInfoHash := fs.Bool("static-infohash", false, "Use legacy static InfoHash instead of daily rotating InfoHash")
	staticPort := fs.Bool("static-port", false, "Never auto-rebind control UDP port or rotate WireGuard ListenPort (for fixed public / 1:1 EIP bootstrap nodes)")
	tlsListen := fs.String("tls-listen", "", "Optional TCP address for REALITY-PSK TLS camouflage listener (e.g. :443 or :8443; public/relay nodes only)")
	tlsDest := fs.String("tls-dest", "", "Real HTTPS destination host:port for unauthenticated active-probe fallback (required when --tls-listen is set, e.g. swdist.apple.com:443)")
	tlsSNI := fs.String("tls-sni", "", "Optional SNI to advertise for REALITY-PSK TLS (default: host part of --tls-dest)")
	tlsAdvertise := fs.String("tls-advertise", "", "Optional comma-separated public ip:port TLS endpoints to advertise via Gossip (default: auto-detected public IP + --tls-listen port)")
	preferTLSWAN := fs.Bool("prefer-tls-wan", false, "Prefer REALITY-PSK TLS over UDP on WAN edges (LAN edges remain 0-overhead native UDP)")
	tlsDataLanes := fs.Int("tls-data-lanes", tlstransport.DefaultDataLanes, "Number of parallel data-plane TCP lanes per TLS peer (1..4)")
	metricsLogDir := fs.String("metrics-log-dir", "", "Directory for 24h rolling RTT/loss/link JSONL telemetry (default: <state-dir>/metrics-history; set 'off' to disable)")
	metricsInterval := fs.Duration("metrics-interval", 0, "Telemetry sampling interval (default: 30s, or 60s in --power-save)")
	metricsRetention := fs.Duration("metrics-retention", 24*time.Hour, "Rolling telemetry log retention duration (default: 24h; set 0s to disable)")
	metricsMaxBytes := fs.Int64("metrics-max-bytes", 16*1024*1024, "Maximum disk budget in bytes for rolling telemetry logs (default: 16 MiB)")
	_ = fs.Parse(args)

	explicitFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	if err := wg.ValidateInterfaceName(*iface); err != nil {
		log.Fatalf("invalid --iface: %v", err)
	}

	if *logFile != "" {
		if err := os.MkdirAll(filepath.Dir(*logFile), 0o700); err != nil {
			log.Fatalf("mkdir log dir: %v", err)
		}
		lf, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("open log file %s: %v", *logFile, err)
		}
		defer lf.Close()
		log.SetOutput(lf)
		redirectStderrToLogFile(lf)
		if err := debug.SetCrashOutput(lf, debug.CrashOptions{}); err != nil {
			log.Printf("[wg-mesh] warn: SetCrashOutput(%s): %v", *logFile, err)
		}
	}

	psk, err := loadPSK(*pskStr, *pskFile)
	if err != nil {
		log.Fatal(err)
	}

	pinnedPQ := make(map[string]string)
	for _, entry := range splitCSV(*peerPQKeys) {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			log.Fatalf("invalid --peer-pq-key entry %q (want ip=base64_or_hex)", entry)
		}
		pinnedPQ[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}

	effProbeIntv := *probeIntv
	effPQRekeyIntv := *pqRekeyIntv
	if *powerSave {
		if !explicitFlags["probe-interval"] {
			effProbeIntv = 0 // let mesh.Config.applyDefaults pick power-save default (30s)
		}
		if !explicitFlags["pq-rekey-interval"] {
			effPQRekeyIntv = 0 // let mesh.Config.applyDefaults pick power-save default (11m)
		}
	}

	cfg := mesh.Config{
		PSK:            psk,
		Subnet:         *subnet,
		Interface:      *iface,
		StateDir:       *stateDir,
		PinnedPQKeys:   pinnedPQ,
		Hostname:       *hostname,
		ControlPort:    uint16(*ctrlPort),
		WGPort:         uint16(*wgPort),
		PinnedIP:       *pinnedIP,
		StrictIP:       *strictIP,
		DiscoveryWait:  *discoveryWait,
		EnableDHT:      *enableDHT,
		DHTBootstrap:   splitCSV(*dhtBootstrap),
		EnableTracker:  *enableTracker,
		Trackers:       splitCSV(*trackers),
		BootstrapPeers: splitCSV(*bootstrap),
		DryRunWG:       *dryRunWG,
		DisableDirect:  *disableDirect,
		AllowRelay:     *allowRelay,
		PowerSave:      *powerSave,
		LinkProbeIntv:      effProbeIntv,
		PQRekeyIntv:        effPQRekeyIntv,
		ExcludeLANSubnets:  splitCSV(*excludeLANSubnets),
		ExtraLANIPs:        splitCSV(*extraLANIPs),
		EnableLANDiscovery: *enableLANDisc,
		LANDiscoveryPort:   uint16(*lanDiscPort),
		StaticInfoHash:     *staticInfoHash,
		StaticPort:         *staticPort,
		TLSListenAddr:      *tlsListen,
		TLSDestAddr:        *tlsDest,
		TLSSNI:             *tlsSNI,
		TLSAdvertiseAddrs:   splitCSV(*tlsAdvertise),
		PreferTLSWAN:        *preferTLSWAN,
		TLSDataLanes:        *tlsDataLanes,
		BuildVersion:        version,
		BuildCommit:         commit,
		MetricsLogDir:       *metricsLogDir,
		MetricsLogInterval:  *metricsInterval,
		MetricsLogRetention: *metricsRetention,
		MetricsLogMaxBytes:  *metricsMaxBytes,
		DisableMetricsLog:   (explicitFlags["metrics-retention"] && *metricsRetention <= 0) || (explicitFlags["metrics-interval"] && *metricsInterval <= 0) || strings.EqualFold(strings.TrimSpace(*metricsLogDir), "off"),
	}

	eng, err := mesh.NewEngine(cfg)
	if err != nil {
		log.Fatalf("init engine: %v", err)
	}

	if err := runDaemon("wg-mesh-"+*iface, eng.Run); err != nil && err != context.Canceled {
		log.Fatalf("engine error: %v", err)
	}
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func unixHTTPGet(socketPath, endpoint string) ([]byte, error) {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.DialTimeout("unix", socketPath, 3*time.Second)
			},
		},
	}
	resp, err := client.Get("http://unix" + endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	sock := fs.String("socket", defaultCLISocketPath(), "Unix socket path")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	_ = fs.Parse(args)

	body, err := unixHTTPGet(*sock, "/status")
	if err != nil {
		log.Fatalf("query status (%s): %v", *sock, err)
	}
	if *asJSON {
		fmt.Println(string(body))
		return
	}
	var st mesh.StatusSnapshot
	if err := json.Unmarshal(body, &st); err != nil {
		log.Fatalf("decode status: %v", err)
	}
	fmt.Printf("Node:       %s (%s on %s, subnet %s)\n", st.Hostname, st.LocalIP, st.Interface, st.Subnet)
	fmt.Printf("PublicKey:  %s\n", st.PublicKey)
	fmt.Printf("PQKeyID:    %s (32B SHA-512 fingerprint)\n", st.PQKeyID)
	fmt.Printf("PQSuite:    %s | 1-RTT=%dB/%dB | Handshakes=%d Bootstraps=%d CachedPKs=%d\n",
		st.PQSuite, crypto.PQInitSize, crypto.PQRespSize, st.PQHandshakes, st.PQBootstraps, st.PQCachedPeers)
	fmt.Printf("InfoHash:   %s\n", st.InfoHash)
	if st.WSL2Mirrored {
		fmt.Printf("Ports:      Control/DHT UDP :%d | WireGuard UDP :%d | Observed: %s | WSL2-Mirrored(proxy=%s)\n",
			st.ControlPort, st.WGPort, st.ObservedEndpoint, st.ProxyLoopbackIP)
	} else {
		fmt.Printf("Ports:      Control/DHT UDP :%d | WireGuard UDP :%d | Observed: %s\n", st.ControlPort, st.WGPort, st.ObservedEndpoint)
	}
	if st.UDPRebinds > 0 || st.WGPortRotations > 0 {
		fmt.Printf("NATHeal:    UDPRebinds=%d | WGPortRotations=%d\n", st.UDPRebinds, st.WGPortRotations)
	}
	if st.PowerSave {
		fmt.Printf("PowerSave:  enabled (leaf mode: no relay, minimal handshakes & keepalives)\n")
	}
	fmt.Printf("Config:     %s\n", st.WireGuardConfPath)
	fmt.Printf("Discovery:  DHT(nodes=%d announced=%d found=%d) | Trackers(%d/%d healthy)\n",
		st.DHTKnownNodes, st.DHTAnnouncedNodes, st.DHTDiscoveredPeers, st.TrackersHealthy, st.TrackersTotal)
	fmt.Printf("Security:   DroppedInvalidMAC=%d | DroppedReplay=%d | IPConflicts=%d\n",
		st.DroppedInvalidMAC, st.DroppedReplay, st.Conflicts)
	fmt.Printf("Relay:      Tx=%d pkts | Rx=%d pkts | Forwarded=%d pkts\n",
		st.RelayTxPackets, st.RelayRxPackets, st.RelayForwardedPkts)
	if st.TLSListening || st.TLSActiveChannels > 0 {
		fmt.Printf("TLS-REALITY: Listen=%v (%s -> %s) | Channels=%d Conns=%d | Accepted=%d Fallbacks=%d | TailDrop=%d StaleDrop=%d\n",
			st.TLSListening, st.TLSListenAddr, st.TLSDestAddr, st.TLSActiveChannels, st.TLSActiveConns,
			st.TLSAcceptedConns, st.TLSFallbackConns, st.TLSDroppedTailPkts, st.TLSDroppedStalePkts)
	}
	fmt.Printf("\nPeers (%d):\n", len(st.Peers))
	if len(st.Peers) == 0 {
		fmt.Println("  (none yet)")
		return
	}
	fmt.Printf("  %-15s %-22s %-18s %-22s %-8s %-7s %-9s %-10s %s\n",
		"IP", "HOST", "MODE", "ENDPOINT", "RTT(ms)", "LOSS", "PQ", "WG_HS", "PQ_ID")
	for _, p := range st.Peers {
		hs := p.WGHandshakeAgo
		if hs == "" {
			hs = "-"
		}
		rtt := fmt.Sprintf("%d", p.DirectRTTMs)
		lossPct := p.DirectLossPct
		if (strings.HasPrefix(p.LinkMode, "relay:") || strings.HasPrefix(p.LinkMode, "relay-tls:")) && p.RelayRTTMs > 0 {
			rtt = fmt.Sprintf("%d(r)", p.RelayRTTMs)
			lossPct = p.RelayLossPct
		}
		lossStr := "0%"
		if lossPct >= 0.1 {
			lossStr = fmt.Sprintf("%.1f%%", lossPct)
		}
		pqState := p.PQState
		if pqState == "" {
			pqState = "-"
		}
		idShort := p.PQKeyID
		if idShort == "" {
			idShort = p.PublicKey
		}
		if len(idShort) > 12 {
			idShort = idShort[:12] + "..."
		}
		modeDisp := p.LinkMode
		if len(p.DirectPaths) > 1 {
			uCnt, tCnt := 0, 0
			for _, dp := range p.DirectPaths {
				if dp.Transport == "tls" {
					tCnt++
				} else {
					uCnt++
				}
			}
			modeDisp = fmt.Sprintf("%s[%du+%dt]", p.LinkMode, uCnt, tCnt)
		}
		fmt.Printf("  %-15s %-22s %-18s %-22s %-8s %-7s %-9s %-10s %s\n",
			p.IP, p.Hostname, modeDisp, p.ActiveEndpoint, rtt, lossStr, pqState, hs, idShort)
	}
}

func cmdRegistry(args []string) {
	fs := flag.NewFlagSet("registry", flag.ExitOnError)
	sock := fs.String("socket", defaultCLISocketPath(), "Unix socket path")
	_ = fs.Parse(args)

	body, err := unixHTTPGet(*sock, "/registry")
	if err != nil {
		log.Fatalf("query registry (%s): %v", *sock, err)
	}
	fmt.Println(string(body))
}

func cmdMetricsLog(args []string) {
	fs := flag.NewFlagSet("metrics-log", flag.ExitOnError)
	stateDir := fs.String("state-dir", defaultCLIStateDir(), "State directory containing metrics-history/")
	dir := fs.String("dir", "", "Explicit metrics-history directory (overrides --state-dir)")
	sock := fs.String("socket", "", "Optional Unix socket path (if set, queries live daemon /metrics/history instead of reading disk)")
	hours := fs.Float64("hours", 24, "Rolling window in hours to output (0 = all retained files)")
	since := fs.Int64("since", 0, "Optional Unix timestamp (seconds); overrides --hours")
	asGzip := fs.Bool("gzip", false, "Emit gzip-compressed NDJSON stream")
	outPath := fs.String("out", "", "Optional output file path (default: stdout; binary-safe on Windows)")
	statsOnly := fs.Bool("stats", false, "Output JSON file/size summary instead of log records")
	_ = fs.Parse(args)

	var out io.Writer = os.Stdout
	if strings.TrimSpace(*outPath) != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			log.Fatalf("mkdir output dir: %v", err)
		}
		f, err := os.OpenFile(*outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			log.Fatalf("open output %s: %v", *outPath, err)
		}
		defer f.Close()
		out = f
	}

	if strings.TrimSpace(*sock) != "" {
		endpoint := "/metrics/files"
		if !*statsOnly {
			if *since > 0 {
				endpoint = fmt.Sprintf("/metrics/history?since=%d", *since)
			} else {
				endpoint = fmt.Sprintf("/metrics/history?hours=%g", *hours)
			}
			if *asGzip {
				endpoint += "&gzip=1"
			}
		}
		body, err := unixHTTPGet(*sock, endpoint)
		if err != nil {
			log.Fatalf("query metrics-log (%s%s): %v", *sock, endpoint, err)
		}
		if _, err := out.Write(body); err != nil {
			log.Fatalf("write output: %v", err)
		}
		return
	}

	targetDir := strings.TrimSpace(*dir)
	if targetDir == "" {
		targetDir = filepath.Join(*stateDir, "metrics-history")
	}
	if *statsOnly {
		st := mesh.InspectMetricsDir(targetDir, 0, 0, 0)
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return
	}

	var sinceUnix int64
	if *since > 0 {
		sinceUnix = *since
	} else if *hours > 0 {
		sinceUnix = time.Now().Add(-time.Duration(*hours * float64(time.Hour))).Unix()
	}
	if _, err := mesh.ReadMetricsHistory(targetDir, sinceUnix, *asGzip, out); err != nil {
		log.Fatalf("read metrics-log (%s): %v", targetDir, err)
	}
}

func cmdTLSProbe(args []string) {
	fs := flag.NewFlagSet("tls-probe", flag.ExitOnError)
	sni := fs.String("sni", "", "Optional custom SNI override")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	targets := fs.Args()
	if len(targets) == 0 {
		targets = []string{
			"swdist.apple.com:443",
			"itunes.apple.com:443",
			"aws.amazon.com:443",
			"learn.microsoft.com:443",
		}
	}

	var results []*tlstransport.ProbeResult
	for _, target := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		res, err := tlstransport.ProbeDest(ctx, target, *sni)
		cancel()
		if err != nil {
			if !*asJSON {
				fmt.Printf("%-30s FAIL   err=%v\n", target, err)
			}
			continue
		}
		results = append(results, res)
		if !*asJSON {
			fmt.Printf("%-30s %-9s tcp=%-7s tls=%-7s ver=%-7s alpn=%-4s curve=%-15s cert=%s (chain=%d)\n",
				res.DestAddr, res.Verdict,
				res.TCPConnectRTT.Round(time.Millisecond),
				res.TLSHandshakeRTT.Round(time.Millisecond),
				res.TLSVersion, res.ALPN, res.NegotiatedCurve, res.CertSubject, res.CertChainLen)
			for _, note := range res.Notes {
				fmt.Printf("    note: %s\n", note)
			}
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
	}
}
