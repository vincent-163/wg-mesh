package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/discovery"
	"github.com/vincent-163/wg-mesh/internal/registry"
	tlstransport "github.com/vincent-163/wg-mesh/internal/transport/tls"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

// Config configures a wg-mesh node. Only PSK is required for zero-config deployment!
type Config struct {
	PSK            crypto.Key
	Subnet         string        // default "192.168.38.0/24"
	Interface      string        // default "wg-mesh0"
	StateDir       string        // default "/etc/wg-mesh"
	WireGuardConf  string            // default "<StateDir>/wireguard.conf"
	RegistryPath   string            // default "<StateDir>/ip-registry.json"
	SocketPath     string            // default "<StateDir>/wg-mesh.sock"
	PQIdentityPath string            // default "<StateDir>/pq-static.key"
	PQCacheDir     string            // default "<StateDir>/pq-pk-cache"
	PinnedPQKeys   map[string]string // optional static 32-byte PQKeyID pins: meshIP -> 32B base64/hex
	Hostname       string            // default os.Hostname()
	ControlPort    uint16            // default 51821 (multiplexes PQ control + BEP 5 DHT)
	WGPort         uint16            // default 51820
	PinnedIP       string            // optional: force specific IP instead of auto smallest free IP
	StrictIP       bool              // if true, never auto-reselect IP on conflict (useful for testing)
	DiscoveryWait  time.Duration     // initial wait on first boot before choosing smallest free IP (default 5s)
	EnableDHT      bool              // default true
	DHTBootstrap   []string          // optional custom DHT bootstrap routers
	EnableTracker  bool              // default true
	Trackers       []string          // optional custom BT trackers (UDP/HTTP)
	BootstrapPeers []string          // optional seed control endpoints (host:port)
	DryRunWG       bool              // if true, write wireguard.conf without running ip/wg commands
	DisableDirect  bool              // testing/NAT simulation: force relay-only mode for peers where relay exists
	AllowRelay            bool          // default true: allow forwarding packets for other authenticated peers
	PowerSave             bool          // low-power battery-saver leaf mode: no relay, minimal handshakes, relaxed probes, no DHT/tracker/multipath standby
	LinkProbeIntv         time.Duration // default 4s (30s in PowerSave): control PING & link switch evaluation interval
	PQRekeyIntv           time.Duration // default 10m: periodic 1-RTT PQ rekey interval
	ExcludeLANSubnets     []string      // optional private CIDRs (e.g. other overlay subnets) excluded from LAN-first peering
	ExtraLANIPs           []string      // optional extra physical LAN IPv4s to advertise (e.g. host Wi-Fi IP for WSL2/containers)
	EnableLANDiscovery    bool          // enable PSK-authenticated LAN multicast/broadcast beacon discovery
	LANDiscoveryPort      uint16        // default 51899: UDP port for LAN discovery beacon
	AllowPrivateDiscovery bool          // testing only: allow loopback/private endpoints from DHT/Tracker/Gossip/HolePunch
	StaticInfoHash        bool          // if true, use legacy static InfoHash instead of daily rotating InfoHash
	StaticPort            bool          // if true, never automatically rebind control UDP port or rotate WG ListenPort (for fixed public/1:1-EIP bootstrap nodes)
	NATBlackholeTimeout   time.Duration // default 25s: silence duration before NAT conntrack blackhole A/B canary probe
	NATRebindCooldown     time.Duration // default 45s: minimum interval between NAT blackhole canary probes
	NATCanaryTimeout         time.Duration // default 2.5s: wait window for A/B canary probe replies
	WGPortRotateCooldown     time.Duration // default 30s: minimum interval between WireGuard ListenPort rotations
	LocalNativeWGUnavailable bool          // optional override (auto-enabled on WSL2 mirrored): skip native WG UDP and use direct-nat/relay
	RelayLoopbackIP          string        // optional override (auto-set to 127.0.0.2 on WSL2 mirrored): local loopback IP for WG proxy

	// REALITY-PSK TLS camouflage over TCP (uTLS HelloChrome_Auto + X25519MLKEM768)
	TLSListenAddr     string   // optional TCP listen addr (e.g. ":443" or ":8443") for public/relay nodes
	TLSDestAddr       string   // required when TLSListenAddr != "": real destination site for active probe fallback (e.g. "swdist.apple.com:443")
	TLSSNI            string   // optional advertised SNI (defaults to host part of TLSDestAddr)
	TLSAdvertiseAddrs []string // optional explicit public ip:port TLS endpoints advertised via Gossip
	PreferTLSWAN      bool     // optional: prefer direct-tls/relay-tls on WAN edges while keeping LAN native UDP
	TLSDataLanes      int      // optional: parallel data-plane TLS TCP lanes per peer (default 2, max 4)

	// Build metadata & 24h rolling node telemetry log
	BuildVersion        string        // optional version string stamped into /status and telemetry logs
	BuildCommit         string        // optional git commit hash stamped into /status and telemetry logs
	MetricsLogDir       string        // default "<StateDir>/metrics-history"; set "off" or DisableMetricsLog=true to disable
	MetricsLogInterval  time.Duration // default 30s (60s in PowerSave)
	MetricsLogRetention time.Duration // default 24h rolling window
	MetricsLogMaxBytes  int64         // default 16 MiB hard disk cap
	DisableMetricsLog   bool          // disable built-in rolling telemetry logger
}

const (
	maxPeers                = 512
	maxSeenEph              = 8192
	maxLANEndpointsPerPeer  = 8
	maxRemoteOccupiedIPs    = 1024
	maxOccupiedIPsPerMsg    = 256
	maxObservedWGEPObserver = 32
	observedWGEPTTL         = 5 * time.Minute
	remoteOccupiedTTL       = 10 * time.Minute
	seenEphRetention        = 5 * time.Minute // strictly > 2 * MaxHandshakeSkew (4m)
	unregisteredPeerTTL     = 5 * time.Minute // expire idle unregistered gossip peers

	// Explicit relay circuit state machine (zero-MAC +5B single-layer relay with secret rotating 32-bit CircuitID)
	maxRelayCircuitsHosted  = 1024
	maxRelayCircuitsPerPeer = 64
	relayCircuitTTL         = 90 * time.Second
	relayCircuitRotateIntv  = 120 * time.Second
	relayCircuitGraceTTL    = 20 * time.Second
	relayCircuitRefreshIntv = 30 * time.Second
	relayCircuitMissLimit   = 32
	relayCircuitMissWindow  = 10 * time.Second

	// Power-save leaf mode tuning constants
	powerSaveDefaultProbeIntv       = 30 * time.Second
	powerSavePeerProbeIntv          = 30 * time.Second
	powerSaveGossipIntv             = 120 * time.Second
	powerSaveCleanupIntv            = 120 * time.Second
	powerSaveNetWatchIntv           = 15 * time.Second
	powerSavePQRekeyIntv            = 11 * time.Minute
	powerSaveIdleDirectRecoveryIntv = 5 * time.Minute
	powerSaveWGKeepaliveSec         = 45
	powerSaveWGActiveWindow         = 5 * time.Minute
	offlinePeerKeepaliveGrace       = 10 * time.Minute
)

func (c *Config) applyDefaults() {
	if c.Subnet == "" {
		c.Subnet = "192.168.38.0/24"
	}
	if c.Interface == "" {
		c.Interface = wg.DefaultInterfaceName()
	}
	if c.StateDir == "" {
		c.StateDir = defaultStateDir()
	}
	if c.WireGuardConf == "" {
		c.WireGuardConf = filepath.Join(c.StateDir, "wireguard.conf")
	}
	if c.RegistryPath == "" {
		c.RegistryPath = filepath.Join(c.StateDir, "ip-registry.json")
	}
	if c.SocketPath == "" {
		c.SocketPath = filepath.Join(c.StateDir, "wg-mesh.sock")
	}
	if c.PQIdentityPath == "" {
		c.PQIdentityPath = filepath.Join(c.StateDir, "pq-static.key")
	}
	if c.PQCacheDir == "" {
		c.PQCacheDir = filepath.Join(c.StateDir, "pq-pk-cache")
	}
	if c.Hostname == "" {
		h, _ := os.Hostname()
		c.Hostname = registry.SanitizeHostname(h)
		if c.Hostname == "" {
			c.Hostname = "wg-mesh-node"
		}
	} else {
		c.Hostname = registry.SanitizeHostname(c.Hostname)
		if c.Hostname == "" {
			c.Hostname = "wg-mesh-node"
		}
	}
	if c.DiscoveryWait <= 0 {
		c.DiscoveryWait = 5 * time.Second
	}
	if c.PowerSave {
		c.AllowRelay = false
		c.EnableDHT = false
		c.EnableTracker = false
		c.EnableLANDiscovery = false
		if c.LinkProbeIntv <= 0 {
			c.LinkProbeIntv = powerSaveDefaultProbeIntv
		}
		if c.PQRekeyIntv <= 0 {
			c.PQRekeyIntv = powerSavePQRekeyIntv
		}
		if c.TLSDataLanes <= 0 || c.TLSDataLanes > 1 {
			c.TLSDataLanes = 1
		}
	}
	if c.LinkProbeIntv <= 0 {
		c.LinkProbeIntv = 4 * time.Second
	}
	if c.PQRekeyIntv <= 0 {
		c.PQRekeyIntv = 8 * time.Minute
	}
	if c.LANDiscoveryPort == 0 {
		c.LANDiscoveryPort = discovery.DefaultLANDiscoveryPort
	}
	if strings.EqualFold(strings.TrimSpace(c.MetricsLogDir), "off") {
		c.DisableMetricsLog = true
	}
	if !c.DisableMetricsLog {
		if strings.TrimSpace(c.MetricsLogDir) == "" {
			c.MetricsLogDir = filepath.Join(c.StateDir, "metrics-history")
		}
		if c.MetricsLogInterval <= 0 {
			if c.PowerSave {
				c.MetricsLogInterval = defaultMetricsLogPowerSaveInterval
			} else {
				c.MetricsLogInterval = defaultMetricsLogInterval
			}
		}
		if c.MetricsLogRetention <= 0 {
			c.MetricsLogRetention = defaultMetricsLogRetention
		}
		if c.MetricsLogMaxBytes <= 0 {
			c.MetricsLogMaxBytes = defaultMetricsLogMaxBytes
		}
	}
}

type pendingPQBootstrap struct {
	bs           *crypto.PQBootstrapState
	remoteAddr   *net.UDPAddr
	tlsChannelID string
	viaRelay     crypto.Key
	targetPub    crypto.Key
	createdAt    time.Time
}

type pendingPQHandshake struct {
	hs           *crypto.PQHandshakeState
	remoteAddr   *net.UDPAddr
	tlsChannelID string
	viaRelay     crypto.Key
	targetPub    crypto.Key
	createdAt    time.Time
}

type observedWGEPEntry struct {
	ep     string
	seenAt time.Time
}

type activeSession struct {
	sess            *crypto.TransportSession
	remoteAddr      *net.UDPAddr
	tlsChannelID    string     // non-empty when this direct session rides over REALITY-PSK TLS-TCP
	viaRelay        crypto.Key // zero if direct UDP or direct TLS
	isDirect        bool
	pendingConfirm  bool // WireGuard §6.1: responder stages session until first authenticated transport frame arrives
	stagedInitTS    [crypto.TAI64NSize]byte
	hasStagedInitTS bool
	lastUsed        time.Time
}

type relayCircuitKey struct {
	srcPub  crypto.Key
	destPub crypto.Key
}

type hostedRelayCircuit struct {
	srcPub      crypto.Key // original source A
	destPub     crypto.Key // final destination B
	prevHopPub  crypto.Key // immediate upstream direct peer (== srcPub for 1-hop / first hop)
	nextHopPub  crypto.Key // immediate downstream direct peer (== destPub for final hop)
	outTag      byte       // crypto.PacketRawRelayDlv (0x0C) for final hop, or crypto.PacketRawRelayFwd (0x0B) for intermediate hop
	fwdID       uint32     // secret random 32-bit ID expected in 0x0B from prevHopPub
	prevFwdID   uint32     // previous secret ID accepted during rotation grace window
	prevExpires time.Time  // expiry of prevFwdID
	outID       uint32     // dlvID (when outTag==0x0C) or downstream fwdID (when outTag==0x0B)
	createdAt   time.Time
	rotatedAt   time.Time
	expiresAt   time.Time
}

type txRelayCircuitKey struct {
	relayPub crypto.Key
	destPub  crypto.Key
}

type txRelayCircuit struct {
	fwdID     uint32
	updatedAt time.Time
	lastReqAt time.Time
}

type rxRelayCircuitKey struct {
	relayPub crypto.Key
	dlvID    uint32
}

type rxRelayCircuit struct {
	origSrcPub crypto.Key
	expiresAt  time.Time
}

type relayMissCounter struct {
	count       int
	windowStart time.Time
}

type peerState struct {
	pubKey             crypto.Key
	pqKeyID            crypto.Key // 32-byte SHA-512 commitment to peer's (WGPub || ClassicMcEliecePK)
	wgPairPSK          crypto.Key // Per-peer PQ-derived 32-byte WireGuard PresharedKey
	pendingWGPairPSK   crypto.Key // Two-phase commit: initiator stages new WGPairPSK until responder replies on pendingWGPSKIdx
	pendingWGPSKIdx    uint32
	pqHandshakeCount   int
	lastPQRekey        time.Time
	lastPQRekeyAttempt time.Time
	pskMismatchSince   time.Time
	ip                  string
	hostname            string
	rawWGCap            bool
	multiHopCap         bool
	nativeWGUnavailable bool // true when peer advertises its kernel WG UDP port cannot receive external packets (e.g. WSL2 mirrored)
	peerPowerSave       bool // true when peer advertises --power-save leaf mode
	lastWGDataAt        time.Time
	wgKeepaliveActive   bool
	wgPort              uint16
	remoteCtrlPort     uint16 // peer's self-reported local control UDP port (to detect port-translating NAT)
	peerBehindNAT      bool
	lanBehindNAT       bool // true when peer is on LAN but behind a local NAT (e.g. WSL2 Hyper-V NAT / Android container NAT)
	observedWGEP       string                           // observed public ip:wg_port of this peer (from kernel `wg show` or gossip)
	observedWGEPBy     map[crypto.Key]observedWGEPEntry // observerPub -> reported public ip:wg_port with TTL
	wgSymmetricNAT     bool                             // true if peer's :51820 NAT mapping changes per destination
	controlEndpoint    string                           // latest active direct ip:ctrl_port (LAN preferred when reachable)
	wanEndpoint        string                           // latest known public WAN ip:ctrl_port
	lanEndpoints       []string                         // peer-advertised private LAN ip:ctrl_port endpoints (<=8)
	tlsEndpoints       []string                         // peer-advertised REALITY-PSK TLS ip:port endpoints (<=4)
	tlsSNI             string                           // peer-advertised REALITY target SNI
	lastTLSAttempt     time.Time
	lastLANProbe       time.Time
	lastRedundantDial  time.Time
	directSession      *activeSession
	directPaths        map[string]*directPath
	relayedSession     *activeSession
	createdAt          time.Time
	lastSeen           time.Time

	// Direct health & RTT tracking
	directRTTMs           int64
	directRTTSpikeStreak  int
	directLoss            lossTracker
	wgRxBw                bwTracker
	wgTxBw                bwTracker
	linkBw                bwTracker
	lastWGRxBytes         uint64
	lastWGTxBytes         uint64
	hasWGBwBaseline       bool
	lastBwSampleAt        time.Time
	relayLinkBytes        uint64
	lastRelayLinkBytes    uint64
	lastDirectPong        time.Time
	directFailStreak      int
	directOKStreak        int
	relayBetterStreak     int
	directBetterStreak    int
	betterRelayPathStreak int
	pendingPings          map[uint64]time.Time
	pendingLargeProbes    map[uint64]pendingPing
	lossCountedPings      map[uint64]struct{}
	directLargeOK         bool
	lastLargePong         time.Time
	directLargeFailStreak int
	lastDirectAttempt     time.Time
	directRecoveryFails   int
	lastRelayedAttempt    time.Time
	relayedFailStreak     int
	staleWGResyncStreak   int
	directEnteredAt         time.Time
	directLastProgressAt    time.Time
	directActiveTxSince     time.Time
	directLoopbackSince     time.Time
	directInitRx            uint64
	directInitTx            uint64
	directInitHS            time.Time
	dataPlaneEnteredAt      time.Time
	dataPlaneLastProgressAt time.Time
	dataPlaneActiveTxSince  time.Time
	dataPlaneInitRx         uint64
	dataPlaneInitTx         uint64
	dataPlaneInitHS         time.Time
	directWGFailedAt          time.Time
	directWGFailedUntil       time.Time
	directWGStallCount        int
	peerDirectNATBackoffCount int
	lastTLSWGStall            time.Time
	directTLSFailedUntil    time.Time
	directUDPFailedUntil    time.Time
	tlsEndpointSeen       map[string]time.Time
	tlsEndpointsAuthAt    time.Time

	// Relay topology: relayPub -> reported 2nd-hop RTT ms (relay -> this peer)
	relayCandidates map[crypto.Key]relayCandidate

	// Active WireGuard link state
	linkMode         string       // "direct", "direct-nat", or "relay"
	activeRelay      crypto.Key   // non-zero when linkMode == "relay" (first hop of activeRelayPath)
	activeRelayPath  []crypto.Key // ordered relay chain [R1, ..., Rk] when linkMode == "relay"
	relayEnteredAt      time.Time
	relayLastProgressAt time.Time
	relayActiveTxSince  time.Time
	relayReasonBetter        bool
	reclaimedFromRelay       bool
	reclaimedFromRelayBetter bool
	lastDirectReclaimAt      time.Time
	relayBetterReclaimFails  int
	directReclaimNotBefore   time.Time
	udpLastUnstableAt        time.Time
	tlsLastUnstableAt        time.Time
	dualDirectLatchUntil     time.Time
	sentLSASeq               map[crypto.Key]uint64
	sentPeerListVer          uint64
	relayInitRx         uint64
	relayInitTx         uint64
	relayInitHS         time.Time
	relayPenalties   map[crypto.Key]time.Time // dead-relay circuit breaker: relayPub -> penalty expiry
	lastBoundRelay   crypto.Key               // relay that most recently sent encrypted MsgRelayCircuitBind for this peer
	lastBoundRelayAt time.Time
	lastLinkHintSent time.Time
	activeEndpoint   string // actual WireGuard endpoint currently programmed
	lastLinkSwitch   time.Time
	linkSwitchCount  int
	registeredAcked  bool

	// Option-A multipath bandwidth aggregation & Flowlet state
	aggRelayPaths   []*aggRelayPath
	aggLastPktAt    time.Time
	aggFlowletKey   string
	aggFlowletPkts  int
	aggFlowletBytes uint64
	aggSchedMode    string
	aggLatchUntil   time.Time
}

type relayCandidate struct {
	rttMs      int64
	lossBP     uint16
	lossFastBP uint16
	lossSlowBP uint16
	bwFastBps  uint64
	bwSlowBps  uint64
	lastSeen   time.Time
}

// Engine runs the complete wg-mesh daemon (Noise control plane, DHT, BT Tracker, Gossip, FCFS Registry, Auto-Relay & Link Switching).
type Engine struct {
	cfg     Config
	netKeys crypto.DerivedNetworkKeys
	pqID    *crypto.PQIdentity
	pqStore *crypto.PQKeyStore
	wgMgr   *wg.Manager
	reg     *registry.Registry
	udpConn atomic.Pointer[net.UDPConn]
	ctrlPort atomic.Uint32
	dht       *discovery.DHTClient
	tracker   *discovery.TrackerClient
	lanBeacon *discovery.LANBeacon
	relays              *RelayProxyManager
	tlsMgr              atomic.Pointer[tlstransport.Manager]
	wsl2Mirrored        bool
	localNativeWGBlocked bool
	excludedLANPrefixes []netip.Prefix
	localLANPrefixes    []netip.Prefix // cached non-ignored local physical IPv4 LAN CIDR prefixes

	startedAt time.Time
	runCtx    context.Context

	mu                   sync.Mutex
	localIP              netip.Addr
	localIPLocked        bool // true once at least one peer accepted our IP or pinned/persisted
	localPeerAckCount    int
	observedEndpoint       string
	observedEndpointAt     time.Time
	observedPublicIPs      map[string]time.Time // multi-public-IP set observed for this node (30m TTL)
	blackholeSince         time.Time
	lastNATRebindAttempt time.Time
	lastWGPortRotate     time.Time
	hasPublicIPv4Fn      func() bool // test hook; nil uses live net.Interfaces()
	lastDirectCtrlRx     atomic.Int64
	lastDirectUDPRxByIP  map[string]time.Time // remote IPv4 -> last authenticated direct UDP rx (for NAT canary)
	natCanaryRunning     atomic.Bool
	remoteOccupied    map[string]map[crypto.Key]time.Time // subnet IP -> reporting peer pubkey -> last seen
	discoveredCh      chan struct{}
	discoveredOnce    bool

	pendingPQBoot      map[uint32]*pendingPQBootstrap
	pendingPQFull      map[uint32]*pendingPQHandshake
	bootSessions       map[uint32]*bootstrapPeerState // strictly isolated Phase 0 state (never touches e.peers)
	sessionsByIdx      map[uint32]*activeSession
	peers                map[crypto.Key]*peerState
	addrToPub            map[string]crypto.Key // active direct ip:ctrl_port -> peer pubkey (cleaned in cleanupExpired)
	tlsChanToPub         map[string]crypto.Key // active direct TLS channelID -> peer pubkey (cleaned in cleanupExpired)
	hostedCircuits       map[relayCircuitKey]*hostedRelayCircuit
	hostedCircuitByFwdID map[uint32]*hostedRelayCircuit
	txRelayCircuits      map[txRelayCircuitKey]*txRelayCircuit
	rxRelayCircuits      map[rxRelayCircuitKey]*rxRelayCircuit
	relayInvalidMisses   map[string]*relayMissCounter
	lsaSeq               uint64
	lsas                 map[crypto.Key]*storedLSA
	pendingCircuitBuilds map[uint64]*pendingCircuitBuild
	circuitReqSeq        atomic.Uint64
	inboundMultiHopPaths map[crypto.Key]inboundPathEntry
	reverseCtrlHints     map[reverseCtrlHintKey]reverseCtrlHint
	selfObservedWGEPs  map[crypto.Key]observedWGEPEntry // observerPub -> our own public ip:wg_port with TTL
	selfObservedWGEP   string
	selfWGSymmetricNAT bool
	wgStatsCache       map[string]wg.PeerRuntimeStats
	wgStatsOverride    func() map[string]wg.PeerRuntimeStats // optional test hook for deterministic WG runtime stats
	candidates         map[string]time.Time // candidate control endpoints (ip:port) -> last dialed
	candidateFails     map[string]int       // consecutive unanswered dial attempts for exponential backoff
	holePunchRelayRate map[string]time.Time // rate-limit key ("fromPub->targetPub") -> last relay forward time
	needBootstrapRate  map[crypto.Key]time.Time
	selfEndpoints      map[string]bool
	seenEph            map[crypto.Key]time.Time
	lastHandshakeTS    map[crypto.Key][crypto.TAI64NSize]byte // per-peer strictly monotonic TAI64N replay defense
	pingSeq            atomic.Uint64
	gossipTick         atomic.Uint64
	peerListVer        atomic.Uint64

	// Global token bucket for external DHT/Tracker discovery dials (isolated from hsCh!)
	discRateTokens float64
	discRateLast   time.Time

	hsCh      chan func()
	discCh    chan func()
	dhtCh     chan func()
	hsRunning atomic.Bool
	hsWg      sync.WaitGroup

	droppedInvalidMAC atomic.Uint64
	droppedReplay     atomic.Uint64
	relayForwarded    atomic.Uint64
	pqHandshakes      atomic.Uint64
	pqBootstraps      atomic.Uint64
	udpRebinds        atomic.Uint64
	wgPortRotations   atomic.Uint64

	// Redundant multi-path direct transport pool thresholds (defaulted in NewEngine; overridable in tests)
	maxDirectUDPPaths     int
	maxDirectTLSPaths     int
	pathMinProvenBytes    uint64
	pathMinProvenPkts     uint64
	pathMinSurvivalAge    time.Duration
	unstablePathMaxRetain time.Duration

	// Network-switch & roaming recovery state
	localNetFingerprint     string
	localNetFingerprintFn   func() string // optional test hook
	lastNetworkSwitchAt     time.Time
	lastNetworkSwitchEgress bool
	allPeersOfflineSince    time.Time
	tlsEndpointBackoff      map[string]time.Time
	networkSwitches         atomic.Uint64

	metricsLog *MetricsLogger

	syncCh   chan struct{}
	wgSyncWg sync.WaitGroup
}

func NewEngine(cfg Config) (*Engine, error) {
	cfg.applyDefaults()
	if cfg.PSK.IsZero() {
		return nil, errors.New("PSK is required")
	}
	if err := wg.ValidateInterfaceName(cfg.Interface); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", cfg.StateDir, err)
	}
	_ = os.Chmod(cfg.StateDir, 0o700)

	netKeys := crypto.DeriveNetworkKeys(cfg.PSK, cfg.Subnet)
	reg, err := registry.NewRegistry(cfg.Subnet, cfg.RegistryPath, cfg.WireGuardConf)
	if err != nil {
		return nil, err
	}
	wgMgr, err := wg.NewManager(cfg.Interface, cfg.WireGuardConf, cfg.WGPort, reg.Prefix().Bits(), netKeys.WGPresharedKey, cfg.DryRunWG)
	if err != nil {
		return nil, err
	}
	pqID, err := crypto.LoadOrGeneratePQIdentity(cfg.PQIdentityPath, wgMgr.PrivateKey(), wgMgr.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("load/generate PQ static identity: %w", err)
	}
	pqStore, err := crypto.NewPQKeyStore(cfg.PQCacheDir)
	if err != nil {
		return nil, fmt.Errorf("init PQ peer pk cache: %w", err)
	}
	for ipStr, keyStr := range cfg.PinnedPQKeys {
		parsedID, err := crypto.ParseKey(keyStr)
		if err != nil {
			return nil, fmt.Errorf("invalid pinned PQ key for %s: %w", ipStr, err)
		}
		pqStore.PinIP(ipStr, parsedID)
	}
	var excludedLAN []netip.Prefix
	for _, cidr := range cfg.ExcludeLANSubnets {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude-lan-subnet %q: %w", cidr, err)
		}
		excludedLAN = append(excludedLAN, pfx)
	}

	e := &Engine{
		cfg:                 cfg,
		netKeys:             netKeys,
		pqID:                pqID,
		pqStore:             pqStore,
		wgMgr:               wgMgr,
		reg:                 reg,
		excludedLANPrefixes: excludedLAN,
		startedAt:          time.Now(),
		remoteOccupied:     make(map[string]map[crypto.Key]time.Time),
		discoveredCh:       make(chan struct{}),
		pendingPQBoot:      make(map[uint32]*pendingPQBootstrap),
		pendingPQFull:      make(map[uint32]*pendingPQHandshake),
		bootSessions:       make(map[uint32]*bootstrapPeerState),
		sessionsByIdx:      make(map[uint32]*activeSession),
		peers:                make(map[crypto.Key]*peerState),
		addrToPub:            make(map[string]crypto.Key),
		tlsChanToPub:         make(map[string]crypto.Key),
		hostedCircuits:       make(map[relayCircuitKey]*hostedRelayCircuit),
		hostedCircuitByFwdID: make(map[uint32]*hostedRelayCircuit),
		txRelayCircuits:      make(map[txRelayCircuitKey]*txRelayCircuit),
		rxRelayCircuits:      make(map[rxRelayCircuitKey]*rxRelayCircuit),
		relayInvalidMisses:   make(map[string]*relayMissCounter),
		lsas:                 make(map[crypto.Key]*storedLSA),
		pendingCircuitBuilds: make(map[uint64]*pendingCircuitBuild),
		inboundMultiHopPaths: make(map[crypto.Key]inboundPathEntry),
		reverseCtrlHints:     make(map[reverseCtrlHintKey]reverseCtrlHint),
		selfObservedWGEPs:      make(map[crypto.Key]observedWGEPEntry),
		observedPublicIPs:      make(map[string]time.Time),
		lastDirectUDPRxByIP:    make(map[string]time.Time),
		wgStatsCache:       make(map[string]wg.PeerRuntimeStats),
		candidates:         make(map[string]time.Time),
		candidateFails:     make(map[string]int),
		holePunchRelayRate: make(map[string]time.Time),
		needBootstrapRate:  make(map[crypto.Key]time.Time),
		selfEndpoints:      make(map[string]bool),
		seenEph:            make(map[crypto.Key]time.Time),
		lastHandshakeTS:    make(map[crypto.Key][crypto.TAI64NSize]byte),
		discRateTokens:     20,
		discRateLast:       time.Now(),
		hsCh:                  make(chan func(), 128),
		discCh:                make(chan func(), 64),
		dhtCh:                 make(chan func(), 64),
		maxDirectUDPPaths:     defaultMaxDirectUDPPaths,
		maxDirectTLSPaths:     defaultMaxDirectTLSPaths,
		pathMinProvenBytes:    defaultPathMinProvenBytes,
		pathMinProvenPkts:     defaultPathMinProvenPkts,
		pathMinSurvivalAge:    defaultPathMinSurvivalAge,
		unstablePathMaxRetain: defaultUnstablePathMaxRetain,
		tlsEndpointBackoff:    make(map[string]time.Time),
		syncCh:                make(chan struct{}, 1),
	}

	if !cfg.DisableMetricsLog {
		ml, err := newMetricsLogger(cfg.MetricsLogDir, cfg.MetricsLogInterval, cfg.MetricsLogRetention, cfg.MetricsLogMaxBytes)
		if err != nil {
			log.Printf("[wg-mesh] warn: init metrics logger failed (%v); continuing without rolling metrics log", err)
		} else {
			e.metricsLog = ml
		}
	}

	// Determine if we already have a persisted or pinned local IP
	if cfg.PinnedIP != "" {
		ip, err := netip.ParseAddr(cfg.PinnedIP)
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("invalid pinned IP %q", cfg.PinnedIP)
		}
		e.localIP = ip
		e.localIPLocked = true
	} else if b, ok := reg.GetByPubKey(wgMgr.PublicKey().Base64()); ok {
		if ip, err := netip.ParseAddr(b.IP); err == nil && ip.Is4() {
			e.localIP = ip
			e.localIPLocked = true
		}
	} else if existing := wgMgr.LocalIP(); existing.IsValid() {
		e.localIP = existing
		e.localIPLocked = true
	}

	// Seed candidate control endpoints from existing registry entries
	for _, b := range reg.ListBindings() {
		if b.PublicKey == wgMgr.PublicKey().Base64() {
			continue
		}
		if b.ControlEndpoint != "" {
			e.candidates[b.ControlEndpoint] = time.Time{}
		}
		if pk, err := crypto.ParseKey(b.PublicKey); err == nil {
			ps := e.getOrCreatePeerLocked(pk)
			if ps == nil {
				continue
			}
			ps.ip = b.IP
			ps.hostname = b.Hostname
			ps.wgPort = b.WGPort
			ps.controlEndpoint = b.ControlEndpoint
			if b.PQKeyID != "" {
				if pqIDKey, err := crypto.ParseKey(b.PQKeyID); err == nil {
					ps.pqKeyID = pqIDKey
					pqStore.PinWGPub(pk, pqIDKey)
				}
			}
		}
	}

	wslMirrored := detectWSL2Mirrored()
	e.wsl2Mirrored = wslMirrored
	e.localNativeWGBlocked = cfg.LocalNativeWGUnavailable || wslMirrored
	proxyLoopbackIP := selectRelayLoopbackIP(wslMirrored, cfg.RelayLoopbackIP)
	e.relays = NewRelayProxyManagerWithIP(cfg.WGPort, proxyLoopbackIP, e.onLocalWGToRelay)
	if e.wsl2Mirrored {
		log.Printf("[wsl2] detected WSL2 mirrored networking (loopback0); using %s for local WG proxy and direct-nat/relay data plane", e.relays.LoopbackIP())
	} else if e.localNativeWGBlocked {
		log.Printf("[link] native direct WG disabled by config; using %s for local WG proxy and direct-nat/relay data plane", e.relays.LoopbackIP())
	}
	return e, nil
}

func selectRelayLoopbackIP(wslMirrored bool, override string) net.IP {
	if override != "" {
		if ip := net.ParseIP(strings.TrimSpace(override)).To4(); ip != nil && ip.IsLoopback() {
			return ip
		}
	}
	if wslMirrored {
		candidate := net.IPv4(127, 0, 0, 2).To4()
		if probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: candidate, Port: 0}); err == nil {
			_ = probe.Close()
			return candidate
		} else {
			log.Printf("[wsl2] warn: failed to probe 127.0.0.2 loopback bind (%v); falling back to 127.0.0.1", err)
		}
	}
	return net.IPv4(127, 0, 0, 1).To4()
}

func isLoopbackEndpoint(ep string) bool {
	if ep == "" {
		return false
	}
	if ap, err := netip.ParseAddrPort(ep); err == nil {
		return ap.Addr().IsLoopback()
	}
	return strings.HasPrefix(ep, "127.") || strings.HasPrefix(ep, "[::1]:")
}

func (e *Engine) PublicKey() crypto.Key         { return e.wgMgr.PublicKey() }
func (e *Engine) PQKeyID() crypto.Key           { return e.pqID.PQKeyID }
func (e *Engine) PQKeyStore() *crypto.PQKeyStore { return e.pqStore }
func (e *Engine) InfoHash() [20]byte {
	if e.cfg.StaticInfoHash {
		return e.netKeys.InfoHash
	}
	cur, _ := e.netKeys.RotatingInfoHash(time.Now(), crypto.DefaultInfoHashRotationWindow)
	return cur
}

func (e *Engine) activeInfoHashProvider() discovery.InfoHashProvider {
	if e.cfg.StaticInfoHash {
		ih := e.netKeys.InfoHash
		return func() discovery.InfoHashWindow {
			return discovery.InfoHashWindow{
				Primary:  ih,
				Accepted: [][20]byte{ih},
			}
		}
	}
	return func() discovery.InfoHashWindow {
		now := time.Now()
		pri, sec, hasSec := e.netKeys.ActiveInfoHashes(now, crypto.DefaultInfoHashRotationWindow, crypto.DefaultInfoHashOverlapWindow)
		acc := e.netKeys.AcceptedInfoHashes(now, crypto.DefaultInfoHashRotationWindow)
		return discovery.InfoHashWindow{
			Primary:      pri,
			Secondary:    sec,
			HasSecondary: hasSec,
			Accepted:     acc[:],
		}
	}
}
func (e *Engine) LocalIP() netip.Addr {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.localIP
}
func (e *Engine) Registry() *registry.Registry { return e.reg }

// ActualControlPort returns the currently bound UDP control port (updated atomically on NAT rebind).
func (e *Engine) ActualControlPort() uint16 {
	return uint16(e.ctrlPort.Load())
}

// Run starts the mesh daemon and blocks until ctx is canceled.
func (e *Engine) Run(ctx context.Context) error {
	laddr := &net.UDPAddr{IP: net.IPv4zero, Port: int(e.cfg.ControlPort)}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return fmt.Errorf("listen udp :%d: %w", e.cfg.ControlPort, err)
	}
	// Enlarge UDP buffers to absorb high-throughput direct-nat/relay bursts without kernel Rcvbuf drops.
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	actualPort := uint16(conn.LocalAddr().(*net.UDPAddr).Port)

	e.udpConn.Store(conn)
	e.ctrlPort.Store(uint32(actualPort))
	defer func() {
		_ = e.wgMgr.Close()
	}()

	e.mu.Lock()
	e.runCtx = ctx
	e.cfg.ControlPort = actualPort
	e.selfEndpoints[fmt.Sprintf("127.0.0.1:%d", actualPort)] = true
	e.refreshSelfEndpointsLocked()
	e.mu.Unlock()
	if initFP := e.currentLocalNetFingerprint(); initFP != "" {
		e.mu.Lock()
		e.localNetFingerprint = initFP
		e.mu.Unlock()
	}
	defer func() {
		if c := e.udpConn.Swap(nil); c != nil {
			_ = c.Close()
		}
	}()
	defer e.relays.Close()

	// Start bounded async PQ handshake worker pool so heavy McEliece/sntrup761 crypto NEVER stalls udpReadLoop!
	// On single-core embedded CPUs (e.g. ARMv7 Cortex-A7), keep exactly 1 handshake worker so concurrent
	// pure-Go PQ KEM ops cannot starve udpReadLoop / ping-pong / kernel WG control ticks.
	numWorkers := runtime.NumCPU()
	if numWorkers < 1 {
		numWorkers = 1
	}
	if numWorkers > 4 {
		numWorkers = 4
	}
	singleCore := runtime.NumCPU() <= 1
	e.hsRunning.Store(true)
	for i := 0; i < numWorkers; i++ {
		e.hsWg.Add(1)
		go func() {
			defer e.hsWg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case fn := <-e.hsCh:
					if fn != nil {
						fn()
					}
				}
			}
		}()
	}
	// Dedicated isolated worker for external DHT/Tracker discovery dials (cannot starve hsCh!)
	e.hsWg.Add(1)
	go func() {
		defer e.hsWg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case fn := <-e.discCh:
				if fn != nil {
					if singleCore && len(e.hsCh) > 0 {
						// On 1-core CPUs, let active peer handshakes drain before running speculative
						// external Tracker/DHT probes so ping/pong and peer setup never starve.
						select {
						case <-ctx.Done():
							return
						case <-time.After(250 * time.Millisecond):
						}
					}
					fn()
				}
			}
		}
	}()
	// Dedicated isolated worker for DHT bencode/UDP parsing with panic recovery (cannot stall or crash udpReadLoop!)
	e.hsWg.Add(1)
	go func() {
		defer e.hsWg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case fn := <-e.dhtCh:
				if fn != nil {
					func() {
						defer func() {
							if r := recover(); r != nil {
								log.Printf("[dht] recovered from packet handler panic: %v", r)
							}
						}()
						fn()
					}()
				}
			}
		}
	}()
	defer func() {
		e.hsRunning.Store(false)
		e.hsWg.Wait()
	}()

	log.Printf("[wg-mesh] starting node host=%s pubkey=%s pq_id=%s suite=%s info_hash=%x ctrl_udp=:%d wg_udp=:%d subnet=%s cached_pq_pks=%d",
		e.cfg.Hostname, e.wgMgr.PublicKey().Short(), e.pqID.PQKeyID.Short(), crypto.PQSuiteName, e.InfoHash(), actualPort, e.cfg.WGPort, e.cfg.Subnet, e.pqStore.Count())

	// Start local Unix API
	if err := e.startLocalAPI(ctx); err != nil {
		log.Printf("[wg-mesh] warn: local API failed: %v", err)
	}

	// Initialize REALITY-PSK TLS camouflage transport (outbound client always ready; inbound listener if --tls-listen set)
	if err := e.initTLSTransport(); err != nil {
		return err
	}
	defer func() {
		if m := e.tlsMgr.Swap(nil); m != nil {
			_ = m.Close()
		}
	}()

	// Start UDP reader loop immediately
	go e.udpReadLoop(ctx)

	// Start DHT (multiplexed on same UDP socket)
	if e.cfg.EnableDHT {
		e.dht = discovery.NewDHTClient(
			e.InfoHash(),
			actualPort,
			true, // implied_port=1 works accurately through NAT!
			e.cfg.DHTBootstrap,
			func(addr *net.UDPAddr, data []byte) error {
				_, err := e.writeUDP(data, addr)
				return err
			},
			e.onCandidateDiscovered,
		)
		e.dht.SetInfoHashProvider(e.activeInfoHashProvider())
		e.dht.SetHealthyCheck(e.isMeshHealthy)
		go e.dht.Run(ctx)
	}

	// Start BT Tracker client (UDP + HTTPS)
	if e.cfg.EnableTracker {
		e.tracker = discovery.NewTrackerClient(e.InfoHash(), actualPort, e.cfg.Trackers, e.onCandidateDiscovered)
		e.tracker.SetInfoHashProvider(e.activeInfoHashProvider())
		e.tracker.SetHealthyCheck(e.isMeshHealthy)
		go e.tracker.Run(ctx)
	}

	// Start PSK-authenticated LAN multicast/broadcast beacon for sub-second same-LAN discovery
	if e.cfg.EnableLANDiscovery && !e.cfg.DisableDirect {
		e.lanBeacon = discovery.NewLANBeacon(
			e.netKeys.MAC1Key,
			e.InfoHash(),
			actualPort,
			e.cfg.LANDiscoveryPort,
			e.isPrivateLANIP,
			func(ap netip.AddrPort, source string) {
				e.onLANBeaconDiscovered(ap)
			},
		)
		e.lanBeacon.SetInfoHashProvider(e.activeInfoHashProvider())
		e.lanBeacon.SetHealthyCheck(e.isMeshHealthy)
		go e.lanBeacon.Run(ctx)
	}

	// Dial persisted known peers from registry immediately (fast 1-RTT PQ reconnect using disk PK cache!)
	e.mu.Lock()
	persistedEPs := make([]string, 0, len(e.peers))
	for _, ps := range e.peers {
		if ps.controlEndpoint != "" {
			persistedEPs = append(persistedEPs, ps.controlEndpoint)
		}
	}
	e.mu.Unlock()
	for _, ep := range persistedEPs {
		e.dialCandidateAddress(ep, "persisted")
	}

	// Dial configured bootstrap peers immediately (supports both UDP host:port and tls://host:port?sni=...)
	for _, bp := range e.cfg.BootstrapPeers {
		if tlsAddr, tlsSNI, isTLS := tlstransport.ParseTLSBootstrap(bp); isTLS {
			addrCopy, sniCopy := tlsAddr, tlsSNI
			e.submitHandshakeTask(func() {
				e.dialTLSEndpoint(addrCopy, sniCopy, "bootstrap")
			})
			continue
		}
		e.dialCandidateAddress(bp, "bootstrap")
	}

	// If local IP is NOT yet known, wait briefly to discover peers & learn occupied IPs,
	// then pick the SMALLEST free IP in the subnet!
	if !e.LocalIP().IsValid() {
		log.Printf("[wg-mesh] no local IP assigned yet; waiting up to %v for peer discovery before selecting smallest free IP...", e.cfg.DiscoveryWait)
		timer := time.NewTimer(e.cfg.DiscoveryWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-e.discoveredCh:
			timer.Stop()
			// Brief settle window so multiple peers can reply with their occupied IP sets
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(600 * time.Millisecond):
			}
		case <-timer.C:
		}
		if err := e.assignSmallestFreeLocalIP(); err != nil {
			return fmt.Errorf("assign smallest free IP: %w", err)
		}
	} else {
		// Ensure local IP is locked in local registry & WireGuard brought up
		if err := e.bindLocalIP(e.LocalIP()); err != nil {
			return err
		}
	}

	// Sync initial wireguard.conf & interface immediately
	e.syncWireGuardNow()

	// Immediately register our (pubkey, ip) to any peers discovered during startup!
	e.broadcastRegisterToAllPeers()

	// Start background loops: syncer, gossip, link monitor, candidate redialer & rolling metrics logger
	e.wgSyncWg.Add(1)
	go func() {
		defer e.wgSyncWg.Done()
		e.wgSyncLoop(ctx)
	}()
	go e.maintenanceLoop(ctx)
	if e.metricsLog != nil {
		go e.metricsLog.Run(ctx, e.Status)
	}

	<-ctx.Done()
	e.wgSyncWg.Wait()
	return nil
}

func (e *Engine) emitMetricEvent(ev MetricsEvent) {
	if e != nil && e.metricsLog != nil {
		e.metricsLog.EmitEvent(ev)
	}
}

func (e *Engine) collectOccupiedIPsLocked(minReporters int) []string {
	now := time.Now()
	extra := make([]string, 0, len(e.remoteOccupied))
	for ip, reporters := range e.remoteOccupied {
		live := 0
		for pk, ts := range reporters {
			if now.Sub(ts) > remoteOccupiedTTL {
				delete(reporters, pk)
				continue
			}
			live++
		}
		if live == 0 {
			delete(e.remoteOccupied, ip)
			continue
		}
		if live >= minReporters {
			extra = append(extra, ip)
		}
	}
	return extra
}

func (e *Engine) recordOccupiedIPsLocked(fromPub crypto.Key, ips []string) {
	if len(ips) == 0 {
		return
	}
	now := time.Now()
	limit := len(ips)
	if limit > maxOccupiedIPsPerMsg {
		limit = maxOccupiedIPsPerMsg
	}
	for i := 0; i < limit; i++ {
		ip := strings.TrimSpace(ips[i])
		if !e.reg.IsUsableHostIPString(ip) {
			continue
		}
		reporters, ok := e.remoteOccupied[ip]
		if !ok {
			if len(e.remoteOccupied) >= maxRemoteOccupiedIPs {
				continue
			}
			reporters = make(map[crypto.Key]time.Time)
			e.remoteOccupied[ip] = reporters
		}
		if len(reporters) < 32 || !reporters[fromPub].IsZero() {
			reporters[fromPub] = now
		}
	}
}

func (e *Engine) assignSmallestFreeLocalIP() error {
	e.mu.Lock()
	extra := e.collectOccupiedIPsLocked(1)
	extraQuorum := e.collectOccupiedIPsLocked(2)
	e.mu.Unlock()

	ip, err := e.reg.SmallestFreeIP(extra)
	if errors.Is(err, registry.ErrNoFreeIP) {
		// Defeat single-peer OccupiedIPs subnet-exhaustion DoS by falling back to multi-peer quorum / local registry.
		ip, err = e.reg.SmallestFreeIP(extraQuorum)
	}
	if err != nil {
		return err
	}
	log.Printf("[wg-mesh] auto-selected smallest free IP: %s (known occupied=%d)", ip.String(), len(extra))
	return e.bindLocalIP(ip)
}

func (e *Engine) bindLocalIP(ip netip.Addr) error {
	e.mu.Lock()
	e.localIP = ip
	e.mu.Unlock()

	e.wgMgr.SetLocalIP(ip)
	_, _, err := e.reg.Register(ip.String(), e.wgMgr.PublicKey(), e.cfg.Hostname, e.wgMgr.ListenPort(), "", "", true)
	if err != nil && !errors.Is(err, registry.ErrPubKeyAlreadyBound) {
		return err
	}
	_ = e.reg.BindPQKeyID(e.wgMgr.PublicKey(), e.pqID.PQKeyID)
	return nil
}

func (e *Engine) submitHandshakeTask(fn func()) bool {
	if fn == nil {
		return false
	}
	if !e.hsRunning.Load() {
		fn()
		return true
	}
	select {
	case e.hsCh <- fn:
		return true
	default:
		// Overload shedding: drop excess handshake work rather than starving data plane or ping/pong!
		return false
	}
}

func (e *Engine) submitDiscoveryTask(fn func()) bool {
	if fn == nil {
		return false
	}
	if !e.hsRunning.Load() {
		fn()
		return true
	}
	select {
	case e.discCh <- fn:
		return true
	default:
		return false
	}
}

func (e *Engine) allowExternalDiscoveryDial() bool {
	meshHealthy := e.isMeshHealthy()
	now := time.Now()
	rate := 10.0
	burst := 20.0
	if meshHealthy {
		// Once the mesh is healthy, throttle cold-start external DHT/Tracker dials so stray
		// public BitTorrent peers cannot continuously trigger sntrup761 KeyGen CPU burn.
		rate = 0.5
		burst = 2.0
	} else if runtime.NumCPU() <= 1 {
		rate = 1.5
		burst = 4.0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.discRateTokens > burst {
		e.discRateTokens = burst
	}
	elapsed := now.Sub(e.discRateLast).Seconds()
	if elapsed > 0 {
		e.discRateTokens += elapsed * rate
		if e.discRateTokens > burst {
			e.discRateTokens = burst
		}
		e.discRateLast = now
	}
	if e.discRateTokens < 1.0 {
		return false
	}
	e.discRateTokens -= 1.0
	return true
}

func isPublicGlobalIPv4(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	return true
}

func (e *Engine) parsePeerControlEndpoint(raw string) (netip.AddrPort, bool) {
	clean, ok := registry.ValidateEndpoint(raw)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(clean)
	if err != nil || !ap.IsValid() || !ap.Addr().Is4() || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	addr := ap.Addr()
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsLinkLocalUnicast() {
		return netip.AddrPort{}, false
	}
	if addr.IsLoopback() && !e.cfg.AllowPrivateDiscovery {
		return netip.AddrPort{}, false
	}
	return ap, true
}

var rawPktPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

func samePublicIP(epA, epB string) bool {
	if epA == "" || epB == "" {
		return false
	}
	a, errA := netip.ParseAddrPort(epA)
	b, errB := netip.ParseAddrPort(epB)
	if errA != nil || errB != nil || !a.IsValid() || !b.IsValid() {
		return false
	}
	return a.Addr().Is4() && b.Addr().Is4() && a.Addr() == b.Addr() && isPublicGlobalIPv4(a.Addr())
}

func sameEndpointHost(epA, epB string) bool {
	if epA == "" || epB == "" {
		return false
	}
	a, errA := netip.ParseAddrPort(epA)
	b, errB := netip.ParseAddrPort(epB)
	if errA != nil || errB != nil || !a.IsValid() || !b.IsValid() {
		return false
	}
	return a.Addr() == b.Addr()
}

func (e *Engine) isPrivateIPInLocalLANSubnetLocked(ip4 net.IP) bool {
	if ip4 == nil || len(e.localLANPrefixes) == 0 {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip4.To4())
	if !ok {
		return false
	}
	for _, pfx := range e.localLANPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (e *Engine) failedPortsForIPLocked(ipStr string) int {
	prefix := ipStr + ":"
	cnt := 0
	for ep, f := range e.candidateFails {
		if f > 0 && strings.HasPrefix(ep, prefix) {
			cnt++
		}
	}
	return cnt
}

func (e *Engine) onLANBeaconDiscovered(ap netip.AddrPort) {
	if !ap.IsValid() || ap.Port() == 0 || !ap.Addr().Is4() || e.cfg.DisableDirect {
		return
	}
	ip4 := ap.Addr().As4()
	if !e.isPrivateLANIP(net.IP(ip4[:])) {
		return
	}
	addrStr := ap.String()
	e.submitHandshakeTask(func() {
		e.dialCandidateAddress(addrStr, "lan-beacon")
	})
}

// isMeshHealthy returns true when startup discovery has settled and every recently-seen
// registered peer has an active healthy direct or relayed control session.
func (e *Engine) isMeshHealthy() bool {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.Sub(e.startedAt) < 45*time.Second || len(e.peers) == 0 {
		return false
	}
	registeredCount := 0
	for _, ps := range e.peers {
		if ps.ip == "" {
			continue
		}
		registeredCount++
		// Ignore peers that have been offline for >30m so one powered-off tablet doesn't force permanent high-frequency polling.
		if !ps.lastSeen.IsZero() && now.Sub(ps.lastSeen) > 30*time.Minute {
			continue
		}
		directHealthy := ps.directSession != nil && ps.directSession.sess != nil &&
			!ps.directSession.sess.IsExpired() && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps)+5*time.Second && ps.directFailStreak < 4
		if !directHealthy && !e.isRelayedSessionHealthyLocked(ps, now) {
			return false
		}
	}
	return registeredCount > 0
}

func (e *Engine) baseDirectPongTimeout() time.Duration {
	w := 3*e.cfg.LinkProbeIntv + 8*time.Second
	if w < 20*time.Second {
		w = 20 * time.Second
	}
	return w
}

func (e *Engine) peerDirectPongTimeoutLocked(ps *peerState) time.Duration {
	w := e.baseDirectPongTimeout()
	if ps != nil && ps.peerPowerSave {
		pw := 3*powerSavePeerProbeIntv + 8*time.Second
		if pw > w {
			w = pw
		}
	}
	return w
}

func (e *Engine) isRelayedSessionHealthyLocked(ps *peerState, now time.Time) bool {
	if ps == nil || ps.relayedSession == nil || ps.relayedSession.sess == nil ||
		ps.relayedSession.sess.IsExpired() || ps.relayedSession.viaRelay.IsZero() {
		return false
	}
	rp := ps.relayedSession.viaRelay
	rps, ok := e.peers[rp]
	if !ok || rps.directSession == nil || rps.directSession.sess == nil ||
		rps.directSession.sess.IsExpired() || now.Sub(rps.lastDirectPong) >= e.peerDirectPongTimeoutLocked(rps) || rps.directFailStreak >= 4 {
		return false
	}
	if rc, okRC := ps.relayCandidates[rp]; okRC && now.Sub(rc.lastSeen) <= 90*time.Second {
		return true
	}
	if len(ps.activeRelayPath) >= 2 && ps.activeRelayPath[0] == rp && e.isRelayPathHealthyLocked(ps.pubKey, ps.activeRelayPath, now) {
		return true
	}
	relayedIdleWin := 60 * time.Second
	if pw := e.peerDirectPongTimeoutLocked(ps); pw > relayedIdleWin {
		relayedIdleWin = pw
	}
	return now.Sub(ps.relayedSession.lastUsed) < relayedIdleWin
}

func (e *Engine) onCandidateDiscovered(ap netip.AddrPort, source string) {
	if !ap.IsValid() || ap.Port() == 0 || !ap.Addr().Is4() {
		return
	}
	addr := ap.Addr()
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsLinkLocalUnicast() {
		return
	}
	// External DHT/Tracker discovery must NEVER probe loopback or private LAN addresses in production!
	if !isPublicGlobalIPv4(addr) && !e.cfg.AllowPrivateDiscovery {
		return
	}
	if !e.allowExternalDiscoveryDial() {
		return
	}
	addrStr := ap.String()
	e.submitDiscoveryTask(func() {
		e.dialCandidateAddress(addrStr, source)
	})
}

func (e *Engine) dialCandidateAddress(addrStr string, source string) {
	if addrStr == "" {
		return
	}
	var udpAddr *net.UDPAddr
	if source == "bootstrap" {
		// Explicit user-configured --bootstrap may use DNS hostnames.
		resolved, err := net.ResolveUDPAddr("udp4", addrStr)
		if err != nil || resolved.IP == nil || resolved.Port == 0 {
			return
		}
		udpAddr = resolved
	} else {
		// All remote/untrusted sources MUST supply strict IPv4 ip:port (zero DNS resolution!).
		ap, ok := e.parsePeerControlEndpoint(addrStr)
		if !ok {
			return
		}
		udpAddr = net.UDPAddrFromAddrPort(ap)
	}
	ip4 := udpAddr.IP.To4()
	if ip4 == nil || udpAddr.Port <= 0 || udpAddr.Port > 65535 {
		return
	}
	norm := fmt.Sprintf("%s:%d", ip4.String(), udpAddr.Port)

	e.mu.Lock()
	if e.selfEndpoints[norm] || norm == e.observedEndpoint {
		e.mu.Unlock()
		return
	}
	// Avoid re-handshake storms: skip dialing if we already have a healthy direct session
	// to this endpoint (or a healthy LAN direct session to the same peer when dialing a WAN/secondary endpoint).
	dialIsLAN := e.isPrivateLANIP(udpAddr.IP)
	now := time.Now()
	// Skip unreachable cross-site RFC1918 LAN IPs (e.g. a home 192.168.1.x address gossiped to a public VPS
	// or a phone on cellular): only allow private LAN dialing when the target IP falls in one of our local
	// physical interface subnets, or the peer shares our public egress IP, or a live L2 lan-beacon arrived.
	if dialIsLAN && !e.cfg.AllowPrivateDiscovery && source != "lan-beacon" && source != "bootstrap" {
		reachableLAN := e.isPrivateIPInLocalLANSubnetLocked(ip4)
		if !reachableLAN && e.observedEndpoint != "" {
			for _, ps := range e.peers {
				if ps.controlEndpoint == norm {
					if samePublicIP(e.observedEndpoint, ps.wanEndpoint) {
						reachableLAN = true
						break
					}
				}
				for _, lep := range ps.lanEndpoints {
					if lep == norm && (samePublicIP(e.observedEndpoint, ps.wanEndpoint) || samePublicIP(e.observedEndpoint, ps.controlEndpoint)) {
						reachableLAN = true
						break
					}
				}
				if reachableLAN {
					break
				}
			}
		}
		if !reachableLAN {
			e.mu.Unlock()
			return
		}
	}
	for _, ps := range e.peers {
		if ps.directSession == nil {
			continue
		}
		if now.Sub(ps.lastDirectPong) >= e.peerDirectPongTimeoutLocked(ps) || ps.directFailStreak >= 3 || ps.directLargeFailStreak >= largeProbeFailThreshold {
			continue
		}
		// Equal protection for healthy direct-tls WAN sessions: do not repeatedly dial WAN UDP
		// from tracker/DHT/bootstrap/gossip while direct-tls is healthy and passing large-packet checks.
		// However, explicit multipath-standby / direct-recovery dials MUST be allowed whenever no alive
		// UDP path exists for norm, so unstable WAN peers keep BOTH direct UDP and TLS connected (non-exclusive).
		if ps.directSession.tlsChannelID != "" {
			if !dialIsLAN && (norm == ps.wanEndpoint || norm == ps.controlEndpoint) {
				if source == "multipath-standby" || source == "direct-recovery" || source == "direct-recovery-wan" {
					hasAliveUDP := false
					for _, dp := range ps.directPaths {
						if dp != nil && dp.transport == "udp" && dp.remoteAddr != nil && dp.remoteAddr.String() == norm && e.isDirectPathAliveLocked(ps, dp, now) {
							hasAliveUDP = true
							break
						}
					}
					if hasAliveUDP {
						e.mu.Unlock()
						return
					}
					continue
				}
				e.mu.Unlock()
				return
			}
			continue
		}
		if ps.directSession.remoteAddr == nil {
			continue
		}
		curAddr := ps.directSession.remoteAddr.String()
		if curAddr == norm {
			e.mu.Unlock()
			return
		}
		// Skip re-dialing any UDP endpoint that is ALREADY connected & alive as a standby multi-IP
		// directPath for this peer (prevents repeated PQ handshakes on secondary IPs/forwarders).
		for _, dp := range ps.directPaths {
			if dp != nil && dp.transport == "udp" && dp.remoteAddr != nil && dp.remoteAddr.String() == norm && e.isDirectPathAliveLocked(ps, dp, now) {
				e.mu.Unlock()
				return
			}
		}
		if e.isPrivateLANAddr(ps.directSession.remoteAddr) {
			if !dialIsLAN && (norm == ps.wanEndpoint || norm == ps.controlEndpoint) {
				e.mu.Unlock()
				return
			}
			// Already on a healthy LAN endpoint for this peer -> don't flap across secondary NICs.
			for _, lep := range ps.lanEndpoints {
				if lep == norm {
					e.mu.Unlock()
					return
				}
			}
		}
	}
	// Also avoid re-dialing an endpoint whose PQ-1RTT direct session was just established within 8s.
	for _, ps := range e.peers {
		if ps.directSession != nil && ps.directSession.remoteAddr != nil &&
			ps.directSession.remoteAddr.String() == norm && !ps.lastPQRekey.IsZero() && now.Sub(ps.lastPQRekey) < 8*time.Second {
			e.mu.Unlock()
			return
		}
	}
	// Deduplicate in-flight handshakes already sent to this exact endpoint within the last 4s.
	for _, pf := range e.pendingPQFull {
		if pf.viaRelay.IsZero() && pf.remoteAddr != nil && pf.remoteAddr.String() == norm && now.Sub(pf.createdAt) < 4*time.Second {
			e.mu.Unlock()
			return
		}
	}
	for _, pb := range e.pendingPQBoot {
		if pb.viaRelay.IsZero() && pb.remoteAddr != nil && pb.remoteAddr.String() == norm && now.Sub(pb.createdAt) < 4*time.Second {
			e.mu.Unlock()
			return
		}
	}

	// Exponential backoff for unresponsive/stale candidate endpoints (prevents continuous PQ KEM CPU burn
	// on mobile/NAT nodes against unreachable symmetric-NAT peers, offline nodes, or cross-site LAN IPs).
	lastDial := e.candidates[norm]
	fails := e.candidateFails[norm]
	minWait := 5 * time.Second
	isExternalDisc := strings.HasPrefix(source, "tracker:") || source == "dht" || source == "dht-inbound"
	isLANSource := source == "lan-probe" || source == "lan-register" || source == "lan-gossip"
	if fails > 0 {
		shift := fails - 1
		if shift > 6 {
			shift = 6
		}
		minWait = (10 * time.Second) << shift // 10s, 20s, 40s, 80s, 160s, 320s, 640s
		maxWait := 300 * time.Second
		if isExternalDisc {
			maxWait = 10 * time.Minute
		}
		if isLANSource {
			// Cross-site private LAN IPs (different observed public IP) cannot be reached over WAN:
			// after the initial probe fails, back off up to 10m (same-LAN nodes discover instantly via LANBeacon).
			sameSiteLAN := false
			for _, ps := range e.peers {
				for _, lep := range ps.lanEndpoints {
					if lep == norm && (e.observedEndpoint == "" || samePublicIP(e.observedEndpoint, ps.wanEndpoint) || samePublicIP(e.observedEndpoint, ps.controlEndpoint)) {
						sameSiteLAN = true
						break
					}
				}
				if sameSiteLAN {
					break
				}
			}
			if !sameSiteLAN {
				maxWait = 10 * time.Minute
				if fails >= 2 && minWait < 5*time.Minute {
					minWait = 5 * time.Minute
				}
			} else {
				maxWait = 15 * time.Second
			}
		}
		if minWait > maxWait {
			minWait = maxWait
		}
		switch source {
		case "lan-beacon":
			// Triggered only by a live L2 LAN broadcast from the same subnet -> keep snappy.
			if minWait > 15*time.Second {
				minWait = 15 * time.Second
			}
		case "bootstrap", "persisted":
			// When completely disconnected (0 healthy direct peers), cap at 45s (matches NAT canary cadence)
			// instead of burning PQ KEM every 12s during prolonged mobile offline/doze windows.
			// When other direct peers are healthy, back off dead bootstraps up to 3m.
			capWait := 180 * time.Second
			if e.healthyDirectPeerCountLocked(now) == 0 {
				capWait = 45 * time.Second
			}
			if minWait > capWait {
				minWait = capWait
			}
		}
	}
	// Suppress stale Symmetric-NAT port storms from public Trackers/DHT:
	// if we already have >=1 healthy direct peer at the same IPv4 and this unfamiliar port failed at least once,
	// back off to 10m instead of repeatedly firing 1303B PacketPQBootstrapInit handshakes!
	if isExternalDisc && fails >= 1 && minWait < 10*time.Minute {
		for _, ps := range e.peers {
			if ps.directSession != nil && ps.directSession.remoteAddr != nil &&
				now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 3 &&
				ps.directSession.remoteAddr.IP.Equal(ip4) {
				minWait = 10 * time.Minute
				break
			}
		}
	}
	if !lastDial.IsZero() && now.Sub(lastDial) < minWait {
		e.mu.Unlock()
		return
	}
	e.candidates[norm] = now
	if fails < 10 {
		e.candidateFails[norm] = fails + 1
	}
	e.mu.Unlock()

	if e.cfg.DisableDirect && source != "bootstrap" {
		// In DisableDirect test mode, still allow dialing explicit bootstrap relay, block direct peer-to-peer
		return
	}
	e.initiateHandshake(udpAddr, crypto.Key{})
}

func (e *Engine) randIndex() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	idx := binary.LittleEndian.Uint32(b[:])
	if idx == 0 {
		idx = 1
	}
	return idx
}

func (e *Engine) lookupCachedPQPeerByAddr(addr *net.UDPAddr) *crypto.CachedPQPeer {
	if addr == nil {
		return nil
	}
	norm := addr.String()
	e.mu.Lock()
	var matchedPub crypto.Key
	for pk, ps := range e.peers {
		if ps.controlEndpoint == norm || ps.wanEndpoint == norm {
			matchedPub = pk
			break
		}
		for _, lep := range ps.lanEndpoints {
			if lep == norm {
				matchedPub = pk
				break
			}
		}
		if !matchedPub.IsZero() {
			break
		}
	}
	e.mu.Unlock()
	if matchedPub.IsZero() {
		return nil
	}
	cached, _ := e.pqStore.GetByWGPub(matchedPub)
	return cached
}

func (e *Engine) initiateHandshake(remoteAddr *net.UDPAddr, viaRelay crypto.Key) {
	if !viaRelay.IsZero() {
		return
	}
	// Steady-state fast path: if we already have this peer's verified Classic McEliece PK cached,
	// immediately perform a 1-RTT, Single-MTU Full PQ handshake (PacketPQInit 0x07, 1367 B)!
	if cached := e.lookupCachedPQPeerByAddr(remoteAddr); cached != nil {
		e.initiatePQHandshake(cached, remoteAddr, crypto.Key{})
		return
	}
	// Cold-start path: run 1-RTT PSK+Ephemeral-PQ Bootstrap (PacketPQBootstrapInit 0x05, 1303 B)
	// to authenticate and exchange the 261 KB Classic McEliece PK over the upper-layer protocol.
	e.initiatePQBootstrap(remoteAddr, crypto.Key{}, crypto.Key{})
}

func (e *Engine) initiateRelayedHandshake(targetPub crypto.Key, relayPub crypto.Key) {
	if cached, ok := e.pqStore.GetByWGPub(targetPub); ok {
		e.initiatePQHandshake(cached, nil, relayPub)
		return
	}
	e.initiatePQBootstrap(nil, relayPub, targetPub)
}

func (e *Engine) initiatePQBootstrap(remoteAddr *net.UDPAddr, viaRelay crypto.Key, targetPub crypto.Key) {
	e.initiatePQBootstrapOn(remoteAddr, "", viaRelay, targetPub)
}

func (e *Engine) initiatePQBootstrapOn(remoteAddr *net.UDPAddr, tlsChanID string, viaRelay crypto.Key, targetPub crypto.Key) {
	localIdx := e.randIndex()
	bs, msg1, err := crypto.NewPQBootstrapInitiator(e.pqID, e.netKeys, localIdx)
	if err != nil {
		return
	}
	e.mu.Lock()
	e.pendingPQBoot[localIdx] = &pendingPQBootstrap{
		bs:           bs,
		remoteAddr:   remoteAddr,
		tlsChannelID: tlsChanID,
		viaRelay:     viaRelay,
		targetPub:    targetPub,
		createdAt:    time.Now(),
	}
	e.mu.Unlock()

	if !viaRelay.IsZero() {
		if !targetPub.IsZero() {
			e.sendRelayCtrl(viaRelay, targetPub, msg1)
		}
		return
	}
	e.sendDirectCtrl(remoteAddr, tlsChanID, msg1)
}

func (e *Engine) initiatePQHandshake(remote *crypto.CachedPQPeer, remoteAddr *net.UDPAddr, viaRelay crypto.Key) {
	e.initiatePQHandshakeOn(remote, remoteAddr, "", viaRelay)
}

func (e *Engine) initiatePQHandshakeOn(remote *crypto.CachedPQPeer, remoteAddr *net.UDPAddr, tlsChanID string, viaRelay crypto.Key) {
	if remote == nil {
		return
	}
	localIdx := e.randIndex()
	hs, msg1, err := crypto.NewPQInitiatorHandshake(e.pqID, remote, e.netKeys, localIdx)
	if err != nil {
		return
	}
	e.mu.Lock()
	e.pendingPQFull[localIdx] = &pendingPQHandshake{
		hs:           hs,
		remoteAddr:   remoteAddr,
		tlsChannelID: tlsChanID,
		viaRelay:     viaRelay,
		targetPub:    remote.WGPub,
		createdAt:    time.Now(),
	}
	e.mu.Unlock()

	if !viaRelay.IsZero() {
		e.sendRelayCtrl(viaRelay, remote.WGPub, msg1)
		return
	}
	e.sendDirectCtrl(remoteAddr, tlsChanID, msg1)
}

func (e *Engine) udpReadLoop(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		conn := e.udpConn.Load()
		if conn == nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Socket was atomically swapped by promoteCanaryUDPConn; immediately read from the new socket.
			if e.udpConn.Load() != conn {
				continue
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if n == 0 {
			continue
		}

		// Multiplex BEP 5 DHT packets ('d' = 0x64), authenticated 1-layer raw WG packets (0x0A..0x0C),
		// encrypted control/transport (0x04), and async PQ handshakes (0x05..0x09).
		// Synchronous hot-path packets borrow buf[:n] directly (ZERO per-packet heap allocation!);
		// only async worker packets (DHT & PQ handshakes) allocate a copy.
		switch buf[0] {
		case 'd':
			if e.dht != nil {
				pktCopy := make([]byte, n)
				copy(pktCopy, buf[:n])
				srcCopy := src
				select {
				case e.dhtCh <- func() {
					e.dht.HandlePacket(srcCopy, pktCopy)
				}:
				default:
					// Drop excess DHT packets under flood without blocking control/data plane!
				}
			}
		case crypto.PacketRawDirectWG:
			e.handleRawDirectWG(src, buf[:n])
		case crypto.PacketRawRelayFwd:
			e.handleRawRelayFwd(src, buf[:n])
		case crypto.PacketRawRelayDlv:
			e.handleRawRelayDlv(src, buf[:n])
		case crypto.PacketTransportData:
			e.handleNoisePacket(src, crypto.Key{}, crypto.Key{}, buf[:n])
		case crypto.PacketPQBootstrapInit, crypto.PacketPQBootstrapResp,
			crypto.PacketPQInit, crypto.PacketPQResp, crypto.PacketPQNeedBootstrap:
			pktCopy := make([]byte, n)
			copy(pktCopy, buf[:n])
			srcCopy := src
			e.submitHandshakeTask(func() {
				e.handleNoisePacket(srcCopy, crypto.Key{}, crypto.Key{}, pktCopy)
			})
		}
	}
}

// isValidWireGuardPacket performs a cheap structural sanity check on raw WireGuard UDP datagrams
// before injecting into kernel WireGuard (which performs full cryptographic authentication).
func isValidWireGuardPacket(wgPkt []byte) bool {
	if len(wgPkt) < 32 {
		return false
	}
	switch wgPkt[0] {
	case 1: // Handshake Initiation (148 B)
		return len(wgPkt) == 148
	case 2: // Handshake Response (92 B)
		return len(wgPkt) == 92
	case 3: // Cookie Reply (64 B)
		return len(wgPkt) == 64
	case 4: // Transport Data (16B hdr + >=16B AEAD tag)
		return len(wgPkt) >= 32
	default:
		return false
	}
}

// handleRawDirectWG processes a single-layer WireGuard packet multiplexed on :51821 or TLS:
//   [1B 0x0A][raw WG packet] (+1B, ZERO double encryption on UDP).
// Inner WireGuard performs full ChaCha20-Poly1305 AEAD verification in kernel.
// Security invariant: NEVER mutates ps.linkMode, directWGFailedUntil, activeRelay, lastSeen, or wgMgr endpoints!
func (e *Engine) handleRawDirectWG(src *net.UDPAddr, pkt []byte) {
	e.handleRawDirectWGOrigin(src, "", pkt)
}

func (e *Engine) handleRawDirectWGOrigin(src *net.UDPAddr, tlsChanID string, pkt []byte) {
	if (src == nil && tlsChanID == "") || len(pkt) < crypto.RawDirectWGHdrSize+32 {
		return
	}
	wgPkt := pkt[crypto.RawDirectWGHdrSize:]
	if !isValidWireGuardPacket(wgPkt) {
		return
	}

	e.mu.Lock()
	var fromPub crypto.Key
	var ok bool
	if tlsChanID != "" {
		fromPub, ok = e.tlsChanToPub[tlsChanID]
	} else {
		fromPub, ok = e.addrToPub[src.String()]
	}
	var directActive bool
	if ok {
		if ps, exists := e.peers[fromPub]; exists {
			nowRx := time.Now()
			pathKey := directPathKey(src, tlsChanID)
			if ps.directPaths != nil {
				if dp := ps.directPaths[pathKey]; dp != nil && dp.session != nil && dp.session.sess != nil && !dp.session.sess.IsExpired() {
					directActive = true
					dp.recordData(uint64(len(wgPkt)), nowRx, false)
				}
			}
			if !directActive && ps.directSession != nil &&
				ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() {
				if tlsChanID != "" {
					directActive = ps.directSession.tlsChannelID == tlsChanID
				} else {
					directActive = ps.directSession.tlsChannelID == ""
				}
				if directActive && ps.directPaths != nil {
					if dp := ps.directPaths[directPathKeyForSession(ps.directSession)]; dp != nil {
						dp.recordData(uint64(len(wgPkt)), nowRx, false)
					}
				}
			}
		}
	}
	e.mu.Unlock()
	if !ok || !directActive {
		return
	}
	if _, regOK := e.reg.GetByPubKey(fromPub.Base64()); !regOK {
		return
	}

	_ = e.relays.InjectFromRelay(fromPub, wgPkt)
}

// randCircuitIDLocked allocates a cryptographically random, non-zero, unused 32-bit CircuitID.
func (e *Engine) randCircuitIDLocked(forFwd bool, destPub crypto.Key) uint32 {
	var b [4]byte
	for attempt := 0; attempt < 64; attempt++ {
		_, _ = rand.Read(b[:])
		id := binary.LittleEndian.Uint32(b[:])
		if id == 0 {
			continue
		}
		if forFwd {
			if _, exists := e.hostedCircuitByFwdID[id]; exists {
				continue
			}
			return id
		}
		used := false
		for _, c := range e.hostedCircuits {
			if c.outTag == crypto.PacketRawRelayDlv && c.destPub == destPub && c.outID == id {
				used = true
				break
			}
		}
		if !used {
			return id
		}
	}
	return 0
}

// rotateHostedCircuitLocked rotates a hosted circuit's secret fwdID (and dlvID for final-hop circuits)
// while retaining prevFwdID for relayCircuitGraceTTL (zero packet loss on 120s rotation).
func (e *Engine) rotateHostedCircuitLocked(c *hostedRelayCircuit, now time.Time, dropPrevImmediately bool) {
	if c.prevFwdID != 0 {
		if existing, ok := e.hostedCircuitByFwdID[c.prevFwdID]; ok && existing == c {
			delete(e.hostedCircuitByFwdID, c.prevFwdID)
		}
		c.prevFwdID = 0
		c.prevExpires = time.Time{}
	}
	oldFwd := c.fwdID
	newFwd := e.randCircuitIDLocked(true, c.destPub)
	if newFwd == 0 {
		return
	}
	if c.outTag == crypto.PacketRawRelayDlv {
		newDlv := e.randCircuitIDLocked(false, c.destPub)
		if newDlv != 0 {
			c.outID = newDlv
		}
	}
	if dropPrevImmediately {
		if oldFwd != 0 {
			if existing, ok := e.hostedCircuitByFwdID[oldFwd]; ok && existing == c {
				delete(e.hostedCircuitByFwdID, oldFwd)
			}
		}
	} else if oldFwd != 0 {
		c.prevFwdID = oldFwd
		c.prevExpires = now.Add(relayCircuitGraceTTL)
	}
	c.fwdID = newFwd
	c.rotatedAt = now
	e.hostedCircuitByFwdID[newFwd] = c
}

// requestRelayCircuit sends an encrypted MsgRelayCircuitOpen to relayPub requesting/refreshing a
// secret 32-bit fwdCircuitID for forwarding single-layer +5B 0x0B packets to destPub.
func (e *Engine) requestRelayCircuit(relayPub crypto.Key, destPub crypto.Key) {
	if relayPub.IsZero() || destPub.IsZero() || relayPub == destPub || destPub == e.wgMgr.PublicKey() {
		return
	}
	now := time.Now()
	key := txRelayCircuitKey{relayPub: relayPub, destPub: destPub}
	e.mu.Lock()
	tc, ok := e.txRelayCircuits[key]
	if ok && now.Sub(tc.lastReqAt) < 2*time.Second {
		e.mu.Unlock()
		return
	}
	if !ok {
		if len(e.txRelayCircuits) >= maxRelayCircuitsHosted {
			e.mu.Unlock()
			return
		}
		tc = &txRelayCircuit{}
		e.txRelayCircuits[key] = tc
	}
	tc.lastReqAt = now
	e.mu.Unlock()

	e.sendDirectControlToPeer(relayPub, &ControlMsg{
		Type:    MsgRelayCircuitOpen,
		PeerPub: destPub.Base64(),
	})
}

// handleRawRelayFwd forwards a single-layer WireGuard datagram (0x0B -> 0x0C, +5B header,
// ZERO data-plane crypto/MAC, ZERO allocation in-place rewrite) ONLY along an explicitly opened
// relay circuit matching BOTH the secret rotating 32-bit fwdCircuitID AND the sender's exact
// authenticated direct session IP:Port!
// Inbound wire format:  [1B 0x0B][4B fwdCircuitID LE][raw WG packet] (+5B)
// Outbound wire format: [1B 0x0C][4B dlvCircuitID LE][raw WG packet] (+5B, in-place rewrite!)
func (e *Engine) handleRawRelayFwd(src *net.UDPAddr, pkt []byte) {
	e.handleRawRelayFwdOrigin(src, "", pkt)
}

// matchActiveDirectPathLocked verifies that an incoming packet from (src, tlsChanID) belongs to
// ANY live, non-expired authenticated direct path of peer ps (supporting multipath [1u+1t]/[0u+2t]
// where peer A and peer B may independently choose different primary paths).
func (e *Engine) matchActiveDirectPathLocked(ps *peerState, src *net.UDPAddr, tlsChanID string, now time.Time, maxPongAge time.Duration) bool {
	if ps == nil {
		return false
	}
	pathKey := directPathKey(src, tlsChanID)
	if pathKey != "" && ps.directPaths != nil {
		if dp := ps.directPaths[pathKey]; dp != nil && dp.session != nil && dp.session.sess != nil && !dp.session.sess.IsExpired() {
			if maxPongAge <= 0 ||
				(!dp.lastPongAt.IsZero() && now.Sub(dp.lastPongAt) <= maxPongAge) ||
				(!ps.lastDirectPong.IsZero() && now.Sub(ps.lastDirectPong) <= maxPongAge) {
				return true
			}
		}
	}
	if ps.directSession != nil && ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() {
		if maxPongAge > 0 && (ps.lastDirectPong.IsZero() || now.Sub(ps.lastDirectPong) > maxPongAge) {
			return false
		}
		if tlsChanID != "" {
			return ps.directSession.tlsChannelID == tlsChanID
		}
		return ps.directSession.tlsChannelID == "" && ps.directSession.remoteAddr != nil &&
			src != nil && ps.directSession.remoteAddr.String() == src.String()
	}
	return false
}

// pickRelayHopTargetLocked selects the best active direct transport (UDP addr or TLS channel)
// to forward a 0x0B/0x0C relay datagram to peer ps, using the real-time per-packet multipath
// scheduler across all alive UDP and TLS paths in ps.directPaths so relayed hops never get
// pinned onto a degraded UDP path while a clean TLS path to the same hop is alive.
func (e *Engine) pickRelayHopTargetLocked(ps *peerState, now time.Time) (*net.UDPAddr, string, bool) {
	if ps == nil || !ps.rawWGCap {
		return nil, "", false
	}
	if prim, _, _ := e.selectOutboundDirectPathsForPacketLocked(ps, 1200, false, now); prim != nil &&
		(prim.remoteAddr != nil || prim.tlsChannelID != "") {
		return prim.remoteAddr, prim.tlsChannelID, true
	}
	if ps.directSession != nil && ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() &&
		(ps.directSession.remoteAddr != nil || ps.directSession.tlsChannelID != "") {
		return ps.directSession.remoteAddr, ps.directSession.tlsChannelID, true
	}
	return nil, "", false
}

func (e *Engine) handleRawRelayFwdOrigin(src *net.UDPAddr, tlsChanID string, pkt []byte) {
	if !e.cfg.AllowRelay || (src == nil && tlsChanID == "") || len(pkt) < crypto.RawRelayWGHdrSize+32 {
		return
	}
	wgPkt := pkt[crypto.RawRelayWGHdrSize:]
	if !isValidWireGuardPacket(wgPkt) {
		return
	}
	fwdID := binary.LittleEndian.Uint32(pkt[1:crypto.RawRelayWGHdrSize])
	if fwdID == 0 {
		e.droppedInvalidMAC.Add(1)
		return
	}

	now := time.Now()
	srcStr := ""
	if tlsChanID != "" {
		srcStr = "tls:" + tlsChanID
	} else {
		srcStr = src.String()
	}
	var destAddr *net.UDPAddr
	var destTLSChan string
	var outTag byte
	var outID uint32
	var forceRotated []struct {
		srcPub  crypto.Key
		destPub crypto.Key
		fwdID   uint32
		dlvID   uint32
	}

	e.mu.Lock()
	c, okC := e.hostedCircuitByFwdID[fwdID]
	valid := false
	if okC && c != nil && now.Before(c.expiresAt) {
		if fwdID == c.fwdID || (fwdID == c.prevFwdID && now.Before(c.prevExpires)) {
			prevHop := c.prevHopPub
			if prevHop.IsZero() {
				prevHop = c.srcPub
			}
			nextHop := c.nextHopPub
			if nextHop.IsZero() {
				nextHop = c.destPub
			}
			fromPS, okFrom := e.peers[prevHop]
			destPS, okDest := e.peers[nextHop]
			srcMatched := okFrom && e.matchActiveDirectPathLocked(fromPS, src, tlsChanID, now, 45*time.Second)
			var destReady bool
			if okDest {
				destAddr, destTLSChan, destReady = e.pickRelayHopTargetLocked(destPS, now)
			}
			if srcMatched && destReady {
				outTag = c.outTag
				if outTag == 0 {
					outTag = crypto.PacketRawRelayDlv
				}
				outID = c.outID
				valid = true
				fromPS.relayLinkBytes += uint64(len(pkt))
				destPS.relayLinkBytes += uint64(len(pkt))
			}
		}
	}
	if !valid {
		// Track invalid 0x0B CircuitID attempts per source IP:Port; rotate hosted 1-hop circuits on burst guessing!
		mc, exists := e.relayInvalidMisses[srcStr]
		if !exists || now.Sub(mc.windowStart) > relayCircuitMissWindow {
			if len(e.relayInvalidMisses) < 2048 {
				e.relayInvalidMisses[srcStr] = &relayMissCounter{count: 1, windowStart: now}
			}
		} else {
			mc.count++
			if mc.count >= relayCircuitMissLimit {
				mc.count = 0
				mc.windowStart = now
				var ownerPub crypto.Key
				var okOwner bool
				if tlsChanID != "" {
					ownerPub, okOwner = e.tlsChanToPub[tlsChanID]
				} else {
					ownerPub, okOwner = e.addrToPub[srcStr]
				}
				if okOwner {
					for _, hc := range e.hostedCircuits {
						if hc.prevHopPub == ownerPub && hc.srcPub == ownerPub && hc.outTag == crypto.PacketRawRelayDlv && now.Before(hc.expiresAt) {
							e.rotateHostedCircuitLocked(hc, now, true)
							forceRotated = append(forceRotated, struct {
								srcPub  crypto.Key
								destPub crypto.Key
								fwdID   uint32
								dlvID   uint32
							}{hc.srcPub, hc.destPub, hc.fwdID, hc.outID})
						}
					}
				}
			}
		}
	}
	e.mu.Unlock()

	if !valid {
		e.droppedInvalidMAC.Add(1)
		for _, rot := range forceRotated {
			e.sendDirectControlToPeer(rot.destPub, &ControlMsg{
				Type:      MsgRelayCircuitBind,
				PeerPub:   rot.srcPub.Base64(),
				CircuitID: rot.dlvID,
			})
			e.sendDirectControlToPeer(rot.srcPub, &ControlMsg{
				Type:      MsgRelayCircuitAck,
				PeerPub:   rot.destPub.Base64(),
				CircuitID: rot.fwdID,
			})
		}
		return
	}

	if outID == 0 {
		return
	}
	// In-place 5-byte rewrite: [0x0B][inFwdID] -> [0x0B][nextFwdID] (intermediate) or [0x0C][dlvID] (final)
	// Supports heterogeneous forwarding (TLS -> UDP, UDP -> TLS, TLS -> TLS, UDP -> UDP)!
	pkt[0] = outTag
	binary.LittleEndian.PutUint32(pkt[1:crypto.RawRelayWGHdrSize], outID)
	if e.sendDirectDataPlane(destAddr, destTLSChan, outID, pkt) {
		e.relayForwarded.Add(1)
	}
}

// handleRawRelayDlv delivers a single-layer relayed WireGuard datagram (0x0C, +5B header)
// matching BOTH an explicitly bound secret 32-bit dlvCircuitID AND the relay's exact authenticated
// direct session (UDP IP:Port or TLS channelID) directly into local kernel WireGuard.
func (e *Engine) handleRawRelayDlv(src *net.UDPAddr, pkt []byte) {
	e.handleRawRelayDlvOrigin(src, "", pkt)
}

func (e *Engine) handleRawRelayDlvOrigin(src *net.UDPAddr, tlsChanID string, pkt []byte) {
	if (src == nil && tlsChanID == "") || len(pkt) < crypto.RawRelayWGHdrSize+32 {
		return
	}
	wgPkt := pkt[crypto.RawRelayWGHdrSize:]
	if !isValidWireGuardPacket(wgPkt) {
		return
	}
	dlvID := binary.LittleEndian.Uint32(pkt[1:crypto.RawRelayWGHdrSize])
	if dlvID == 0 {
		return
	}

	now := time.Now()
	e.mu.Lock()
	var relayPub crypto.Key
	var okRelay bool
	if tlsChanID != "" {
		relayPub, okRelay = e.tlsChanToPub[tlsChanID]
	} else {
		relayPub, okRelay = e.addrToPub[src.String()]
	}
	var origSrcPub crypto.Key
	valid := false
	if okRelay {
		if rps, exists := e.peers[relayPub]; exists && e.matchActiveDirectPathLocked(rps, src, tlsChanID, now, 0) {
			if rc, okRC := e.rxRelayCircuits[rxRelayCircuitKey{relayPub: relayPub, dlvID: dlvID}]; okRC && rc != nil && now.Before(rc.expiresAt) {
				origSrcPub = rc.origSrcPub
				valid = true
				rps.relayLinkBytes += uint64(len(pkt))
			}
		}
	}
	e.mu.Unlock()

	if !valid || origSrcPub == e.wgMgr.PublicKey() {
		return
	}
	if _, ok := e.reg.GetByPubKey(origSrcPub.Base64()); !ok {
		return
	}

	_ = e.relays.InjectFromRelay(origSrcPub, wgPkt)
}

func (e *Engine) checkAndRecordSeenEphLocked(eph crypto.Key) bool {
	if _, dup := e.seenEph[eph]; dup {
		return false
	}
	if len(e.seenEph) >= maxSeenEph {
		now := time.Now()
		for k, ts := range e.seenEph {
			if now.Sub(ts) > seenEphRetention {
				delete(e.seenEph, k)
			}
		}
		if len(e.seenEph) >= maxSeenEph {
			// Evict one arbitrary entry rather than growing unbounded
			for k := range e.seenEph {
				delete(e.seenEph, k)
				break
			}
		}
	}
	e.seenEph[eph] = time.Now()
	return true
}

// isHandshakeTSValidLocked performs a read-only check against the last confirmed TAI64N timestamp
// for peerKey. It MUST NOT mutate lastHandshakeTS before the initiator proves static key ownership!
func (e *Engine) isHandshakeTSValidLocked(peerKey crypto.Key, ts [crypto.TAI64NSize]byte) bool {
	if prev, ok := e.lastHandshakeTS[peerKey]; ok {
		if bytes.Compare(ts[:], prev[:]) <= 0 {
			return false
		}
	}
	return true
}

// commitHandshakeTSLocked advances the monotonic per-peer TAI64N watermark ONLY after the initiator
// has cryptographically proven ownership of its static McEliece SK + X25519 WGPriv via first AEAD transport frame.
func (e *Engine) commitHandshakeTSLocked(peerKey crypto.Key, ts [crypto.TAI64NSize]byte) {
	if prev, ok := e.lastHandshakeTS[peerKey]; ok {
		if bytes.Compare(ts[:], prev[:]) <= 0 {
			return
		}
		e.lastHandshakeTS[peerKey] = ts
		return
	}
	if len(e.lastHandshakeTS) >= maxPeers*2 {
		for k := range e.lastHandshakeTS {
			delete(e.lastHandshakeTS, k)
			break
		}
	}
	e.lastHandshakeTS[peerKey] = ts
}

// handleNoisePacket processes an incoming PQ handshake or Transport packet,
// either arriving directly over UDP (viaRelay.IsZero()) or relayed through relayPub from relayedSrcPub.
func (e *Engine) handleNoisePacket(src *net.UDPAddr, viaRelay crypto.Key, relayedSrcPub crypto.Key, pkt []byte) {
	e.handleNoisePacketOrigin(src, "", viaRelay, relayedSrcPub, pkt)
}

func (e *Engine) handleNoisePacketOrigin(src *net.UDPAddr, tlsChanID string, viaRelay crypto.Key, relayedSrcPub crypto.Key, pkt []byte) {
	if len(pkt) < 5 {
		return // silent drop
	}

	replyFn := func(out []byte) {
		if viaRelay.IsZero() {
			e.sendDirectCtrl(src, tlsChanID, out)
		} else {
			e.sendRelayCtrl(viaRelay, relayedSrcPub, out)
		}
	}

	switch pkt[0] {
	case crypto.PacketPQBootstrapInit:
		// Constant-time SHA-512 MAC1 check BEFORE any sntrup761/X25519 operation (silent drop on failure!)
		if !crypto.VerifyPQMAC1(e.netKeys.MAC1Key, pkt) {
			e.droppedInvalidMAC.Add(1)
			return
		}
		if len(pkt) != crypto.PQBootstrapInitSize {
			return
		}
		var ephX crypto.Key
		copy(ephX[:], pkt[5+crypto.PQSNTRUPPKSize:5+crypto.PQSNTRUPPKSize+crypto.KeySize])
		e.mu.Lock()
		okEph := e.checkAndRecordSeenEphLocked(ephX)
		e.mu.Unlock()
		if !okEph {
			e.droppedReplay.Add(1)
			return
		}

		localIdx := e.randIndex()
		msg2, bootSess, _, err := crypto.ConsumePQBootstrapInit(e.pqID, e.netKeys, localIdx, pkt)
		if err != nil {
			if errors.Is(err, crypto.ErrMAC1Failed) || errors.Is(err, crypto.ErrDecryptFailed) {
				e.droppedInvalidMAC.Add(1)
			} else if errors.Is(err, crypto.ErrTimestampSkew) {
				e.droppedReplay.Add(1)
			}
			return
		}
		if bootSess.RemotePub == e.wgMgr.PublicKey() {
			if src != nil {
				e.mu.Lock()
				e.selfEndpoints[src.String()] = true
				e.mu.Unlock()
			}
			return
		}
		if viaRelay.IsZero() && tlsChanID == "" {
			e.markDirectUDPCtrlRx(src)
		}
		e.installBootstrapSessionOn(bootSess, src, tlsChanID, viaRelay)
		replyFn(msg2)

	case crypto.PacketPQBootstrapResp:
		if !crypto.VerifyPQMAC1(e.netKeys.MAC1Key, pkt) {
			e.droppedInvalidMAC.Add(1)
			return
		}
		if len(pkt) != crypto.PQBootstrapRespSize {
			return
		}
		recvIdx := binary.LittleEndian.Uint32(pkt[5:9])
		e.mu.Lock()
		pb, ok := e.pendingPQBoot[recvIdx]
		e.mu.Unlock()
		if !ok {
			return
		}
		// Keep pendingPQBoot[recvIdx] intact until ConsumePQBootstrapResp verifies AEAD + timestamp,
		// so a forged MAC1-valid response cannot destroy an in-flight bootstrap handshake.
		bootSess, _, err := pb.bs.ConsumePQBootstrapResp(pkt)
		if err != nil {
			e.droppedInvalidMAC.Add(1)
			return
		}
		e.mu.Lock()
		if e.pendingPQBoot[recvIdx] == pb {
			delete(e.pendingPQBoot, recvIdx)
		}
		e.mu.Unlock()
		if !pb.targetPub.IsZero() && bootSess.RemotePub != pb.targetPub {
			e.droppedInvalidMAC.Add(1)
			return
		}
		if bootSess.RemotePub == e.wgMgr.PublicKey() {
			if src != nil {
				e.mu.Lock()
				e.selfEndpoints[src.String()] = true
				e.mu.Unlock()
			}
			return
		}
		if viaRelay.IsZero() && tlsChanID == "" {
			e.markDirectUDPCtrlRx(src)
		}
		e.installBootstrapSessionOn(bootSess, src, tlsChanID, viaRelay)

	case crypto.PacketPQInit:
		// Phase 1: 1-RTT Single-MTU Full PQ + Hybrid Static X25519 Handshake
		if !crypto.VerifyPQMAC1(e.netKeys.MAC1Key, pkt) {
			e.droppedInvalidMAC.Add(1)
			return
		}
		if len(pkt) != crypto.PQInitSize {
			return
		}
		var ephX crypto.Key
		copy(ephX[:], pkt[5+crypto.PQSNTRUPPKSize:5+crypto.PQSNTRUPPKSize+crypto.KeySize])
		e.mu.Lock()
		okEph := e.checkAndRecordSeenEphLocked(ephX)
		e.mu.Unlock()
		if !okEph {
			e.droppedReplay.Add(1)
			return
		}

		remoteIdx := binary.LittleEndian.Uint32(pkt[1:5])
		localIdx := e.randIndex()
		msg2, sess, initPQID, initTS, err := crypto.ConsumePQInitAndCreateResp(e.pqID, e.pqStore, e.netKeys, localIdx, pkt)
		if err != nil {
			if errors.Is(err, crypto.ErrUnknownRemotePQKey) {
				// Responder's disk cache lacks Initiator's Classic McEliece PK -> ask Initiator to run Phase 0!
				hint := crypto.BuildPQNeedBootstrap(remoteIdx, e.pqID.PQKeyID, e.netKeys.MAC1Key)
				replyFn(hint)
				return
			}
			if errors.Is(err, crypto.ErrMAC1Failed) || errors.Is(err, crypto.ErrDecryptFailed) {
				e.droppedInvalidMAC.Add(1)
			} else if errors.Is(err, crypto.ErrTimestampSkew) {
				e.droppedReplay.Add(1)
			}
			return
		}
		if sess.RemotePub == e.wgMgr.PublicKey() {
			if src != nil {
				e.mu.Lock()
				e.selfEndpoints[src.String()] = true
				e.mu.Unlock()
			}
			return
		}
		// Read-only monotonic TAI64N check against previously CONFIRMED handshakes for initPQID.
		// Do NOT commit initTS until the initiator proves McEliece SK + X25519 WGPriv ownership
		// via its first authenticated PacketTransportData frame (prevents unauthenticated +119s TS DoS).
		e.mu.Lock()
		tsOK := e.isHandshakeTSValidLocked(initPQID, initTS)
		e.mu.Unlock()
		if !tsOK {
			e.droppedReplay.Add(1)
			return
		}
		// WireGuard §6.1 two-stage activation: stage responder session for RX without overwriting
		// active TX session or kernel WGPairPSK until the Initiator proves receipt of PacketPQResp
		// by sending its first authenticated PacketTransportData frame!
		if viaRelay.IsZero() && tlsChanID == "" {
			e.markDirectUDPCtrlRx(src)
		}
		e.stageResponderSessionOn(sess, src, tlsChanID, viaRelay, initTS)
		replyFn(msg2)

	case crypto.PacketPQResp:
		if !crypto.VerifyPQMAC1(e.netKeys.MAC1Key, pkt) {
			e.droppedInvalidMAC.Add(1)
			return
		}
		if len(pkt) != crypto.PQRespSize {
			return
		}
		recvIdx := binary.LittleEndian.Uint32(pkt[5:9])
		e.mu.Lock()
		pf, ok := e.pendingPQFull[recvIdx]
		e.mu.Unlock()
		if !ok {
			return
		}
		// Keep pendingPQFull[recvIdx] intact until ConsumePQResp verifies AEAD + timestamp,
		// so a forged MAC1-valid response cannot destroy an in-flight handshake.
		sess, _, err := pf.hs.ConsumePQResp(pkt)
		if err != nil {
			e.droppedInvalidMAC.Add(1)
			return
		}
		e.mu.Lock()
		if e.pendingPQFull[recvIdx] == pf {
			delete(e.pendingPQFull, recvIdx)
		}
		e.mu.Unlock()
		if sess.RemotePub == e.wgMgr.PublicKey() {
			if src != nil {
				e.mu.Lock()
				e.selfEndpoints[src.String()] = true
				e.mu.Unlock()
			}
			return
		}
		if viaRelay.IsZero() && tlsChanID == "" {
			e.markDirectUDPCtrlRx(src)
		}
		installed := e.installSessionWithModeOn(sess, src, tlsChanID, viaRelay, true)
		if installed != nil {
			if frame, err := encodeControlFrame(e.buildRegisterMsg(src)); err == nil {
				e.sendOnSession(installed, frame)
			}
			for _, px := range e.buildPeerExchangeBatches(src) {
				if frame, err := encodeControlFrame(px); err == nil {
					e.sendOnSession(installed, frame)
				}
			}
		}

	case crypto.PacketPQNeedBootstrap:
		initIdx, responderPQID, err := crypto.ParsePQNeedBootstrap(pkt, e.netKeys.MAC1Key)
		if err != nil {
			e.droppedInvalidMAC.Add(1)
			return
		}
		e.mu.Lock()
		pf, ok := e.pendingPQFull[initIdx]
		if !ok {
			e.mu.Unlock()
			return
		}
		// Verify responderPQID matches the exact peer we initiated Phase 1 to, and source matches path!
		if responderPQID != pf.hs.RemotePQKeyID() || viaRelay != pf.viaRelay {
			e.mu.Unlock()
			e.droppedInvalidMAC.Add(1)
			return
		}
		if viaRelay.IsZero() {
			if tlsChanID != "" {
				if pf.tlsChannelID != tlsChanID {
					e.mu.Unlock()
					e.droppedInvalidMAC.Add(1)
					return
				}
			} else if src == nil || pf.remoteAddr == nil || src.String() != pf.remoteAddr.String() {
				e.mu.Unlock()
				e.droppedInvalidMAC.Add(1)
				return
			}
		}
		now := time.Now()
		if last := e.needBootstrapRate[pf.targetPub]; !last.IsZero() && now.Sub(last) < 10*time.Second {
			e.mu.Unlock()
			return
		}
		e.needBootstrapRate[pf.targetPub] = now
		delete(e.pendingPQFull, initIdx)
		e.mu.Unlock()
		if viaRelay.IsZero() && tlsChanID == "" {
			e.markDirectUDPCtrlRx(src)
		}
		e.initiatePQBootstrapOn(pf.remoteAddr, pf.tlsChannelID, pf.viaRelay, pf.targetPub)

	case crypto.PacketTransportData:
		recvIdx := binary.LittleEndian.Uint32(pkt[1:5])
		e.mu.Lock()
		as, ok := e.sessionsByIdx[recvIdx]
		transportMismatch := ok && as.isDirect && ((tlsChanID != "") != (as.tlsChannelID != ""))
		e.mu.Unlock()
		if !ok || transportMismatch {
			return // unknown session or cross-transport packet -> silent drop
		}
		pt, err := as.sess.Decrypt(pkt)
		if err != nil {
			if errors.Is(err, crypto.ErrReplayDetected) {
				e.droppedReplay.Add(1)
			}
			return // silent drop
		}
		if as.isDirect && viaRelay.IsZero() && tlsChanID == "" {
			e.markDirectUDPCtrlRx(src)
		}

		promoted := false
		committedPendingPSK := false
		e.mu.Lock()
		as.lastUsed = time.Now()
		if as.pendingConfirm {
			as.pendingConfirm = false
			promoted = true
			if !as.sess.IsBootstrap && as.hasStagedInitTS {
				e.commitHandshakeTSLocked(as.sess.RemotePQKeyID, as.stagedInitTS)
				as.hasStagedInitTS = false
			}
		}
		if as.isDirect {
			if tlsChanID != "" {
				as.tlsChannelID = tlsChanID
				as.remoteAddr = nil
				if !as.sess.IsBootstrap {
					e.tlsChanToPub[tlsChanID] = as.sess.RemotePub
				}
			} else if src != nil {
				as.remoteAddr = src
				delete(e.candidateFails, src.String())
				if !as.sess.IsBootstrap {
					e.addrToPub[src.String()] = as.sess.RemotePub
				}
			}
		}
		if !as.sess.IsBootstrap {
			if ps, ok := e.peers[as.sess.RemotePub]; ok {
				ps.lastSeen = time.Now()
				// Two-phase WGPairPSK commit: responder has now proven promotion of the new PQ session
				// by replying with an authenticated transport frame on pendingWGPSKIdx -> atomically commit!
				if !ps.pendingWGPairPSK.IsZero() && ps.pendingWGPSKIdx == recvIdx {
					if ps.wgPairPSK != ps.pendingWGPairPSK {
						ps.wgPairPSK = ps.pendingWGPairPSK
						committedPendingPSK = true
					}
					ps.pendingWGPairPSK = crypto.Key{}
					ps.pendingWGPSKIdx = 0
				}
				if as.isDirect && src != nil {
					curHealthyLAN := ps.directSession != nil && e.isPrivateLANAddr(ps.directSession.remoteAddr) &&
						time.Since(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak == 0
					if e.isPrivateLANIP(src.IP) || !curHealthyLAN {
						ps.controlEndpoint = src.String()
					}
					if !e.isPrivateLANIP(src.IP) {
						ps.wanEndpoint = src.String()
					}
				}
			}
		}
		curTLSChanID := as.tlsChannelID
		curViaRelay := as.viaRelay
		e.mu.Unlock()

		if committedPendingPSK {
			e.triggerWGSync()
		}

		// WireGuard §6.1: Responder promotes staged PQ session atomically upon first verified transport frame!
		if promoted && !as.sess.IsBootstrap {
			installed := e.installSessionWithModeOn(as.sess, src, curTLSChanID, curViaRelay, false)
			if installed != nil {
				if e.LocalIP().IsValid() {
					if frame, err := encodeControlFrame(e.buildRegisterMsg(src)); err == nil {
						e.sendOnSession(installed, frame)
					}
				}
				for _, px := range e.buildPeerExchangeBatches(src) {
					if frame, err := encodeControlFrame(px); err == nil {
						e.sendOnSession(installed, frame)
					}
				}
			}
		}

		// Strict security boundary: Phase 0 Bootstrap sessions are ONLY permitted to carry
		// upper-layer Classic McEliece PK sync frames (0x16..0x18), NEVER Control/WG/Relay traffic!
		if as.sess.IsBootstrap {
			if len(pt) == 0 {
				return
			}
			switch pt[0] {
			case FramePQPubKeyReq:
				e.handlePQPubKeyReq(as, pt)
			case FramePQPubKeyChunk:
				e.handlePQPubKeyChunk(as, pt)
			case FramePQPubKeyAck:
				e.handlePQPubKeyAck(as, pt)
			}
			return
		}

		e.handleTransportFrameOn(as.sess.RemotePub, as.sess.RemotePQKeyID, src, curTLSChanID, viaRelay, pt)
	}
}

// stageResponderSession registers a responder's new PQ TransportSession for RX decryption only,
// leaving any existing active TX session, kernel WGPairPSK, and lastHandshakeTS watermark untouched
// until the initiator proves ownership by sending its first authenticated PacketTransportData frame.
func (e *Engine) stageResponderSession(sess *crypto.TransportSession, src *net.UDPAddr, viaRelay crypto.Key, initTS [crypto.TAI64NSize]byte) {
	e.stageResponderSessionOn(sess, src, "", viaRelay, initTS)
}

func (e *Engine) stageResponderSessionOn(sess *crypto.TransportSession, src *net.UDPAddr, tlsChanID string, viaRelay crypto.Key, initTS [crypto.TAI64NSize]byte) {
	as := &activeSession{
		sess:            sess,
		remoteAddr:      src,
		tlsChannelID:    tlsChanID,
		viaRelay:        viaRelay,
		isDirect:        viaRelay.IsZero(),
		pendingConfirm:  true,
		stagedInitTS:    initTS,
		hasStagedInitTS: true,
		lastUsed:        time.Now(),
	}
	e.mu.Lock()
	e.sessionsByIdx[sess.LocalIndex] = as
	if as.isDirect && src != nil {
		delete(e.candidateFails, src.String())
	}
	e.mu.Unlock()
}

func (e *Engine) installSession(sess *crypto.TransportSession, src *net.UDPAddr, viaRelay crypto.Key) *activeSession {
	return e.installSessionWithModeOn(sess, src, "", viaRelay, false)
}

func (e *Engine) installSessionWithMode(sess *crypto.TransportSession, src *net.UDPAddr, viaRelay crypto.Key, deferWGPSK bool) *activeSession {
	return e.installSessionWithModeOn(sess, src, "", viaRelay, deferWGPSK)
}

func (e *Engine) installSessionWithModeOn(sess *crypto.TransportSession, src *net.UDPAddr, tlsChanID string, viaRelay crypto.Key, deferWGPSK bool) *activeSession {
	isDirect := viaRelay.IsZero()
	as := &activeSession{
		sess:         sess,
		remoteAddr:   src,
		tlsChannelID: tlsChanID,
		viaRelay:     viaRelay,
		isDirect:     isDirect,
		lastUsed:     time.Now(),
	}

	upgradedToLAN := false
	enteredDirectTLS := false
	switchedFromTLSToUDP := false
	addedRedundantStandby := false
	pskChanged := false
	rehintDirectNAT := false
	var closeTLSChans []string
	var lanDirectWGEP string
	var peerIP string
	now := time.Now()

	e.mu.Lock()
	e.sessionsByIdx[sess.LocalIndex] = as
	if isDirect && src != nil {
		delete(e.candidateFails, src.String())
	}
	ps := e.getOrCreatePeerLocked(sess.RemotePub)
	if ps == nil {
		e.mu.Unlock()
		return as
	}
	ps.lastSeen = now
	// Reclaim any isolated Phase 0 bootstrap state for this now-authenticated peer
	if sess.IsPQFull {
		for bIdx, bs := range e.bootSessions {
			if bs.remoteWGPub == sess.RemotePub {
				e.deleteBootSessionLocked(bIdx)
			}
		}
	}
	applyPQPSK := func() {
		if !sess.IsPQFull {
			return
		}
		ps.pqKeyID = sess.RemotePQKeyID
		ps.pqHandshakeCount++
		ps.lastPQRekey = now
		if sess.WGPairPSK.IsZero() {
			return
		}
		if deferWGPSK {
			// Two-phase WGPairPSK commit: Initiator stages new PSK until Responder proves
			// promotion by sending an authenticated transport frame on sess.LocalIndex.
			// Prevents permanent WG PSK split-brain if Initiator's first transport frame drops!
			ps.pendingWGPairPSK = sess.WGPairPSK
			ps.pendingWGPSKIdx = sess.LocalIndex
		} else {
			ps.pendingWGPairPSK = crypto.Key{}
			ps.pendingWGPSKIdx = 0
			if ps.wgPairPSK != sess.WGPairPSK {
				ps.wgPairPSK = sess.WGPairPSK
				pskChanged = true
			}
		}
	}
	if isDirect {
		newIsTLS := tlsChanID != ""
		newIsLAN := !newIsTLS && src != nil && e.isPrivateLANIP(src.IP)
		curHealthyLAN := ps.directSession != nil && ps.directSession.tlsChannelID == "" &&
			e.isPrivateLANAddr(ps.directSession.remoteAddr) &&
			now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak == 0
		curIsTLS := ps.directSession != nil && ps.directSession.tlsChannelID != ""
		curTLSAlive := true
		if curIsTLS {
			if m := e.tlsMgr.Load(); m != nil {
				curTLSAlive = m.HasActiveChannel(ps.directSession.tlsChannelID)
			}
		}
		curWGHealthy := e.isDirectWGDataPlaneHealthyLocked(sess.RemotePub, ps, now)
		curHealthyDirect := ps.directSession != nil &&
			curTLSAlive &&
			now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) &&
			ps.directFailStreak < 2 &&
			ps.directLargeFailStreak < largeProbeFailThreshold &&
			curWGHealthy
		if !newIsTLS && src != nil && !newIsLAN {
			bestUDP := e.bestNonLANUDPPathLocked(ps, now)
			if ps.wanEndpoint == "" || bestUDP == nil || sameEndpointHost(ps.wanEndpoint, src.String()) {
				ps.wanEndpoint = src.String()
			}
		}
		if curHealthyLAN && !newIsLAN {
			// Keep existing healthy LAN session and its WGPairPSK; do not downgrade to WAN or TLS.
			// Return nil so caller does NOT reply on the rejected session (preventing WGPairPSK split-brain).
			delete(e.sessionsByIdx, sess.LocalIndex)
			closeUnboundTLS := ""
			if tlsChanID != "" {
				if _, bound := e.tlsChanToPub[tlsChanID]; !bound {
					closeUnboundTLS = tlsChanID
				}
			}
			e.mu.Unlock()
			if closeUnboundTLS != "" {
				e.closeTLSChannel(closeUnboundTLS)
			}
			return nil
		}
		wasLAN := ps.directSession != nil && ps.directSession.tlsChannelID == "" && e.isPrivateLANAddr(ps.directSession.remoteAddr)
		if curHealthyLAN && wasLAN && newIsLAN && src != nil && ps.directSession.remoteAddr.String() != src.String() {
			// Already on a healthy LAN endpoint for this peer -> don't flap across secondary LAN NICs.
			delete(e.sessionsByIdx, sess.LocalIndex)
			e.mu.Unlock()
			return nil
		}
		// Multi-path direct transport pool: allow simultaneous UDP & TLS pairs between two WAN nodes!
		// When the current WAN primary (UDP or TLS) is healthy, keep it as primary (never clobbering
		// directSession or linkMode) and register this incoming path as a live redundant standby path
		// in ps.directPaths so it warms up in parallel and can seamlessly take over if primary degrades.
		curPrimaryKey := directPathKeyForSession(ps.directSession)
		newPathKey := directPathKey(src, tlsChanID)
		preferTLSOverride := e.cfg.PreferTLSWAN && newIsTLS && !curIsTLS
		if preferTLSOverride && curPrimaryKey != "" && newPathKey != "" && newPathKey != curPrimaryKey {
			curPrimaryDP := ps.directPaths[curPrimaryKey]
			existingNewDP := ps.directPaths[newPathKey]
			// Do not let periodic re-authentication on an already-tracked standby TLS path,
			// an excessively slower TLS path, or an already dual-active clean UDP primary
			// hijack primary back to direct-tls (prevents PROMOTE tls->udp <-> SWITCH direct-tls ping-pong).
			if existingNewDP != nil ||
				(curPrimaryDP != nil && e.isDualDirectActiveLocked(ps, now) && !curPrimaryDP.unstable && curPrimaryDP.loss.rate() < lossDegradedThreshold) {
				preferTLSOverride = false
			}
		}
		protectFasterAlivePrimary := false
		if !curHealthyDirect && !newIsLAN && !preferTLSOverride && curPrimaryKey != "" && newPathKey != "" && newPathKey != curPrimaryKey {
			curPrimaryDP := ps.directPaths[curPrimaryKey]
			existingNewDP := ps.directPaths[newPathKey]
			if curPrimaryDP != nil && e.isDirectPathAliveLocked(ps, curPrimaryDP, now) {
				if existingNewDP != nil && (e.isPathLatencyExcessiveLocked(existingNewDP, curPrimaryDP) ||
					(curPrimaryDP.rttMs > 0 && existingNewDP.rttMs > curPrimaryDP.rttMs*2 && (curPrimaryDP.largeOK || !existingNewDP.largeOK))) {
					protectFasterAlivePrimary = true
				} else if !newIsTLS && curPrimaryDP.transport == "udp" &&
					curPrimaryDP.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge) &&
					curPrimaryDP.largeFailStreak < largeProbeFailThreshold {
					protectFasterAlivePrimary = true
				}
			}
		}
		if (curHealthyDirect || protectFasterAlivePrimary) && !newIsLAN && !preferTLSOverride {
			if curPrimaryKey != "" && newPathKey != "" && newPathKey != curPrimaryKey {
				// Always apply PQ WGPairPSK symmetrically on both primary and standby handshakes!
				// In multi-path mode, Node A's primary (e.g. TLS) is often Node B's standby (UDP primary),
				// so skipping applyPQPSK on standby causes instant two-sided WGPairPSK split-brain.
				// Two-phase commit (deferWGPSK=true on initiator + direct-path MsgRegisterAck/MsgPong +
				// WGPSKTag fast commit/self-heal) keeps both sides atomically synchronized.
				applyPQPSK()
				_, evicted := e.upsertDirectPathLocked(ps, as, now)
				closeTLSChans = append(closeTLSChans, evicted...)
				addedRedundantStandby = true
			}
		}
		if !addedRedundantStandby {
			sameTransportChan := ps.directSession != nil &&
				((newIsTLS && ps.directSession.tlsChannelID == tlsChanID) ||
					(!newIsTLS && ps.directSession.tlsChannelID == "" && src != nil && ps.directSession.remoteAddr != nil && ps.directSession.remoteAddr.String() == src.String()))
			// Keep previous direct path in ps.directPaths (marked unstable if switching away due to degradation)
			// instead of immediately closing its TLS channel: reconcileDirectPathsLocked will evict the old
			// unstable path ONLY after the replacement proves sustained continuous data + survival age!
			e.ensureDirectPathsMapLocked(ps, now)
			oldPrimaryKey := directPathKeyForSession(ps.directSession)
			if !sameTransportChan && oldPrimaryKey != "" {
				if oldDP := ps.directPaths[oldPrimaryKey]; oldDP != nil && !curHealthyDirect {
					if !curWGHealthy {
						oldDP.dataPlaneStalled = true
					}
					oldDP.markUnstable(now)
					e.recordTransportInstabilityLocked(ps, oldDP.transport, now)
				}
			}
			applyPQPSK()
			wasDirectStale := ps.directSession == nil || now.Sub(ps.lastDirectPong) > e.peerDirectPongTimeoutLocked(ps)+5*time.Second || !sameTransportChan
			newDP, evicted := e.upsertDirectPathLocked(ps, as, now)
			closeTLSChans = append(closeTLSChans, evicted...)
			ps.directSession = as
			ps.lastDirectPong = now
			ps.directFailStreak = 0
			ps.directOKStreak++
			ps.directRecoveryFails = 0
			if wasDirectStale {
				// Clear stale/polluted historical RTT (e.g. 3000-10000ms cellular outage spikes) so
				// fresh direct sessions immediately adopt real measured RTT and exit relay promptly!
				ps.directRTTMs = 0
				ps.sentLSASeq = nil
				if newDP != nil {
					newDP.rttMs = 0
				}
			}
			if !sameTransportChan {
				ps.directLargeOK = false
				ps.directLargeFailStreak = 0
				if newDP != nil {
					ps.directLoss = newDP.loss
				} else {
					ps.directLoss.reset()
				}
			}
			// Clear unanswered pings from any previous dead session so they cannot expire
			// on the next probe tick and falsely blow up directFailStreak or RTT!
			clear(ps.pendingPings)
			clear(ps.pendingLargeProbes)
			clear(ps.lossCountedPings)
			wsCur, hasWGCur := e.wgStatsCache[sess.RemotePub.Base64()]
			if newIsTLS {
				e.tlsChanToPub[tlsChanID] = sess.RemotePub
				if e.isOutboundPublicTLSChan(tlsChanID) {
					ps.peerBehindNAT = false
					ps.lanBehindNAT = false
				}
				if ps.ip != "" {
					// If we are intentionally on a relay (healthy relay_better, freshly entered relay warming up,
					// or direct-tls is currently in stall backoff), do NOT let periodic TLS PQ-1RTT rekey/reconnect
					// clobber linkMode back to direct-tls! probeAndEvaluateLinks("relay") owns recovery.
					curRelayPath := ps.activeRelayPath
					if len(curRelayPath) == 0 && !ps.activeRelay.IsZero() {
						curRelayPath = []crypto.Key{ps.activeRelay}
					}
					stayInRelay := ps.linkMode == "relay" && (now.Before(ps.directTLSFailedUntil) ||
						(!ps.relayEnteredAt.IsZero() && now.Sub(ps.relayEnteredAt) < 20*time.Second) ||
						(len(curRelayPath) > 0 && e.isRelayPathHealthyLocked(sess.RemotePub, curRelayPath, now)))
					keepDualDirectNAT := ps.linkMode == "direct-nat" &&
						isLoopbackEndpoint(ps.activeEndpoint) &&
						e.isDualDirectActiveLocked(ps, now)
					if !stayInRelay && !keepDualDirectNAT {
						wasAlreadyDirectTLS := ps.linkMode == "direct-tls" && sameTransportChan
						ps.linkMode = "direct-tls"
						ps.activeRelay = crypto.Key{}
						ps.activeRelayPath = nil
						ps.relayReasonBetter = false
						ps.directBetterStreak = 0
						if !wasAlreadyDirectTLS {
							e.resetDataPlaneProgressLocked(ps, wsCur, hasWGCur, now)
							ps.lastLinkSwitch = now
							ps.linkSwitchCount++
							enteredDirectTLS = true
						} else if ps.activeEndpoint == "" || !isLoopbackEndpoint(ps.activeEndpoint) {
							enteredDirectTLS = true
						}
						peerIP = ps.ip
					}
				}
			} else if src != nil {
				ps.controlEndpoint = src.String()
				e.addrToPub[src.String()] = sess.RemotePub
				if ps.linkMode == "direct-tls" && ps.ip != "" && !newIsLAN {
					// Cleanly align linkMode with the newly accepted UDP directSession so direct-tls
					// and UDP directSession never remain split-brained.
					ps.linkMode = "direct-nat"
					ps.activeRelay = crypto.Key{}
					ps.activeRelayPath = nil
					e.resetDataPlaneProgressLocked(ps, wsCur, hasWGCur, now)
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					peerIP = ps.ip
					switchedFromTLSToUDP = true
				}
			}
			if !newIsTLS && newIsLAN && !wasLAN {
				ps.peerBehindNAT = false
				if src != nil && ps.remoteCtrlPort > 0 {
					ps.lanBehindNAT = uint16(src.Port) != ps.remoteCtrlPort
				}
				ps.directWGFailedUntil = time.Time{}
				ps.peerDirectNATBackoffCount = 0
				if e.localNativeWGBlocked || ps.nativeWGUnavailable {
					if ps.ip != "" && !e.cfg.DisableDirect {
						rehintDirectNAT = true
					}
				} else if ps.ip != "" && !e.cfg.DisableDirect {
					lanDirectWGEP = e.computeDirectWGEndpointLocked(ps)
					if lanDirectWGEP != "" {
						ps.linkMode = "direct"
						ps.activeRelay = crypto.Key{}
						ps.activeEndpoint = lanDirectWGEP
						ps.directEnteredAt = now
						ps.directLastProgressAt = ps.directEnteredAt
						ps.lastLinkSwitch = now
						ps.linkSwitchCount++
						peerIP = ps.ip
						upgradedToLAN = true
					}
				}
			} else if ps.linkMode == "direct-nat" && (!newIsLAN || e.localNativeWGBlocked || ps.nativeWGUnavailable) {
				// Peer reconnected (e.g. after restart) while we are already in direct-nat -> re-hint over encrypted ctrl!
				rehintDirectNAT = true
			}
		}
	} else {
		applyPQPSK()
		ps.relayedSession = as
		ps.relayedFailStreak = 0
		if ps.relayCandidates == nil {
			ps.relayCandidates = make(map[crypto.Key]relayCandidate)
		}
		if _, ok := ps.relayCandidates[viaRelay]; !ok {
			ps.relayCandidates[viaRelay] = relayCandidate{rttMs: 50, lastSeen: now}
		}
	}
	e.mu.Unlock()

	for _, chID := range closeTLSChans {
		e.closeTLSChannel(chID)
	}

	if sess.IsPQFull {
		e.pqHandshakes.Add(1)
		_ = e.reg.BindPQKeyID(sess.RemotePub, sess.RemotePQKeyID)
		if isDirect {
			if tlsChanID != "" {
				log.Printf("[auth] PQ-1RTT authenticated peer=%s pq_id=%s (direct-tls=%s)", sess.RemotePub.Short(), sess.RemotePQKeyID.Short(), tlsChanID)
			} else {
				log.Printf("[auth] PQ-1RTT authenticated peer=%s pq_id=%s (direct=%v)", sess.RemotePub.Short(), sess.RemotePQKeyID.Short(), src)
			}
		} else {
			log.Printf("[auth] PQ-1RTT authenticated peer=%s pq_id=%s (relayed via=%s)", sess.RemotePub.Short(), sess.RemotePQKeyID.Short(), viaRelay.Short())
		}
	} else if isDirect {
		if tlsChanID != "" {
			log.Printf("[auth] session authenticated peer=%s (direct-tls=%s)", sess.RemotePub.Short(), tlsChanID)
		} else {
			log.Printf("[auth] session authenticated peer=%s (direct=%v)", sess.RemotePub.Short(), src)
		}
	} else {
		log.Printf("[auth] session authenticated peer=%s (relayed via=%s)", sess.RemotePub.Short(), viaRelay.Short())
	}
	if enteredDirectTLS {
		if localProxyEP, err := e.relays.GetOrCreate(sess.RemotePub); err == nil {
			e.mu.Lock()
			if ps2, ok := e.peers[sess.RemotePub]; ok {
				ps2.activeEndpoint = localProxyEP
			}
			e.mu.Unlock()
			log.Printf("[link] peer=%s (%s) SWITCH -> direct-tls (proxy=%s, chan=%s)", sess.RemotePub.Short(), peerIP, localProxyEP, tlsChanID)
			_ = e.wgMgr.SetPeerEndpoint(sess.RemotePub.Base64(), localProxyEP)
			e.triggerWGSync()
		}
	} else if switchedFromTLSToUDP {
		if localProxyEP, err := e.relays.GetOrCreate(sess.RemotePub); err == nil {
			e.mu.Lock()
			if ps2, ok := e.peers[sess.RemotePub]; ok {
				ps2.activeEndpoint = localProxyEP
			}
			e.mu.Unlock()
			log.Printf("[link] peer=%s (%s) SWITCH direct-tls -> direct-nat (proxy=%s, reason=udp_session_aligned)", sess.RemotePub.Short(), peerIP, localProxyEP)
			_ = e.wgMgr.SetPeerEndpoint(sess.RemotePub.Base64(), localProxyEP)
			e.triggerWGSync()
		}
	} else if upgradedToLAN && lanDirectWGEP != "" {
		log.Printf("[link] peer=%s (%s) UPGRADE -> direct LAN (endpoint=%s)", sess.RemotePub.Short(), peerIP, lanDirectWGEP)
		_ = e.wgMgr.SetPeerEndpoint(sess.RemotePub.Base64(), lanDirectWGEP)
		e.triggerWGSync()
	} else if pskChanged {
		e.triggerWGSync()
	}
	if rehintDirectNAT {
		e.sendDirectControlToPeer(sess.RemotePub, &ControlMsg{Type: MsgLinkHint, LinkMode: "direct-nat"})
	}
	if isDirect {
		// Immediately verify bidirectional large-packet delivery with random payload on every new direct handshake!
		e.sendLargeProbeOnSession(sess.RemotePub, as)
	}
	return as
}

func peerActivityTimeLocked(ps *peerState) time.Time {
	if !ps.lastSeen.IsZero() {
		return ps.lastSeen
	}
	return ps.createdAt
}

func (e *Engine) isEvictableUnregisteredPeerLocked(ps *peerState) bool {
	if ps == nil || ps.ip != "" {
		return false
	}
	if _, regOK := e.reg.GetByPubKey(ps.pubKey.Base64()); regOK {
		return false
	}
	if ps.directSession != nil && ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() {
		return false
	}
	if ps.relayedSession != nil && ps.relayedSession.sess != nil && !ps.relayedSession.sess.IsExpired() {
		return false
	}
	return true
}

func (e *Engine) evictOldestUnregisteredPeerLocked() bool {
	var victimKey crypto.Key
	var victimTime time.Time
	found := false
	for pk, ps := range e.peers {
		if !e.isEvictableUnregisteredPeerLocked(ps) {
			continue
		}
		act := peerActivityTimeLocked(ps)
		if !found || act.Before(victimTime) || (act.Equal(victimTime) && bytes.Compare(pk[:], victimKey[:]) < 0) {
			victimKey = pk
			victimTime = act
			found = true
		}
	}
	if !found {
		return false
	}
	delete(e.peers, victimKey)
	return true
}

func (e *Engine) getOrCreatePeerLocked(pub crypto.Key) *peerState {
	ps, ok := e.peers[pub]
	if !ok {
		if len(e.peers) >= maxPeers {
			if !e.evictOldestUnregisteredPeerLocked() {
				return nil
			}
		}
		ps = &peerState{
			pubKey:             pub,
			createdAt:          time.Now(),
			pendingPings:       make(map[uint64]time.Time),
			pendingLargeProbes: make(map[uint64]pendingPing),
			lossCountedPings:   make(map[uint64]struct{}),
			tlsEndpointSeen:    make(map[string]time.Time),
			relayCandidates:    make(map[crypto.Key]relayCandidate),
			observedWGEPBy:  make(map[crypto.Key]observedWGEPEntry),
			linkMode:        "direct",
		}
		e.peers[pub] = ps
	}
	return ps
}

func (e *Engine) handleTransportFrame(fromPub crypto.Key, fromPQID crypto.Key, src *net.UDPAddr, viaRelay crypto.Key, frame []byte) {
	e.handleTransportFrameOn(fromPub, fromPQID, src, "", viaRelay, frame)
}

func (e *Engine) handleTransportFrameOn(fromPub crypto.Key, fromPQID crypto.Key, src *net.UDPAddr, tlsChanID string, viaRelay crypto.Key, frame []byte) {
	if len(frame) == 0 {
		return
	}
	switch frame[0] {
	case FrameControlJSON:
		var msg ControlMsg
		if err := json.Unmarshal(frame[1:], &msg); err != nil {
			return
		}
		e.handleControlMsgOn(fromPub, fromPQID, src, tlsChanID, viaRelay, &msg)

	case FrameRelayWGForward:
		if !e.cfg.AllowRelay {
			return
		}
		_, destPub, wgPkt, err := decodeRelayFrame(frame)
		if err != nil || destPub == e.wgMgr.PublicKey() {
			return
		}
		// Forward opaque WireGuard ciphertext from authenticated `fromPub` to authenticated `destPub`
		deliver := encodeRelayFrame(FrameRelayWGDeliver, fromPub, wgPkt)
		if e.sendRawFrameToPeer(destPub, deliver, true) {
			e.relayForwarded.Add(1)
		}

	case FrameRelayWGDeliver:
		_, origSrcPub, wgPkt, err := decodeRelayFrame(frame)
		if err != nil || origSrcPub == e.wgMgr.PublicKey() {
			return
		}
		// Only accept relayed WG packets from peers already registered in our immutable registry!
		if _, ok := e.reg.GetByPubKey(origSrcPub.Base64()); !ok {
			return
		}
		// Track that `fromPub` successfully delivered relayed WG from `origSrcPub`
		e.mu.Lock()
		ps := e.getOrCreatePeerLocked(origSrcPub)
		if ps == nil {
			e.mu.Unlock()
			return
		}
		if existing, ok := ps.relayCandidates[fromPub]; ok && existing.rttMs > 0 {
			existing.lastSeen = time.Now()
			ps.relayCandidates[fromPub] = existing
		} else {
			ps.relayCandidates[fromPub] = relayCandidate{rttMs: 25, lastSeen: time.Now()}
		}
		if ps.activeRelay.IsZero() {
			ps.activeRelay = fromPub
		}
		if rps, okR := e.peers[fromPub]; okR && rps != nil {
			rps.relayLinkBytes += uint64(len(wgPkt))
		}
		e.mu.Unlock()
		_ = e.relays.InjectFromRelay(origSrcPub, wgPkt)

	case FrameRelayCtrlForward:
		if !e.cfg.AllowRelay {
			return
		}
		_, destPub, noisePkt, err := decodeRelayFrame(frame)
		if err != nil || destPub == e.wgMgr.PublicKey() {
			return
		}
		deliver := encodeRelayFrame(FrameRelayCtrlDeliver, fromPub, noisePkt)
		if e.sendRawFrameToPeer(destPub, deliver, true) {
			e.relayForwarded.Add(1)
		} else {
			// Seamless backward compatibility: if a legacy 1-hop node replies via FrameRelayCtrlForward
			// to a remote peer reachable only via multi-hop, forward it along FrameMultiHopCtrl!
			e.forwardLegacyRelayCtrlMultiHop(fromPub, destPub, noisePkt)
		}

	case FrameMultiHopCtrl:
		if !viaRelay.IsZero() {
			return
		}
		e.handleMultiHopCtrl(fromPub, frame)

	case FrameRelayCtrlDeliver:
		_, origSrcPub, noisePkt, err := decodeRelayFrame(frame)
		if err != nil || origSrcPub == e.wgMgr.PublicKey() || len(noisePkt) == 0 {
			return
		}
		// Dispatch end-to-end PQ handshake/transport packet originating from origSrcPub via relay fromPub.
		// Offload heavy relayed PQ handshakes to bounded worker pool so udpReadLoop stays non-blocking!
		if noisePkt[0] == crypto.PacketTransportData {
			e.handleNoisePacket(nil, fromPub, origSrcPub, noisePkt)
		} else {
			if noisePkt[0] == crypto.PacketPQInit && e.cfg.PQRekeyIntv >= 30*time.Second {
				now := time.Now()
				e.mu.Lock()
				ps, ok := e.peers[origSrcPub]
				dropRace := ok && ps.relayedSession != nil &&
					ps.relayedSession.viaRelay != fromPub &&
					e.isRelayedSessionHealthyLocked(ps, now) &&
					!ps.lastPQRekey.IsZero() && now.Sub(ps.lastPQRekey) < 10*time.Second
				e.mu.Unlock()
				if dropRace {
					return
				}
			}
			pktCopy := append([]byte(nil), noisePkt...)
			relayCopy := fromPub
			srcPubCopy := origSrcPub
			e.submitHandshakeTask(func() {
				e.handleNoisePacket(nil, relayCopy, srcPubCopy, pktCopy)
			})
		}

	case FrameDirectWG:
		if len(frame) <= 1 || !viaRelay.IsZero() {
			return
		}
		if _, ok := e.reg.GetByPubKey(fromPub.Base64()); !ok {
			return
		}
		// Peer sent opaque WireGuard datagram over our NAT-punched direct UDP Noise session!
		localProxyEP, err := e.relays.GetOrCreate(fromPub)
		switchedToDirectNAT := false
		e.mu.Lock()
		ps := e.getOrCreatePeerLocked(fromPub)
		if ps == nil {
			e.mu.Unlock()
			return
		}
		// Never clobber an active direct-tls session with a legacy FrameDirectWG packet (UDP or TLS),
		// and never downgrade an active healthy LAN link whose native kernel WG is proven working.
		now := time.Now()
		if tlsChanID != "" || ps.linkMode == "direct-tls" || (ps.directSession != nil && ps.directSession.tlsChannelID != "") {
			e.mu.Unlock()
			if tlsChanID != "" {
				_ = e.relays.InjectFromRelay(fromPub, frame[1:])
			}
			return
		}
		curHealthyLAN := ps.directSession != nil && ps.directSession.tlsChannelID == "" && e.isPrivateLANAddr(ps.directSession.remoteAddr) &&
			now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak == 0
		ws, hasWG := e.wgStatsCache[fromPub.Base64()]
		// WireGuard rekeys every 120s on next keepalive (25s), so healthy idle LAN tunnels
		// routinely reach 120-150s between handshakes; use 3m (matching lanPassiveRoaming).
		nativeWGProven := hasWG && ws.Endpoint != "" && !isLoopbackEndpoint(ws.Endpoint) &&
			!ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) < 3*time.Minute
		blockLANDowngrade := curHealthyLAN && !e.localNativeWGBlocked && !ps.nativeWGUnavailable && nativeWGProven
		allowFromRelay := e.allowDirectNATFromRelayLocked(ps, now)
		if !blockLANDowngrade && allowFromRelay {
			if ps.linkMode != "direct-nat" {
				prevMode := ps.linkMode
				ps.linkMode = "direct-nat"
				ps.activeRelay = crypto.Key{}
				ps.lastLinkSwitch = now
				ps.linkSwitchCount++
				e.resetDataPlaneProgressLocked(ps, ws, hasWG, now)
				e.recordPeerDirectNATBackoffLocked(ps, prevMode, now)
				switchedToDirectNAT = true
			}
			if err == nil && localProxyEP != "" {
				ps.activeEndpoint = localProxyEP
			}
		}
		e.mu.Unlock()
		if switchedToDirectNAT && err == nil && localProxyEP != "" {
			_ = e.wgMgr.SetPeerEndpoint(fromPub.Base64(), localProxyEP)
			e.triggerWGSync()
		}
		_ = e.relays.InjectFromRelay(fromPub, frame[1:])
	}
}

func (e *Engine) handleControlMsg(fromPub crypto.Key, fromPQID crypto.Key, src *net.UDPAddr, viaRelay crypto.Key, msg *ControlMsg) {
	e.handleControlMsgOn(fromPub, fromPQID, src, "", viaRelay, msg)
}

func (e *Engine) handleControlMsgOn(fromPub crypto.Key, fromPQID crypto.Key, src *net.UDPAddr, tlsChanID string, viaRelay crypto.Key, msg *ControlMsg) {
	// Accept ObservedAddress from direct non-LAN peers (over UDP or direct REALITY-PSK TLS)
	// and allow a node to hold multiple simultaneous public IPs (multi-WAN, CGNAT, PBR, or
	// transparent UDP forwarders) WITHOUT triggering public-ip-changed roaming teardowns!
	// Real network switches are handled by local-iface-changed, uplink-recovered, and the NAT
	// blackhole canary. Keep e.observedEndpoint aligned with non-excessive-latency paths so a
	// slow secondary route never overwrites a fast primary observed endpoint.
	directNonLAN := viaRelay.IsZero() && ((src != nil && !e.isPrivateLANIP(src.IP)) || tlsChanID != "")
	if msg.ObservedAddress != "" && directNonLAN {
		if cleanObs, ok := registry.ValidateEndpoint(msg.ObservedAddress); ok {
			if ap, err := netip.ParseAddrPort(cleanObs); err == nil && (isPublicGlobalIPv4(ap.Addr()) || e.cfg.AllowPrivateDiscovery) {
				newPubIP := ap.Addr().Unmap().String()
				nowObs := time.Now()
				e.mu.Lock()
				obsPS := e.peers[fromPub]
				if e.observedPublicIPs == nil {
					e.observedPublicIPs = make(map[string]time.Time)
				}
				if len(e.observedPublicIPs) >= 32 {
					for k, ts := range e.observedPublicIPs {
						if nowObs.Sub(ts) > 30*time.Minute {
							delete(e.observedPublicIPs, k)
						}
					}
				}
				if len(e.observedPublicIPs) < 32 {
					e.observedPublicIPs[newPubIP] = nowObs
				}
				srcExcessive := false
				strayNonPrimaryUDP := false
				if obsPS != nil {
					if dp := obsPS.directPaths[directPathKey(src, tlsChanID)]; dp != nil {
						srcExcessive = e.isDirectPathExcessiveLatencyLocked(obsPS, dp, nowObs)
					}
					if tlsChanID == "" && src != nil {
						activeTLS := e.hasHealthyTLSPathLocked(obsPS, nowObs) ||
							(obsPS.directSession != nil && obsPS.directSession.tlsChannelID != "" &&
								nowObs.Sub(obsPS.lastDirectPong) < e.peerDirectPongTimeoutLocked(obsPS))
						if activeTLS && obsPS.directSession != nil && obsPS.directSession.tlsChannelID != "" &&
							(e.isOutboundPublicTLSChan(obsPS.directSession.tlsChannelID) ||
								(obsPS.remoteCtrlPort > 0 && uint16(src.Port) != obsPS.remoteCtrlPort)) {
							strayNonPrimaryUDP = true
						}
						// Also ignore non-primary competing UDP paths when this peer already has
						// a different alive primary UDP path (e.g. slower secondary public IP or
						// transparent forwarder must not overwrite ObservedEndpoint).
						if !strayNonPrimaryUDP && obsPS.directSession != nil && obsPS.directSession.tlsChannelID == "" {
							primKey := directPathKeyForSession(obsPS.directSession)
							srcKey := directPathKey(src, "")
							if primKey != "" && srcKey != "" && srcKey != primKey {
								if primDP := obsPS.directPaths[primKey]; primDP != nil && e.isDirectPathAliveLocked(obsPS, primDP, nowObs) {
									strayNonPrimaryUDP = true
								}
							}
						}
					}
				}
				obsStale := e.observedEndpoint == "" || e.observedEndpointAt.IsZero() || nowObs.Sub(e.observedEndpointAt) > observedEndpointStaleTTL
				// On static-port / public nodes where a fresh observedEndpoint already matches
				// our local ControlPort, do not let a foreign-port observation (e.g. CGNAT
				// mirror or asymmetric forwarder) overwrite the primary observedEndpoint.
				preserveStaticPort := false
				if !obsStale && e.cfg.ControlPort > 0 && e.observedEndpoint != "" {
					if curAP, errCur := netip.ParseAddrPort(e.observedEndpoint); errCur == nil &&
						curAP.Port() == e.cfg.ControlPort && ap.Port() != e.cfg.ControlPort {
						preserveStaticPort = true
					}
				}
				if obsStale || (!srcExcessive && !strayNonPrimaryUDP && !preserveStaticPort) {
					e.observedEndpoint = cleanObs
					e.observedEndpointAt = nowObs
				}
				e.mu.Unlock()
			}
		}
	}

	// Merge any reported occupied IPs (strictly validated within subnet, per-peer bounded) for smallest-free-IP discovery
	if len(msg.OccupiedIPs) > 0 {
		e.mu.Lock()
		e.recordOccupiedIPsLocked(fromPub, msg.OccupiedIPs)
		e.signalDiscoveredLocked()
		e.mu.Unlock()
	}

	switch msg.Type {
	case MsgRegister:
		// Peer may send an empty IP while in initial discovery phase (just asking for occupied IPs)
		if msg.IP == "" {
			e.sendControlToPeer(fromPub, &ControlMsg{
				Type:            MsgRegisterAck,
				OccupiedIPs:     e.reg.OccupiedIPs(),
				ObservedAddress: addrStr(src),
			})
			return
		}

		// Strictly validate Hostname at entry layer (reject INI injection / CR / LF / control chars!)
		if msg.Hostname != "" && !registry.ValidateHostname(msg.Hostname) {
			log.Printf("[registry] REJECTED registration from peer=%s: invalid hostname", fromPub.Short())
			e.sendControlToPeer(fromPub, &ControlMsg{
				Type:            MsgRegisterReject,
				IP:              msg.IP,
				Reason:          registry.ErrInvalidHostname.Error(),
				OccupiedIPs:     e.reg.OccupiedIPs(),
				ObservedAddress: addrStr(src),
			})
			return
		}

		// Compute peer's direct WireGuard endpoint (only when peer is LAN or non-NAT public;
		// NEVER guess unreachable <nat_wan_ip>:51820 for port-translating NAT peers!)
		directWGEP := ""
		ctrlEP := ""
		if src != nil && viaRelay.IsZero() {
			ctrlEP = src.String()
			srcIsLAN := e.isPrivateLANIP(src.IP)
			srcBehindNAT := !srcIsLAN && msg.ControlPort > 0 && uint16(src.Port) != msg.ControlPort
			if msg.WGPort > 0 && !srcBehindNAT && !e.localNativeWGBlocked && !msg.NativeWGUnavailable {
				directWGEP = fmt.Sprintf("%s:%d", src.IP.To4().String(), msg.WGPort)
			}
		}

		// Unconditionally enforce any user-configured 32-byte --peer-pq-key IP pin using the
		// cryptographically authenticated session's RemotePQKeyID (NEVER mutable ps.pqKeyID, NEVER skip zero!).
		if err := e.pqStore.CheckIPPin(msg.IP, fromPQID); err != nil {
			log.Printf("[registry] REJECTED registration from peer=%s host=%s for ip=%s: %v",
				fromPub.Short(), msg.Hostname, msg.IP, err)
			e.sendControlToPeer(fromPub, &ControlMsg{
				Type:            MsgRegisterReject,
				IP:              msg.IP,
				Reason:          err.Error(),
				OccupiedIPs:     e.reg.OccupiedIPs(),
				ObservedAddress: addrStr(src),
			})
			return
		}

		changed, ownerPub, err := e.reg.Register(msg.IP, fromPub, msg.Hostname, msg.WGPort, directWGEP, ctrlEP, false)
		if err != nil {
			log.Printf("[registry] REJECTED registration from peer=%s host=%s for ip=%s: %v",
				fromPub.Short(), msg.Hostname, msg.IP, err)
			e.sendControlToPeer(fromPub, &ControlMsg{
				Type:            MsgRegisterReject,
				IP:              msg.IP,
				Reason:          err.Error(),
				OwnerPubKey:     ownerPub,
				OccupiedIPs:     e.reg.OccupiedIPs(),
				ObservedAddress: addrStr(src),
			})
			return
		}
		if !fromPQID.IsZero() {
			if err := e.reg.BindPQKeyID(fromPub, fromPQID); err != nil {
				log.Printf("[registry] REJECTED PQKeyID change for peer=%s ip=%s: %v", fromPub.Short(), msg.IP, err)
				return
			}
			e.pqStore.PinWGPub(fromPub, fromPQID)
		}

		var lanToDial []string
		e.mu.Lock()
		ps := e.getOrCreatePeerLocked(fromPub)
		if ps == nil {
			e.mu.Unlock()
			return
		}
		ps.ip = msg.IP
		ps.hostname = msg.Hostname
		ps.peerPowerSave = msg.PowerSave
		if msg.PowerSave {
			// Immediately purge this battery-saver leaf from all relay candidate tables & LSA edges
			// so no peer tries to route traffic through a non-relaying mobile/tablet device.
			for _, other := range e.peers {
				if other != nil && other.relayCandidates != nil {
					delete(other.relayCandidates, fromPub)
				}
			}
			if lsa, okL := e.lsas[fromPub]; okL && lsa != nil {
				lsa.allowRelay = false
				lsa.edges = nil
			}
		}
		if msg.RawWGCap {
			ps.rawWGCap = true
		}
		if msg.MultiHopCap {
			ps.multiHopCap = true
		}
		ps.nativeWGUnavailable = msg.NativeWGUnavailable
		if msg.WGSymmetricNAT {
			ps.wgSymmetricNAT = true
		}
		if msg.ObservedWGEndpoint != "" && !msg.WGSymmetricNAT && e.isPublicWANEndpoint(msg.ObservedWGEndpoint) {
			e.recordPeerObservedWGEPLocked(ps, fromPub, msg.ObservedWGEndpoint)
		}
		if msg.WGPort > 0 {
			ps.wgPort = msg.WGPort
		}
		if msg.ControlPort > 0 {
			ps.remoteCtrlPort = msg.ControlPort
		}
		// Authoritative direct Register/RegisterAck from the peer itself refreshes/replaces its TLS endpoints
		// (so decommissioned ports expire immediately); relayed Register still merges with TTL.
		if viaRelay.IsZero() || len(msg.TLSEndpoints) > 0 || msg.TLSSNI != "" {
			e.mergeTLSEndpointsLocked(ps, msg.TLSEndpoints, msg.TLSSNI, viaRelay.IsZero())
		}
		if len(msg.LANEndpoints) > 0 {
			added := e.mergeLANEndpointsLocked(ps, msg.LANEndpoints)
			curHealthyLAN := ps.directSession != nil && e.isPrivateLANAddr(ps.directSession.remoteAddr) &&
				time.Since(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak == 0
			if !curHealthyLAN && !e.cfg.DisableDirect && len(added) > 0 {
				lanToDial = added
			}
		}
		if ctrlEP != "" {
			nowRegEP := time.Now()
			curHealthyLAN := ps.directSession != nil && e.isPrivateLANAddr(ps.directSession.remoteAddr) &&
				nowRegEP.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak == 0
			if src != nil && !e.isPrivateLANIP(src.IP) {
				bestUDP := e.bestNonLANUDPPathLocked(ps, nowRegEP)
				if ps.wanEndpoint == "" || bestUDP == nil || sameEndpointHost(ps.wanEndpoint, ctrlEP) ||
					(bestUDP.remoteAddr != nil && bestUDP.remoteAddr.String() == ctrlEP) {
					if ps.wanEndpoint != ctrlEP {
						delete(e.candidateFails, ctrlEP)
						ps.directRecoveryFails = 0
					}
					ps.wanEndpoint = ctrlEP
				}
			}
			if (src != nil && e.isPrivateLANIP(src.IP)) || !curHealthyLAN {
				bestUDP := e.bestNonLANUDPPathLocked(ps, nowRegEP)
				if (src != nil && e.isPrivateLANIP(src.IP)) || ps.controlEndpoint == "" || bestUDP == nil ||
					sameEndpointHost(ps.controlEndpoint, ctrlEP) || (bestUDP.remoteAddr != nil && bestUDP.remoteAddr.String() == ctrlEP) {
					if ps.controlEndpoint != ctrlEP {
						delete(e.candidateFails, ctrlEP)
						ps.directRecoveryFails = 0
					}
					ps.controlEndpoint = ctrlEP
				}
			}
			if ps.directSession != nil && e.isOutboundPublicTLSChan(ps.directSession.tlsChannelID) {
				ps.peerBehindNAT = false
				ps.lanBehindNAT = false
			} else if src != nil && e.isPrivateLANIP(src.IP) {
				ps.peerBehindNAT = false
				if ps.remoteCtrlPort > 0 {
					ps.lanBehindNAT = uint16(src.Port) != ps.remoteCtrlPort
				}
			} else if src != nil && ps.remoteCtrlPort > 0 {
				ps.peerBehindNAT = uint16(src.Port) != ps.remoteCtrlPort
				ps.lanBehindNAT = false
			}
		}
		ps.lastSeen = time.Now()
		// If peer arrived via relay only and direct is unavailable, immediately put it in relay mode!
		enteredRelay := false
		var enteredRelayPath []crypto.Key
		needDirectNAT := false
		needDirectTLS := false
		if !viaRelay.IsZero() && (ps.directSession == nil || e.cfg.DisableDirect) {
			nowReg := time.Now()
			// Never let a periodic MsgRegister arriving on an older relayed control session hijack an
			// already-active healthy relay path (e.g. after OPTIMIZE relay migrated data plane to a faster relay).
			curRelayPath := ps.activeRelayPath
			if len(curRelayPath) == 0 && !ps.activeRelay.IsZero() {
				curRelayPath = []crypto.Key{ps.activeRelay}
			}
			curRelayHealthy := ps.linkMode == "relay" && len(curRelayPath) > 0 && e.isRelayPathHealthyLocked(fromPub, curRelayPath, nowReg)
			if !curRelayHealthy {
				ps.linkMode = "relay"
				ps.activeRelay = viaRelay
				wsReg, okWS := e.wgStatsCache[fromPub.Base64()]
				e.resetRelayProgressLocked(ps, wsReg, okWS, nowReg)
				if ent, okIn := e.inboundMultiHopPaths[fromPub]; okIn && nowReg.Sub(ent.lastSeen) <= inboundMultiHopTTL && len(ent.relays) >= 1 && ent.relays[0] == viaRelay {
					ps.activeRelayPath = cloneKeySlice(ent.relays)
				} else {
					ps.activeRelayPath = []crypto.Key{viaRelay}
				}
				enteredRelayPath = cloneKeySlice(ps.activeRelayPath)
				enteredRelay = true
			}
		} else if viaRelay.IsZero() && tlsChanID != "" && ps.directSession != nil && ps.directSession.tlsChannelID == tlsChanID &&
			ps.linkMode != "direct-tls" {
			// Never let a periodic MsgRegister override an active healthy relay, a freshly entered
			// relay still warming up its circuit, or a direct-tls path currently in stall backoff;
			// probeAndEvaluateLinks("relay") owns directBeatsRelay and post-backoff recovery.
			nowRegCheck := time.Now()
			curRelayPath := ps.activeRelayPath
			if len(curRelayPath) == 0 && !ps.activeRelay.IsZero() {
				curRelayPath = []crypto.Key{ps.activeRelay}
			}
			relayHealthy := len(curRelayPath) > 0 && e.isRelayPathHealthyLocked(fromPub, curRelayPath, nowRegCheck)
			relayWarmup := !ps.relayEnteredAt.IsZero() && nowRegCheck.Sub(ps.relayEnteredAt) < 20*time.Second
			tlsInBackoff := nowRegCheck.Before(ps.directTLSFailedUntil)
			keepDualDirectNAT := ps.linkMode == "direct-nat" &&
				isLoopbackEndpoint(ps.activeEndpoint) &&
				e.isDualDirectActiveLocked(ps, nowRegCheck)
			if !keepDualDirectNAT && (ps.linkMode != "relay" || (!relayHealthy && !e.isRelayedSessionHealthyLocked(ps, nowRegCheck) && !relayWarmup && !tlsInBackoff)) {
				needDirectTLS = true
			}
		} else if viaRelay.IsZero() && tlsChanID == "" && ps.directSession != nil && ps.directSession.tlsChannelID == "" && (e.localNativeWGBlocked || ps.nativeWGUnavailable) &&
			(ps.linkMode == "" || ps.linkMode == "direct") {
			needDirectNAT = true
		}
		e.recordOccupiedIPsLocked(fromPub, []string{msg.IP})
		e.signalDiscoveredLocked()
		e.mu.Unlock()

		if enteredRelay {
			e.requestRelayCircuitPath(enteredRelayPath, fromPub)
		} else if needDirectTLS {
			if localProxyEP, err := e.relays.GetOrCreate(fromPub); err == nil {
				now := time.Now()
				e.mu.Lock()
				if ps2, ok := e.peers[fromPub]; ok && ps2.directSession != nil && ps2.directSession.tlsChannelID == tlsChanID && ps2.linkMode != "direct-tls" {
					ws2, hasWG2 := e.wgStatsCache[fromPub.Base64()]
					ps2.linkMode = "direct-tls"
					ps2.activeRelay = crypto.Key{}
					ps2.activeRelayPath = nil
					ps2.activeEndpoint = localProxyEP
					e.resetDataPlaneProgressLocked(ps2, ws2, hasWG2, now)
					ps2.lastLinkSwitch = now
					ps2.linkSwitchCount++
					log.Printf("[link] peer=%s (%s) SWITCH -> direct-tls (proxy=%s, chan=%s)",
						fromPub.Short(), ps2.ip, localProxyEP, ps2.directSession.tlsChannelID)
				}
				e.mu.Unlock()
				_ = e.wgMgr.SetPeerEndpoint(fromPub.Base64(), localProxyEP)
				e.triggerWGSync()
			}
		} else if needDirectNAT {
			if localProxyEP, err := e.relays.GetOrCreate(fromPub); err == nil {
				now := time.Now()
				e.mu.Lock()
				if ps2, ok := e.peers[fromPub]; ok && (ps2.linkMode == "" || ps2.linkMode == "direct") {
					ws2, hasWG2 := e.wgStatsCache[fromPub.Base64()]
					ps2.linkMode = "direct-nat"
					ps2.activeRelay = crypto.Key{}
					ps2.activeEndpoint = localProxyEP
					e.resetDataPlaneProgressLocked(ps2, ws2, hasWG2, now)
					ps2.lastLinkSwitch = now
					ps2.linkSwitchCount++
					log.Printf("[link] peer=%s (%s) SWITCH direct -> direct-nat (endpoint=%s, reason=native_wg_unavailable)",
						fromPub.Short(), ps2.ip, localProxyEP)
				}
				e.mu.Unlock()
				_ = e.wgMgr.SetPeerEndpoint(fromPub.Base64(), localProxyEP)
				e.triggerWGSync()
				if e.localNativeWGBlocked {
					e.sendControlToPeer(fromPub, &ControlMsg{Type: MsgLinkHint, LinkMode: "direct-nat"})
				}
			}
		}

		for _, lep := range lanToDial {
			ep := lep
			e.submitHandshakeTask(func() {
				e.dialCandidateAddress(ep, "lan-register")
			})
		}

		if changed {
			e.peerListVer.Add(1)
			log.Printf("[registry] REGISTERED peer=%s host=%s ip=%s direct_ep=%s (via_relay=%v)",
				fromPub.Short(), msg.Hostname, msg.IP, directWGEP, !viaRelay.IsZero())
			e.triggerWGSync()
		}

		var observedPeerWGEP string
		var ackPSKTag string
		var directAckPkt []byte
		var directAckAddr *net.UDPAddr
		var directAckTLSChan string
		e.mu.Lock()
		if !e.isLocalBehindNATLocked() {
			if ws, ok := e.wgStatsCache[fromPub.Base64()]; ok && e.isPublicWANEndpoint(ws.Endpoint) &&
				!ws.LatestHandshake.IsZero() && time.Since(ws.LatestHandshake) < 3*time.Minute {
				observedPeerWGEP = ws.Endpoint
			}
		}
		if ps, ok := e.peers[fromPub]; ok {
			ackPSKTag = wgPSKTag(ps.wgPairPSK)
		}
		ackMsg := &ControlMsg{
			Type:                MsgRegisterAck,
			IP:                  msg.IP,
			OccupiedIPs:         e.reg.OccupiedIPs(),
			ObservedAddress:     addrStr(src),
			ObservedWGEndpoint:  observedPeerWGEP,
			RawWGCap:            true,
			MultiHopCap:         true,
			NativeWGUnavailable: e.localNativeWGBlocked,
			WGPSKTag:            ackPSKTag,
		}
		// Reply directly on the exact incoming directPath session when available so two-phase
		// WGPairPSK commit finishes in 1 RTT even when this path is standby on the responder!
		if viaRelay.IsZero() && (src != nil || tlsChanID != "") {
			if ps, ok := e.peers[fromPub]; ok {
				var matchedSess *crypto.TransportSession
				pathKey := directPathKey(src, tlsChanID)
				if ps.directPaths != nil && pathKey != "" {
					if dp := ps.directPaths[pathKey]; dp != nil && dp.session != nil && dp.session.sess != nil && !dp.session.sess.IsExpired() {
						matchedSess = dp.session.sess
					}
				}
				if matchedSess == nil && ps.directSession != nil && ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() {
					if tlsChanID != "" {
						if ps.directSession.tlsChannelID == tlsChanID {
							matchedSess = ps.directSession.sess
						}
					} else if ps.directSession.tlsChannelID == "" {
						matchedSess = ps.directSession.sess
					}
				}
				if matchedSess != nil {
					if frame, err := encodeControlFrame(ackMsg); err == nil {
						directAckPkt = matchedSess.Encrypt(frame)
						if tlsChanID != "" {
							directAckTLSChan = tlsChanID
						} else {
							directAckAddr = src
						}
					}
				}
			}
		}
		e.mu.Unlock()

		if len(directAckPkt) > 0 && (directAckAddr != nil || directAckTLSChan != "") {
			e.sendDirectCtrl(directAckAddr, directAckTLSChan, directAckPkt)
		} else {
			e.sendControlToPeer(fromPub, ackMsg)
		}

	case MsgRegisterAck:
		e.mu.Lock()
		obsTrusted := false
		if ps, ok := e.peers[fromPub]; ok {
			if msg.RawWGCap {
				ps.rawWGCap = true
			}
			if msg.MultiHopCap {
				ps.multiHopCap = true
			}
			ps.nativeWGUnavailable = msg.NativeWGUnavailable
			if msg.IP != "" && msg.IP == e.localIP.String() {
				e.localPeerAckCount++
				e.localIPLocked = true
				ps.registeredAcked = true
			}
			obsTrusted = viaRelay.IsZero() && !ps.peerBehindNAT && src != nil && !e.isPrivateLANIP(src.IP)
		}
		if obsTrusted && msg.ObservedWGEndpoint != "" && e.isPublicWANEndpoint(msg.ObservedWGEndpoint) {
			e.recordSelfObservedWGEPLocked(fromPub, msg.ObservedWGEndpoint)
		}
		e.mu.Unlock()

	case MsgRegisterReject:
		log.Printf("[registry] peer=%s REJECTED our IP %s: %s", fromPub.Short(), msg.IP, msg.Reason)
		e.mu.Lock()
		e.recordOccupiedIPsLocked(fromPub, msg.OccupiedIPs)
		canReassign := !e.cfg.StrictIP && e.cfg.PinnedIP == "" && e.localPeerAckCount == 0
		oldIP := e.localIP
		extra := e.collectOccupiedIPsLocked(1)
		extraQuorum := e.collectOccupiedIPsLocked(2)
		e.mu.Unlock()

		if canReassign && oldIP.IsValid() && msg.IP == oldIP.String() {
			// Automatically pick the NEXT SMALLEST free IP and re-register to ALL peers!
			nextIP, err := e.reg.SmallestFreeIP(extra)
			if errors.Is(err, registry.ErrNoFreeIP) {
				nextIP, err = e.reg.SmallestFreeIP(extraQuorum)
			}
			if err != nil {
				log.Printf("[registry] failed to select replacement free IP: %v", err)
				return
			}
			if err := e.reg.ReassignLocalIP(oldIP.String(), nextIP.String(), e.wgMgr.PublicKey(), e.cfg.Hostname, e.wgMgr.ListenPort()); err != nil {
				log.Printf("[registry] failed to reassign local IP %s -> %s: %v", oldIP, nextIP, err)
				return
			}
			e.mu.Lock()
			e.localIP = nextIP
			e.mu.Unlock()
			e.wgMgr.SetLocalIP(nextIP)
			log.Printf("[registry] conflict auto-resolved: reassigned local IP %s -> %s (smallest free IP)", oldIP, nextIP)
			e.triggerWGSync()
			e.broadcastRegisterToAllPeers()
		}

	case MsgPeerExchange:
		peersSlice := msg.Peers
		if len(peersSlice) > 32 {
			peersSlice = peersSlice[:32]
		}
		e.mu.Lock()
		if len(msg.LSAs) > 0 {
			e.ingestLSAsFromLocked(fromPub, msg.LSAs, time.Now())
		}
		gossipIPs := make([]string, 0, len(peersSlice))
		for _, gp := range peersSlice {
			if gp.IP != "" {
				gossipIPs = append(gossipIPs, gp.IP)
			}
		}
		e.recordOccupiedIPsLocked(fromPub, gossipIPs)
		e.signalDiscoveredLocked()
		fromPS := e.peers[fromPub]
		fromIsPublicObserver := fromPS != nil && !fromPS.peerBehindNAT && viaRelay.IsZero() && src != nil && !e.isPrivateLANIP(src.IP)
		e.mu.Unlock()

		for _, gp := range peersSlice {
			pk, err := crypto.ParseKey(gp.PublicKey)
			if err != nil || pk.IsZero() || pk == e.wgMgr.PublicKey() {
				continue
			}

			// Strictly validate gossip ControlEndpoint via netip.ParseAddrPort (no DNS, no CR/LF, no loopback in prod!)
			cleanCtrlEP := ""
			if gp.ControlEndpoint != "" {
				if ap, ok := e.parsePeerControlEndpoint(gp.ControlEndpoint); ok {
					cleanCtrlEP = ap.String()
				}
			}
			cleanHost := ""
			if gp.Hostname != "" && registry.ValidateHostname(gp.Hostname) {
				cleanHost = gp.Hostname
			}

			var lanToDial []string
			e.mu.Lock()
			ps := e.getOrCreatePeerLocked(pk)
			if ps == nil {
				e.mu.Unlock()
				continue
			}
			if gp.RawWGCap {
				ps.rawWGCap = true
			}
			if gp.MultiHopCap {
				ps.multiHopCap = true
			}
			if fromIsPublicObserver && gp.ObservedWGEndpoint != "" && e.isPublicWANEndpoint(gp.ObservedWGEndpoint) {
				e.recordPeerObservedWGEPLocked(ps, fromPub, gp.ObservedWGEndpoint)
			}
			if cleanHost != "" && ps.hostname == "" {
				ps.hostname = cleanHost
			}
			if gp.WGPort > 0 && ps.wgPort == 0 {
				ps.wgPort = gp.WGPort
			}
			directHealthy := ps.directSession != nil && time.Since(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 3
			cleanCtrlIsLAN := false
			if cleanCtrlEP != "" {
				if ap, err := netip.ParseAddrPort(cleanCtrlEP); err == nil {
					ip4 := ap.Addr().As4()
					cleanCtrlIsLAN = e.isPrivateLANIP(net.IP(ip4[:]))
				}
			}
			// Never let a remote peer's local LAN view (e.g. 192.168.1.4:51821) overwrite a public WAN controlEndpoint!
			if cleanCtrlEP != "" && cleanCtrlIsLAN && !e.cfg.AllowPrivateDiscovery && ps.controlEndpoint != "" {
				if curAP, err := netip.ParseAddrPort(ps.controlEndpoint); err == nil && isPublicGlobalIPv4(curAP.Addr()) {
					if added := e.mergeLANEndpointsLocked(ps, []string{cleanCtrlEP}); len(added) > 0 {
						lanToDial = append(lanToDial, added...)
					}
					cleanCtrlEP = ""
				}
			}
			if cleanCtrlEP != "" && (ps.controlEndpoint == "" || (!directHealthy && cleanCtrlEP != ps.controlEndpoint)) {
				// Only reset backoff when the peer's actual IPv4 host changed (e.g. cellular <-> Wi-Fi),
				// NOT when multiple gossip observers report different symmetric-NAT ports on the same IP!
				if ps.controlEndpoint != "" && !sameEndpointHost(ps.controlEndpoint, cleanCtrlEP) {
					delete(e.candidateFails, cleanCtrlEP)
					ps.directRecoveryFails = 0
					ps.lastDirectAttempt = time.Time{}
				}
				// If multiple ports on this exact IP already failed (symmetric NAT), keep current controlEndpoint
				// instead of thrashing between observer-specific NAT ports on every 10s gossip cycle.
				symNATPortSpray := false
				if ap, err := netip.ParseAddrPort(cleanCtrlEP); err == nil && sameEndpointHost(ps.controlEndpoint, cleanCtrlEP) && e.failedPortsForIPLocked(ap.Addr().String()) >= 2 {
					symNATPortSpray = true
				}
				if !symNATPortSpray {
					ps.controlEndpoint = cleanCtrlEP
				}
			}
			if len(gp.TLSEndpoints) > 0 || gp.TLSSNI != "" {
				e.mergeTLSEndpointsLocked(ps, gp.TLSEndpoints, gp.TLSSNI, false)
			}
			if len(gp.LANEndpoints) > 0 {
				added := e.mergeLANEndpointsLocked(ps, gp.LANEndpoints)
				curHealthyLAN := ps.directSession != nil && e.isPrivateLANAddr(ps.directSession.remoteAddr) &&
					time.Since(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak == 0
				if !curHealthyLAN && !e.cfg.DisableDirect && len(added) > 0 {
					lanToDial = added
				}
			}
			if gp.DirectReachable && viaRelay.IsZero() {
				if gp.DirectRTTMs > 0 {
					lossBP := clampLossBP(gp.DirectLossBP)
					lossFastBP := clampLossBP(gp.DirectLossFastBP)
					lossSlowBP := clampLossBP(gp.DirectLossSlowBP)
					if lossBP > 0 && lossFastBP == 0 && lossSlowBP == 0 {
						lossFastBP = lossBP
						lossSlowBP = lossBP
					}
					ps.relayCandidates[fromPub] = relayCandidate{
						rttMs:      gp.DirectRTTMs,
						lossBP:     lossBP,
						lossFastBP: lossFastBP,
						lossSlowBP: lossSlowBP,
						bwFastBps:  gp.DirectBwFastBps,
						bwSlowBps:  gp.DirectBwSlowBps,
						lastSeen:   time.Now(),
					}
				}
			} else if !gp.DirectReachable {
				// Peer explicitly reports it does NOT have a healthy direct path to `pk`:
				// immediately revoke it as a relay candidate so we never blackhole traffic through a 2-hop relay loop!
				delete(ps.relayCandidates, fromPub)
			}
			gossipIPBlocked := false
			if cleanCtrlEP != "" {
				if ap, err := netip.ParseAddrPort(cleanCtrlEP); err == nil && e.failedPortsForIPLocked(ap.Addr().String()) >= 2 {
					gossipIPBlocked = true
				}
			}
			needDirect := !directHealthy && cleanCtrlEP != "" && !e.cfg.DisableDirect && !gossipIPBlocked &&
				(ps.lastDirectAttempt.IsZero() || !e.isRelayedSessionHealthyLocked(ps, time.Now()))
			// CRITICAL: Only stamp ps.lastRelayedAttempt when gossip will ACTUALLY invoke initiateRelayedHandshake!
			// Previously, stamping lastRelayedAttempt unconditionally every 4-10s when cleanCtrlEP != "" (Symmetric NAT)
			// permanently starved probeAndEvaluateLinks()'s 15s flatRelayedRetryInterval, locking peers in pq=pending forever!
			needRelayed := !directHealthy && ps.relayedSession == nil && gp.DirectReachable && viaRelay.IsZero() &&
				(e.cfg.DisableDirect || cleanCtrlEP == "" || gossipIPBlocked) &&
				time.Since(ps.lastRelayedAttempt) > 4*time.Second
			if needRelayed {
				ps.lastRelayedAttempt = time.Now()
			}
			e.mu.Unlock()

			// 0. Always prefer LAN direct endpoints when available!
			for _, lep := range lanToDial {
				ep := lep
				e.submitHandshakeTask(func() {
					e.dialCandidateAddress(ep, "lan-gossip")
				})
			}
			// 1. Try direct Peer Discovery connection (NAT hole punch / direct mesh)
			if needDirect {
				ep := cleanCtrlEP
				e.submitHandshakeTask(func() {
					e.dialCandidateAddress(ep, "gossip")
				})
			}
			// 2. If direct is disabled, unknown, or IP-blocked (Symmetric NAT), immediately initiate PQ handshake via Relay!
			if needRelayed {
				targetPK := pk
				relayPK := fromPub
				e.submitHandshakeTask(func() {
					e.initiateRelayedHandshake(targetPK, relayPK)
				})
			}
		}

	case MsgLinkHint:
		// Authenticated peer requests synchronized direct-nat fallback over encrypted PQ control channel.
		// Strictly require UDP transport match so a stray UDP MsgLinkHint never clobbers an active direct-tls session!
		if msg.LinkMode == "direct-nat" && viaRelay.IsZero() && tlsChanID == "" {
			if _, ok := e.reg.GetByPubKey(fromPub.Base64()); !ok {
				return
			}
			localProxyEP, err := e.relays.GetOrCreate(fromPub)
			switched := false
			e.mu.Lock()
			if ps, ok := e.peers[fromPub]; ok && ps.directSession != nil && ps.directSession.tlsChannelID == "" {
				now := time.Now()
				curHealthyLAN := e.isPrivateLANAddr(ps.directSession.remoteAddr) &&
					now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak == 0
				ws, hasWG := e.wgStatsCache[fromPub.Base64()]
				nativeWGProven := hasWG && ws.Endpoint != "" && !isLoopbackEndpoint(ws.Endpoint) &&
					!ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) < 3*time.Minute
				blockLANDowngrade := curHealthyLAN && !e.localNativeWGBlocked && !ps.nativeWGUnavailable && nativeWGProven
				directCtrlHealthy := now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4
				allowFromRelay := e.allowDirectNATFromRelayLocked(ps, now)
				if !blockLANDowngrade && directCtrlHealthy && allowFromRelay {
					if ps.linkMode != "direct-nat" {
						prevMode := ps.linkMode
						ps.linkMode = "direct-nat"
						ps.activeRelay = crypto.Key{}
						ps.lastLinkSwitch = now
						ps.linkSwitchCount++
						e.resetDataPlaneProgressLocked(ps, ws, hasWG, now)
						e.recordPeerDirectNATBackoffLocked(ps, prevMode, now)
						switched = true
						if err == nil && localProxyEP != "" {
							log.Printf("[link] peer=%s (%s) SWITCH %s -> direct-nat (endpoint=%s, reason=peer_link_hint)",
								fromPub.Short(), ps.ip, prevMode, localProxyEP)
						}
					}
					if err == nil && localProxyEP != "" {
						ps.activeEndpoint = localProxyEP
					}
				}
			}
			e.mu.Unlock()
			if switched && err == nil && localProxyEP != "" {
				_ = e.wgMgr.SetPeerEndpoint(fromPub.Base64(), localProxyEP)
				e.triggerWGSync()
			}
		}

	case MsgRelayCircuitOpen:
		// Direct authenticated peer A requests/refreshes a single-layer +5B relay circuit to peer B.
		if !e.cfg.AllowRelay || !viaRelay.IsZero() || msg.PeerPub == "" {
			return
		}
		destPub, err := crypto.ParseKey(msg.PeerPub)
		if err != nil || destPub.IsZero() || destPub == e.wgMgr.PublicKey() || destPub == fromPub {
			return
		}
		if _, ok := e.reg.GetByPubKey(fromPub.Base64()); !ok {
			return
		}
		if _, ok := e.reg.GetByPubKey(destPub.Base64()); !ok {
			return
		}

		now := time.Now()
		key := relayCircuitKey{srcPub: fromPub, destPub: destPub}
		var fwdID, dlvID uint32
		e.mu.Lock()
		fromPS, okFrom := e.peers[fromPub]
		destPS, okDest := e.peers[destPub]
		if !okFrom || !okDest ||
			fromPS.directSession == nil || fromPS.directSession.sess == nil || fromPS.directSession.sess.IsExpired() ||
			destPS.directSession == nil || destPS.directSession.sess == nil || destPS.directSession.sess.IsExpired() {
			e.mu.Unlock()
			return
		}
		c, exists := e.hostedCircuits[key]
		if exists && c != nil {
			c.prevHopPub = fromPub
			c.nextHopPub = destPub
			c.outTag = crypto.PacketRawRelayDlv
			c.expiresAt = now.Add(relayCircuitTTL)
			if c.outID == 0 || now.Sub(c.rotatedAt) >= relayCircuitRotateIntv {
				e.rotateHostedCircuitLocked(c, now, false)
			}
			fwdID = c.fwdID
			dlvID = c.outID
		} else {
			if len(e.hostedCircuits) >= maxRelayCircuitsHosted {
				e.mu.Unlock()
				return
			}
			peerCount := 0
			for _, hc := range e.hostedCircuits {
				if hc.srcPub == fromPub {
					peerCount++
				}
			}
			if peerCount >= maxRelayCircuitsPerPeer {
				e.mu.Unlock()
				return
			}
			fwdID = e.randCircuitIDLocked(true, destPub)
			dlvID = e.randCircuitIDLocked(false, destPub)
			if fwdID == 0 || dlvID == 0 {
				e.mu.Unlock()
				return
			}
			c = &hostedRelayCircuit{
				srcPub:     fromPub,
				destPub:    destPub,
				prevHopPub: fromPub,
				nextHopPub: destPub,
				outTag:     crypto.PacketRawRelayDlv,
				fwdID:      fwdID,
				outID:      dlvID,
				createdAt:  now,
				rotatedAt:  now,
				expiresAt:  now.Add(relayCircuitTTL),
			}
			e.hostedCircuits[key] = c
			e.hostedCircuitByFwdID[fwdID] = c
		}
		e.mu.Unlock()

		// Bind receiver B FIRST, then ACK sender A so B already knows dlvID before A sends 0x0B!
		e.sendDirectControlToPeer(destPub, &ControlMsg{
			Type:      MsgRelayCircuitBind,
			PeerPub:   fromPub.Base64(),
			CircuitID: dlvID,
		})
		e.sendDirectControlToPeer(fromPub, &ControlMsg{
			Type:      MsgRelayCircuitAck,
			PeerPub:   destPub.Base64(),
			CircuitID: fwdID,
		})

	case MsgRelayCircuitAck:
		// Relay R granted/rotated our secret 32-bit fwdCircuitID for 0x0B packets toward destPub.
		if !viaRelay.IsZero() || msg.CircuitID == 0 || msg.PeerPub == "" {
			return
		}
		destPub, err := crypto.ParseKey(msg.PeerPub)
		if err != nil || destPub.IsZero() || destPub == e.wgMgr.PublicKey() {
			return
		}
		now := time.Now()
		key := txRelayCircuitKey{relayPub: fromPub, destPub: destPub}
		e.mu.Lock()
		tc, ok := e.txRelayCircuits[key]
		if !ok {
			if len(e.txRelayCircuits) >= maxRelayCircuitsHosted {
				e.mu.Unlock()
				return
			}
			tc = &txRelayCircuit{}
			e.txRelayCircuits[key] = tc
		}
		tc.fwdID = msg.CircuitID
		tc.updatedAt = now
		e.mu.Unlock()

	case MsgRelayCircuitBind:
		// Relay R bound a secret 32-bit dlvCircuitID for incoming 0x0C packets originating from origSrcPub.
		if !viaRelay.IsZero() || msg.CircuitID == 0 || msg.PeerPub == "" {
			return
		}
		origSrcPub, err := crypto.ParseKey(msg.PeerPub)
		if err != nil || origSrcPub.IsZero() || origSrcPub == e.wgMgr.PublicKey() {
			return
		}
		now := time.Now()
		key := rxRelayCircuitKey{relayPub: fromPub, dlvID: msg.CircuitID}
		e.mu.Lock()
		// Keep any older dlvID for the same (relayPub, origSrcPub) alive for relayCircuitGraceTTL (zero packet loss on rotation).
		graceDeadline := now.Add(relayCircuitGraceTTL)
		for k, rc := range e.rxRelayCircuits {
			if k.relayPub == fromPub && k.dlvID != msg.CircuitID && rc.origSrcPub == origSrcPub && rc.expiresAt.After(graceDeadline) {
				rc.expiresAt = graceDeadline
			}
		}
		if _, exists := e.rxRelayCircuits[key]; !exists && len(e.rxRelayCircuits) >= maxRelayCircuitsHosted {
			// Evict oldest expired/soonest-expiring entry if at cap
			var evictKey rxRelayCircuitKey
			var earliest time.Time
			found := false
			for k, rc := range e.rxRelayCircuits {
				if !found || rc.expiresAt.Before(earliest) {
					evictKey = k
					earliest = rc.expiresAt
					found = true
				}
			}
			if found {
				delete(e.rxRelayCircuits, evictKey)
			}
		}
		e.rxRelayCircuits[key] = &rxRelayCircuit{
			origSrcPub: origSrcPub,
			expiresAt:  now.Add(relayCircuitTTL + relayCircuitGraceTTL),
		}
		if ps, ok := e.peers[origSrcPub]; ok {
			ps.lastBoundRelay = fromPub
			ps.lastBoundRelayAt = now
			if _, exists := ps.relayCandidates[fromPub]; !exists {
				ps.relayCandidates[fromPub] = relayCandidate{rttMs: 25, lastSeen: now}
			}
		}
		e.mu.Unlock()

	case MsgRelayCircuitBuild:
		if !viaRelay.IsZero() {
			return
		}
		e.handleRelayCircuitBuild(fromPub, msg)

	case MsgRelayCircuitBuildAck:
		if !viaRelay.IsZero() {
			return
		}
		e.handleRelayCircuitBuildAck(fromPub, msg)

	case MsgPing:
		pongMsg := buildPongForPing(msg)
		// For direct pings (small & large random probes), reply strictly over the EXACT incoming directPath
		// using THAT path's own TransportSession. This supports concurrent UDP + TLS and multi-TLS redundant
		// standby paths so standby paths can measure RTT/loss and graduate to proven, while still dropping
		// pings on unregistered/evicted/stale cross-transport sessions (preventing split-brain keepalive!).
		if viaRelay.IsZero() && (src != nil || tlsChanID != "") {
			var pkt []byte
			var replyAddr *net.UDPAddr
			var replyTLSChan string
			transportMismatch := false
			e.mu.Lock()
			if ps, ok := e.peers[fromPub]; ok {
				pongMsg.WGPSKTag = wgPSKTag(ps.wgPairPSK)
				var matchedSess *crypto.TransportSession
				pathKey := directPathKey(src, tlsChanID)
				if ps.directPaths != nil && pathKey != "" {
					if dp := ps.directPaths[pathKey]; dp != nil && dp.session != nil && dp.session.sess != nil && !dp.session.sess.IsExpired() {
						matchedSess = dp.session.sess
					}
				}
				if matchedSess == nil && ps.directSession != nil && ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() {
					if tlsChanID != "" {
						if ps.directSession.tlsChannelID == tlsChanID {
							matchedSess = ps.directSession.sess
						}
					} else if ps.directSession.tlsChannelID == "" {
						matchedSess = ps.directSession.sess
					}
				}
				if matchedSess != nil {
					if pongFrame, err := encodeControlFrame(pongMsg); err == nil {
						pkt = matchedSess.Encrypt(pongFrame)
						if tlsChanID != "" {
							replyTLSChan = tlsChanID
						} else {
							replyAddr = src
						}
					}
				} else if ps.directSession != nil {
					transportMismatch = true
				}
			}
			e.mu.Unlock()
			if transportMismatch {
				return
			}
			if len(pkt) > 0 && (replyAddr != nil || replyTLSChan != "") {
				e.sendDirectCtrl(replyAddr, replyTLSChan, pkt)
				return
			}
		}
		e.mu.Lock()
		if ps, ok := e.peers[fromPub]; ok {
			pongMsg.WGPSKTag = wgPSKTag(ps.wgPairPSK)
		}
		e.mu.Unlock()
		e.sendControlToPeer(fromPub, pongMsg)

	case MsgPong:
		e.mu.Lock()
		if ps, ok := e.peers[fromPub]; ok {
			nowPong := time.Now()
			// 1. Match per-path probes across all concurrent UDP/TLS directPaths.
			var matchedDP *directPath
			var dpLargePP pendingPing
			var dpLargeFound bool
			var dpSmallSent time.Time
			var dpSmallFound bool
			for _, dp := range ps.directPaths {
				if dp == nil {
					continue
				}
				if pp, okL := dp.pendingLarge[msg.PingID]; okL {
					delete(dp.pendingLarge, msg.PingID)
					matchedDP = dp
					dpLargePP = pp
					dpLargeFound = true
					break
				}
				if sentAt, okS := dp.pendingPings[msg.PingID]; okS {
					delete(dp.pendingPings, msg.PingID)
					matchedDP = dp
					dpSmallSent = sentAt
					dpSmallFound = true
					break
				}
			}
			if matchedDP != nil && viaRelay.IsZero() {
				if dpLargeFound {
					delete(ps.pendingLargeProbes, msg.PingID)
					_, wasLossCounted := matchedDP.lossCountedPings[msg.PingID]
					delete(matchedDP.lossCountedPings, msg.PingID)
					delete(ps.lossCountedPings, msg.PingID)
					okVerify, _, reason := verifyLargeProbePong(dpLargePP, msg)
					if !okVerify {
						matchedDP.largeFailStreak++
						if !wasLossCounted {
							matchedDP.loss.observe(true, largeProbeLossWeight, nowPong)
						}
						if matchedDP.largeFailStreak >= largeProbeFailThreshold {
							matchedDP.largeOK = false
							matchedDP.markUnstable(nowPong)
						}
						if ps.directSession == matchedDP.session {
							e.syncPrimaryMirrorLocked(ps, matchedDP)
						}
						peerIP := ps.ip
						e.mu.Unlock()
						log.Printf("[probe] peer=%s (%s) path=%s large-packet integrity mismatch (%s); ignoring pong",
							fromPub.Short(), peerIP, matchedDP.key, reason)
						return
					}
					rtt := time.Since(dpLargePP.sentAt).Milliseconds()
					if rtt < 1 {
						rtt = 1
					}
					staleRTT := matchedDP.lastPongAt.IsZero() || nowPong.Sub(matchedDP.lastPongAt) > e.peerDirectPongTimeoutLocked(ps)+5*time.Second
					newRTT, needConfirm := updateEWMAWithSpikeDamping(matchedDP.rttMs, rtt, staleRTT, &matchedDP.rttSpikeStreak)
					matchedDP.rttMs = newRTT
					matchedDP.observeBaselineRTT(rtt, nowPong)
					if needConfirm && (e.cfg.PowerSave || ps.peerPowerSave || rtt > 2500) &&
						(matchedDP.lastSpikeConfirmAt.IsZero() || nowPong.Sub(matchedDP.lastSpikeConfirmAt) >= 20*time.Second) {
						matchedDP.lastSpikeConfirmAt = nowPong
						go e.scheduleSpikeConfirmPing(fromPub, matchedDP.key, 1500*time.Millisecond)
					}
					if !wasLossCounted {
						matchedDP.loss.observe(false, largeProbeLossWeight, nowPong)
					}
					matchedDP.lastPongAt = nowPong
					matchedDP.lastLargePongAt = nowPong
					matchedDP.failStreak = 0
					matchedDP.largeFailStreak = 0
					matchedDP.largeOK = true
					matchedDP.okStreak++
					if matchedDP.unstable && matchedDP.okStreak >= 3 {
						matchedDP.unstable = false
						matchedDP.degradedAt = time.Time{}
					}
					// Count bidirectional verified random large-probe payload (~1800B) toward continuous data proof.
					matchedDP.recordData(uint64(largeProbeRawBytes*2), nowPong, false)
					if ps.directSession == matchedDP.session {
						e.syncPrimaryMirrorLocked(ps, matchedDP)
					}
				} else if dpSmallFound {
					delete(ps.pendingPings, msg.PingID)
					_, wasLossCounted := matchedDP.lossCountedPings[msg.PingID]
					delete(matchedDP.lossCountedPings, msg.PingID)
					delete(ps.lossCountedPings, msg.PingID)
					rtt := time.Since(dpSmallSent).Milliseconds()
					if rtt < 1 {
						rtt = 1
					}
					staleRTT := matchedDP.lastPongAt.IsZero() || nowPong.Sub(matchedDP.lastPongAt) > e.peerDirectPongTimeoutLocked(ps)+5*time.Second
					newRTT, needConfirm := updateEWMAWithSpikeDamping(matchedDP.rttMs, rtt, staleRTT, &matchedDP.rttSpikeStreak)
					matchedDP.rttMs = newRTT
					matchedDP.observeBaselineRTT(rtt, nowPong)
					if needConfirm && (e.cfg.PowerSave || ps.peerPowerSave || rtt > 2500) &&
						(matchedDP.lastSpikeConfirmAt.IsZero() || nowPong.Sub(matchedDP.lastSpikeConfirmAt) >= 20*time.Second) {
						matchedDP.lastSpikeConfirmAt = nowPong
						go e.scheduleSpikeConfirmPing(fromPub, matchedDP.key, 1500*time.Millisecond)
					}
					if !wasLossCounted {
						matchedDP.loss.observe(false, smallProbeLossWeight, nowPong)
					}
					matchedDP.lastPongAt = nowPong
					matchedDP.failStreak = 0
					if matchedDP.largeFailStreak < largeProbeFailThreshold {
						matchedDP.okStreak++
						if matchedDP.unstable && matchedDP.okStreak >= 3 {
							matchedDP.unstable = false
							matchedDP.degradedAt = time.Time{}
						}
					}
					if ps.directSession == matchedDP.session {
						e.syncPrimaryMirrorLocked(ps, matchedDP)
					}
				}
			} else if pp, isLarge := ps.pendingLargeProbes[msg.PingID]; isLarge {
				delete(ps.pendingLargeProbes, msg.PingID)
				_, wasLossCounted := ps.lossCountedPings[msg.PingID]
				delete(ps.lossCountedPings, msg.PingID)
				if viaRelay.IsZero() {
					okVerify, _, reason := verifyLargeProbePong(pp, msg)
					if !okVerify {
						ps.directLargeFailStreak++
						if !wasLossCounted {
							ps.directLoss.observe(true, largeProbeLossWeight, nowPong)
						}
						if ps.directLargeFailStreak >= largeProbeFailThreshold {
							ps.directLargeOK = false
							ps.directOKStreak = 0
						}
						peerIP := ps.ip
						e.mu.Unlock()
						log.Printf("[probe] peer=%s (%s) large-packet integrity mismatch (%s); ignoring pong", fromPub.Short(), peerIP, reason)
						return
					}
					rtt := time.Since(pp.sentAt).Milliseconds()
					if rtt < 1 {
						rtt = 1
					}
					staleRTT := ps.lastDirectPong.IsZero() || nowPong.Sub(ps.lastDirectPong) > e.peerDirectPongTimeoutLocked(ps)+5*time.Second
					ps.directRTTMs, _ = updateEWMAWithSpikeDamping(ps.directRTTMs, rtt, staleRTT, &ps.directRTTSpikeStreak)
					if !wasLossCounted {
						ps.directLoss.observe(false, largeProbeLossWeight, nowPong)
					}
					ps.lastDirectPong = nowPong
					ps.directFailStreak = 0
					ps.directOKStreak++
					ps.directLargeOK = true
					ps.lastLargePong = nowPong
					ps.directLargeFailStreak = 0
				}
			} else if sentAt, exists := ps.pendingPings[msg.PingID]; exists {
				delete(ps.pendingPings, msg.PingID)
				_, wasLossCounted := ps.lossCountedPings[msg.PingID]
				delete(ps.lossCountedPings, msg.PingID)
				if viaRelay.IsZero() {
					rtt := time.Since(sentAt).Milliseconds()
					if rtt < 1 {
						rtt = 1
					}
					staleRTT := ps.lastDirectPong.IsZero() || nowPong.Sub(ps.lastDirectPong) > e.peerDirectPongTimeoutLocked(ps)+5*time.Second
					ps.directRTTMs, _ = updateEWMAWithSpikeDamping(ps.directRTTMs, rtt, staleRTT, &ps.directRTTSpikeStreak)
					if !wasLossCounted {
						ps.directLoss.observe(false, smallProbeLossWeight, nowPong)
					}
					ps.lastDirectPong = nowPong
					ps.directFailStreak = 0
					if ps.directLargeFailStreak < largeProbeFailThreshold {
						ps.directOKStreak++
					}
				}
			}
			// Fast WGPairPSK split-brain self-heal via optional 8-byte tag carried in MsgPong:
			// 1) If peer already committed our pendingWGPairPSK (e.g. standby reply dropped), commit immediately!
			// 2) If committed WGPairPSK tags still disagree after handshake settles (>=8s), trigger one fast PQ resync
			//    so simultaneous multi-path dial races heal in ~8-12s instead of waiting 3.5-5 minutes for WG stale!
			if msg.WGPSKTag != "" {
				var pskCommitSync bool
				var pskResyncAddr *net.UDPAddr
				var pskResyncTLS string
				var pskResyncIP string
				if !ps.pendingWGPairPSK.IsZero() && wgPSKTag(ps.pendingWGPairPSK) == msg.WGPSKTag {
					if ps.wgPairPSK != ps.pendingWGPairPSK {
						ps.wgPairPSK = ps.pendingWGPairPSK
						pskCommitSync = true
					}
					ps.pendingWGPairPSK = crypto.Key{}
					ps.pendingWGPSKIdx = 0
					ps.pskMismatchSince = time.Time{}
				} else if !ps.wgPairPSK.IsZero() && wgPSKTag(ps.wgPairPSK) == msg.WGPSKTag {
					ps.pskMismatchSince = time.Time{}
				} else if !ps.wgPairPSK.IsZero() && ps.pendingWGPairPSK.IsZero() {
					if ps.pskMismatchSince.IsZero() {
						ps.pskMismatchSince = nowPong
					}
					mismatchAge := nowPong.Sub(ps.pskMismatchSince)
					if nowPong.Sub(ps.lastPQRekey) >= 8*time.Second &&
						nowPong.Sub(ps.lastPQRekeyAttempt) >= 15*time.Second &&
						!e.hasPendingPQForPeerLocked(fromPub, nowPong) {
						if cached, okC := e.pqStore.GetByWGPub(fromPub); okC {
							smallerPQID := bytes.Compare(e.pqID.PQKeyID[:], cached.PQKeyID[:]) < 0
							if (smallerPQID && mismatchAge >= 4*time.Second) || mismatchAge >= 20*time.Second {
								if ps.directSession != nil && (ps.directSession.remoteAddr != nil || ps.directSession.tlsChannelID != "") {
									ps.lastPQRekeyAttempt = nowPong
									pskResyncAddr = ps.directSession.remoteAddr
									pskResyncTLS = ps.directSession.tlsChannelID
									pskResyncIP = ps.ip
									cachedCopy := cached
									e.mu.Unlock()
									log.Printf("[link] peer=%s (%s) WGPairPSK tag mismatch detected on MsgPong (age=%v); triggering fast PQ-1RTT resync",
										fromPub.Short(), pskResyncIP, mismatchAge.Round(time.Second))
									e.submitHandshakeTask(func() {
										e.initiatePQHandshakeOn(cachedCopy, pskResyncAddr, pskResyncTLS, crypto.Key{})
									})
									return
								}
							}
						}
					}
				}
				if pskCommitSync {
					e.mu.Unlock()
					e.triggerWGSync()
					return
				}
			}
		}
		e.mu.Unlock()

	case MsgHolePunch:
		// Strict 1-hop loop-proof hole-punch protocol:
		//   1) Requester -> Relay: HolePunchRelayReq=true, HolePunchForwarded=false
		//   2) Relay -> Target:    HolePunchRelayReq=false, HolePunchForwarded=true (rate-limited per pair, uses real src UDP addr!)
		//   3) Target: NEVER re-forwards; strictly validates TargetEndpoint as IPv4 ip:port (no DNS, no loopback in prod!)
		if msg.HolePunchRelayReq && !msg.HolePunchForwarded &&
			msg.TargetPubKey != "" && msg.TargetPubKey != e.wgMgr.PublicKey().Base64() && msg.TargetPubKey != fromPub.Base64() {
			if src == nil {
				return
			}
			if targetPK, err := crypto.ParseKey(msg.TargetPubKey); err == nil && e.cfg.AllowRelay {
				fromEP := src.String()
				if _, ok := e.parsePeerControlEndpoint(fromEP); !ok {
					return
				}
				pairKey := fromPub.Short() + "->" + targetPK.Short()
				now := time.Now()
				e.mu.Lock()
				lastFwd := e.holePunchRelayRate[pairKey]
				if !lastFwd.IsZero() && now.Sub(lastFwd) < 10*time.Second {
					e.mu.Unlock()
					return
				}
				e.holePunchRelayRate[pairKey] = now
				e.mu.Unlock()

				e.sendControlToPeer(targetPK, &ControlMsg{
					Type:               MsgHolePunch,
					TargetPubKey:       fromPub.Base64(),
					TargetEndpoint:     fromEP,
					HolePunchRelayReq:  false,
					HolePunchForwarded: true,
				})
				return
			}
		}
		if msg.HolePunchForwarded && msg.TargetEndpoint != "" && !e.cfg.DisableDirect {
			if ap, ok := e.parsePeerControlEndpoint(msg.TargetEndpoint); ok {
				ep := ap.String()
				e.submitHandshakeTask(func() {
					e.dialCandidateAddress(ep, "hole-punch")
				})
			}
		}
	}
}

func (e *Engine) signalDiscoveredLocked() {
	if !e.discoveredOnce {
		e.discoveredOnce = true
		close(e.discoveredCh)
	}
}

func (e *Engine) buildRegisterMsg(src *net.UDPAddr) *ControlMsg {
	e.mu.Lock()
	ipStr := ""
	if e.localIP.IsValid() {
		ipStr = e.localIP.String()
	}
	selfWGEP := ""
	selfSym := e.selfWGSymmetricNAT
	if !selfSym {
		selfWGEP = e.selfObservedWGEP
	}
	e.mu.Unlock()
	return &ControlMsg{
		Type:                MsgRegister,
		IP:                  ipStr,
		Hostname:            e.cfg.Hostname,
		PQKeyID:             e.pqID.PQKeyID.Base64(),
		WGPort:              e.wgMgr.ListenPort(),
		ControlPort:         e.ActualControlPort(),
		LANEndpoints:        e.localLANEndpoints(),
		TLSEndpoints:        e.localTLSEndpoints(),
		TLSSNI:              e.localTLSSNI(),
		OccupiedIPs:         e.reg.OccupiedIPs(),
		ObservedAddress:     addrStr(src),
		ObservedWGEndpoint:  selfWGEP,
		WGSymmetricNAT:      selfSym,
		RawWGCap:            true,
		MultiHopCap:         true,
		NativeWGUnavailable: e.localNativeWGBlocked,
		PowerSave:           e.cfg.PowerSave,
	}
}

// buildPeerExchangePeerBatches splits Gossip PeerExchange Peers (without LSAs) into MTU-safe batches
// (<=2 peers per datagram, ~900-1050 B encrypted).
func (e *Engine) buildPeerExchangePeerBatches(src *net.UDPAddr) []*ControlMsg {
	full := e.buildPeerExchangeMsg(src)
	const maxPeersPerPacket = 2
	var out []*ControlMsg
	if len(full.Peers) <= maxPeersPerPacket {
		out = append(out, full)
	} else {
		for i := 0; i < len(full.Peers); i += maxPeersPerPacket {
			end := i + maxPeersPerPacket
			if end > len(full.Peers) {
				end = len(full.Peers)
			}
			batch := &ControlMsg{
				Type:            MsgPeerExchange,
				Peers:           full.Peers[i:end],
				ObservedAddress: full.ObservedAddress,
			}
			if i == 0 {
				batch.OccupiedIPs = full.OccupiedIPs
			}
			out = append(out, batch)
		}
	}
	return out
}

// buildPeerExchangeBatches splits Gossip PeerExchange into MTU-safe batches (<=2 peers per datagram,
// ~900-1050 B encrypted) plus compact LSA batches for multi-hop Dijkstra relay routing!
func (e *Engine) buildPeerExchangeBatches(src *net.UDPAddr) []*ControlMsg {
	out := e.buildPeerExchangePeerBatches(src)
	e.mu.Lock()
	lsaBatches := e.buildLSABatchesLocked(time.Now())
	e.mu.Unlock()
	out = append(out, lsaBatches...)
	return out
}

func (e *Engine) buildPeerExchangeMsg(src *net.UDPAddr) *ControlMsg {
	selfLANs := e.localLANEndpoints()
	selfTLSs := e.localTLSEndpoints()
	selfTLSSNI := e.localTLSSNI()
	e.mu.Lock()
	defer e.mu.Unlock()

	list := make([]GossipPeer, 0, len(e.peers)+1)
	localPublic := !e.isLocalBehindNATLocked()
	// Include self
	if e.localIP.IsValid() {
		selfWGEP := ""
		if !e.selfWGSymmetricNAT {
			selfWGEP = e.selfObservedWGEP
		}
		selfCtrlEP := e.observedEndpoint
		if e.cfg.StaticPort && selfCtrlEP != "" {
			if host, _, err := net.SplitHostPort(selfCtrlEP); err == nil {
				if lp := int(e.ctrlPort.Load()); lp > 0 {
					selfCtrlEP = net.JoinHostPort(host, fmt.Sprintf("%d", lp))
				}
			}
		}
		list = append(list, GossipPeer{
			PublicKey:          e.wgMgr.PublicKey().Base64(),
			PQKeyID:            e.pqID.PQKeyID.Base64(),
			IP:                 e.localIP.String(),
			Hostname:           e.cfg.Hostname,
			ControlEndpoint:    selfCtrlEP,
			ObservedWGEndpoint: selfWGEP,
			WGSymmetricNAT:     e.selfWGSymmetricNAT,
			RawWGCap:           true,
			MultiHopCap:        true,
			LANEndpoints:       selfLANs,
			TLSEndpoints:       selfTLSs,
			TLSSNI:             selfTLSSNI,
			WGPort:             e.wgMgr.ListenPort(),
		})
	}
	for pk, ps := range e.peers {
		// Only advertise DirectReachable when we have an actual measured direct PING/PONG RTT
		// (never fabricate 10ms RTT for unmeasured links, which causes peers to pick broken relays!).
		directOK := ps.directSession != nil && time.Since(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps)+5*time.Second &&
			ps.directFailStreak < 4 && ps.directLargeFailStreak < largeProbeFailThreshold && ps.directRTTMs > 0
		rtt := ps.directRTTMs
		var lossBP, lossFastBP, lossSlowBP uint16
		var bwFastBps, bwSlowBps uint64
		if !directOK {
			rtt = 0
		} else {
			blendedL, fastL, slowL := e.peerDirectLossAllLocked(ps)
			lossBP = lossFloatToBP(blendedL)
			lossFastBP = lossFloatToBP(fastL)
			lossSlowBP = lossFloatToBP(slowL)
			nowG := time.Now()
			bwFastBps = ps.linkBw.fastRateAt(nowG)
			bwSlowBps = ps.linkBw.slowRateAt(nowG)
		}
		var peerLANs []string
		if len(ps.lanEndpoints) > 0 {
			peerLANs = append([]string(nil), ps.lanEndpoints...)
		}
		pqIDStr := ""
		if !ps.pqKeyID.IsZero() {
			pqIDStr = ps.pqKeyID.Base64()
		}
		obsWG := ""
		if localPublic {
			if ws, ok := e.wgStatsCache[pk.Base64()]; ok && e.isPublicWANEndpoint(ws.Endpoint) &&
				!ws.LatestHandshake.IsZero() && time.Since(ws.LatestHandshake) < 3*time.Minute {
				obsWG = ws.Endpoint
			}
		}
		if obsWG == "" && !ps.wgSymmetricNAT {
			obsWG = ps.observedWGEP
		}
		ctrlEP := ps.controlEndpoint
		nowGossip := time.Now()
		if bestUDP := e.bestNonLANUDPPathLocked(ps, nowGossip); bestUDP != nil && bestUDP.remoteAddr != nil {
			if !e.isDirectPathExcessiveLatencyLocked(ps, bestUDP, nowGossip) {
				ctrlEP = bestUDP.remoteAddr.String()
			} else {
				ctrlEP = ""
			}
		} else if ctrlEP != "" && ps.wanEndpoint != "" && !e.cfg.AllowPrivateDiscovery {
			if ap, err := netip.ParseAddrPort(ctrlEP); err == nil && !isPublicGlobalIPv4(ap.Addr()) {
				ctrlEP = ps.wanEndpoint
			}
		}
		e.pruneTLSEndpointsLocked(ps, nowGossip)
		var peerTLSs []string
		if len(ps.tlsEndpoints) > 0 {
			peerTLSs = append([]string(nil), ps.tlsEndpoints...)
		}
		list = append(list, GossipPeer{
			PublicKey:          pk.Base64(),
			PQKeyID:            pqIDStr,
			IP:                 ps.ip,
			Hostname:           ps.hostname,
			ControlEndpoint:    ctrlEP,
			ObservedWGEndpoint: obsWG,
			WGSymmetricNAT:     ps.wgSymmetricNAT,
			RawWGCap:           ps.rawWGCap,
			MultiHopCap:        ps.multiHopCap,
			LANEndpoints:       peerLANs,
			TLSEndpoints:       peerTLSs,
			TLSSNI:             ps.tlsSNI,
			WGPort:             ps.wgPort,
			DirectReachable:    directOK,
			DirectRTTMs:        rtt,
			DirectLossBP:       lossBP,
			DirectLossFastBP:   lossFastBP,
			DirectLossSlowBP:   lossSlowBP,
			DirectBwFastBps:    bwFastBps,
			DirectBwSlowBps:    bwSlowBps,
		})
	}
	return &ControlMsg{
		Type:            MsgPeerExchange,
		Peers:           list,
		OccupiedIPs:     e.reg.OccupiedIPs(),
		ObservedAddress: addrStr(src),
	}
}

func (e *Engine) broadcastRegisterToAllPeers() {
	e.mu.Lock()
	pubs := make([]crypto.Key, 0, len(e.peers))
	for pk := range e.peers {
		pubs = append(pubs, pk)
	}
	e.mu.Unlock()

	msg := e.buildRegisterMsg(nil)
	for _, pk := range pubs {
		e.sendControlToPeer(pk, msg)
	}
}

func (e *Engine) sendControlToPeer(peerPub crypto.Key, msg *ControlMsg) bool {
	frame, err := encodeControlFrame(msg)
	if err != nil {
		return false
	}
	return e.sendRawFrameToPeer(peerPub, frame, false)
}

func (e *Engine) sendDirectControlToPeer(peerPub crypto.Key, msg *ControlMsg) bool {
	frame, err := encodeControlFrame(msg)
	if err != nil {
		return false
	}
	return e.sendRawFrameToPeer(peerPub, frame, true)
}

func (e *Engine) sendRelayCtrl(relayPub crypto.Key, destPub crypto.Key, rawNoise []byte) bool {
	e.mu.Lock()
	path := e.resolveRelayCtrlPathLocked(relayPub, destPub, time.Now())
	e.mu.Unlock()
	if len(path) == 0 {
		return false
	}
	return e.sendRelayCtrlPath(path, destPub, rawNoise)
}

// sendRawFrameToPeer encrypts and sends frame over the peer's direct session (preferred) or relayed session.
func (e *Engine) sendRawFrameToPeer(peerPub crypto.Key, frame []byte, directOnly bool) bool {
	e.mu.Lock()
	ps, ok := e.peers[peerPub]
	if !ok {
		e.mu.Unlock()
		return false
	}
	var dsSess *crypto.TransportSession
	var dsAddr *net.UDPAddr
	var dsTLSChan string
	directHealthy := false
	if ps.directSession != nil && (ps.directSession.remoteAddr != nil || ps.directSession.tlsChannelID != "") {
		dsSess = ps.directSession.sess
		dsAddr = ps.directSession.remoteAddr
		dsTLSChan = ps.directSession.tlsChannelID
		directHealthy = time.Since(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4
	}
	var rsSess *crypto.TransportSession
	var rsRelay crypto.Key
	if ps.relayedSession != nil && !ps.relayedSession.viaRelay.IsZero() {
		rsSess = ps.relayedSession.sess
		rsRelay = ps.relayedSession.viaRelay
	}
	e.mu.Unlock()

	if dsSess != nil && (dsAddr != nil || dsTLSChan != "") && (directHealthy || directOnly || rsSess == nil || rsRelay.IsZero()) {
		pkt := dsSess.Encrypt(frame)
		if len(pkt) == 0 {
			return false
		}
		return e.sendDirectCtrl(dsAddr, dsTLSChan, pkt)
	}
	if directOnly || rsSess == nil || rsRelay.IsZero() {
		return false
	}
	pkt := rsSess.Encrypt(frame)
	if len(pkt) == 0 {
		return false
	}
	return e.sendRelayCtrl(rsRelay, peerPub, pkt)
}

// onLocalWGToRelay is called by RelayProxyManager whenever local kernel WireGuard sends a packet
// to 127.0.0.1:<proxyPortForPeer>. Depending on linkMode, it sends single-layer (zero double encryption!)
// raw WireGuard packets over :51821 ("direct-nat": 0x0A +1B) or via the selected relay ("relay":
// 0x0B +5B with secret rotating 32-bit CircuitID negotiated over the encrypted PQ control channel).
func (e *Engine) onLocalWGToRelay(destPub crypto.Key, wgPacket []byte) {
	now := time.Now()
	e.mu.Lock()
	ps, ok := e.peers[destPub]
	var mode string
	var relayPub crypto.Key
	var relayPath []crypto.Key
	var lastBoundRelay crypto.Key
	var destRawCap bool
	var destDirectAddr *net.UDPAddr
	var destTLSChan string
	var directCtrlHealthy bool
	var curHealthyLAN bool
	var peerNativeWGUnavailable bool
	var nativeWGProven bool
	var activeEP string
	var directEnteredAt time.Time
	var plan aggDispatchPlan
	isWGHandshake := isWireGuardHandshakePayload(wgPacket)
	validWG := isValidWireGuardPacket(wgPacket)
	if ok {
		mode = ps.linkMode
		relayPub = ps.activeRelay
		if len(ps.activeRelayPath) > 0 {
			relayPath = cloneKeySlice(ps.activeRelayPath)
			if relayPub.IsZero() {
				relayPub = relayPath[0]
			}
		} else if !relayPub.IsZero() {
			relayPath = []crypto.Key{relayPub}
		}
		if !ps.lastBoundRelay.IsZero() && now.Sub(ps.lastBoundRelayAt) < relayCircuitTTL {
			lastBoundRelay = ps.lastBoundRelay
		}
		destRawCap = ps.rawWGCap
		peerNativeWGUnavailable = ps.nativeWGUnavailable
		activeEP = ps.activeEndpoint
		directEnteredAt = ps.directEnteredAt
		if ps.directSession != nil && ps.directSession.sess != nil && !ps.directSession.sess.IsExpired() {
			destDirectAddr = ps.directSession.remoteAddr
			destTLSChan = ps.directSession.tlsChannelID
			directCtrlHealthy = now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4
			curHealthyLAN = destTLSChan == "" && e.isPrivateLANAddr(ps.directSession.remoteAddr) && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak == 0
		}
		if ws, hasWG := e.wgStatsCache[destPub.Base64()]; hasWG && ws.Endpoint != "" && !isLoopbackEndpoint(ws.Endpoint) &&
			!ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) < 2*time.Minute {
			nativeWGProven = true
		}

		// Resolve loopback direct-mode fallback inside the same lock so Option-A aggregation can
		// evaluate direct + multi-relay legs in a single lock acquisition.
		if mode == "direct" {
			if curHealthyLAN && !e.localNativeWGBlocked && !peerNativeWGUnavailable && nativeWGProven {
				e.mu.Unlock()
				return
			}
			if !e.localNativeWGBlocked && !peerNativeWGUnavailable && activeEP != "" && !isLoopbackEndpoint(activeEP) && now.Sub(directEnteredAt) < 5*time.Second {
				e.mu.Unlock()
				return
			}
			if !lastBoundRelay.IsZero() {
				relayPub = lastBoundRelay
				relayPath = []crypto.Key{relayPub}
				mode = "relay"
			} else if directCtrlHealthy && destTLSChan != "" {
				mode = "direct-tls"
			} else if directCtrlHealthy && destDirectAddr != nil {
				mode = "direct-nat"
			} else {
				mode = "relay"
			}
		}

		if mode == "relay" {
			if relayPub.IsZero() && !lastBoundRelay.IsZero() {
				relayPub = lastBoundRelay
				relayPath = []crypto.Key{relayPub}
			}
			if len(relayPath) == 0 {
				if bestPath, _, _ := e.selectBestRelayPathLocked(destPub, now); len(bestPath) > 0 {
					relayPath = bestPath
					relayPub = bestPath[0]
				}
			}
		}

		if destRawCap && validWG && (mode == "direct-tls" || mode == "direct-nat" || mode == "relay") {
			plan = e.selectAggregateOutboundLocked(destPub, ps, mode, relayPath, len(wgPacket), isWGHandshake, now)
		}
	}
	e.mu.Unlock()

	if destRawCap && validWG && plan.primary != nil {
		// Trigger async relay circuit open/refresh if the selected or spillover relay leg needs one.
		if plan.primary.kind == aggLegRelay && plan.primary.needCircuitReq && len(plan.primary.relayPath) > 0 {
			pathCopy := cloneKeySlice(plan.primary.relayPath)
			go e.requestRelayCircuitPath(pathCopy, destPub)
		}
		if plan.spillover != nil && plan.spillover.kind == aggLegRelay && plan.spillover.needCircuitReq && len(plan.spillover.relayPath) > 0 {
			pathCopy := cloneKeySlice(plan.spillover.relayPath)
			go e.requestRelayCircuitPath(pathCopy, destPub)
		}

		sendAggLeg := func(leg *aggLeg) (bool, int) {
			if leg == nil {
				return false, 0
			}
			if leg.kind == aggLegDirect {
				if leg.directAddr == nil && leg.directTLS == "" {
					return false, 0
				}
				needLen := crypto.RawDirectWGHdrSize + len(wgPacket)
				var raw []byte
				var bp *[]byte
				if needLen <= 2048 {
					bp = rawPktPool.Get().(*[]byte)
					raw = (*bp)[:needLen]
				} else {
					raw = make([]byte, needLen)
				}
				raw[0] = crypto.PacketRawDirectWG
				copy(raw[crypto.RawDirectWGHdrSize:], wgPacket)
				okSend := e.sendDirectDataPlane(leg.directAddr, leg.directTLS, 0, raw)
				if bp != nil {
					rawPktPool.Put(bp)
				}
				return okSend, needLen
			}
			// Relay fast path: [1B 0x0B][4B secret fwdCircuitID LE][raw WG packet]
			if leg.fwdID == 0 || (leg.directAddr == nil && leg.directTLS == "") {
				return false, 0
			}
			needLen := crypto.RawRelayWGHdrSize + len(wgPacket)
			var raw []byte
			var bp *[]byte
			if needLen <= 2048 {
				bp = rawPktPool.Get().(*[]byte)
				raw = (*bp)[:needLen]
			} else {
				raw = make([]byte, needLen)
			}
			raw[0] = crypto.PacketRawRelayFwd
			binary.LittleEndian.PutUint32(raw[1:crypto.RawRelayWGHdrSize], leg.fwdID)
			copy(raw[crypto.RawRelayWGHdrSize:], wgPacket)
			okSend := e.sendDirectDataPlane(leg.directAddr, leg.directTLS, leg.fwdID, raw)
			if bp != nil {
				rawPktPool.Put(bp)
			}
			return okSend, needLen
		}

		sentPrimary, nPrimary := sendAggLeg(plan.primary)
		sentSpillover, nSpillover := false, 0
		if !sentPrimary && plan.spillover != nil {
			sentSpillover, nSpillover = sendAggLeg(plan.spillover)
		}
		sentBackup, nBackup := false, 0
		if plan.dupBackup != nil && (plan.dupBackup != plan.spillover || !sentSpillover) {
			sentBackup, nBackup = sendAggLeg(plan.dupBackup)
		}

		if sentPrimary || sentSpillover || sentBackup {
			txNow := time.Now()
			pktLen := uint64(len(wgPacket))
			recordLegTx := func(leg *aggLeg, wireBytes int) {
				if leg == nil {
					return
				}
				if leg.kind == aggLegDirect && leg.directKey != "" {
					if ps2 := e.peers[destPub]; ps2 != nil && ps2.directPaths != nil {
						if dp := ps2.directPaths[leg.directKey]; dp != nil {
							dp.recordData(pktLen, txNow, true)
						}
					}
				} else if leg.kind == aggLegRelay && !leg.relayPub.IsZero() {
					if rps := e.peers[leg.relayPub]; rps != nil {
						rps.relayLinkBytes += uint64(wireBytes)
					}
					if leg.arp != nil {
						leg.arp.txBytes += pktLen
						leg.arp.txPkts++
						leg.arp.lastTxAt = txNow
					}
				}
			}
			e.mu.Lock()
			if sentPrimary {
				recordLegTx(plan.primary, nPrimary)
			}
			if sentSpillover {
				recordLegTx(plan.spillover, nSpillover)
			}
			if sentBackup {
				recordLegTx(plan.dupBackup, nBackup)
			}
			e.mu.Unlock()
			return
		}
		// If primary was a direct leg that intentionally tail-dropped on a saturated lane (not an
		// unbuilt relay circuit), do not spill bulk WG packets onto the encrypted control lane.
		if plan.primary.kind == aggLegDirect {
			return
		}
	}

	// Legacy control-lane fallbacks for peers without rawWGCap or while a 1-hop relay circuit is still building.
	if mode == "direct-tls" || mode == "direct-nat" {
		if destRawCap && validWG {
			return
		}
		frame := make([]byte, 1+len(wgPacket))
		frame[0] = FrameDirectWG
		copy(frame[1:], wgPacket)
		if e.sendRawFrameToPeer(destPub, frame, true) {
			return
		}
	}

	if relayPub.IsZero() && !lastBoundRelay.IsZero() {
		relayPub = lastBoundRelay
		relayPath = []crypto.Key{relayPub}
	}
	if len(relayPath) == 0 {
		if bestPath, _, _ := e.selectBestRelayPath(destPub); len(bestPath) > 0 {
			relayPath = bestPath
			relayPub = bestPath[0]
		}
	}
	if relayPub.IsZero() || len(relayPath) == 0 {
		return
	}
	if len(relayPath) == 1 {
		frame := encodeRelayFrame(FrameRelayWGForward, destPub, wgPacket)
		e.sendRawFrameToPeer(relayPub, frame, true)
	}
}

// selectBestRelay returns the first-hop relay and composite score of the optimal 1..4-hop relay path for targetPub.
func (e *Engine) selectBestRelay(targetPub crypto.Key) (crypto.Key, int64) {
	path, score, _ := e.selectBestRelayPath(targetPub)
	if len(path) == 0 {
		return crypto.Key{}, 0
	}
	return path[0], score
}

func (e *Engine) maintenanceLoop(ctx context.Context) {
	gossipIntv := 10 * time.Second
	cleanupIntv := 30 * time.Second
	netWatchIntv := networkMonitorInterval
	if e.cfg.PowerSave {
		gossipIntv = powerSaveGossipIntv
		cleanupIntv = powerSaveCleanupIntv
		netWatchIntv = powerSaveNetWatchIntv
	}
	probeTicker := time.NewTicker(e.cfg.LinkProbeIntv)
	gossipTicker := time.NewTicker(gossipIntv)
	cleanupTicker := time.NewTicker(cleanupIntv)
	netWatchTicker := time.NewTicker(netWatchIntv)
	defer probeTicker.Stop()
	defer gossipTicker.Stop()
	defer cleanupTicker.Stop()
	defer netWatchTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-netWatchTicker.C:
			e.checkLocalNetworkChange()
		case <-probeTicker.C:
			e.probeAndEvaluateLinks()
		case <-gossipTicker.C:
			e.gossipAndReconnect()
		case <-cleanupTicker.C:
			e.cleanupExpired()
		}
	}
}

func (e *Engine) samplePeerBandwidthLocked(ps *peerState, pk crypto.Key, wgStats map[string]wg.PeerRuntimeStats, now time.Time) {
	if ps == nil {
		return
	}
	var curRx, curTx uint64
	hasWG := false
	if wgStats != nil {
		if ws, ok := wgStats[pk.Base64()]; ok {
			curRx = ws.RxBytes
			curTx = ws.TxBytes
			hasWG = true
		}
	}
	curRelay := ps.relayLinkBytes

	if !ps.hasWGBwBaseline {
		if hasWG {
			ps.lastWGRxBytes = curRx
			ps.lastWGTxBytes = curTx
		}
		ps.lastRelayLinkBytes = curRelay
		ps.lastBwSampleAt = now
		ps.hasWGBwBaseline = true
	} else {
		dt := now.Sub(ps.lastBwSampleAt).Seconds()
		if dt > 0 {
			var wgDeltaRx, wgDeltaTx uint64
			if hasWG {
				if curRx >= ps.lastWGRxBytes {
					wgDeltaRx = curRx - ps.lastWGRxBytes
				}
				if curTx >= ps.lastWGTxBytes {
					wgDeltaTx = curTx - ps.lastWGTxBytes
				}
				ps.lastWGRxBytes = curRx
				ps.lastWGTxBytes = curTx
			}
			var relayDelta uint64
			if curRelay >= ps.lastRelayLinkBytes {
				relayDelta = curRelay - ps.lastRelayLinkBytes
			}
			ps.lastRelayLinkBytes = curRelay
			ps.lastBwSampleAt = now

			ps.wgRxBw.observeDelta(wgDeltaRx, dt, now)
			ps.wgTxBw.observeDelta(wgDeltaTx, dt, now)
			if wgDeltaRx >= 128 || wgDeltaTx >= 128 {
				ps.lastWGDataAt = now
			}

			// Direct link bandwidth includes relayed bytes carried over this direct neighbor edge,
			// plus this peer's own WG traffic when routed directly (avoiding double-counting).
			linkBytes := relayDelta
			if ps.linkMode != "relay" {
				linkBytes += wgDeltaRx + wgDeltaTx
			}
			ps.linkBw.observeDelta(linkBytes, dt, now)

			// Sample per-directPath EWMA bandwidth for multipath visibility.
			primaryKey := directPathKeyForSession(ps.directSession)
			for _, dp := range ps.directPaths {
				if dp == nil {
					continue
				}
				dpTotal := dp.txBytes + dp.rxBytes
				if dp.lastBwAt.IsZero() {
					dp.lastBwBytes = dpTotal
					dp.lastBwAt = now
					continue
				}
				dpDt := now.Sub(dp.lastBwAt).Seconds()
				if dpDt <= 0 {
					continue
				}
				var dpDelta uint64
				if dpTotal >= dp.lastBwBytes {
					dpDelta = dpTotal - dp.lastBwBytes
				}
				dp.lastBwBytes = dpTotal
				dp.lastBwAt = now
				// Native kernel WG direct UDP bypasses dp.txBytes/dp.rxBytes; attribute WG delta to primary direct path.
				if dpDelta == 0 && dp.key == primaryKey && ps.linkMode == "direct" && dp.transport == "udp" {
					dpDelta = wgDeltaRx + wgDeltaTx
				}
				dp.bw.observeDelta(dpDelta, dpDt, now)
			}
		}
	}
}

func (e *Engine) probeAndEvaluateLinks() {
	now := time.Now()
	var wgStats map[string]wg.PeerRuntimeStats
	if e.wgStatsOverride != nil {
		wgStats = e.wgStatsOverride()
	} else {
		wgStats, _ = e.wgMgr.ShowStats()
	}

	e.mu.Lock()
	if wgStats != nil {
		e.wgStatsCache = wgStats
	}
	uplinkRecovered, offlineDur := e.trackUplinkOfflineStateLocked(now)
	localPublicNow := !e.isLocalBehindNATLocked()
	peerPubs := make([]crypto.Key, 0, len(e.peers))
	for pk, ps := range e.peers {
		peerPubs = append(peerPubs, pk)
		e.samplePeerBandwidthLocked(ps, pk, wgStats, now)
		if localPublicNow && wgStats != nil {
			if ws, ok := wgStats[pk.Base64()]; ok && e.isPublicWANEndpoint(ws.Endpoint) &&
				!ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) < 3*time.Minute {
				e.recordPeerObservedWGEPLocked(ps, e.wgMgr.PublicKey(), ws.Endpoint)
			}
		}
	}
	e.mu.Unlock()
	if uplinkRecovered {
		log.Printf("[roam] uplink recovered after %v total offline; clearing stale backoffs & stall timers", offlineDur.Round(time.Second))
		go e.handleNetworkSwitch("uplink-recovered", false)
	}

	needSync := false

	for _, pk := range peerPubs {
		e.mu.Lock()
		bestRelayPath, bestRelayScore, bestRelayRawRTT, bestRelayLoss := e.selectBestRelayPathWithLossLocked(pk, now)
		var bestRelay crypto.Key
		if len(bestRelayPath) > 0 {
			bestRelay = bestRelayPath[0]
		}
		ps, ok := e.peers[pk]
		if !ok {
			e.mu.Unlock()
			continue
		}
		// Refresh node-disjoint relay candidates for Option-A bandwidth aggregation on active non-PowerSave peers,
		// reusing the already-computed first-best relay path to avoid a redundant Dijkstra pass.
		if !e.cfg.PowerSave && !ps.peerPowerSave && ps.rawWGCap && len(bestRelayPath) > 0 &&
			(ps.ip != "" || ps.directSession != nil || ps.relayedSession != nil) {
			ps.aggRelayPaths = e.selectAggregateRelayPathsWithFirstLocked(pk, maxAggRelayPaths, bestRelayPath, bestRelayScore, bestRelayRawRTT, bestRelayLoss, now)
		} else {
			ps.aggRelayPaths = nil
		}

		// 1. Probe ALL concurrent direct paths (UDP & REALITY-PSK TLS) in ps.directPaths independently,
		// then reconcile promotions & graduated eviction (old unstable paths are evicted ONLY after a
		// replacement path proves continuous data transfer + survival age).
		e.ensureDirectPathsMapLocked(ps, now)
		type probeSend struct {
			addr    *net.UDPAddr
			tlsChan string
			pkt     []byte
		}
		var probes []probeSend
		for _, dp := range ps.directPaths {
			if dp == nil || dp.session == nil || dp.session.sess == nil || dp.session.sess.IsExpired() {
				continue
			}
			if dp.remoteAddr == nil && dp.tlsChannelID == "" {
				continue
			}
			if dp.lossCountedPings == nil {
				dp.lossCountedPings = make(map[uint64]struct{})
			}
			lossTimeout := probeLossTimeout(dp.rttMs)
			expiredPings := 0
			for oldID, sentAt := range dp.pendingPings {
				elapsed := now.Sub(sentAt)
				if elapsed > lossTimeout {
					if _, counted := dp.lossCountedPings[oldID]; !counted {
						dp.lossCountedPings[oldID] = struct{}{}
						dp.loss.observe(true, smallProbeLossWeight, now)
					}
				}
				if elapsed > 12*time.Second {
					delete(dp.pendingPings, oldID)
					delete(dp.lossCountedPings, oldID)
					expiredPings++
				}
			}
			expiredLarge := 0
			for oldID, pp := range dp.pendingLarge {
				elapsed := now.Sub(pp.sentAt)
				if elapsed > lossTimeout {
					if _, counted := dp.lossCountedPings[oldID]; !counted {
						dp.lossCountedPings[oldID] = struct{}{}
						dp.loss.observe(true, largeProbeLossWeight, now)
					}
				}
				if elapsed > 12*time.Second {
					delete(dp.pendingLarge, oldID)
					delete(dp.lossCountedPings, oldID)
					expiredLarge++
				}
			}
			if expiredPings > 0 {
				dp.failStreak++
				dp.okStreak = 0
				if dp.failStreak >= 2 {
					dp.markUnstable(now)
				}
			}
			if expiredLarge > 0 {
				dp.largeFailStreak++
				if dp.largeFailStreak >= largeProbeFailThreshold {
					dp.largeOK = false
					dp.markUnstable(now)
				}
			}
			if ps.directSession == dp.session {
				e.syncPrimaryMirrorLocked(ps, dp)
			}
			// Two-way power-save cooperation: if remote peer is in --power-save mode and local probe
			// interval is faster than powerSavePeerProbeIntv (e.g. 4s server -> 30s mobile leaf),
			// throttle control pings toward that mobile peer so its radio can sleep!
			if !e.cfg.PowerSave && ps.peerPowerSave && !dp.lastProbeSentAt.IsZero() && now.Sub(dp.lastProbeSentAt) < powerSavePeerProbeIntv {
				continue
			}
			// Auto-ignore excessively high-latency standby paths: skip 1300B large probes and throttle
			// keepalive pings to highLatencyStandbyProbe (12s, strictly below the 25s alive window so
			// standby paths never falsely expire as dead_or_expired and trigger reconnect loops).
			dpExcessive := ps.directSession != dp.session && e.isDirectPathExcessiveLatencyLocked(ps, dp, now)
			if dpExcessive && !dp.lastProbeSentAt.IsZero() && now.Sub(dp.lastProbeSentAt) < highLatencyStandbyProbe {
				continue
			}
			dp.lastProbeSentAt = now
			pid := e.pingSeq.Add(1)
			// Keep probing warming/unproven paths with large random packets so idle standby paths
			// also accumulate verified continuous data + prove MTU health cleanly!
			// IMPORTANT: Never starve small MsgPing keepalives when large probes are failing (e.g.
			// on a genuine <1300B MTU tunnel). After a large probe is sent without a successful
			// large pong, wait at least largeProbePeriodicInterval (12s) before retrying large so
			// small MsgPings still run on intermediate 4s ticks to measure RTT & maintain liveness.
			// In PowerSave mode (either side), skip periodic 1200B large probes on healthy paths
			// (only run 1 initial check on a brand-new direct path or when largeFailStreak > 0).
			largeProbeRetryDue := dp.lastLargeProbeSentAt.IsZero() || now.Sub(dp.lastLargeProbeSentAt) >= largeProbePeriodicInterval
			var needLarge bool
			if dpExcessive {
				needLarge = false
			} else if e.cfg.PowerSave || ps.peerPowerSave {
				needLarge = ((!dp.largeOK && dp.lastLargePongAt.IsZero()) || dp.largeFailStreak > 0) && largeProbeRetryDue
			} else {
				warmingUnproven := !dp.unstable && !dp.isProven(now, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge)
				if dp.largeFailStreak > 0 || (!dp.largeOK && !dp.lastLargeProbeSentAt.IsZero()) {
					// Large probe already in-flight or failing: throttle retries to 12s so small
					// MsgPing runs on intermediate ticks instead of triggering 48s dead_or_expired loops.
					needLarge = largeProbeRetryDue
				} else {
					needLarge = !dp.largeOK || dp.lastLargePongAt.IsZero() ||
						now.Sub(dp.lastLargePongAt) >= largeProbePeriodicInterval ||
						(warmingUnproven && now.Sub(dp.lastLargePongAt) >= 4*time.Second)
				}
			}
			var pingFrame []byte
			if needLarge {
				dp.lastLargeProbeSentAt = now
				if dp.pendingLarge == nil {
					dp.pendingLarge = make(map[uint64]pendingPing)
				}
				pingMsg, expectHash := buildLargeProbePing(pid, now)
				dp.pendingLarge[pid] = pendingPing{sentAt: now, isLarge: true, expectHash: expectHash}
				pingFrame, _ = encodeControlFrame(pingMsg)
			} else {
				if dp.pendingPings == nil {
					dp.pendingPings = make(map[uint64]time.Time)
				}
				dp.pendingPings[pid] = now
				pingFrame, _ = encodeControlFrame(&ControlMsg{Type: MsgPing, PingID: pid, SentUnix: now.UnixNano()})
			}
			if pkt := dp.session.sess.Encrypt(pingFrame); len(pkt) > 0 {
				probes = append(probes, probeSend{
					addr:    dp.remoteAddr,
					tlsChan: dp.tlsChannelID,
					pkt:     pkt,
				})
			}
		}

		evictedTLS, promotedTLS, promotedUDP := e.reconcileDirectPathsLocked(ps, now)
		if len(probes) > 0 || len(evictedTLS) > 0 || promotedTLS || promotedUDP {
			e.mu.Unlock()
			for _, pr := range probes {
				e.sendDirectCtrl(pr.addr, pr.tlsChan, pr.pkt)
			}
			for _, chID := range evictedTLS {
				e.closeTLSChannel(chID)
			}
			if promotedTLS || promotedUDP {
				if localProxyEP, err := e.relays.GetOrCreate(pk); err == nil {
					e.mu.Lock()
					if ps2 := e.peers[pk]; ps2 != nil {
						ps2.activeEndpoint = localProxyEP
					}
					e.mu.Unlock()
					_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), localProxyEP)
					needSync = true
				}
			}
			e.mu.Lock()
			ps = e.peers[pk]
			if ps == nil {
				e.mu.Unlock()
				continue
			}
		}

		e.pruneTLSEndpointsLocked(ps, now)
		directLargeDegraded := ps.directLargeFailStreak >= largeProbeFailThreshold
		tlsChanAlive := true
		if ps.directSession != nil && ps.directSession.tlsChannelID != "" {
			if m := e.tlsMgr.Load(); m != nil {
				tlsChanAlive = m.HasActiveChannel(ps.directSession.tlsChannelID)
			}
		}
		pongTimeout := e.peerDirectPongTimeoutLocked(ps)
		directCtrlHealthy := ps.directSession != nil && tlsChanAlive && now.Sub(ps.lastDirectPong) < pongTimeout && ps.directFailStreak < 4 && !directLargeDegraded
		relayedCtrlHealthy := e.isRelayedSessionHealthyLocked(ps, now)

		// 2. If peer has NO healthy direct or relayed control session, establish a fresh relayed PQ-1RTT
		// session via the current healthy bestRelay (flat short retry interval; no exponential backoff).
		// IMPORTANT: Do NOT re-handshake merely because ps.relayedSession.viaRelay != ps.activeRelay!
		// Data-plane WG uses independent 0x0B/0x0C circuits over ps.activeRelay; forcing control sessions
		// to match asymmetric per-node activeRelay preferences causes an infinite two-sided PQ-1RTT storm.
		needRelayedSession := !directCtrlHealthy && !bestRelay.IsZero() && !relayedCtrlHealthy
		relayedBackoff := flatRelayedRetryInterval
		if needRelayedSession && (ps.lastRelayedAttempt.IsZero() || now.Sub(ps.lastRelayedAttempt) >= relayedBackoff) {
			targetPK := pk
			relayPK := bestRelay
			if ps.linkMode == "relay" && !ps.activeRelay.IsZero() {
				if rps, okR := e.peers[ps.activeRelay]; okR && rps.directSession != nil && now.Sub(rps.lastDirectPong) < e.peerDirectPongTimeoutLocked(rps) {
					relayPK = ps.activeRelay
				}
			}
			inFlightRelayed := false
			for _, pf := range e.pendingPQFull {
				if pf.viaRelay == relayPK && pf.targetPub == targetPK && now.Sub(pf.createdAt) < 10*time.Second {
					inFlightRelayed = true
					break
				}
			}
			if !inFlightRelayed {
				for _, pb := range e.pendingPQBoot {
					if pb.viaRelay == relayPK && pb.targetPub == targetPK && now.Sub(pb.createdAt) < 10*time.Second {
						inFlightRelayed = true
						break
					}
				}
			}
			if !inFlightRelayed {
				ps.lastRelayedAttempt = now
				if ps.relayedFailStreak < 10 {
					ps.relayedFailStreak++
				}
				e.mu.Unlock()
				e.submitHandshakeTask(func() {
					e.initiateRelayedHandshake(targetPK, relayPK)
				})
				e.mu.Lock()
				ps = e.peers[pk]
				if ps == nil {
					e.mu.Unlock()
					continue
				}
				directCtrlHealthy = ps.directSession != nil && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4
				relayedCtrlHealthy = e.isRelayedSessionHealthyLocked(ps, now)
			}
		}

		// 2b. Periodic 1-RTT PQ Rekey (WireGuard-style forward secrecy + WG PresharedKey rotation)
		// PLUS automatic WG handshake-stale PSK self-healing if control plane is alive yet kernel WG hasn't
		// handshook for >3m30s (e.g. recovering from any asymmetric PSK mismatch).
		// Also rekey healthy standby directPaths in-place BEFORE their 15m DefaultSessionMaxLifetime so
		// standby UDP/TLS paths never expire and trigger needless channel churn!
		// CRITICAL: Only measure session age against the CURRENTLY ACTIVE healthy control session
		// (ps.directSession when directCtrlHealthy, else ps.relayedSession when relayedCtrlHealthy).
		// Checking an old/dead ps.directSession while running in relay mode caused a 16-second infinite
		// relayed Classic McEliece PQ-1RTT handshake storm across all relayed peers!
		rekeyIntv := e.cfg.PQRekeyIntv
		if rekeyIntv >= 30*time.Second {
			rekeyIntv += time.Duration(pk[0]%60) * time.Second
		}
		var activeCtrlSess *activeSession
		if directCtrlHealthy && ps.directSession != nil {
			activeCtrlSess = ps.directSession
		} else if relayedCtrlHealthy && ps.relayedSession != nil {
			activeCtrlSess = ps.relayedSession
		}
		primarySessAged := activeCtrlSess != nil && activeCtrlSess.sess != nil &&
			!activeCtrlSess.sess.CreatedAt.IsZero() && now.Sub(activeCtrlSess.sess.CreatedAt) >= rekeyIntv
		primaryNearHardExpiry := activeCtrlSess != nil && activeCtrlSess.sess != nil &&
			!activeCtrlSess.sess.CreatedAt.IsZero() && now.Sub(activeCtrlSess.sess.CreatedAt) >= crypto.DefaultSessionMaxLifetime-3*time.Minute
		periodicRekeyDue := rekeyIntv > 0 && (directCtrlHealthy || relayedCtrlHealthy) &&
			((!ps.lastPQRekey.IsZero() && now.Sub(ps.lastPQRekey) >= rekeyIntv) || primarySessAged)
		wsPre, hasWGStatsPre := wgStats[pk.Base64()]
		if hasWGStatsPre && !wsPre.LatestHandshake.IsZero() && now.Sub(wsPre.LatestHandshake) <= 3*time.Minute+30*time.Second {
			ps.staleWGResyncStreak = 0
		}
		// Give kernel WireGuard at least 60s after a fresh PQ handshake/PSK install before diagnosing a stale
		// handshake (and avoid colliding with the 60s native-WG -> direct-nat fallback window).
		// In PowerSave mode, idle tunnels intentionally disable PersistentKeepalive (so latest WG handshake
		// naturally ages past 3m30s when no traffic flows); only diagnose stale WG handshakes if active WG
		// traffic occurred recently (within powerSaveWGActiveWindow).
		wgIdlePowerSave := (e.cfg.PowerSave || ps.peerPowerSave) &&
			(ps.lastWGDataAt.IsZero() || now.Sub(ps.lastWGDataAt) > powerSaveWGActiveWindow) &&
			(!hasWGStatsPre || wsPre.TxBytes <= ps.lastWGTxBytes)
		wgHandshakeStale := !e.cfg.DryRunWG && !wgIdlePowerSave && ps.ip != "" && hasWGStatsPre && (directCtrlHealthy || relayedCtrlHealthy) &&
			!ps.lastPQRekey.IsZero() && now.Sub(ps.lastPQRekey) >= 60*time.Second &&
			(wsPre.LatestHandshake.IsZero() || now.Sub(wsPre.LatestHandshake) > 3*time.Minute+30*time.Second)
		rekeyCooldown := 15 * time.Second
		if rekeyIntv > 0 && rekeyIntv < rekeyCooldown {
			rekeyCooldown = rekeyIntv
		}
		if wgHandshakeStale && !periodicRekeyDue {
			shift := ps.staleWGResyncStreak
			if shift > 4 {
				shift = 4
			}
			rekeyCooldown = (60 * time.Second) << shift // 60s, 120s, 240s, 480s, capped 10m
			if rekeyCooldown > 10*time.Minute {
				rekeyCooldown = 10 * time.Minute
			}
		}
		if (periodicRekeyDue || wgHandshakeStale) &&
			(ps.lastPQRekeyAttempt.IsZero() || now.Sub(ps.lastPQRekeyAttempt) >= rekeyCooldown) {
			if cached, ok := e.pqStore.GetByWGPub(pk); ok {
				smallerPQID := bytes.Compare(e.pqID.PQKeyID[:], cached.PQKeyID[:]) < 0
				// Periodic rekeys are initiated by the smaller PQKeyID to avoid race storms, with an
				// emergency fallback for either side if within 3m of DefaultSessionMaxLifetime;
				// stale-WG-handshake recovery allows the smaller PQKeyID after 3m30s and either side after 5m.
				allowStaleHeal := wgHandshakeStale && (smallerPQID || wsPre.LatestHandshake.IsZero() || now.Sub(wsPre.LatestHandshake) > 5*time.Minute)
				if (periodicRekeyDue && (smallerPQID || primaryNearHardExpiry)) || allowStaleHeal {
					var rekeyAddr *net.UDPAddr
					var rekeyTLSChan string
					var rekeyRelay crypto.Key
					if ps.directSession != nil && (ps.directSession.remoteAddr != nil || ps.directSession.tlsChannelID != "") && directCtrlHealthy {
						rekeyAddr = ps.directSession.remoteAddr
						rekeyTLSChan = ps.directSession.tlsChannelID
					} else if !bestRelay.IsZero() {
						// Always prefer a currently healthy bestRelay over a potentially dead historical relayedSession.viaRelay!
						rekeyRelay = bestRelay
					} else if relayedCtrlHealthy && ps.relayedSession != nil && !ps.relayedSession.viaRelay.IsZero() {
						rekeyRelay = ps.relayedSession.viaRelay
					} else if ps.directSession != nil && (ps.directSession.remoteAddr != nil || ps.directSession.tlsChannelID != "") {
						rekeyAddr = ps.directSession.remoteAddr
						rekeyTLSChan = ps.directSession.tlsChannelID
					}
					if rekeyAddr != nil || rekeyTLSChan != "" || !rekeyRelay.IsZero() {
						ps.lastPQRekeyAttempt = now
						if allowStaleHeal && !periodicRekeyDue && ps.staleWGResyncStreak < 10 {
							ps.staleWGResyncStreak++
						}
						cachedCopy := cached
						addrCopy := rekeyAddr
						tlsCopy := rekeyTLSChan
						relayCopy := rekeyRelay
						if allowStaleHeal && !periodicRekeyDue {
							log.Printf("[link] peer=%s (%s) kernel WG handshake stale (%v) while control healthy; forcing PQ-1RTT PSK resync",
								pk.Short(), ps.ip, now.Sub(wsPre.LatestHandshake).Round(time.Second))
						}
						e.mu.Unlock()
						e.submitHandshakeTask(func() {
							e.initiatePQHandshakeOn(cachedCopy, addrCopy, tlsCopy, relayCopy)
						})
						e.mu.Lock()
						ps = e.peers[pk]
						if ps == nil {
							e.mu.Unlock()
							continue
						}
						directCtrlHealthy = ps.directSession != nil && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4
					}
				}
			}
		}

		// 2c. In-place PQ rekey for alive standby directPaths (including unstable-but-alive dual-path
		// UDP/TLS standbys) so they refresh before DefaultSessionMaxLifetime without expiring and tearing down.
		// Strictly serialize per peer (>=30s spacing from any primary/standby rekey and at most one standby rekey
		// at a time) so WGPairPSK updates never race.
		if !e.cfg.PowerSave && !ps.peerPowerSave && rekeyIntv > 0 && len(ps.directPaths) > 1 &&
			(ps.lastPQRekeyAttempt.IsZero() || now.Sub(ps.lastPQRekeyAttempt) >= 30*time.Second) &&
			(ps.lastPQRekey.IsZero() || now.Sub(ps.lastPQRekey) >= 30*time.Second) &&
			!e.hasPendingPQForPeerLocked(pk, now) {
			if cached, ok := e.pqStore.GetByWGPub(pk); ok {
				smallerPQID := bytes.Compare(e.pqID.PQKeyID[:], cached.PQKeyID[:]) < 0
				primaryKey2c := directPathKeyForSession(ps.directSession)
				var chosenDP *directPath
				var chosenAge time.Duration
				for _, dp := range ps.directPaths {
					if dp == nil || dp.key == primaryKey2c || !e.isDirectPathAliveLocked(ps, dp, now) {
						continue
					}
					if e.isDirectPathExcessiveLatencyLocked(ps, dp, now) {
						continue
					}
					if dp.session == nil || dp.session.sess == nil || dp.session.sess.CreatedAt.IsZero() {
						continue
					}
					sessAge := now.Sub(dp.session.sess.CreatedAt)
					if sessAge < rekeyIntv {
						continue
					}
					nearHard := sessAge >= crypto.DefaultSessionMaxLifetime-3*time.Minute
					if !smallerPQID && !nearHard {
						continue
					}
					if !dp.lastRekeyAttempt.IsZero() && now.Sub(dp.lastRekeyAttempt) < 30*time.Second {
						continue
					}
					if chosenDP == nil || sessAge > chosenAge {
						chosenDP = dp
						chosenAge = sessAge
					}
				}
				if chosenDP != nil {
					chosenDP.lastRekeyAttempt = now
					ps.lastPQRekeyAttempt = now
					cachedCopy := cached
					addrCopy := chosenDP.remoteAddr
					tlsCopy := chosenDP.tlsChannelID
					e.mu.Unlock()
					e.submitHandshakeTask(func() {
						e.initiatePQHandshakeOn(cachedCopy, addrCopy, tlsCopy, crypto.Key{})
					})
					e.mu.Lock()
					ps = e.peers[pk]
					if ps == nil {
						e.mu.Unlock()
						continue
					}
					directCtrlHealthy = ps.directSession != nil && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4
				}
			}
		}

		// 3. Symmetric transport rotation & direct recovery (flat short interval, NO exponential cooldown,
		// and NO assumption that UDP or TLS is inherently more stable).
		directIsTLSNow := ps.directSession != nil && ps.directSession.tlsChannelID != ""
		directIsLANNow := ps.directSession != nil && !directIsTLSNow && e.isPrivateLANAddr(ps.directSession.remoteAddr)
		if !directCtrlHealthy && ps.directSession != nil && !directIsLANNow {
			if directIsTLSNow && now.After(ps.directTLSFailedUntil) {
				ps.directTLSFailedUntil = now.Add(directTLSBackoffDuration)
			} else if !directIsTLSNow && now.After(ps.directUDPFailedUntil) {
				ps.directUDPFailedUntil = now.Add(directUDPBackoffDuration)
			}
		}

		udpCooldownReady := !now.Before(ps.directUDPFailedUntil)
		tlsCooldownReady := !now.Before(ps.directTLSFailedUntil)
		peerRecentlyActive := e.isPeerRecentlyActiveLocked(ps, directCtrlHealthy, now)
		neverSeenGrace := 2 * time.Minute
		if e.cfg.PowerSave {
			neverSeenGrace = 45 * time.Second
		}
		peerLongOffline := !peerRecentlyActive && ((ps.lastSeen.IsZero() && now.Sub(e.startedAt) > neverSeenGrace) || (!ps.lastSeen.IsZero() && now.Sub(ps.lastSeen) > 30*time.Minute))
		peerVeryLongOffline := !peerRecentlyActive && ((ps.lastSeen.IsZero() && now.Sub(e.startedAt) > 10*time.Minute) || (!ps.lastSeen.IsZero() && now.Sub(ps.lastSeen) > 24*time.Hour))
		powerSaveIdleRelayed := (e.cfg.PowerSave || ps.peerPowerSave) && relayedCtrlHealthy &&
			(ps.lastWGDataAt.IsZero() || now.Sub(ps.lastWGDataAt) > powerSaveWGActiveWindow)
		recoveryIntv := flatDirectRecoveryInterval
		if peerLongOffline {
			recoveryIntv = 10 * time.Minute
		} else if !peerRecentlyActive || powerSaveIdleRelayed {
			recoveryIntv = powerSaveIdleDirectRecoveryIntv
		}
		if !e.cfg.DisableDirect && (ps.linkMode == "relay" || !directCtrlHealthy) && udpCooldownReady &&
			(ps.controlEndpoint != "" || ps.wanEndpoint != "") &&
			(ps.lastDirectAttempt.IsZero() || now.Sub(ps.lastDirectAttempt) >= recoveryIntv) {
			ps.lastDirectAttempt = now
			if ps.directRecoveryFails < 10 {
				ps.directRecoveryFails++
			}
			ctrlEP := ps.controlEndpoint
			wanEP := ps.wanEndpoint
			obsEP := e.observedEndpoint
			relayToUse := bestRelay
			allowHolePunch := !powerSaveIdleRelayed && (peerRecentlyActive || relayedCtrlHealthy)
			targetPKStr := pk.Base64()
			e.mu.Unlock()
			// Ask relay to coordinate 1-hop NAT hole punch (only for active peers; HolePunchRelayReq=true prevents loops!)
			if allowHolePunch && !relayToUse.IsZero() && obsEP != "" {
				e.sendControlToPeer(relayToUse, &ControlMsg{
					Type:              MsgHolePunch,
					TargetPubKey:      targetPKStr,
					TargetEndpoint:    obsEP,
					HolePunchRelayReq: true,
				})
			}
			if ctrlEP != "" {
				ep := ctrlEP
				e.submitHandshakeTask(func() {
					e.dialCandidateAddress(ep, "direct-recovery")
				})
			}
			if wanEP != "" && wanEP != ctrlEP && !sameEndpointHost(wanEP, ctrlEP) {
				ep := wanEP
				e.submitHandshakeTask(func() {
					e.dialCandidateAddress(ep, "direct-recovery-wan")
				})
			}
			e.mu.Lock()
			ps = e.peers[pk]
			if ps == nil {
				e.mu.Unlock()
				continue
			}
			directLargeDegraded = ps.directLargeFailStreak >= largeProbeFailThreshold
			directCtrlHealthy = ps.directSession != nil && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4 && !directLargeDegraded
		}

		// 3c. Equal-footing REALITY-PSK TLS attempt / failover:
		// Dial remote TLS endpoints when current direct path is unhealthy/large-degraded (or on relay
		// with TLS cooldown expired), or when --prefer-tls-wan is explicitly enabled.
		// For offline peers (>5m / >30m without ever being seen), throttle probes to 5m / 10m so
		// decommissioned/powered-off nodes loaded from persistent registry don't spam dial timeouts.
		directIsTLSNow = ps.directSession != nil && ps.directSession.tlsChannelID != ""
		directIsLANNow = ps.directSession != nil && !directIsTLSNow && e.isPrivateLANAddr(ps.directSession.remoteAddr)
		peerRecentlyActive3c := e.isPeerRecentlyActiveLocked(ps, directCtrlHealthy, now)
		tlsFallbackIntv := flatDirectRecoveryInterval
		if peerVeryLongOffline {
			tlsFallbackIntv = 60 * time.Minute
		} else if peerLongOffline {
			tlsFallbackIntv = 10 * time.Minute
		} else if !peerRecentlyActive3c || powerSaveIdleRelayed {
			tlsFallbackIntv = powerSaveIdleDirectRecoveryIntv
		}
		hasHealthyTLS := e.hasHealthyTLSPathLocked(ps, now)
		needTLSFallback := len(ps.tlsEndpoints) > 0 && !directIsLANNow && !hasHealthyTLS && !peerVeryLongOffline &&
			!(e.cfg.PowerSave && ps.lastSeen.IsZero() && now.Sub(e.startedAt) > 45*time.Second) && (
			(!directCtrlHealthy && tlsCooldownReady && (ps.directFailStreak >= 3 || directLargeDegraded || ps.directSession == nil)) ||
				(ps.linkMode == "relay" && tlsCooldownReady) ||
				(e.cfg.PreferTLSWAN && !directIsTLSNow) ||
				(directIsTLSNow && !directCtrlHealthy && tlsCooldownReady))
		if needTLSFallback && (ps.lastTLSAttempt.IsZero() || now.Sub(ps.lastTLSAttempt) >= tlsFallbackIntv) {
			ps.lastTLSAttempt = now
			tlsEPs := append([]string(nil), ps.tlsEndpoints...)
			tlsSNI := ps.tlsSNI
			e.mu.Unlock()
			for _, tep := range tlsEPs {
				epCopy, sniCopy := tep, tlsSNI
				e.submitHandshakeTask(func() {
					e.dialTLSEndpoint(epCopy, sniCopy, "tls-fallback")
				})
			}
			e.mu.Lock()
			ps = e.peers[pk]
			if ps == nil {
				e.mu.Unlock()
				continue
			}
			directLargeDegraded = ps.directLargeFailStreak >= largeProbeFailThreshold
			directCtrlHealthy = ps.directSession != nil && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4 && !directLargeDegraded
		}

		// 3d. Proactive multi-path redundancy maintenance for active WAN peers:
		// Maintain parallel UDP + TLS pairs (up to 2 UDP + 2 TLS per peer) whenever peer is recently active
		// and supports TLS or the active primary path is unstable, so a fresh replacement path warms up
		// BEFORE old unstable paths retire. Skip long-offline peers (>5m), PowerSave peers, and honor transport cooldowns.
		primaryKey3d := directPathKeyForSession(ps.directSession)
		primaryDP3d := ps.directPaths[primaryKey3d]
		primaryUnstable3d := primaryDP3d != nil && primaryDP3d.unstable
		recentTransportInstability := (!ps.udpLastUnstableAt.IsZero() && now.Sub(ps.udpLastUnstableAt) <= dualTransportInstabilityWindow) ||
			(!ps.tlsLastUnstableAt.IsZero() && now.Sub(ps.tlsLastUnstableAt) <= dualTransportInstabilityWindow)
		redundantDialIntv := defaultRedundantDialInterval
		if directCtrlHealthy && !primaryUnstable3d && !recentTransportInstability {
			redundantDialIntv = 60 * time.Second
		}
		if !e.cfg.PowerSave && !ps.peerPowerSave && !e.cfg.DisableDirect && ps.ip != "" && !directIsLANNow && peerRecentlyActive3c &&
			(ps.lastRedundantDial.IsZero() || now.Sub(ps.lastRedundantDial) >= redundantDialIntv) {
			udpCnt, tlsCnt := e.countDirectPathsByTransportLocked(ps)
			primaryTLSUnstable := primaryDP3d != nil && primaryDP3d.transport == "tls" && primaryDP3d.unstable
			primaryUDPUnstable := primaryDP3d != nil && primaryDP3d.transport == "udp" && primaryDP3d.unstable
			needStandbyTLS := len(ps.tlsEndpoints) > 0 && tlsCnt == 0 && tlsCooldownReady
			needRedundantTLS := len(ps.tlsEndpoints) > 0 && tlsCnt >= 1 && tlsCnt < e.maxDirectTLSPaths && tlsCooldownReady && (primaryTLSUnstable || (directIsTLSNow && !directCtrlHealthy))
			needStandbyUDP := (ps.wanEndpoint != "" || ps.controlEndpoint != "") && udpCnt < e.maxDirectUDPPaths && udpCooldownReady && (udpCnt == 0 || primaryUDPUnstable || !directCtrlHealthy)
			if needStandbyTLS || needRedundantTLS || needStandbyUDP {
				ps.lastRedundantDial = now
				tlsEPs := append([]string(nil), ps.tlsEndpoints...)
				tlsSNI := ps.tlsSNI
				udpEP := ps.wanEndpoint
				if udpEP == "" {
					udpEP = ps.controlEndpoint
				}
				e.mu.Unlock()
				if needRedundantTLS && len(tlsEPs) > 0 {
					epCopy, sniCopy := tlsEPs[0], tlsSNI
					e.submitHandshakeTask(func() {
						e.dialRedundantTLSEndpoint(epCopy, sniCopy, "multipath-replace")
					})
				} else if needStandbyTLS && len(tlsEPs) > 0 {
					epCopy, sniCopy := tlsEPs[0], tlsSNI
					e.submitHandshakeTask(func() {
						e.dialTLSEndpoint(epCopy, sniCopy, "multipath-standby")
					})
				}
				if needStandbyUDP && udpEP != "" {
					epCopy := udpEP
					e.submitHandshakeTask(func() {
						e.dialCandidateAddress(epCopy, "multipath-standby")
					})
				}
				e.mu.Lock()
				ps = e.peers[pk]
				if ps == nil {
					e.mu.Unlock()
					continue
				}
				directLargeDegraded = ps.directLargeFailStreak >= largeProbeFailThreshold
				directCtrlHealthy = ps.directSession != nil && now.Sub(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps) && ps.directFailStreak < 4 && !directLargeDegraded
			}
		}

		// Only manage WireGuard endpoints for peers registered with an IP
		if ps.ip == "" {
			e.mu.Unlock()
			continue
		}
		if e.cfg.PowerSave || ps.peerPowerSave {
			wantKA := !ps.lastWGDataAt.IsZero() && now.Sub(ps.lastWGDataAt) <= powerSaveWGActiveWindow
			if wantKA != ps.wgKeepaliveActive {
				ps.wgKeepaliveActive = wantKA
				needSync = true
			}
		}

		// 4. Evaluate Automatic Link Switching (1-layer kernel direct <-> 1-layer raw direct-nat <-> direct-tls <-> 1-layer raw relay)
		directIsTLS := ps.directSession != nil && ps.directSession.tlsChannelID != ""
		directIsLAN := !directIsTLS && ps.directSession != nil && e.isPrivateLANAddr(ps.directSession.remoteAddr)
		localBehindNAT := e.isLocalBehindNATLocked()
		bothNAT := !directIsLAN && localBehindNAT && ps.peerBehindNAT
		// Cone NAT <-> Cone NAT can punch native 1-layer kernel WireGuard directly on observed :51820 NAT ports!
		coneNATDirectWG := bothNAT && !e.selfWGSymmetricNAT && !ps.wgSymmetricNAT && ps.observedWGEP != ""
		// Public <-> ANY NAT (even symmetric NAT!) works natively as 1-layer kernel WireGuard:
		// NAT side dials <public_ip>:51820, and public side uses passive Roaming (Endpoint omitted in wireguard.conf)!
		passiveRoaming := !directIsLAN && !localBehindNAT && ps.peerBehindNAT
		// Check if kernel WireGuard has ALREADY established a live native (non-loopback) handshake with this peer!
		ws, hasWGStats := wgStats[pk.Base64()]
		nativeWGForcedBlocked := e.localNativeWGBlocked || ps.nativeWGUnavailable
		nativeWGProven := !nativeWGForcedBlocked && hasWGStats && ws.Endpoint != "" && !isLoopbackEndpoint(ws.Endpoint) &&
			!ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) < 2*time.Minute

		// If currently in direct-nat/relay, yet kernel WG proved a FRESH native 1-layer handshake AFTER
		// our last native-WG backoff was recorded (never let a pre-backoff stale handshake cancel the cooldown!),
		// clear backoff so we can promote cleanly to 1-layer kernel WG.
		if nativeWGProven && (ps.linkMode == "direct-nat" || ps.linkMode == "relay") &&
			(ps.directWGFailedAt.IsZero() || ws.LatestHandshake.After(ps.directWGFailedAt)) {
			ps.directWGFailedUntil = time.Time{}
			ps.directWGFailedAt = time.Time{}
			ps.directWGStallCount = 0
			ps.peerDirectNATBackoffCount = 0
		}

		// When both sides are behind NAT without a verified Cone NAT :51820 mapping, native :51820 cannot be reached directly.
		// Also, when leaving any non-direct mode (direct-nat, direct-tls, or relay) for a WAN peer and native WG is NOT proven:
		//  - passiveRoaming public side must NEVER blindly enter direct (endpoint="") without a proven native handshake
		//    (otherwise kernel WG stays aimed at 127.0.0.1:<proxy> and blackholes for 60s!);
		//  - non-LAN peer whose native :51820 already stalled >=2 times on this network must stay on / return to
		//    zero-double-crypto 1-layer direct-nat (+1B) instead of blindly cutting live traffic to a blocked
		//    :51820 (which caused 24-60s blackholes on relay->direct recovery). Real network switches (egressChanged=true)
		//    reset directWGStallCount=0.
		nonDirectMode := ps.linkMode != "" && ps.linkMode != "direct"
		natWGUnreachable := (bothNAT && !coneNATDirectWG) ||
			(passiveRoaming && nonDirectMode && !nativeWGProven) ||
			(!directIsLAN && nonDirectMode && !nativeWGProven && ps.directWGStallCount >= 2)

		// 3b. LAN-first periodic probe: if peer advertises LAN endpoints and we are NOT currently
		// on a LAN direct session (e.g. currently on WAN direct or relay), probe LAN asynchronously.
		// Accelerate probing (10s) when both peers share the exact same public egress IP (same NAT/LAN!);
		// otherwise probe sparingly (60s) and let dialCandidateAddress back off cross-site LAN IPs to 10m.
		lanProbeIntv := 60 * time.Second
		if samePublicIP(e.observedEndpoint, ps.wanEndpoint) || samePublicIP(e.observedEndpoint, ps.controlEndpoint) {
			lanProbeIntv = 10 * time.Second
		}
		if !e.cfg.DisableDirect && !(directIsLAN && directCtrlHealthy) && len(ps.lanEndpoints) > 0 && now.Sub(ps.lastLANProbe) > lanProbeIntv {
			ps.lastLANProbe = now
			lanEPs := append([]string(nil), ps.lanEndpoints...)
			e.mu.Unlock()
			for _, lep := range lanEPs {
				ep := lep
				e.submitHandshakeTask(func() {
					e.dialCandidateAddress(ep, "lan-probe")
				})
			}
			e.mu.Lock()
			ps = e.peers[pk]
			if ps == nil {
				e.mu.Unlock()
				continue
			}
		}

		// Detect whether native kernel WireGuard direct UDP (:51820) actually works!
		// Use a 60s grace window (>= 2 full PersistentKeepalive=25s intervals), continuously advance the
		// RxBytes/LatestHandshake baseline on real progress, and require either a recent handshake (<150s)
		// or recent Rx progress (<75s) so mid-session native UDP blackholes cannot stay stuck forever.
		directWGBlocked := directIsTLS || nativeWGForcedBlocked || natWGUnreachable || now.Before(ps.directWGFailedUntil)
		if !e.cfg.DryRunWG && !directWGBlocked && (ps.linkMode == "direct" || ps.linkMode == "") {
			if e.checkDirectWGStalledLocked(pk, ps, ws, hasWGStats, directIsLAN, directCtrlHealthy, !bestRelay.IsZero(), now) {
				directWGBlocked = true
			}
		}

		cooldownPassed := ps.lastLinkSwitch.IsZero() || now.Sub(ps.lastLinkSwitch) >= 12*time.Second
		relaySwitchCooldown := ps.lastLinkSwitch.IsZero() || now.Sub(ps.lastLinkSwitch) >= 60*time.Second
		relayAvailable := !bestRelay.IsZero()

		directLoss := e.peerDirectLossRateLocked(ps)
		if e.cfg.PowerSave || ps.peerPowerSave {
			// At 30s PowerSave probe cadence, the 5s fast EWMA window spikes to ~99% on a single
			// transient packet drop (e.g. peer restart); use slow-window loss for routing decisions.
			_, _, slowLoss := e.peerDirectLossAllLocked(ps)
			directLoss = slowLoss
		}
		directEffCost := int64(0)
		if ps.directRTTMs > 0 {
			directEffCost = effectiveEdgeCostMs(ps.directRTTMs, directLoss)
		}
		dualDirectActive := !directIsLAN && e.isDualDirectActiveLocked(ps, now)
		aggDirectRequested := !directIsLAN && e.shouldAggregateNativeDirectLocked(pk, ps, now)
		if dualDirectActive {
			if _, bestL, bestEff, okBest := e.bestDirectPathMetricsLocked(ps, now); okBest {
				directLoss = bestL
				directEffCost = bestEff
			}
		}

		// Check if a loss-aware relay path is dramatically better than direct WAN (NEVER kick a healthy
		// low-loss same-LAN direct peer onto a public WAN relay due to Wi-Fi bulk-transfer bufferbloat!).
		// Also for PowerSave peers (30s probe cadence), NEVER let a normal 4s server advance relayBetterStreak
		// 8 times in 16s on a single stale loss sample: require actual sustained multi-probe failure (failStreak>=2).
		allowRelayBetter := (!directIsLAN || directLoss >= lossLANOverrideThreshold) && directCtrlHealthy && relayAvailable && directEffCost > 0
		if (e.cfg.PowerSave || ps.peerPowerSave) && ps.directFailStreak < 2 {
			allowRelayBetter = false
		}
		if allowRelayBetter {
			if directLoss >= lossDegradedThreshold &&
				bestRelayLoss+lossImprovementMinDelta < directLoss &&
				bestRelayScore+40 < directEffCost &&
				bestRelayScore*10 < directEffCost*8 {
				ps.relayBetterStreak += 2
			} else if bestRelayScore+80 < directEffCost && bestRelayScore*10 < directEffCost*5 {
				ps.relayBetterStreak++
			} else {
				ps.relayBetterStreak = 0
			}
		} else {
			ps.relayBetterStreak = 0
		}

		if (ps.linkMode == "direct" || ps.linkMode == "direct-tls" || ps.linkMode == "direct-nat") &&
			directCtrlHealthy && (ps.reclaimedFromRelay || ps.reclaimedFromRelayBetter) && !ps.lastDirectReclaimAt.IsZero() &&
			now.Sub(ps.lastDirectReclaimAt) >= relayBetterStableDirectResetAge {
			ps.relayBetterReclaimFails = 0
			ps.reclaimedFromRelay = false
			ps.reclaimedFromRelayBetter = false
			ps.directReclaimNotBefore = time.Time{}
		}

		switch ps.linkMode {
		case "direct", "":
			if directCtrlHealthy && directIsTLS {
				e.mu.Unlock()
				localProxyEP, err := e.relays.GetOrCreate(pk)
				if err == nil {
					e.mu.Lock()
					if ps2, ok := e.peers[pk]; ok {
						ps2.linkMode = "direct-tls"
						ps2.activeRelay = crypto.Key{}
						ps2.activeRelayPath = nil
						ps2.activeEndpoint = localProxyEP
						e.resetDataPlaneProgressLocked(ps2, ws, hasWGStats, now)
						ps2.lastLinkSwitch = now
						ps2.linkSwitchCount++
						log.Printf("[link] peer=%s (%s) SWITCH direct -> direct-tls (proxy=%s, rtt=%dms)",
							pk.Short(), ps2.ip, localProxyEP, ps2.directRTTMs)
					}
					e.mu.Unlock()
					_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), localProxyEP)
					needSync = true
				}
				continue
			}
			if directCtrlHealthy && (directWGBlocked || dualDirectActive || aggDirectRequested) {
				// Native :51820 blocked by NAT OR non-exclusive dual-transport / bandwidth-aggregation
				// mode enabled: route via local loopback proxy so per-packet SWRR & Flowlet scheduler
				// can dispatch across UDP, TLS, and node-disjoint relays without mutual exclusion!
				e.mu.Unlock()
				localProxyEP, err := e.relays.GetOrCreate(pk)
				if err == nil {
					e.mu.Lock()
					if ps2, ok := e.peers[pk]; ok {
						if ps2.directSession != nil && ps2.directSession.tlsChannelID != "" {
							ps2.linkMode = "direct-tls"
						} else {
							ps2.linkMode = "direct-nat"
						}
						ps2.activeRelay = crypto.Key{}
						ps2.activeRelayPath = nil
						ps2.activeEndpoint = localProxyEP
						e.resetDataPlaneProgressLocked(ps2, ws, hasWGStats, now)
						ps2.lastLinkSwitch = now
						ps2.linkSwitchCount++
						reason := "nat_wg_port_blocked"
						if dualDirectActive && !directWGBlocked {
							reason = "dual_direct_multipath"
						} else if aggDirectRequested && !directWGBlocked {
							reason = "bandwidth_aggregation"
						}
						log.Printf("[link] peer=%s (%s) SWITCH direct -> %s (endpoint=%s, rtt=%dms, reason=%s)",
							pk.Short(), ps2.ip, ps2.linkMode, localProxyEP, ps2.directRTTMs, reason)
					}
					e.mu.Unlock()
					_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), localProxyEP)
					e.sendControlToPeer(pk, &ControlMsg{Type: MsgLinkHint, LinkMode: "direct-nat"})
					needSync = true
				}
				continue
			}

			shouldSwitchToRelay := false
			reason := ""
			if (!directCtrlHealthy || directWGBlocked) && relayAvailable {
				shouldSwitchToRelay = true
				reason = "direct_unreachable"
				if directLargeDegraded {
					reason = "large_probe_failed"
				}
			} else if ps.relayBetterStreak >= 8 && relayAvailable && relaySwitchCooldown {
				shouldSwitchToRelay = true
				reason = fmt.Sprintf("relay_better(eff=%dms/loss=%.1f%%_vs_direct_eff=%dms/loss=%.1f%%)",
					bestRelayScore, lossFloatToPct1(bestRelayLoss), directEffCost, lossFloatToPct1(directLoss))
			}
			if shouldSwitchToRelay {
				e.mu.Unlock()
				localRelayEP, err := e.relays.GetOrCreate(pk)
				if err == nil {
					e.mu.Lock()
					if ps2, ok := e.peers[pk]; ok {
						ps2.linkMode = "relay"
						ps2.activeRelay = bestRelay
						ps2.activeRelayPath = cloneKeySlice(bestRelayPath)
						e.resetRelayProgressLocked(ps2, ws, hasWGStats, now)
						isRelayBetter := strings.HasPrefix(reason, "relay_better")
						if isRelayBetter {
							e.recordRelayBetterEnterLocked(ps2, now)
						} else {
							e.recordDirectDegradedToRelayLocked(ps2, now)
						}
						ps2.activeEndpoint = localRelayEP
						ps2.lastLinkSwitch = now
						ps2.linkSwitchCount++
						if ps2.relayBetterReclaimFails > 0 {
							log.Printf("[link] peer=%s (%s) SWITCH direct -> relay:%s (endpoint=%s, reason=%s, reclaim_backoff=%v)",
								pk.Short(), ps2.ip, formatRelayPathShort(bestRelayPath), localRelayEP, reason,
								relayBetterReclaimBackoff(ps2.relayBetterReclaimFails))
						} else {
							log.Printf("[link] peer=%s (%s) SWITCH direct -> relay:%s (endpoint=%s, reason=%s)",
								pk.Short(), ps2.ip, formatRelayPathShort(bestRelayPath), localRelayEP, reason)
						}
					}
					e.mu.Unlock()
					_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), localRelayEP)
					e.requestRelayCircuitPath(bestRelayPath, pk)
					needSync = true
				}
				continue
			}

		case "direct-tls":
			// Running over REALITY-PSK TLS-TCP (uTLS HelloChrome_Auto + 1 ctrl + 2 data lanes).
			// 0. If kernel WG roamed onto a non-loopback WAN IP without a fresh native handshake,
			//    re-assert the local TLS loopback proxy endpoint immediately.
			if !e.cfg.DryRunWG && hasWGStats && ps.activeEndpoint != "" && isLoopbackEndpoint(ps.activeEndpoint) &&
				ws.Endpoint != "" && !isLoopbackEndpoint(ws.Endpoint) && !nativeWGProven {
				proxyEP := ps.activeEndpoint
				e.mu.Unlock()
				_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), proxyEP)
				e.mu.Lock()
				ps = e.peers[pk]
				if ps == nil {
					e.mu.Unlock()
					continue
				}
			}
			// 1. If the active direct session is already a healthy, large-packet-verified UDP session
			//    (e.g. rotated after TLS degraded, or upgraded to LAN), switch linkMode cleanly to UDP.
			if directCtrlHealthy && !directIsTLS && !e.cfg.PreferTLSWAN && !dualDirectActive && !aggDirectRequested && ps.directLargeOK && ps.directOKStreak >= 2 && cooldownPassed {
				directEP := e.computeDirectWGEndpointLocked(ps)
				if !directWGBlocked && (directEP != "" || (passiveRoaming && nativeWGProven)) {
					ps.linkMode = "direct"
					ps.activeRelay = crypto.Key{}
					ps.activeRelayPath = nil
					ps.activeEndpoint = directEP
					if passiveRoaming && nativeWGProven {
						ps.activeEndpoint = ws.Endpoint
					}
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					ps.directEnteredAt = now
					ps.directLastProgressAt = now
					if hasWGStats {
						ps.directInitRx = ws.RxBytes
						ps.directInitTx = ws.TxBytes
						ps.directInitHS = ws.LatestHandshake
					}
					log.Printf("[link] peer=%s (%s) SWITCH direct-tls -> direct UDP (endpoint=%s, rtt=%dms)",
						pk.Short(), ps.ip, ps.activeEndpoint, ps.directRTTMs)
					e.mu.Unlock()
					if directEP != "" {
						_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), directEP)
					}
					needSync = true
					continue
				} else {
					ps.linkMode = "direct-nat"
					e.resetDataPlaneProgressLocked(ps, ws, hasWGStats, now)
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					log.Printf("[link] peer=%s (%s) SWITCH direct-tls -> direct-nat (rtt=%dms)", pk.Short(), ps.ip, ps.directRTTMs)
					e.mu.Unlock()
					needSync = true
					continue
				}
			}
			// 2. Detect kernel WireGuard data-plane stall on direct-tls (e.g. half-open TLS data lane
			//    or asymmetric peer state) even when control pings appear alive!
			tlsWGStalled := e.checkLoopbackDataPlaneStalledLocked(pk, ps, ws, hasWGStats, now)
			// 2b. If direct-tls is severely degraded by loss/latency while a much cleaner & cheaper relay exists,
			//     proactively switch to relay (same hysteresis as direct/direct-nat).
			if directCtrlHealthy && !tlsWGStalled && ps.relayBetterStreak >= 8 && relayAvailable && relaySwitchCooldown {
				ps.linkMode = "relay"
				ps.activeRelay = bestRelay
				ps.activeRelayPath = cloneKeySlice(bestRelayPath)
				e.resetRelayProgressLocked(ps, ws, hasWGStats, now)
				e.recordRelayBetterEnterLocked(ps, now)
				ps.betterRelayPathStreak = 0
				ps.lastLinkSwitch = now
				ps.linkSwitchCount++
				if ps.relayBetterReclaimFails > 0 {
					log.Printf("[link] peer=%s (%s) SWITCH direct-tls -> relay:%s (reason=relay_better(eff=%dms/loss=%.1f%%_vs_direct_eff=%dms/loss=%.1f%%), reclaim_backoff=%v)",
						pk.Short(), ps.ip, formatRelayPathShort(bestRelayPath),
						bestRelayScore, lossFloatToPct1(bestRelayLoss), directEffCost, lossFloatToPct1(directLoss),
						relayBetterReclaimBackoff(ps.relayBetterReclaimFails))
				} else {
					log.Printf("[link] peer=%s (%s) SWITCH direct-tls -> relay:%s (reason=relay_better(eff=%dms/loss=%.1f%%_vs_direct_eff=%dms/loss=%.1f%%))",
						pk.Short(), ps.ip, formatRelayPathShort(bestRelayPath),
						bestRelayScore, lossFloatToPct1(bestRelayLoss), directEffCost, lossFloatToPct1(directLoss))
				}
				pathToBuild := cloneKeySlice(bestRelayPath)
				e.mu.Unlock()
				e.requestRelayCircuitPath(pathToBuild, pk)
				needSync = true
				continue
			}
			// 3. If TLS direct session drops, fails large-packet checks, or WG data plane stalls:
			//    mark current TLS path unstable (keeping it alive while replacement warms up if still connected,
			//    only closing if already dead!), dial a fresh redundant TLS/UDP replacement, and fail over!
			if (!directCtrlHealthy || tlsWGStalled) && (relayAvailable || tlsWGStalled) {
				var deadTLSChan string
				var tlsEPs []string
				tlsSNI := ps.tlsSNI
				if len(ps.tlsEndpoints) > 0 {
					tlsEPs = append([]string(nil), ps.tlsEndpoints...)
				}
				if ps.directSession != nil && ps.directSession.tlsChannelID != "" {
					chID := ps.directSession.tlsChannelID
					pathKey := directPathKeyForSession(ps.directSession)
					if dp := ps.directPaths[pathKey]; dp != nil {
						if tlsWGStalled {
							dp.dataPlaneStalled = true
						}
						dp.markUnstable(now)
						e.recordTransportInstabilityLocked(ps, dp.transport, now)
						// Only close immediately if the TCP/TLS channel is already dead; otherwise keep it
						// retained in ps.directPaths until replacement path graduates (proven bytes + survival age).
						if !e.isDirectPathAliveLocked(ps, dp, now) {
							deadTLSChan = e.removeDirectPathLocked(ps, pathKey)
						}
					} else {
						deadTLSChan = chID
						if mapped, okMap := e.tlsChanToPub[chID]; okMap && mapped == pk {
							delete(e.tlsChanToPub, chID)
						}
					}
					ps.directSession = nil
				}
				// If TLS WG data plane already stalled recently (e.g. second TLS channel also stalled
				// because remote peer is on relay or path is broken), mark all remaining TLS paths unstable
				// so we fail cleanly to UDP or relay instead of bouncing between TLS #1 and TLS #2.
				if tlsWGStalled {
					if !ps.lastTLSWGStall.IsZero() && now.Sub(ps.lastTLSWGStall) < directTLSBackoffDuration {
						for _, dp := range ps.directPaths {
							if dp != nil && dp.transport == "tls" {
								dp.markUnstable(now)
							}
						}
					}
					ps.lastTLSWGStall = now
				}
				// Check if another healthy direct path (UDP or redundant TLS) is already live in ps.directPaths!
				evictedTLS1, promTLS, promUDP := e.reconcileDirectPathsLocked(ps, now)
				if promTLS || promUDP {
					e.mu.Unlock()
					if deadTLSChan != "" {
						e.closeTLSChannel(deadTLSChan)
					}
					for _, ch := range evictedTLS1 {
						e.closeTLSChannel(ch)
					}
					if localProxyEP, err := e.relays.GetOrCreate(pk); err == nil {
						e.mu.Lock()
						if ps2 := e.peers[pk]; ps2 != nil {
							ps2.activeEndpoint = localProxyEP
						}
						e.mu.Unlock()
						_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), localProxyEP)
					}
					needSync = true
					continue
				}
				if len(evictedTLS1) > 0 {
					e.mu.Unlock()
					for _, ch := range evictedTLS1 {
						e.closeTLSChannel(ch)
					}
					e.mu.Lock()
					ps = e.peers[pk]
					if ps == nil {
						e.mu.Unlock()
						continue
					}
				}
				ps.directTLSFailedUntil = now.Add(directTLSBackoffDuration)
				ps.directUDPFailedUntil = time.Time{}
				ps.lastDirectAttempt = time.Time{}
				reason := "tls_degraded"
				if tlsWGStalled {
					reason = "tls_wg_stalled"
				} else if directLargeDegraded {
					reason = "tls_large_probe_failed"
				}
				if relayAvailable {
					ps.linkMode = "relay"
					ps.activeRelay = bestRelay
					ps.activeRelayPath = cloneKeySlice(bestRelayPath)
					e.resetRelayProgressLocked(ps, ws, hasWGStats, now)
					ps.relayReasonBetter = false
					ps.directBetterStreak = 0
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					log.Printf("[link] peer=%s (%s) SWITCH direct-tls -> relay:%s (reason=%s)",
						pk.Short(), ps.ip, formatRelayPathShort(bestRelayPath), reason)
					pathToBuild := cloneKeySlice(bestRelayPath)
					e.mu.Unlock()
					if deadTLSChan != "" {
						e.closeTLSChannel(deadTLSChan)
					}
					e.requestRelayCircuitPath(pathToBuild, pk)
					for _, tep := range tlsEPs {
						epCopy, sniCopy := tep, tlsSNI
						e.submitHandshakeTask(func() {
							e.dialRedundantTLSEndpoint(epCopy, sniCopy, "tls-stall-replace")
						})
					}
					needSync = true
					continue
				}
				// No relay available yet: release direct-tls so immediate UDP/redundant TLS recovery can take over cleanly.
				ps.linkMode = "direct"
				ps.directEnteredAt = now
				ps.directLastProgressAt = now
				ps.lastLinkSwitch = now
				ps.linkSwitchCount++
				log.Printf("[link] peer=%s (%s) DROP stalled direct-tls (reason=%s); retrying direct UDP/redundant TLS",
					pk.Short(), ps.ip, reason)
				e.mu.Unlock()
				if deadTLSChan != "" {
					e.closeTLSChannel(deadTLSChan)
				}
				for _, tep := range tlsEPs {
					epCopy, sniCopy := tep, tlsSNI
					e.submitHandshakeTask(func() {
						e.dialRedundantTLSEndpoint(epCopy, sniCopy, "tls-stall-replace")
					})
				}
				needSync = true
				continue
			}

		case "direct-nat":
			// Using single-layer raw UDP :51821 P2P!
			// 0. Re-assert local loopback proxy endpoint if kernel WG roamed onto a non-loopback endpoint without fresh native HS.
			if !e.cfg.DryRunWG && hasWGStats && ps.activeEndpoint != "" && isLoopbackEndpoint(ps.activeEndpoint) &&
				ws.Endpoint != "" && !isLoopbackEndpoint(ws.Endpoint) && !nativeWGProven {
				proxyEP := ps.activeEndpoint
				e.mu.Unlock()
				_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), proxyEP)
				e.mu.Lock()
				ps = e.peers[pk]
				if ps == nil {
					e.mu.Unlock()
					continue
				}
			}
			// 1. Detect kernel WireGuard data-plane stall on direct-nat (e.g. asymmetric peer on TLS,
			//    WG PSK desync, or cellular UDP data-plane drop) so we rotate to relay / direct-tls
			//    within 45s instead of looping forever between direct and direct-nat!
			natWGStalled := e.checkLoopbackDataPlaneStalledLocked(pk, ps, ws, hasWGStats, now)
			if natWGStalled {
				ps.directUDPFailedUntil = now.Add(directUDPBackoffDuration)
				ps.directWGFailedAt = now
				ps.directWGFailedUntil = now.Add(directWGBackoffDuration)
				ps.directTLSFailedUntil = time.Time{}
				ps.lastTLSAttempt = time.Time{}
				if ps.directSession != nil && ps.directSession.tlsChannelID == "" {
					pathKey := directPathKeyForSession(ps.directSession)
					if dp := ps.directPaths[pathKey]; dp != nil {
						dp.dataPlaneStalled = true
						dp.markUnstable(now)
						e.recordTransportInstabilityLocked(ps, dp.transport, now)
					}
					ps.directSession = nil
				}
				// Promote an already-live healthy standby path (e.g. direct-tls or backup UDP) before falling back to relay!
				evictedTLS2, promTLS, promUDP := e.reconcileDirectPathsLocked(ps, now)
				if promTLS || promUDP {
					e.mu.Unlock()
					for _, ch := range evictedTLS2 {
						e.closeTLSChannel(ch)
					}
					if localProxyEP, err := e.relays.GetOrCreate(pk); err == nil {
						e.mu.Lock()
						if ps2 := e.peers[pk]; ps2 != nil {
							ps2.activeEndpoint = localProxyEP
						}
						e.mu.Unlock()
						_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), localProxyEP)
					}
					needSync = true
					continue
				}
				if len(evictedTLS2) > 0 {
					e.mu.Unlock()
					for _, ch := range evictedTLS2 {
						e.closeTLSChannel(ch)
					}
					e.mu.Lock()
					ps = e.peers[pk]
					if ps == nil {
						e.mu.Unlock()
						continue
					}
				}
				tlsEPs := append([]string(nil), ps.tlsEndpoints...)
				tlsSNI := ps.tlsSNI
				if relayAvailable {
					ps.linkMode = "relay"
					ps.activeRelay = bestRelay
					ps.activeRelayPath = cloneKeySlice(bestRelayPath)
					e.resetRelayProgressLocked(ps, ws, hasWGStats, now)
					ps.relayReasonBetter = false
					ps.directBetterStreak = 0
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					log.Printf("[link] peer=%s (%s) SWITCH direct-nat -> relay:%s (reason=direct_nat_wg_stalled)",
						pk.Short(), ps.ip, formatRelayPathShort(bestRelayPath))
					pathToBuild := cloneKeySlice(bestRelayPath)
					e.mu.Unlock()
					e.requestRelayCircuitPath(pathToBuild, pk)
					for _, tep := range tlsEPs {
						epCopy, sniCopy := tep, tlsSNI
						e.submitHandshakeTask(func() {
							e.dialTLSEndpoint(epCopy, sniCopy, "nat-wg-stall")
						})
					}
					needSync = true
					continue
				}
				// No relay available: trigger immediate TLS dial if peer advertises TLS endpoints.
				e.resetDataPlaneProgressLocked(ps, ws, hasWGStats, now)
				log.Printf("[link] peer=%s (%s) direct-nat WG data plane stalled (no relay); triggering TLS/recovery",
					pk.Short(), ps.ip)
				e.mu.Unlock()
				for _, tep := range tlsEPs {
					epCopy, sniCopy := tep, tlsSNI
					e.submitHandshakeTask(func() {
						e.dialTLSEndpoint(epCopy, sniCopy, "nat-wg-stall")
					})
				}
				continue
			}
			// 2. Upgrade back to 1-layer native kernel direct WG when unblocked (LAN, public peer, verified Cone NAT, or proven roaming),
			//    UNLESS non-exclusive dual-transport or active bandwidth aggregation is engaged (which needs the loopback proxy).
			if directCtrlHealthy && !directWGBlocked && !dualDirectActive && !aggDirectRequested && (nativeWGProven || (ps.directOKStreak >= 2 && cooldownPassed)) {
				directEP := e.computeDirectWGEndpointLocked(ps)
				if directEP != "" || (passiveRoaming && nativeWGProven) {
					ps.linkMode = "direct"
					ps.activeRelay = crypto.Key{}
					ps.activeEndpoint = directEP
					if passiveRoaming && nativeWGProven {
						ps.activeEndpoint = ws.Endpoint
					}
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					ps.directEnteredAt = now
					ps.directLastProgressAt = now
					if hasWGStats {
						ps.directInitRx = ws.RxBytes
						ps.directInitTx = ws.TxBytes
						ps.directInitHS = ws.LatestHandshake
					}
					log.Printf("[link] peer=%s (%s) SWITCH direct-nat -> direct (endpoint=%s, direct_rtt=%dms, roaming=%v)",
						pk.Short(), ps.ip, ps.activeEndpoint, ps.directRTTMs, passiveRoaming)
					e.mu.Unlock()
					if directEP != "" {
						_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), directEP)
					}
					needSync = true
					continue
				}
			}
			// 3. If in direct-nat but WG handshake is stale (e.g. peer restarted in direct mode), re-send encrypted MsgLinkHint.
			// On PowerSave links, idle tunnels intentionally set PersistentKeepalive=0 so LatestHandshake ages naturally;
			// only re-hint when actively sending WG data or during the initial 30s settle window after switching to direct-nat,
			// avoiding 15s control wakeups and 2.5m direct-nat<->direct flapping.
			isPowerSaveLink := e.cfg.PowerSave || ps.peerPowerSave
			powerSaveNeedsLinkHint := !isPowerSaveLink ||
				(!ps.lastLinkSwitch.IsZero() && now.Sub(ps.lastLinkSwitch) < 30*time.Second) ||
				(hasWGStats && ws.TxBytes > ps.directInitTx && !ps.lastWGDataAt.IsZero() && now.Sub(ps.lastWGDataAt) <= 90*time.Second)
			if directCtrlHealthy && !e.cfg.DryRunWG && hasWGStats && powerSaveNeedsLinkHint &&
				(ws.LatestHandshake.IsZero() || now.Sub(ws.LatestHandshake) > 2*time.Minute+15*time.Second) &&
				now.Sub(ps.lastLinkHintSent) >= 15*time.Second {
				ps.lastLinkHintSent = now
				targetPK := pk
				go e.sendDirectControlToPeer(targetPK, &ControlMsg{Type: MsgLinkHint, LinkMode: "direct-nat"})
			}
			// 4. Fail over to relay if direct control drops or relay is dramatically faster.
			if (!directCtrlHealthy || (ps.relayBetterStreak >= 8 && relaySwitchCooldown)) && relayAvailable {
				ps.linkMode = "relay"
				ps.activeRelay = bestRelay
				ps.activeRelayPath = cloneKeySlice(bestRelayPath)
				e.resetRelayProgressLocked(ps, ws, hasWGStats, now)
				if directCtrlHealthy {
					e.recordRelayBetterEnterLocked(ps, now)
				} else {
					e.recordDirectDegradedToRelayLocked(ps, now)
				}
				ps.lastLinkSwitch = now
				ps.linkSwitchCount++
				reason := "direct_nat_degraded"
				if directCtrlHealthy {
					reason = fmt.Sprintf("relay_better(eff=%dms/loss=%.1f%%_vs_direct_eff=%dms/loss=%.1f%%)",
						bestRelayScore, lossFloatToPct1(bestRelayLoss), directEffCost, lossFloatToPct1(directLoss))
				}
				if ps.relayBetterReclaimFails > 0 {
					log.Printf("[link] peer=%s (%s) SWITCH direct-nat -> relay:%s (reason=%s, reclaim_backoff=%v)",
						pk.Short(), ps.ip, formatRelayPathShort(bestRelayPath), reason,
						relayBetterReclaimBackoff(ps.relayBetterReclaimFails))
				} else {
					log.Printf("[link] peer=%s (%s) SWITCH direct-nat -> relay:%s (reason=%s)",
						pk.Short(), ps.ip, formatRelayPathShort(bestRelayPath), reason)
				}
				pathToBuild := cloneKeySlice(bestRelayPath)
				e.mu.Unlock()
				e.requestRelayCircuitPath(pathToBuild, pk)
				needSync = true
				continue
			}

		case "relay":
			// 0. Re-assert local loopback proxy endpoint if kernel WG roamed onto a non-loopback endpoint without fresh native HS.
			if !e.cfg.DryRunWG && hasWGStats && ps.activeEndpoint != "" && isLoopbackEndpoint(ps.activeEndpoint) &&
				ws.Endpoint != "" && !isLoopbackEndpoint(ws.Endpoint) && !nativeWGProven {
				proxyEP := ps.activeEndpoint
				e.mu.Unlock()
				_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), proxyEP)
				e.mu.Lock()
				ps = e.peers[pk]
				if ps == nil {
					e.mu.Unlock()
					continue
				}
			}
			// Normalize activeRelayPath (compat with legacy 1-hop activeRelay assignments).
			if len(ps.activeRelayPath) == 0 && !ps.activeRelay.IsZero() {
				ps.activeRelayPath = []crypto.Key{ps.activeRelay}
			}
			curPath := cloneKeySlice(ps.activeRelayPath)
			curRelayHealthy := e.isRelayPathHealthyLocked(pk, curPath, now)

			// Dead-Relay Circuit Breaker: detect broken/blackholed relay paths via:
			//   1) Active-traffic stall (>=45s with >1536B Tx growth and 0 Rx/HS progress),
			//   2) Stale WG handshake (>3m) with no Rx/HS progress for >=25s, or
			//   3) Hard stale WG handshake (>3m25s, past WireGuard REJECT-AFTER-TIME) with no HS advance
			//      (catches asymmetric 1-way RX drips where our outbound relay leg is dead).
			// Skip long-offline/decommissioned peers with no active traffic so we never blame healthy relays.
			circuitBreakerTriggered := false
			if !e.cfg.DryRunWG && hasWGStats && len(curPath) > 0 {
				if ps.relayEnteredAt.IsZero() {
					e.resetRelayProgressLocked(ps, ws, true, now)
				} else {
					if ps.relayLastProgressAt.IsZero() {
						ps.relayLastProgressAt = ps.relayEnteredAt
					}
					wgFresh := !ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) <= 3*time.Minute
					rxAdvanced := ws.RxBytes > ps.relayInitRx
					hsAdvanced := !ws.LatestHandshake.IsZero() && ws.LatestHandshake.After(ps.relayInitHS)
					if rxAdvanced || hsAdvanced {
						ps.relayInitRx = ws.RxBytes
						ps.relayInitTx = ws.TxBytes
						ps.relayInitHS = ws.LatestHandshake
						ps.relayLastProgressAt = now
						ps.relayActiveTxSince = time.Time{}
					} else if ws.TxBytes > ps.relayInitTx+activeTxStallThresholdBytes {
						if ps.relayActiveTxSince.IsZero() {
							ps.relayActiveTxSince = now
						}
					} else {
						ps.relayActiveTxSince = time.Time{}
					}
					if now.Sub(ps.relayEnteredAt) >= 25*time.Second {
						peerLiveOrActive := e.isPeerRecentlyActiveLocked(ps, directCtrlHealthy, now) ||
							e.isRelayedSessionHealthyLocked(ps, now) ||
							(ws.TxBytes > ps.relayInitTx && ws.TxBytes-ps.relayInitTx > activeTxStallThresholdBytes)
						activeTxRelayStall := now.Sub(ps.relayLastProgressAt) >= loopbackDataPlaneProgressIdle &&
							!ps.relayActiveTxSince.IsZero() && now.Sub(ps.relayActiveTxSince) >= activeTxStallConfirmDuration
						staleIdleRelay := !wgFresh && now.Sub(ps.relayLastProgressAt) >= 25*time.Second
						hardStaleHS := (ws.LatestHandshake.IsZero() || now.Sub(ws.LatestHandshake) > 3*time.Minute+25*time.Second) && !hsAdvanced
						// In PowerSave mode (either side), idle tunnels intentionally run with PersistentKeepalive=0
						// (so TxBytes stays flat). However, once real traffic attempts to flow on a stale/broken relay
						// (kernel WG emits >=256B of 148B handshake inits with zero Rx/HS progress), trip immediately
						// instead of waiting minutes to accumulate 1536B!
						powerSaveActiveStale := (e.cfg.PowerSave || ps.peerPowerSave) &&
							(staleIdleRelay || hardStaleHS) &&
							ws.TxBytes >= ps.relayInitTx+256 &&
							now.Sub(ps.relayLastProgressAt) >= 25*time.Second
						relayStalled := activeTxRelayStall || powerSaveActiveStale
						if !e.cfg.PowerSave && !ps.peerPowerSave {
							relayStalled = relayStalled || staleIdleRelay || hardStaleHS
						}
						if relayStalled && peerLiveOrActive {
							e.penalizeRelayPathLocked(ps, curPath, now)
							altPath, altScore, _, altLoss := e.selectBestRelayPathWithLossLocked(pk, now)
							if len(altPath) > 0 && !relayPathEqual(altPath, curPath) {
								bestRelayPath = altPath
								bestRelay = altPath[0]
								bestRelayScore = altScore
								bestRelayLoss = altLoss
								relayAvailable = true
								curRelayHealthy = false
								circuitBreakerTriggered = true
								reasonCB := "stale_hs"
								if activeTxRelayStall {
									reasonCB = "active_tx_stall"
								} else if hardStaleHS && !staleIdleRelay {
									reasonCB = "hard_stale_hs_oneway_rx"
								}
								log.Printf("[link] peer=%s (%s) CIRCUIT-BREAKER penalizing dead relay:%s (reason=%s, wg_hs=%v, rx=%d, tx_delta=%d); failing over to relay:%s",
									pk.Short(), ps.ip, formatRelayPathShort(curPath), reasonCB,
									ws.LatestHandshake.Format(time.RFC3339), ws.RxBytes, ws.TxBytes-ps.relayInitTx, formatRelayPathShort(altPath))
								e.emitMetricEvent(MetricsEvent{
									Kind:     "circuit_breaker",
									PeerIP:   ps.ip,
									PeerHost: ps.hostname,
									PeerPub:  pk.Short(),
									From:     "relay:" + formatRelayPathShort(curPath),
									To:       "relay:" + formatRelayPathShort(altPath),
									Reason:   reasonCB,
									Detail:   fmt.Sprintf("rx=%d tx_delta=%d", ws.RxBytes, ws.TxBytes-ps.relayInitTx),
								})
							} else {
								// Reset baseline so we don't re-penalize every tick when no alternate exists yet
								e.resetRelayProgressLocked(ps, ws, true, now)
							}
						} else if relayStalled {
							// Offline peer with no active traffic: refresh baseline silently without blaming healthy relays.
							e.resetRelayProgressLocked(ps, ws, true, now)
						}
					}
				}
			}

			directTLSBlocked := !ps.directTLSFailedUntil.IsZero() && now.Before(ps.directTLSFailedUntil)
			directUDPBlocked := !ps.directUDPFailedUntil.IsZero() && now.Before(ps.directUDPFailedUntil)
			directBlockedByBackoff := (directIsTLS && directTLSBlocked) || (!directIsTLS && directUDPBlocked)

			directCleanForRecovery := directLoss < lossDegradedThreshold || directLoss <= bestRelayLoss+lossImprovementMinDelta
			directCostMargin := int64(25)
			if ps.relayReasonBetter && !directIsLAN {
				directCleanForRecovery = directLoss < lossRecoveryMaxThreshold || directLoss <= bestRelayLoss+lossRecoveryMargin
				directCostMargin = 15
			}
			reclaimBackoffActive := !directIsLAN &&
				!ps.directReclaimNotBefore.IsZero() && now.Before(ps.directReclaimNotBefore)
			directBeatsRelay := bestRelay.IsZero() || (directEffCost > 0 && directEffCost <= bestRelayScore+directCostMargin && directCleanForRecovery)
			if directCtrlHealthy && !directBlockedByBackoff && !reclaimBackoffActive && directBeatsRelay {
				ps.directBetterStreak++
			} else {
				ps.directBetterStreak = 0
			}
			canReclaimHealthyRelay := ps.directOKStreak >= 2 && !directBlockedByBackoff && !reclaimBackoffActive && directBeatsRelay && cooldownPassed
			if ps.relayReasonBetter && !directIsLAN {
				canReclaimHealthyRelay = canReclaimHealthyRelay && relaySwitchCooldown && ps.directBetterStreak >= directBetterStreakRequired
			}
			// If the current relay died/degraded, fail over to direct immediately UNLESS direct is
			// currently in stall backoff (or >=3x worse effective cost than an alternate healthy relay).
			hasAlternateRelay := relayAvailable && !relayPathEqual(bestRelayPath, curPath)
			directMuchSlowerThanAltRelay := hasAlternateRelay && bestRelayScore > 0 && directEffCost > bestRelayScore*3
			canEmergencyFailoverToDirect := !curRelayHealthy && ((!directBlockedByBackoff && !directMuchSlowerThanAltRelay) || !hasAlternateRelay)

			if directCtrlHealthy && (canEmergencyFailoverToDirect || canReclaimHealthyRelay) {
				if directIsTLS {
					e.mu.Unlock()
					localProxyEP, err := e.relays.GetOrCreate(pk)
					if err == nil {
						e.mu.Lock()
						if ps2, ok := e.peers[pk]; ok {
							ps2.linkMode = "direct-tls"
							ps2.activeRelay = crypto.Key{}
							ps2.activeRelayPath = nil
							e.recordDirectReclaimLocked(ps2, now)
							ps2.activeEndpoint = localProxyEP
							e.resetDataPlaneProgressLocked(ps2, ws, hasWGStats, now)
							ps2.lastLinkSwitch = now
							ps2.linkSwitchCount++
							log.Printf("[link] peer=%s (%s) SWITCH relay -> direct-tls (proxy=%s, rtt=%dms)",
								pk.Short(), ps2.ip, localProxyEP, ps2.directRTTMs)
						}
						e.mu.Unlock()
						_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), localProxyEP)
						needSync = true
					}
					continue
				}
				directEP := e.computeDirectWGEndpointLocked(ps)
				if directWGBlocked || dualDirectActive || aggDirectRequested || (directEP == "" && !(passiveRoaming && nativeWGProven)) {
					// Upgrade relay -> direct-nat (P2P over NAT-punched UDP :51821, keeping same local proxy socket!)
					e.mu.Unlock()
					localProxyEP, err := e.relays.GetOrCreate(pk)
					if err == nil {
						e.mu.Lock()
						if ps2, ok := e.peers[pk]; ok {
							ps2.linkMode = "direct-nat"
							ps2.activeRelay = crypto.Key{}
							ps2.activeRelayPath = nil
							e.recordDirectReclaimLocked(ps2, now)
							ps2.activeEndpoint = localProxyEP
							e.resetDataPlaneProgressLocked(ps2, ws, hasWGStats, now)
							ps2.lastLinkSwitch = now
							ps2.linkSwitchCount++
							log.Printf("[link] peer=%s (%s) SWITCH relay -> direct-nat (endpoint=%s, direct_rtt=%dms)",
								pk.Short(), ps2.ip, localProxyEP, ps2.directRTTMs)
						}
						e.mu.Unlock()
						_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), localProxyEP)
						e.sendControlToPeer(pk, &ControlMsg{Type: MsgLinkHint, LinkMode: "direct-nat"})
						needSync = true
					}
					continue
				}
				// Upgrade relay -> 1-layer native direct kernel WireGuard!
				if directEP != "" || (passiveRoaming && nativeWGProven) {
					ps.linkMode = "direct"
					ps.activeRelay = crypto.Key{}
					ps.activeRelayPath = nil
					e.recordDirectReclaimLocked(ps, now)
					ps.activeEndpoint = directEP
					if passiveRoaming && nativeWGProven {
						ps.activeEndpoint = ws.Endpoint
					}
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					ps.directEnteredAt = now
					ps.directLastProgressAt = now
					if hasWGStats {
						ps.directInitRx = ws.RxBytes
						ps.directInitTx = ws.TxBytes
						ps.directInitHS = ws.LatestHandshake
					}
					log.Printf("[link] peer=%s (%s) SWITCH relay -> direct (endpoint=%s, direct_rtt=%dms, roaming=%v)",
						pk.Short(), ps.ip, ps.activeEndpoint, ps.directRTTMs, passiveRoaming)
					e.mu.Unlock()
					if directEP != "" {
						_ = e.wgMgr.SetPeerEndpoint(pk.Base64(), directEP)
					}
					needSync = true
					continue
				}
			} else if !curRelayHealthy && relayAvailable && !relayPathEqual(bestRelayPath, curPath) {
				// Immediate relay failover (or circuit-breaker switch)! Invalidate stale relayedSession
				// pinned to the dead first hop so the next cycle immediately establishes PQ-1RTT over bestRelayPath.
				oldRelay := ps.activeRelay
				ps.activeRelay = bestRelay
				ps.activeRelayPath = cloneKeySlice(bestRelayPath)
				e.resetRelayProgressLocked(ps, ws, hasWGStats, now)
				if ps.relayedSession != nil && ps.relayedSession.viaRelay == oldRelay && oldRelay != bestRelay {
					ps.relayedSession = nil
				}
				ps.relayedFailStreak = 0
				ps.betterRelayPathStreak = 0
				ps.lastRelayedAttempt = time.Time{}
				ps.lastLinkSwitch = now
				ps.linkSwitchCount++
				if !circuitBreakerTriggered {
					log.Printf("[link] peer=%s (%s) FAILOVER relay:%s -> relay:%s",
						pk.Short(), ps.ip, formatRelayPathShort(curPath), formatRelayPathShort(bestRelayPath))
					e.emitMetricEvent(MetricsEvent{
						Kind:     "relay_failover",
						PeerIP:   ps.ip,
						PeerHost: ps.hostname,
						PeerPub:  pk.Short(),
						From:     "relay:" + formatRelayPathShort(curPath),
						To:       "relay:" + formatRelayPathShort(bestRelayPath),
						Reason:   "relay_unhealthy",
					})
				}
				pathToBuild := cloneKeySlice(bestRelayPath)
				e.mu.Unlock()
				e.requestRelayCircuitPath(pathToBuild, pk)
				needSync = true
				continue
			} else if curRelayHealthy && relayAvailable && !relayPathEqual(bestRelayPath, curPath) {
				// Continuous loss-aware relay optimization: if another relay path is markedly better
				// (either >=30% & >=50ms lower effective cost, or current relay is degraded >=8% loss
				// while the alternate is >=5% cleaner & >=30ms cheaper), migrate smoothly after hysteresis.
				_, curRelayScore, curRelayLoss := e.estimateRelayPathMetricsLocked(pk, curPath, now)
				muchBetter := curRelayScore > 0 &&
					((bestRelayScore+relayOptimizeMinGainMs < curRelayScore && bestRelayScore*10 < curRelayScore*7) ||
						(curRelayLoss >= lossDegradedThreshold && bestRelayLoss+lossImprovementMinDelta < curRelayLoss && bestRelayScore+30 < curRelayScore))
				if muchBetter {
					ps.betterRelayPathStreak++
				} else {
					ps.betterRelayPathStreak = 0
				}
				if ps.betterRelayPathStreak >= relayOptimizeStreakRequired && relaySwitchCooldown {
					// Keep existing healthy ps.relayedSession alive when optimizing data-plane relay path!
					// Data-plane WG uses independent 0x0B/0x0C circuits over ps.activeRelayPath; wiping
					// a healthy relayedSession on OPTIMIZE caused needless pq=pending churn and PQ re-handshakes.
					ps.activeRelay = bestRelay
					ps.activeRelayPath = cloneKeySlice(bestRelayPath)
					e.resetRelayProgressLocked(ps, ws, hasWGStats, now)
					ps.betterRelayPathStreak = 0
					ps.lastLinkSwitch = now
					ps.linkSwitchCount++
					log.Printf("[link] peer=%s (%s) OPTIMIZE relay:%s (eff=%dms/loss=%.1f%%) -> relay:%s (eff=%dms/loss=%.1f%%)",
						pk.Short(), ps.ip,
						formatRelayPathShort(curPath), curRelayScore, lossFloatToPct1(curRelayLoss),
						formatRelayPathShort(bestRelayPath), bestRelayScore, lossFloatToPct1(bestRelayLoss))
					e.emitMetricEvent(MetricsEvent{
						Kind:     "optimize_relay",
						PeerIP:   ps.ip,
						PeerHost: ps.hostname,
						PeerPub:  pk.Short(),
						From:     "relay:" + formatRelayPathShort(curPath),
						To:       "relay:" + formatRelayPathShort(bestRelayPath),
						Reason:   "better_relay_path",
						Detail:   fmt.Sprintf("eff=%d->%dms loss=%.1f->%.1f%%", curRelayScore, bestRelayScore, lossFloatToPct1(curRelayLoss), lossFloatToPct1(bestRelayLoss)),
					})
					pathToBuild := cloneKeySlice(bestRelayPath)
					e.mu.Unlock()
					e.requestRelayCircuitPath(pathToBuild, pk)
					needSync = true
					continue
				}
			} else if curRelayHealthy {
				ps.betterRelayPathStreak = 0
			} else if !directCtrlHealthy && !curRelayHealthy && !relayAvailable && !relayedCtrlHealthy &&
				(ps.lastSeen.IsZero() || now.Sub(ps.lastSeen) >= relayOfflineDropGrace) {
				// Neither direct nor ANY relay path is alive (e.g. local node is offline or peer went offline):
				// clear dead relay state instead of staying permanently frozen in "relay:..." across status/topology!
				oldPathStr := formatRelayPathShort(curPath)
				ps.linkMode = "direct"
				ps.activeRelay = crypto.Key{}
				ps.activeRelayPath = nil
				ps.relayedSession = nil
				ps.relayEnteredAt = time.Time{}
				ps.relayLastProgressAt = time.Time{}
				ps.relayActiveTxSince = time.Time{}
				ps.directEnteredAt = time.Time{}
				ps.directLastProgressAt = time.Time{}
				ps.lastLinkSwitch = now
				ps.linkSwitchCount++
				log.Printf("[link] peer=%s (%s) EXIT dead relay:%s (no healthy direct or relay path)", pk.Short(), ps.ip, oldPathStr)
				e.emitMetricEvent(MetricsEvent{
					Kind:     "exit_relay",
					PeerIP:   ps.ip,
					PeerHost: ps.hostname,
					PeerPub:  pk.Short(),
					From:     "relay:" + oldPathStr,
					To:       "direct",
					Reason:   "no_healthy_path",
				})
				e.mu.Unlock()
				continue
			}
		}
		e.mu.Unlock()
	}

	if needSync {
		e.triggerWGSync()
	}

	// Proactively open/refresh secret 32-bit relay circuits (1-hop & multi-hop) for all peers in relay mode.
	// In PowerSave mode, only proactively refresh circuits for peers with recent WG traffic (idle relayed
	// peers still open circuits immediately on demand when traffic arrives).
	type circuitRefreshJob struct {
		destPub crypto.Key
		path    []crypto.Key
	}
	var circuitsToRefresh []circuitRefreshJob
	nowRefresh := time.Now()
	e.mu.Lock()
	for pk, ps := range e.peers {
		if !ps.rawWGCap {
			continue
		}
		queuedFirst := make(map[crypto.Key]struct{})
		if ps.linkMode == "relay" && !ps.activeRelay.IsZero() {
			if !e.cfg.PowerSave || (!ps.lastWGDataAt.IsZero() && nowRefresh.Sub(ps.lastWGDataAt) <= powerSaveWGActiveWindow) {
				path := cloneKeySlice(ps.activeRelayPath)
				if len(path) == 0 {
					path = []crypto.Key{ps.activeRelay}
				}
				k := txRelayCircuitKey{relayPub: path[0], destPub: pk}
				tc, ok := e.txRelayCircuits[k]
				if !ok || tc.fwdID == 0 || nowRefresh.Sub(tc.updatedAt) >= relayCircuitRefreshIntv {
					circuitsToRefresh = append(circuitsToRefresh, circuitRefreshJob{destPub: pk, path: path})
					queuedFirst[path[0]] = struct{}{}
				}
			}
		}
		// Option-A bandwidth aggregation: proactively warm/refresh node-disjoint backup relay circuits
		// ONLY for active or congested non-LAN, non-PowerSave peers (zero overhead on idle/LAN/PowerSave peers).
		if e.shouldWarmupAggregateRelaysLocked(ps, nowRefresh) {
			for _, arp := range ps.aggRelayPaths {
				if arp == nil || len(arp.path) == 0 {
					continue
				}
				if _, dup := queuedFirst[arp.firstHop]; dup {
					continue
				}
				k := txRelayCircuitKey{relayPub: arp.firstHop, destPub: pk}
				tc, ok := e.txRelayCircuits[k]
				if !ok || tc.fwdID == 0 || nowRefresh.Sub(tc.updatedAt) >= relayCircuitRefreshIntv {
					circuitsToRefresh = append(circuitsToRefresh, circuitRefreshJob{destPub: pk, path: cloneKeySlice(arp.path)})
					queuedFirst[arp.firstHop] = struct{}{}
				}
			}
		}
	}
	skipNATCheck := e.cfg.PowerSave && e.healthyDirectPeerCountLocked(nowRefresh) >= 1
	e.mu.Unlock()
	for _, job := range circuitsToRefresh {
		e.requestRelayCircuitPath(job.path, job.destPub)
	}

	// Detect NAT [ASSURED] conntrack blackholes (e.g. egress IP drift keeping old 51821/51831 SNAT alive)
	// and self-heal via simultaneous A/B ephemeral-port canary verification + atomic UDP socket rebind.
	if !skipNATCheck {
		e.maybeTriggerNATBlackholeCheck()
	}
}

func (e *Engine) gossipAndReconnect() {
	e.mu.Lock()
	now := time.Now()
	healthyDirectCnt := e.healthyDirectPeerCountLocked(now)
	e.mu.Unlock()

	// 1. Re-dial bootstrap peers and known candidate endpoints if we have no active session
	// In PowerSave mode, skip bootstrap re-dials whenever >=1 healthy direct anchor/relay is already up.
	if !e.cfg.PowerSave || healthyDirectCnt == 0 {
		for _, bp := range e.cfg.BootstrapPeers {
			if tlsAddr, tlsSNI, isTLS := tlstransport.ParseTLSBootstrap(bp); isTLS {
				addrCopy, sniCopy := tlsAddr, tlsSNI
				e.submitHandshakeTask(func() {
					e.dialTLSEndpoint(addrCopy, sniCopy, "bootstrap")
				})
				continue
			}
			ep := bp
			e.submitHandshakeTask(func() {
				e.dialCandidateAddress(ep, "bootstrap")
			})
		}
	}

	e.mu.Lock()
	now = time.Now()
	pubs := make([]crypto.Key, 0, len(e.peers))
	anchorPubs := make([]crypto.Key, 0, 2)
	staleControlEPs := make([]string, 0)
	for pk, ps := range e.peers {
		pubs = append(pubs, pk)
		directDead := ps.directSession == nil || now.Sub(ps.lastDirectPong) >= e.peerDirectPongTimeoutLocked(ps) || ps.directFailStreak >= 4
		if !directDead && len(anchorPubs) < 2 {
			anchorPubs = append(anchorPubs, pk)
		}
		// Skip redialing long-offline peers (>10m unseen) from gossipAndReconnect;
		// probeAndEvaluateLinks handles slow 10m probing for offline peers.
		recentlySeen := !ps.lastSeen.IsZero() && now.Sub(ps.lastSeen) < offlinePeerKeepaliveGrace
		if e.cfg.PowerSave {
			recentlySeen = !ps.lastSeen.IsZero() && now.Sub(ps.lastSeen) < powerSaveWGActiveWindow
		}
		// Only redial from gossipAndReconnect when the peer has NEITHER direct NOR relayed control health;
		// peers with healthy relayed sessions are already probed by probeAndEvaluateLinks.
		if directDead && recentlySeen && !e.isRelayedSessionHealthyLocked(ps, now) && !e.cfg.DisableDirect {
			if ps.controlEndpoint != "" {
				staleControlEPs = append(staleControlEPs, ps.controlEndpoint)
			}
			if ps.wanEndpoint != "" && ps.wanEndpoint != ps.controlEndpoint && !sameEndpointHost(ps.wanEndpoint, ps.controlEndpoint) {
				staleControlEPs = append(staleControlEPs, ps.wanEndpoint)
			}
		}
	}
	e.mu.Unlock()

	for _, ep := range staleControlEPs {
		target := ep
		e.submitHandshakeTask(func() {
			e.dialCandidateAddress(target, "reconnect")
		})
	}

	// 2. Send MTU-safe batched PEER_EXCHANGE (Gossip) and ensure REGISTER is synced to connected peers.
	// In PowerSave leaf mode, only sync REGISTER + lightweight PeerExchange to up to 2 healthy direct anchors!
	regMsg := e.buildRegisterMsg(nil)
	if e.cfg.PowerSave {
		targets := anchorPubs
		if len(targets) == 0 {
			targets = pubs
		}
		// Refresh our own empty AllowRelay=false LSA so relays propagate our non-relaying leaf status.
		e.mu.Lock()
		selfLSA := e.refreshLocalLSALocked(time.Now(), false)
		var selfLSAMsg *ControlMsg
		if selfLSA != nil {
			selfLSAMsg = &ControlMsg{
				Type: MsgPeerExchange,
				LSAs: []NodeLSA{{
					OriginPub:  selfLSA.originPub.Base64(),
					Seq:        selfLSA.seq,
					AllowRelay: false,
					BehindNAT:  selfLSA.behindNAT,
				}},
			}
		}
		e.mu.Unlock()
		for _, pk := range targets {
			if e.LocalIP().IsValid() {
				e.sendControlToPeer(pk, regMsg)
			}
			if selfLSAMsg != nil {
				e.sendControlToPeer(pk, selfLSAMsg)
			}
		}
		return
	}
	// Staggered delta gossip:
	// - Full GossipPeer list + REGISTER are sent every 30s per peer (3x inside relayCandidates 90s TTL),
	//   staggered across 3 phases so only ~1/3 of peers receive peer lists on any 10s tick.
	// - LSAs are flooded as deltas (only changed seqs, split-horizon omitting peer's own LSA) on every
	//   10s tick, with a staggered 60s full-LSA safety resync (1/6 of peers per tick, < lsaTTL=90s).
	// This eliminates the O(N^3) ~24KB x N synchronized 10s control microburst that saturated low-bandwidth
	// relay hubs (e.g. 3Mbps ali ECS) while keeping failure/topology convergence within 10s.
	tick := e.gossipTick.Add(1)
	curPeerListVer := e.peerListVer.Load()
	nowG := time.Now()
	var pxPeerBatches []*ControlMsg
	hasLocalIP := e.LocalIP().IsValid()
	for _, pk := range pubs {
		phase := uint64(pk[0])
		e.mu.Lock()
		ps := e.peers[pk]
		if ps == nil {
			e.mu.Unlock()
			continue
		}
		firstSync := ps.sentLSASeq == nil
		peerDue := firstSync || ps.sentPeerListVer != curPeerListVer || (tick%3 == phase%3)
		if peerDue {
			ps.sentPeerListVer = curPeerListVer
		}
		lsaFullSync := firstSync || (tick%6 == phase%6)
		lsaBatches := e.buildLSABatchesForPeerLocked(pk, ps, nowG, lsaFullSync)
		e.mu.Unlock()

		if peerDue {
			if pxPeerBatches == nil {
				pxPeerBatches = e.buildPeerExchangePeerBatches(nil)
			}
			for _, pxMsg := range pxPeerBatches {
				e.sendControlToPeer(pk, pxMsg)
			}
			if hasLocalIP {
				e.sendControlToPeer(pk, regMsg)
			}
		}
		for _, lsaMsg := range lsaBatches {
			e.sendControlToPeer(pk, lsaMsg)
		}
	}
}

// recordPeerDirectNATBackoffLocked applies escalating native-WG backoff (2m -> 5m -> 10m -> 20m)
// when a peer repeatedly forces us out of native "direct" into "direct-nat" via FrameDirectWG or
// MsgLinkHint (e.g. peer behind strict/symmetric NAT). Resets immediately if native WG ever proves
// a fresh handshake or on egress network change.
func (e *Engine) recordPeerDirectNATBackoffLocked(ps *peerState, prevMode string, now time.Time) {
	if ps == nil {
		return
	}
	backoff := directWGBackoffDuration
	if prevMode == "direct" {
		ps.peerDirectNATBackoffCount++
		switch ps.peerDirectNATBackoffCount {
		case 1:
			backoff = directWGBackoffDuration // 2m
		case 2:
			backoff = 5 * time.Minute
		case 3:
			backoff = 10 * time.Minute
		default:
			backoff = 20 * time.Minute
		}
	}
	if now.Add(backoff).After(ps.directWGFailedUntil) {
		ps.directWGFailedAt = now
		ps.directWGFailedUntil = now.Add(backoff)
	}
}

func (e *Engine) cleanupExpired() {
	now := time.Now()
	var expiredBoot []*crypto.PQBootstrapState
	var expiredFull []*crypto.PQHandshakeState

	e.mu.Lock()
	for idx, pb := range e.pendingPQBoot {
		if now.Sub(pb.createdAt) > 30*time.Second {
			delete(e.pendingPQBoot, idx)
			if pb.bs != nil {
				expiredBoot = append(expiredBoot, pb.bs)
			}
		}
	}
	for idx, pf := range e.pendingPQFull {
		if now.Sub(pf.createdAt) > 30*time.Second {
			delete(e.pendingPQFull, idx)
			if pf.hs != nil {
				expiredFull = append(expiredFull, pf.hs)
			}
		}
	}
	for idx, bs := range e.bootSessions {
		if now.Sub(bs.lastActivity) > bootSessionIdleTimeout || (bs.as != nil && bs.as.sess != nil && bs.as.sess.IsExpired()) {
			e.deleteBootSessionLocked(idx)
		}
	}
	for eph, seen := range e.seenEph {
		if now.Sub(seen) > seenEphRetention {
			delete(e.seenEph, eph)
		}
	}
	for idx, as := range e.sessionsByIdx {
		maxIdle := 10 * time.Minute
		if as.pendingConfirm {
			// Unconfirmed responder sessions (e.g. lost PacketPQResp) expire quickly in 60s.
			maxIdle = 60 * time.Second
		}
		if (as.sess != nil && as.sess.IsExpired()) || now.Sub(as.lastUsed) > maxIdle {
			delete(e.sessionsByIdx, idx)
			if as.sess != nil && as.sess.IsBootstrap {
				e.deleteBootSessionLocked(idx)
			}
		}
	}
	// Evict expired observedEndpoint when completely disconnected so status does not show a dead public IP.
	if e.observedEndpoint != "" && !e.observedEndpointAt.IsZero() && now.Sub(e.observedEndpointAt) > observedEndpointStaleTTL && e.healthyDirectPeerCountLocked(now) == 0 {
		e.observedEndpoint = ""
		e.observedEndpointAt = time.Time{}
	}
	// Evict stale unregistered session-less gossip peers so malicious Gossip cannot permanently fill e.peers.
	for pk, ps := range e.peers {
		if e.isEvictableUnregisteredPeerLocked(ps) && now.Sub(peerActivityTimeLocked(ps)) > unregisteredPeerTTL {
			delete(e.peers, pk)
		}
	}
	// Evict expired remote LSAs so offline/decommissioned nodes vanish cleanly after lsaTTL.
	selfPubCleanup := e.wgMgr.PublicKey()
	for origin, lsa := range e.lsas {
		if origin == selfPubCleanup {
			continue
		}
		if lsa == nil || now.Sub(lsa.receivedAt) > lsaTTL {
			delete(e.lsas, origin)
		}
	}
	// Evict expired relay circuits & grace IDs
	for k, c := range e.hostedCircuits {
		if now.After(c.expiresAt) {
			if existing, ok := e.hostedCircuitByFwdID[c.fwdID]; ok && existing == c {
				delete(e.hostedCircuitByFwdID, c.fwdID)
			}
			if c.prevFwdID != 0 {
				if existing, ok := e.hostedCircuitByFwdID[c.prevFwdID]; ok && existing == c {
					delete(e.hostedCircuitByFwdID, c.prevFwdID)
				}
			}
			delete(e.hostedCircuits, k)
			continue
		}
		if c.prevFwdID != 0 && now.After(c.prevExpires) {
			if existing, ok := e.hostedCircuitByFwdID[c.prevFwdID]; ok && existing == c {
				delete(e.hostedCircuitByFwdID, c.prevFwdID)
			}
			c.prevFwdID = 0
			c.prevExpires = time.Time{}
		}
	}
	for k, tc := range e.txRelayCircuits {
		if !tc.updatedAt.IsZero() && now.Sub(tc.updatedAt) > relayCircuitTTL+30*time.Second {
			delete(e.txRelayCircuits, k)
		} else if tc.updatedAt.IsZero() && now.Sub(tc.lastReqAt) > 30*time.Second {
			delete(e.txRelayCircuits, k)
		}
	}
	for k, rc := range e.rxRelayCircuits {
		if now.After(rc.expiresAt) {
			delete(e.rxRelayCircuits, k)
		}
	}
	for srcKey, mc := range e.relayInvalidMisses {
		if now.Sub(mc.windowStart) > 30*time.Second {
			delete(e.relayInvalidMisses, srcKey)
		}
	}
	// Prune expired direct/relayed sessions and stale addrToPub/tlsChanToPub entries so dead sessions
	// never linger or trigger spurious rekeys.
	liveAddrs := make(map[string]crypto.Key, len(e.peers))
	liveTLSChans := make(map[string]crypto.Key, len(e.peers))
	for pk, ps := range e.peers {
		if ps.directSession != nil && ps.directSession.sess != nil && ps.directSession.sess.IsExpired() {
			ps.directSession = nil
		}
		if ps.relayedSession != nil && ps.relayedSession.sess != nil && ps.relayedSession.sess.IsExpired() {
			ps.relayedSession = nil
		}
		for dpKey, dp := range ps.directPaths {
			if dp == nil || dp.session == nil || dp.session.sess == nil || dp.session.sess.IsExpired() {
				delete(ps.directPaths, dpKey)
			}
		}
		if ps.directSession != nil && !ps.directSession.sess.IsExpired() {
			if ps.directSession.tlsChannelID != "" {
				liveTLSChans[ps.directSession.tlsChannelID] = pk
			} else if ps.directSession.remoteAddr != nil {
				liveAddrs[ps.directSession.remoteAddr.String()] = pk
			}
		}
		if len(ps.observedWGEPBy) > 0 {
			e.recomputePeerObservedWGEPLocked(ps, now)
		}
	}
	for addr := range e.addrToPub {
		if _, ok := liveAddrs[addr]; !ok {
			delete(e.addrToPub, addr)
		}
	}
	for chID := range e.tlsChanToPub {
		if _, ok := liveTLSChans[chID]; !ok {
			delete(e.tlsChanToPub, chID)
		}
	}
	if len(e.selfObservedWGEPs) > 0 {
		e.recomputeSelfObservedWGEPLocked(now)
	}
	for ipStr, ts := range e.observedPublicIPs {
		if now.Sub(ts) > 30*time.Minute {
			delete(e.observedPublicIPs, ipStr)
		}
	}
	for ipStr, ts := range e.lastDirectUDPRxByIP {
		if now.Sub(ts) > 10*time.Minute {
			delete(e.lastDirectUDPRxByIP, ipStr)
		}
	}
	for ep, ts := range e.candidates {
		if now.Sub(ts) > 30*time.Minute {
			delete(e.candidates, ep)
			delete(e.candidateFails, ep)
		}
	}
	if len(e.candidates) > 4096 {
		for ep, ts := range e.candidates {
			if now.Sub(ts) > 5*time.Minute {
				delete(e.candidates, ep)
				delete(e.candidateFails, ep)
			}
		}
	}
	for k, ts := range e.holePunchRelayRate {
		if now.Sub(ts) > 1*time.Minute {
			delete(e.holePunchRelayRate, k)
		}
	}
	for k, ts := range e.needBootstrapRate {
		if now.Sub(ts) > 1*time.Minute {
			delete(e.needBootstrapRate, k)
		}
	}
	e.cleanupMultiHopLocked(now)
	_ = e.collectOccupiedIPsLocked(1)
	e.mu.Unlock()

	for _, bs := range expiredBoot {
		bs.Zero()
	}
	for _, hs := range expiredFull {
		hs.Zero()
	}
}

func (e *Engine) computeDirectWGEndpointLocked(ps *peerState) string {
	directIsLAN := ps.directSession != nil && e.isPrivateLANAddr(ps.directSession.remoteAddr)
	if !directIsLAN && ps.peerBehindNAT {
		// If WE are public (not behind NAT), omit Endpoint ("") so kernel WireGuard uses passive Roaming
		// and NEVER clobbers the NAT peer's real external :51820 port with unreachable <wan>:51820!
		if !e.isLocalBehindNATLocked() {
			return ""
		}
		// If BOTH sides are Cone NAT and we have a verified external :51820 mapping for this peer, use it!
		// Never return a stale observedWGEP whose public IP disagrees with the live authenticated directSession IP
		// (e.g. after mobile AP switch or multi-IP CGNAT rotation).
		if !e.selfWGSymmetricNAT && !ps.wgSymmetricNAT && ps.observedWGEP != "" {
			if ps.directSession != nil && ps.directSession.remoteAddr != nil && ps.directSession.remoteAddr.IP != nil {
				if liveIP, ok := netip.AddrFromSlice(ps.directSession.remoteAddr.IP.To4()); ok && isPublicGlobalIPv4(liveIP) {
					if obsAP, err := netip.ParseAddrPort(ps.observedWGEP); err != nil || obsAP.Addr() != liveIP {
						return ""
					}
				}
			}
			return ps.observedWGEP
		}
		return ""
	}
	if ps.controlEndpoint == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(ps.controlEndpoint)
	if err != nil || host == "" {
		return ""
	}
	port := ps.wgPort
	if port == 0 {
		port = e.cfg.WGPort
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func (e *Engine) isPublicWANEndpoint(ep string) bool {
	clean, ok := registry.ValidateEndpoint(ep)
	if !ok {
		return false
	}
	ap, err := netip.ParseAddrPort(clean)
	if err != nil || !ap.IsValid() || !ap.Addr().Is4() || ap.Port() == 0 {
		return false
	}
	addr := ap.Addr()
	if !isPublicGlobalIPv4(addr) {
		return false
	}
	ip4 := addr.As4()
	if e.isPrivateLANIP(net.IP(ip4[:])) {
		return false
	}
	return true
}

func (e *Engine) recordSelfObservedWGEPLocked(observerPub crypto.Key, ep string) {
	if !e.isPublicWANEndpoint(ep) {
		return
	}
	now := time.Now()
	if e.selfObservedWGEPs == nil {
		e.selfObservedWGEPs = make(map[crypto.Key]observedWGEPEntry)
	}
	if _, exists := e.selfObservedWGEPs[observerPub]; !exists && len(e.selfObservedWGEPs) >= maxObservedWGEPObserver {
		e.recomputeSelfObservedWGEPLocked(now)
		if len(e.selfObservedWGEPs) >= maxObservedWGEPObserver {
			return
		}
	}
	e.selfObservedWGEPs[observerPub] = observedWGEPEntry{ep: ep, seenAt: now}
	e.recomputeSelfObservedWGEPLocked(now)
}

func (e *Engine) recomputeSelfObservedWGEPLocked(now time.Time) {
	var firstPort uint16
	var latestEP string
	var latestTS time.Time
	symmetric := false
	for obs, ent := range e.selfObservedWGEPs {
		if now.Sub(ent.seenAt) > observedWGEPTTL {
			delete(e.selfObservedWGEPs, obs)
			continue
		}
		ap, err := netip.ParseAddrPort(ent.ep)
		if err != nil || ap.Port() == 0 {
			delete(e.selfObservedWGEPs, obs)
			continue
		}
		if latestTS.IsZero() || ent.seenAt.After(latestTS) {
			latestTS = ent.seenAt
			latestEP = ap.String()
		}
		if firstPort == 0 {
			firstPort = ap.Port()
		} else if ap.Port() != firstPort {
			symmetric = true
		}
	}
	e.selfWGSymmetricNAT = symmetric
	if symmetric {
		e.selfObservedWGEP = ""
	} else {
		e.selfObservedWGEP = latestEP
	}
}

func (e *Engine) recordPeerObservedWGEPLocked(ps *peerState, observerPub crypto.Key, ep string) {
	if !e.isPublicWANEndpoint(ep) {
		return
	}
	now := time.Now()
	if ps.observedWGEPBy == nil {
		ps.observedWGEPBy = make(map[crypto.Key]observedWGEPEntry)
	}
	if _, exists := ps.observedWGEPBy[observerPub]; !exists && len(ps.observedWGEPBy) >= maxObservedWGEPObserver {
		e.recomputePeerObservedWGEPLocked(ps, now)
		if len(ps.observedWGEPBy) >= maxObservedWGEPObserver {
			return
		}
	}
	ps.observedWGEPBy[observerPub] = observedWGEPEntry{ep: ep, seenAt: now}
	e.recomputePeerObservedWGEPLocked(ps, now)
}

func (e *Engine) recomputePeerObservedWGEPLocked(ps *peerState, now time.Time) {
	var firstPort uint16
	var latestEP string
	var latestTS time.Time
	symmetric := false
	var livePublicIP netip.Addr
	if ps.directSession != nil && ps.directSession.remoteAddr != nil && ps.directSession.remoteAddr.IP != nil {
		if ip4, ok := netip.AddrFromSlice(ps.directSession.remoteAddr.IP.To4()); ok && isPublicGlobalIPv4(ip4) {
			livePublicIP = ip4
		}
	}
	for obs, ent := range ps.observedWGEPBy {
		if now.Sub(ent.seenAt) > observedWGEPTTL {
			delete(ps.observedWGEPBy, obs)
			continue
		}
		ap, err := netip.ParseAddrPort(ent.ep)
		if err != nil || ap.Port() == 0 {
			delete(ps.observedWGEPBy, obs)
			continue
		}
		if livePublicIP.IsValid() && ap.Addr() != livePublicIP {
			// Discard stale observed WG endpoints from a previous public egress IP.
			delete(ps.observedWGEPBy, obs)
			continue
		}
		if latestTS.IsZero() || ent.seenAt.After(latestTS) {
			latestTS = ent.seenAt
			latestEP = ap.String()
		}
		if firstPort == 0 {
			firstPort = ap.Port()
		} else if ap.Port() != firstPort {
			symmetric = true
		}
	}
	if symmetric {
		ps.wgSymmetricNAT = true
		ps.observedWGEP = ""
	} else if latestEP != "" {
		ps.wgSymmetricNAT = false
		ps.observedWGEP = latestEP
	} else {
		ps.observedWGEP = ""
	}
}

// updateEWMAWithSpikeDamping updates an EWMA RTT estimate while protecting low-frequency
// probes (e.g. 30s PowerSave) and post-stall reconnects from single-sample wireless outliers.
func updateEWMAWithSpikeDamping(oldRTT, sampleRTT int64, isStale bool, spikeStreak *int) (int64, bool) {
	if sampleRTT < 1 {
		sampleRTT = 1
	}
	if oldRTT <= 0 {
		if spikeStreak != nil {
			*spikeStreak = 0
		}
		return sampleRTT, sampleRTT > 2500
	}
	if isStale {
		// Even after a probe gap (e.g. 10s Wi-Fi stall), don't let a single 9-12s delayed pong
		// pollute a previously healthy RTT estimate; damp it and request a fast 1.5s confirmation ping.
		if oldRTT < 1500 && sampleRTT > 2500 {
			if spikeStreak != nil {
				*spikeStreak = 1
			}
			capRTT := oldRTT * 2
			if oldRTT+500 > capRTT {
				capRTT = oldRTT + 500
			}
			if sampleRTT < capRTT {
				capRTT = sampleRTT
			}
			return (oldRTT*6 + capRTT*4) / 10, true
		}
		if spikeStreak != nil {
			*spikeStreak = 0
		}
		return sampleRTT, sampleRTT > 2500
	}
	if oldRTT > 400 && sampleRTT*3 < oldRTT {
		if spikeStreak != nil {
			*spikeStreak = 0
		}
		return sampleRTT, false
	}
	if oldRTT > 150 && sampleRTT*2 < oldRTT {
		if spikeStreak != nil {
			*spikeStreak = 0
		}
		return (oldRTT + sampleRTT*2) / 3, false
	}
	if sampleRTT > oldRTT*3 && sampleRTT > oldRTT+250 {
		if spikeStreak != nil && *spikeStreak == 0 {
			*spikeStreak = 1
			capRTT := oldRTT * 2
			if oldRTT+150 > capRTT {
				capRTT = oldRTT + 150
			}
			if sampleRTT < capRTT {
				capRTT = sampleRTT
			}
			return (oldRTT*8 + capRTT*2) / 10, true
		}
		if spikeStreak != nil {
			*spikeStreak++
		}
		return (oldRTT*7 + sampleRTT*3) / 10, false
	}
	if spikeStreak != nil {
		*spikeStreak = 0
	}
	return (oldRTT*7 + sampleRTT*3) / 10, false
}

// scheduleSpikeConfirmPing sends one lightweight confirmation MsgPing shortly after an
// outlier RTT spike on a PowerSave link so transient wireless stalls heal in ~1.5s
// instead of lingering for 30-90s.
func (e *Engine) scheduleSpikeConfirmPing(pk crypto.Key, pathKey string, delay time.Duration) {
	ctx := e.runCtx
	timer := time.NewTimer(delay)
	defer timer.Stop()
	if ctx != nil {
		select {
		case <-timer.C:
		case <-ctx.Done():
			return
		}
	} else {
		<-timer.C
	}
	e.mu.Lock()
	ps := e.peers[pk]
	if ps == nil {
		e.mu.Unlock()
		return
	}
	dp := ps.directPaths[pathKey]
	if dp == nil || dp.session == nil || dp.session.sess == nil {
		e.mu.Unlock()
		return
	}
	now := time.Now()
	pid := e.pingSeq.Add(1)
	if dp.pendingPings == nil {
		dp.pendingPings = make(map[uint64]time.Time)
	}
	dp.pendingPings[pid] = now
	pingFrame, _ := encodeControlFrame(&ControlMsg{Type: MsgPing, PingID: pid, SentUnix: now.UnixNano()})
	pkt := dp.session.sess.Encrypt(pingFrame)
	addr := dp.remoteAddr
	tlsChan := dp.tlsChannelID
	e.mu.Unlock()
	if len(pkt) > 0 {
		e.sendDirectCtrl(addr, tlsChan, pkt)
	}
}

func (e *Engine) triggerWGSync() {
	select {
	case e.syncCh <- struct{}{}:
	default:
	}
}

func (e *Engine) wgSyncLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.syncCh:
			e.syncWireGuardNow()
		}
	}
}

func (e *Engine) syncWireGuardNow() {
	bindings := e.reg.ListBindings()
	localPubB64 := e.wgMgr.PublicKey().Base64()

	specs := make([]wg.PeerSpec, 0, len(bindings))
	for _, b := range bindings {
		if b.PublicKey == localPubB64 {
			continue
		}
		pk, err := crypto.ParseKey(b.PublicKey)
		if err != nil {
			continue
		}

		wgPSK := e.netKeys.WGPresharedKey
		e.mu.Lock()
		ps := e.peers[pk]
		ep := b.Endpoint
		directEP := b.Endpoint
		mode := "direct"
		var needProxy bool
		if ps != nil {
			if !ps.wgPairPSK.IsZero() {
				wgPSK = ps.wgPairPSK
			}
			directIsLAN := ps.directSession != nil && e.isPrivateLANAddr(ps.directSession.remoteAddr)
			passiveRoaming := !directIsLAN && !e.isLocalBehindNATLocked() && ps.peerBehindNAT
			// LAN NAT peers (e.g. WSL2 Hyper-V NAT / Android container NAT) roam onto dynamic LAN ports like :56126.
			// Once kernel WG has a live non-loopback handshake, use passive roaming so WG sync NEVER clobbers it!
			lanPassiveRoaming := false
			if directIsLAN && ps.lanBehindNAT {
				if ws, okWS := e.wgStatsCache[b.PublicKey]; okWS && ws.Endpoint != "" &&
					!isLoopbackEndpoint(ws.Endpoint) &&
					!ws.LatestHandshake.IsZero() && time.Since(ws.LatestHandshake) < 3*time.Minute {
					lanPassiveRoaming = true
				}
			}
			if d := e.computeDirectWGEndpointLocked(ps); d != "" {
				directEP = d
			} else if passiveRoaming {
				directEP = ""
			}
			if ps.linkMode == "relay" && !ps.activeRelay.IsZero() {
				if len(ps.activeRelayPath) >= 2 {
					mode = "relay:" + formatRelayPathShort(ps.activeRelayPath)
				} else {
					mode = "relay:" + ps.activeRelay.Short()
				}
				if ps.activeEndpoint != "" {
					ep = ps.activeEndpoint
				} else {
					needProxy = true
				}
			} else if ps.linkMode == "direct-tls" {
				mode = "direct-tls"
				if ps.activeEndpoint != "" {
					ep = ps.activeEndpoint
				} else {
					needProxy = true
				}
			} else if ps.linkMode == "direct-nat" {
				mode = "direct-nat"
				if ps.activeEndpoint != "" {
					ep = ps.activeEndpoint
				} else {
					needProxy = true
				}
			} else if e.localNativeWGBlocked || ps.nativeWGUnavailable {
				// Native kernel WG UDP is unreachable on at least one side (e.g. WSL2 mirrored):
				// never program an unreachable direct :51820 endpoint; route immediately via local proxy.
				if ps.directSession != nil {
					mode = "direct-nat"
					ps.linkMode = "direct-nat"
					if ps.activeEndpoint != "" && isLoopbackEndpoint(ps.activeEndpoint) {
						ep = ps.activeEndpoint
					} else {
						needProxy = true
					}
				} else if !ps.activeRelay.IsZero() {
					mode = "relay:" + ps.activeRelay.Short()
					ps.linkMode = "relay"
					if ps.activeEndpoint != "" && isLoopbackEndpoint(ps.activeEndpoint) {
						ep = ps.activeEndpoint
					} else {
						needProxy = true
					}
				} else {
					ep = ""
				}
			} else if passiveRoaming || lanPassiveRoaming {
				// Passive Roaming: omit Endpoint so kernel WireGuard preserves its dynamically learned NAT port!
				ep = ""
			} else if directEP != "" {
				ep = directEP
			}
		}
		kaSec := 25
		disableKA := false
		nowSync := time.Now()
		if ps == nil {
			// Registry-only peer never seen live -> disable kernel WG keepalive so it doesn't spam 5s handshakes.
			if nowSync.Sub(e.startedAt) > 2*time.Minute {
				disableKA = true
				kaSec = 0
			}
		} else {
			hasLiveSess := (ps.directSession != nil && ps.directSession.sess != nil && !ps.directSession.sess.IsExpired()) ||
				(ps.relayedSession != nil && ps.relayedSession.sess != nil && !ps.relayedSession.sess.IsExpired())
			longOffline := !hasLiveSess &&
				((ps.lastSeen.IsZero() && nowSync.Sub(e.startedAt) > 2*time.Minute) ||
					(!ps.lastSeen.IsZero() && nowSync.Sub(ps.lastSeen) > offlinePeerKeepaliveGrace))
			if longOffline {
				disableKA = true
				kaSec = 0
			} else if e.cfg.PowerSave || ps.peerPowerSave {
				wgActive := !ps.lastWGDataAt.IsZero() && nowSync.Sub(ps.lastWGDataAt) <= powerSaveWGActiveWindow
				if mode != "direct" {
					// Relay / direct-nat / direct-tls ride on top of wg-mesh's already-kept-alive UDP/TLS control
					// channel, so kernel WG needs ZERO idle keepalive when no user traffic is flowing!
					if wgActive {
						kaSec = powerSaveWGKeepaliveSec
					} else {
						disableKA = true
						kaSec = 0
					}
				} else {
					// Native direct kernel WG: keepalive only while actively transferring; idle tunnels re-handshake
					// in 1 RTT on demand whenever the first IP packet arrives.
					if wgActive {
						kaSec = powerSaveWGKeepaliveSec
					} else {
						disableKA = true
						kaSec = 0
					}
				}
			}
		}
		e.mu.Unlock()

		if needProxy {
			if localEP, err := e.relays.GetOrCreate(pk); err == nil {
				ep = localEP
				e.mu.Lock()
				if ps2 := e.peers[pk]; ps2 != nil {
					ps2.activeEndpoint = localEP
				}
				e.mu.Unlock()
			}
		}

		specs = append(specs, wg.PeerSpec{
			PublicKey:           b.PublicKey,
			PresharedKey:        wgPSK.Base64(),
			AllowedIP:           b.IP,
			Endpoint:            ep,
			DirectEndpoint:      directEP,
			LinkMode:            mode,
			Hostname:            b.Hostname,
			PersistentKeepalive: kaSec,
			DisableKeepalive:    disableKA,
		})
	}

	if err := e.wgMgr.Sync(specs); err != nil {
		log.Printf("[wg] sync error: %v", err)
	}
}

// Status returns a complete live snapshot of this node's mesh, discovery, security, and link state.
func (e *Engine) Status() StatusSnapshot {
	var wgStats map[string]wg.PeerRuntimeStats
	if e.wgStatsOverride != nil {
		wgStats = e.wgStatsOverride()
	} else {
		wgStats, _ = e.wgMgr.ShowStats()
	}
	bindings := e.reg.ListBindings()
	localPubB64 := e.wgMgr.PublicKey().Base64()

	var dhtKnown, dhtAnn, dhtDisc int
	if e.dht != nil {
		dhtKnown, dhtAnn, dhtDisc, _ = e.dht.Stats()
	}
	var trOK, trTot int
	if e.tracker != nil {
		trOK, trTot, _, _ = e.tracker.Stats()
	}

	e.mu.Lock()
	localIPStr := ""
	if e.localIP.IsValid() {
		localIPStr = e.localIP.String()
	}
	obsEP := e.observedEndpoint

	peerList := make([]PeerStatus, 0, len(bindings))
	for _, b := range bindings {
		if b.PublicKey == localPubB64 {
			continue
		}
		pk, _ := crypto.ParseKey(b.PublicKey)
		ps := e.peers[pk]
		st := PeerStatus{
			PublicKey:         b.PublicKey,
			PQKeyID:           b.PQKeyID,
			PQState:           "pending",
			IP:                b.IP,
			Hostname:          b.Hostname,
			DirectEndpoint:    b.Endpoint,
			ControlEndpoint:   b.ControlEndpoint,
			LinkMode:          "direct",
			ActiveEndpoint:    b.Endpoint,
			WGHandshakeAgeSec: -1,
			LastSeenAgo:       time.Since(b.LastSeen).Round(time.Second).String(),
			LastSeenAgeSec:    int64(time.Since(b.LastSeen).Seconds()),
		}
		if ps != nil {
			if !ps.pqKeyID.IsZero() {
				st.PQKeyID = ps.pqKeyID.Base64()
			}
			st.PQHandshakes = ps.pqHandshakeCount
			if (ps.directSession != nil && ps.directSession.sess.IsPQFull) || (ps.relayedSession != nil && ps.relayedSession.sess.IsPQFull) {
				st.PQState = "pq-1rtt"
			} else {
				for _, bs := range e.bootSessions {
					if bs.remoteWGPub == pk {
						st.PQState = "bootstrap"
						break
					}
				}
			}
			if d := e.computeDirectWGEndpointLocked(ps); d != "" {
				st.DirectEndpoint = d
			}
			st.DirectReachable = ps.directSession != nil && time.Since(ps.lastDirectPong) < e.peerDirectPongTimeoutLocked(ps)+5*time.Second
			st.PowerSave = ps.peerPowerSave
			st.DirectRTTMs = ps.directRTTMs
			directLoss, directFastLoss, directSlowLoss := e.peerDirectLossAllLocked(ps)
			st.DirectLossPct = lossFloatToPct1(directLoss)
			st.DirectLossFastPct = lossFloatToPct1(directFastLoss)
			st.DirectLossSlowPct = lossFloatToPct1(directSlowLoss)
			if ps.directRTTMs > 0 {
				st.DirectEffRTTMs = effectiveEdgeCostMs(ps.directRTTMs, directLoss)
			}
			nowStPeer := time.Now()
			st.WGRxBwFastBps = ps.wgRxBw.fastRateAt(nowStPeer)
			st.WGTxBwFastBps = ps.wgTxBw.fastRateAt(nowStPeer)
			st.WGRxBwSlowBps = ps.wgRxBw.slowRateAt(nowStPeer)
			st.WGTxBwSlowBps = ps.wgTxBw.slowRateAt(nowStPeer)
			st.LinkBwFastBps = ps.linkBw.fastRateAt(nowStPeer)
			st.LinkBwSlowBps = ps.linkBw.slowRateAt(nowStPeer)
			st.LinkSwitchCount = ps.linkSwitchCount
			if !ps.lastSeen.IsZero() {
				seenDur := time.Since(ps.lastSeen)
				if seenDur < 0 {
					seenDur = 0
				}
				st.LastSeenAgo = seenDur.Round(time.Second).String()
				st.LastSeenAgeSec = int64(seenDur.Seconds())
			}
			if ps.linkMode == "relay" && !ps.activeRelay.IsZero() {
				path := ps.activeRelayPath
				if len(path) == 0 {
					path = []crypto.Key{ps.activeRelay}
				}
				relayPrefix := "relay:"
				if rps := e.peers[path[0]]; rps != nil && rps.directSession != nil && rps.directSession.tlsChannelID != "" {
					relayPrefix = "relay-tls:"
				}
				st.LinkMode = relayPrefix + formatRelayPathShort(path)
				st.RelayVia = ps.activeRelay.Base64()
				st.RelayPath = make([]string, len(path))
				for i, rk := range path {
					st.RelayPath[i] = rk.Base64()
				}
				st.ActiveEndpoint = ps.activeEndpoint
				rRaw, rEff, rLoss := e.estimateRelayPathMetricsLocked(pk, path, nowStPeer)
				rFastLoss, rSlowLoss := e.estimateRelayPathWindowLossLocked(pk, path, nowStPeer)
				st.RelayRTTMs = rRaw
				st.RelayEffRTTMs = rEff
				st.RelayLossPct = lossFloatToPct1(rLoss)
				st.RelayLossFastPct = lossFloatToPct1(rFastLoss)
				st.RelayLossSlowPct = lossFloatToPct1(rSlowLoss)
			} else if ps.linkMode == "direct-tls" {
				st.LinkMode = "direct-tls"
				st.ActiveEndpoint = ps.activeEndpoint
				if ps.directSession != nil && ps.directSession.tlsChannelID != "" {
					st.ControlEndpoint = ps.directSession.tlsChannelID
				}
			} else if ps.linkMode == "direct-nat" {
				st.LinkMode = "direct-nat"
				st.ActiveEndpoint = ps.activeEndpoint
			} else if st.DirectEndpoint != "" {
				st.ActiveEndpoint = st.DirectEndpoint
			}
			e.pruneTLSEndpointsLocked(ps, time.Now())
			if len(ps.tlsEndpoints) > 0 {
				st.TLSEndpoints = append([]string(nil), ps.tlsEndpoints...)
				st.TLSSNI = ps.tlsSNI
			}
			if len(ps.directPaths) > 0 {
				nowSt := time.Now()
				primaryKey := directPathKeyForSession(ps.directSession)
				dps := make([]DirectPathStatus, 0, len(ps.directPaths))
				for _, dp := range ps.directPaths {
					if dp == nil {
						continue
					}
					ep := dp.tlsChannelID
					if ep == "" && dp.remoteAddr != nil {
						ep = dp.remoteAddr.String()
					}
					ageSec := int64(nowSt.Sub(dp.createdAt).Seconds())
					if ageSec < 0 {
						ageSec = 0
					}
					dpLoss := dp.loss.rate()
					var dpEff int64
					if dp.rttMs > 0 {
						dpEff = effectiveEdgeCostMs(dp.rttMs, dpLoss)
					}
					dps = append(dps, DirectPathStatus{
						Key:             dp.key,
						Transport:       dp.transport,
						Endpoint:        ep,
						Primary:         dp.key == primaryKey,
						Proven:          dp.isProven(nowSt, e.pathMinProvenBytes, e.pathMinProvenPkts, e.pathMinSurvivalAge),
						Unstable:        dp.unstable,
						LargeOK:         dp.largeOK,
						AgeSeconds:      ageSec,
						RTTMs:           dp.rttMs,
						MinRTTMs:        dp.minRTTMs,
						LossPct:         lossFloatToPct1(dpLoss),
						FastLossPct:     lossFloatToPct1(dp.loss.fastRate()),
						SlowLossPct:     lossFloatToPct1(dp.loss.slowRate()),
						EffRTTMs:        dpEff,
						BwFastBps:       dp.bw.fastRateAt(nowSt),
						BwSlowBps:       dp.bw.slowRateAt(nowSt),
						TxBytes:         dp.txBytes,
						RxBytes:         dp.rxBytes,
						ConsecDataBytes: dp.consecDataBytes,
						ConsecDataPkts:  dp.consecDataPkts,
						FailStreak:      dp.failStreak,
					})
				}
				sort.Slice(dps, func(i, j int) bool {
					if dps[i].Primary != dps[j].Primary {
						return dps[i].Primary
					}
					if dps[i].Proven != dps[j].Proven {
						return dps[i].Proven
					}
					return dps[i].Key < dps[j].Key
				})
				st.DirectPaths = dps
			}
			if ps.aggSchedMode != "" {
				st.AggMode = ps.aggSchedMode
			}
			if aggPaths := e.buildPeerAggPathStatusesLocked(pk, ps, nowStPeer); len(aggPaths) > 0 {
				st.AggPaths = aggPaths
			}
		}
		if ws, ok := wgStats[b.PublicKey]; ok {
			if !ws.LatestHandshake.IsZero() {
				hsDur := time.Since(ws.LatestHandshake)
				if hsDur < 0 {
					hsDur = 0
				}
				st.WGHandshakeAgo = hsDur.Round(time.Second).String()
				st.WGHandshakeAgeSec = int64(hsDur.Seconds())
			}
			if st.LinkMode == "direct" && ws.Endpoint != "" {
				st.ActiveEndpoint = ws.Endpoint
			}
			st.WGRxBytes = ws.RxBytes
			st.WGTxBytes = ws.TxBytes
		}
		peerList = append(peerList, st)
	}
	e.mu.Unlock()

	sort.Slice(peerList, func(i, j int) bool {
		return peerList[i].IP < peerList[j].IP
	})

	snap := StatusSnapshot{
		Hostname:           e.cfg.Hostname,
		Interface:          e.wgMgr.InterfaceName(),
		Subnet:             e.cfg.Subnet,
		LocalIP:            localIPStr,
		Version:            e.cfg.BuildVersion,
		Commit:             e.cfg.BuildCommit,
		PublicKey:          localPubB64,
		PQKeyID:            e.pqID.PQKeyID.Base64(),
		PQSuite:            crypto.PQSuiteName,
		PQCachedPeers:      e.pqStore.Count(),
		PQHandshakes:       e.pqHandshakes.Load(),
		PQBootstraps:       e.pqBootstraps.Load(),
		InfoHash:           discovery.FormatInfoHash(e.InfoHash()),
		ControlPort:        e.ActualControlPort(),
		WGPort:             e.wgMgr.ListenPort(),
		ObservedEndpoint:   obsEP,
		WireGuardConfPath:  e.cfg.WireGuardConf,
		UptimeSeconds:      int64(time.Since(e.startedAt).Seconds()),
		DroppedInvalidMAC:  e.droppedInvalidMAC.Load(),
		DroppedReplay:      e.droppedReplay.Load(),
		DHTKnownNodes:      dhtKnown,
		DHTAnnouncedNodes:  dhtAnn,
		DHTDiscoveredPeers: dhtDisc,
		TrackersHealthy:    trOK,
		TrackersTotal:      trTot,
		RelayTxPackets:     e.relays.TxPackets.Load(),
		RelayRxPackets:     e.relays.RxPackets.Load(),
		RelayForwardedPkts: e.relayForwarded.Load(),
		UDPRebinds:         e.udpRebinds.Load(),
		WGPortRotations:    e.wgPortRotations.Load(),
		NetworkSwitches:    e.networkSwitches.Load(),
		WSL2Mirrored:         e.wsl2Mirrored,
		PowerSave:            e.cfg.PowerSave,
		ProxyLoopbackIP:      e.relays.LoopbackIP(),
		MetricsFastWindowSec: int(bwFastTauSec),
		MetricsSlowWindowSec: int(bwSlowTauSec),
		Peers:                peerList,
		Conflicts:            len(e.reg.Conflicts()),
	}
	if m := e.tlsMgr.Load(); m != nil {
		ts := m.Stats()
		snap.TLSListening = ts.Listening
		snap.TLSListenAddr = ts.ListenAddr
		snap.TLSDestAddr = ts.DestAddr
		snap.TLSActiveChannels = ts.ActiveChannels
		snap.TLSActiveConns = ts.ActiveConns
		snap.TLSAcceptedConns = ts.AcceptedConns
		snap.TLSFallbackConns = ts.FallbackConns
		snap.TLSDroppedTailPkts = ts.DroppedTailPackets
		snap.TLSDroppedStalePkts = ts.DroppedStalePkts
	}
	return snap
}

func (e *Engine) closeTLSChannel(channelID string) {
	if channelID == "" {
		return
	}
	if m := e.tlsMgr.Load(); m != nil {
		m.CloseChannel(channelID)
	}
}

func (e *Engine) resetDataPlaneProgressLocked(ps *peerState, ws wg.PeerRuntimeStats, hasWGStats bool, now time.Time) {
	if ps == nil {
		return
	}
	ps.dataPlaneEnteredAt = now
	ps.dataPlaneLastProgressAt = now
	ps.dataPlaneActiveTxSince = time.Time{}
	if hasWGStats {
		ps.dataPlaneInitRx = ws.RxBytes
		ps.dataPlaneInitTx = ws.TxBytes
		ps.dataPlaneInitHS = ws.LatestHandshake
	} else {
		ps.dataPlaneInitRx = 0
		ps.dataPlaneInitTx = 0
		ps.dataPlaneInitHS = time.Time{}
	}
}

// isDirectWGDataPlaneHealthyLocked reports whether the peer's kernel WireGuard data plane
// is healthy enough to justify rejecting an incoming cross-transport (UDP <-> TLS) handshake.
// Idle tunnels wait until >3m35s (above WG REJECT_AFTER_TIME=180s + keepalive) before being
// declared stale, while sustained active-traffic blackholes (TxBytes advancing >1536B with 0 Rx/HS
// progress for >=45s) allow immediate cross-transport convergence to break any UDP <-> TLS split-brain!
func (e *Engine) isDirectWGDataPlaneHealthyLocked(pk crypto.Key, ps *peerState, now time.Time) bool {
	if e.cfg.DryRunWG || ps == nil || ps.ip == "" {
		return true
	}
	ws, hasWG := e.wgStatsCache[pk.Base64()]
	if !hasWG {
		return true
	}
	if !ps.lastLinkSwitch.IsZero() && now.Sub(ps.lastLinkSwitch) < loopbackDataPlaneGrace {
		return true
	}
	if !ps.dataPlaneLastProgressAt.IsZero() && now.Sub(ps.dataPlaneLastProgressAt) < loopbackDataPlaneProgressIdle {
		return true
	}
	if !ps.directLastProgressAt.IsZero() && now.Sub(ps.directLastProgressAt) < loopbackDataPlaneProgressIdle {
		return true
	}
	// Active traffic blackhole: local WG is sending sustained real payload bytes (>1536B for >=45s)
	// yet Rx/HS are stuck. Pure WG keepalive+rekey overhead (~276-308B) stays well below this threshold.
	activeTxStall := ps.dataPlaneInitTx > 0 &&
		ws.TxBytes > ps.dataPlaneInitTx+activeTxStallThresholdBytes &&
		!ps.dataPlaneActiveTxSince.IsZero() &&
		now.Sub(ps.dataPlaneActiveTxSince) >= activeTxStallConfirmDuration
	if activeTxStall {
		return false
	}
	if e.cfg.PowerSave || ps.peerPowerSave {
		return true
	}
	if !ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) < loopbackDataPlaneStaleHS {
		return true
	}
	return false
}

// resetRelayProgressLocked resets relay circuit-breaker progress tracking when entering,
// failing over, or optimizing a relay path.
func (e *Engine) resetRelayProgressLocked(ps *peerState, ws wg.PeerRuntimeStats, hasWGStats bool, now time.Time) {
	if ps == nil {
		return
	}
	ps.relayEnteredAt = now
	ps.relayLastProgressAt = now
	ps.relayActiveTxSince = time.Time{}
	if hasWGStats {
		ps.relayInitRx = ws.RxBytes
		ps.relayInitTx = ws.TxBytes
		ps.relayInitHS = ws.LatestHandshake
	} else {
		ps.relayInitRx = 0
		ps.relayInitTx = 0
		ps.relayInitHS = time.Time{}
	}
}

// checkLoopbackDataPlaneStalledLocked monitors kernel WireGuard data-plane progress (RxBytes growth
// or fresh handshake) while operating in loopback-proxied direct-tls or direct-nat mode.
// Distinguishes genuine blackholes from healthy idle tunnels (where 32B PersistentKeepalive frames
// plus 148B REKEY_AFTER_TIME=120s handshake initiations add ~276-308B to TxBytes):
//   - Active traffic (TxBytes advancing >1536B sustained for >=45s with 0 RxBytes/HS progress) -> stalled!
//   - Idle tunnel (no real user traffic) -> stalled only when handshake exceeds 215s (3m35s) or never existed.
func (e *Engine) checkLoopbackDataPlaneStalledLocked(
	pk crypto.Key,
	ps *peerState,
	ws wg.PeerRuntimeStats,
	hasWGStats bool,
	now time.Time,
) bool {
	if e.cfg.DryRunWG || !hasWGStats || ps == nil {
		return false
	}
	if ps.dataPlaneEnteredAt.IsZero() {
		e.resetDataPlaneProgressLocked(ps, ws, hasWGStats, now)
		return false
	}
	if ps.dataPlaneLastProgressAt.IsZero() {
		ps.dataPlaneLastProgressAt = ps.dataPlaneEnteredAt
	}
	rxAdvanced := ws.RxBytes > ps.dataPlaneInitRx
	hsAdvanced := !ws.LatestHandshake.IsZero() && ws.LatestHandshake.After(ps.dataPlaneInitHS)
	if rxAdvanced || hsAdvanced {
		ps.dataPlaneInitRx = ws.RxBytes
		ps.dataPlaneInitTx = ws.TxBytes
		ps.dataPlaneInitHS = ws.LatestHandshake
		ps.dataPlaneLastProgressAt = now
		ps.dataPlaneActiveTxSince = time.Time{}
	}
	if ws.TxBytes > ps.dataPlaneInitTx+activeTxStallThresholdBytes {
		if ps.dataPlaneActiveTxSince.IsZero() {
			ps.dataPlaneActiveTxSince = now
		}
	} else {
		ps.dataPlaneActiveTxSince = time.Time{}
	}
	if now.Sub(ps.dataPlaneEnteredAt) < loopbackDataPlaneGrace {
		return false
	}
	recentProgress := now.Sub(ps.dataPlaneLastProgressAt) < loopbackDataPlaneProgressIdle
	if recentProgress {
		return false
	}
	activeTxStall := !ps.dataPlaneActiveTxSince.IsZero() && now.Sub(ps.dataPlaneActiveTxSince) >= activeTxStallConfirmDuration
	recentHS := !ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) < loopbackDataPlaneStaleHS
	powerSaveActiveStale := (e.cfg.PowerSave || ps.peerPowerSave) && !recentHS && ws.TxBytes >= ps.dataPlaneInitTx+256
	if (e.cfg.PowerSave || ps.peerPowerSave) && !activeTxStall && !powerSaveActiveStale {
		return false
	}
	if recentHS && !activeTxStall {
		return false
	}
	if !activeTxStall && ws.TxBytes <= ps.dataPlaneInitTx+activeTxStallThresholdBytes {
		directCtrlAlive := ps.directSession != nil && !ps.lastDirectPong.IsZero() && now.Sub(ps.lastDirectPong) <= 30*time.Second
		if !e.isPeerRecentlyActiveLocked(ps, directCtrlAlive, now) {
			// Peer has been offline (>5m since lastSeen) with no real user traffic (>1536B;
			// kernel WG 148B handshake retries alone add ~740-1332B every 48s):
			// silently refresh baseline instead of looping 48s stall/TLS-recovery forever.
			e.resetDataPlaneProgressLocked(ps, ws, hasWGStats, now)
			return false
		}
	}
	idleDur := now.Sub(ps.dataPlaneLastProgressAt).Round(time.Second)
	log.Printf("[link] peer=%s (%s) %s WG data plane stalled (wg_ep=%s, last_hs=%v, idle=%v, tx_delta=%d)",
		pk.Short(), ps.ip, ps.linkMode, ws.Endpoint, ws.LatestHandshake.Format(time.RFC3339), idleDur,
		ws.TxBytes-ps.dataPlaneInitTx)
	return true
}

const (
	relayBetterShortLivedDirectWindow = 6 * time.Minute
	relayBetterStableDirectResetAge   = 10 * time.Minute
)

func relayBetterReclaimBackoff(fails int) time.Duration {
	switch {
	case fails <= 0:
		return 0
	case fails == 1:
		return 2 * time.Minute
	case fails == 2:
		return 5 * time.Minute
	case fails == 3:
		return 10 * time.Minute
	default:
		return 20 * time.Minute
	}
}

// recordRelayBetterEnterLocked updates per-peer reclaim backoff when switching from a direct
// mode to relay due to relay_better. If direct was recently reclaimed from relay_better and
// degraded again within relayBetterShortLivedDirectWindow, apply exponential backoff
// (2m -> 5m -> 10m -> 20m) to stop idle-probe <-> loaded-loss ping-pong storms.
func (e *Engine) recordRelayBetterEnterLocked(ps *peerState, now time.Time) {
	ps.relayReasonBetter = true
	ps.directBetterStreak = 0
	if (ps.reclaimedFromRelayBetter || ps.reclaimedFromRelay) && !ps.lastDirectReclaimAt.IsZero() && now.Sub(ps.lastDirectReclaimAt) < relayBetterShortLivedDirectWindow {
		if ps.relayBetterReclaimFails < 4 {
			ps.relayBetterReclaimFails++
		}
		ps.directReclaimNotBefore = now.Add(relayBetterReclaimBackoff(ps.relayBetterReclaimFails))
	} else {
		ps.relayBetterReclaimFails = 0
		ps.directReclaimNotBefore = time.Time{}
	}
	ps.reclaimedFromRelay = false
	ps.reclaimedFromRelayBetter = false
}

// recordDirectDegradedToRelayLocked updates per-peer reclaim backoff when a direct/direct-nat
// path collapses due to packet loss/control degradation shortly after reclaiming a healthy relay.
// Stops 16s-60s cross-ISP P2P direct_nat_degraded <-> relay ping-pong while emergency relay
// failover (!curRelayHealthy) still bypasses this backoff immediately.
func (e *Engine) recordDirectDegradedToRelayLocked(ps *peerState, now time.Time) {
	ps.relayReasonBetter = false
	ps.directBetterStreak = 0
	if ps.reclaimedFromRelay && !ps.lastDirectReclaimAt.IsZero() && now.Sub(ps.lastDirectReclaimAt) < relayBetterShortLivedDirectWindow {
		if ps.relayBetterReclaimFails < 4 {
			ps.relayBetterReclaimFails++
		}
		ps.directReclaimNotBefore = now.Add(relayBetterReclaimBackoff(ps.relayBetterReclaimFails))
	} else {
		ps.relayBetterReclaimFails = 0
		ps.directReclaimNotBefore = time.Time{}
	}
	ps.reclaimedFromRelay = false
	ps.reclaimedFromRelayBetter = false
}

// recordDirectReclaimLocked records a relay -> direct/direct-nat/direct-tls switch so
// short-lived failures (either relay_better or direct_nat_degraded) back off exponentially.
func (e *Engine) recordDirectReclaimLocked(ps *peerState, now time.Time) {
	wasRelayBetter := ps.relayReasonBetter
	ps.relayReasonBetter = false
	ps.directBetterStreak = 0
	ps.reclaimedFromRelay = true
	ps.lastDirectReclaimAt = now
	ps.reclaimedFromRelayBetter = wasRelayBetter
}

// checkDirectWGStalledLocked monitors whether a peer in native "direct" mode is actually making
// WireGuard data-plane progress (RxBytes growth or fresh handshake on a non-loopback endpoint).
// Uses 215s (3m35s) for idle tunnels so WireGuard's natural 120s-180s keepalive/rekey overhead
// (~276-308B) is never falsely treated as a stall, requires >1536B sustained TxBytes growth for 45s
// before declaring an active-traffic blackhole, and applies a 30s grace window if kernel WG
// transiently roams to a local loopback proxy endpoint.
func (e *Engine) checkDirectWGStalledLocked(
	pk crypto.Key,
	ps *peerState,
	ws wg.PeerRuntimeStats,
	hasWGStats bool,
	directIsLAN bool,
	directCtrlHealthy bool,
	hasRelay bool,
	now time.Time,
) bool {
	if !directCtrlHealthy && !hasRelay {
		// Peer is completely unreachable (or local uplink is offline): never arm or age
		// directEnteredAt/directLastProgressAt during an outage, otherwise the moment connectivity
		// returns every peer immediately hits a false 2m native-WG backoff (idle=28m)!
		ps.directEnteredAt = time.Time{}
		ps.directLastProgressAt = time.Time{}
		ps.directActiveTxSince = time.Time{}
		ps.directLoopbackSince = time.Time{}
		return false
	}
	if ps.directEnteredAt.IsZero() {
		ps.directEnteredAt = now
		ps.directLastProgressAt = now
		ps.directActiveTxSince = time.Time{}
		ps.directLoopbackSince = time.Time{}
		if hasWGStats {
			ps.directInitRx = ws.RxBytes
			ps.directInitTx = ws.TxBytes
			ps.directInitHS = ws.LatestHandshake
		}
		return false
	}
	if ps.directLastProgressAt.IsZero() {
		ps.directLastProgressAt = ps.directEnteredAt
	}
	// Native direct WG only counts as alive if kernel WG's actual endpoint is NOT our local loopback proxy!
	// However, a stray packet arriving over loopback can momentarily roam ws.Endpoint to 127.0.0.1:xxxx;
	// grant a 30s grace window before declaring native direct stalled so transient roams don't kill at idle=8s.
	nativeEP := hasWGStats && ws.Endpoint != "" && !isLoopbackEndpoint(ws.Endpoint)
	if nativeEP {
		ps.directLoopbackSince = time.Time{}
	} else if hasWGStats && isLoopbackEndpoint(ws.Endpoint) {
		if ps.directLoopbackSince.IsZero() {
			ps.directLoopbackSince = now
		}
	}
	rxAdvanced := nativeEP && ws.RxBytes > ps.directInitRx
	hsAdvanced := nativeEP && !ws.LatestHandshake.IsZero() && ws.LatestHandshake.After(ps.directInitHS)
	if rxAdvanced || hsAdvanced {
		ps.directInitRx = ws.RxBytes
		ps.directInitTx = ws.TxBytes
		ps.directInitHS = ws.LatestHandshake
		ps.directLastProgressAt = now
		ps.directActiveTxSince = time.Time{}
	}
	if nativeEP && ws.TxBytes > ps.directInitTx+activeTxStallThresholdBytes {
		if ps.directActiveTxSince.IsZero() {
			ps.directActiveTxSince = now
		}
	} else {
		ps.directActiveTxSince = time.Time{}
	}
	// Fast probation abort: if we JUST switched into native "direct" and zero native RX/HS progress has
	// occurred yet while active outbound traffic (>1536B) is blackholed for >=15s (after >=20s in direct),
	// abort promptly (~20s instead of 60-96s) back to direct-nat so user traffic is not blackholed!
	probationActiveStall := nativeEP &&
		now.Sub(ps.directEnteredAt) >= 20*time.Second &&
		ps.directLastProgressAt.Equal(ps.directEnteredAt) &&
		!ps.directActiveTxSince.IsZero() &&
		now.Sub(ps.directActiveTxSince) >= 15*time.Second
	if !probationActiveStall && now.Sub(ps.directEnteredAt) < 60*time.Second {
		return false
	}
	if !probationActiveStall && !nativeEP && !ps.directLoopbackSince.IsZero() && now.Sub(ps.directLoopbackSince) < directLoopbackGrace && now.Sub(ps.directLastProgressAt) < 75*time.Second {
		return false
	}
	recentProgress := nativeEP && now.Sub(ps.directLastProgressAt) < 75*time.Second
	activeTxStall := probationActiveStall || (nativeEP && !ps.directActiveTxSince.IsZero() && now.Sub(ps.directActiveTxSince) >= activeTxStallConfirmDuration)
	recentNativeHS := nativeEP && !ws.LatestHandshake.IsZero() && now.Sub(ws.LatestHandshake) < nativeDirectWGStaleHS
	powerSaveActiveStale := (e.cfg.PowerSave || ps.peerPowerSave) && !recentNativeHS && ws.TxBytes >= ps.directInitTx+256
	if (e.cfg.PowerSave || ps.peerPowerSave) && !activeTxStall && !powerSaveActiveStale {
		return false
	}
	wgAlive := !probationActiveStall && nativeEP && (recentProgress || (recentNativeHS && !activeTxStall))
	if !wgAlive && (directCtrlHealthy || hasRelay) {
		ps.directWGStallCount++
		backoff := directWGBackoffDuration
		if ps.directWGStallCount >= 2 && !directIsLAN {
			backoff = directWGPersistentBackoffDuration
		}
		idleDur := now.Sub(ps.directLastProgressAt).Round(time.Second)
		ps.directWGFailedAt = now
		ps.directWGFailedUntil = now.Add(backoff)
		ps.directEnteredAt = time.Time{}
		ps.directLastProgressAt = time.Time{}
		ps.directActiveTxSince = time.Time{}
		ps.directLoopbackSince = time.Time{}
		log.Printf("[link] peer=%s (%s) native direct WG UDP stalled (wg_ep=%s, last_hs=%v, idle=%v, stalls=%d); backing off native WG for %v",
			pk.Short(), ps.ip, ws.Endpoint, ws.LatestHandshake.Format(time.RFC3339), idleDur, ps.directWGStallCount, backoff)
		return true
	}
	return false
}

// wgPSKTag computes a non-reversible 8-byte (16-hex) domain-separated SHA-256 fingerprint
// of a peer's committed WireGuard PresharedKey for fast two-sided split-brain detection.
func wgPSKTag(psk crypto.Key) string {
	if psk.IsZero() {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("wg-mesh-wgpsk-tag-v1"))
	h.Write(psk[:])
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

// isPeerRecentlyActiveLocked reports whether peer ps has had direct control or recent authenticated
// traffic within 5m. Peers loaded from persistent registry with zero lastSeen are only considered
// active during the first 5m after node startup (preventing eternal dial spam against decommissioned nodes).
func (e *Engine) isPeerRecentlyActiveLocked(ps *peerState, directCtrlHealthy bool, now time.Time) bool {
	if ps == nil {
		return false
	}
	if directCtrlHealthy {
		return true
	}
	if !ps.lastSeen.IsZero() {
		return now.Sub(ps.lastSeen) <= 5*time.Minute
	}
	if e.startedAt.IsZero() {
		return true
	}
	if e.cfg.PowerSave {
		return now.Sub(e.startedAt) <= 45*time.Second
	}
	return now.Sub(e.startedAt) <= 5*time.Minute
}

func (e *Engine) hasPendingPQForPeerLocked(pk crypto.Key, now time.Time) bool {
	for _, pf := range e.pendingPQFull {
		if pf != nil && pf.targetPub == pk && now.Sub(pf.createdAt) < 15*time.Second {
			return true
		}
	}
	return false
}

// allowDirectNATFromRelayLocked returns true if an inbound direct-nat signal (MsgLinkHint
// or FrameDirectWG) is permitted to transition peer ps out of its current linkMode.
// When already in "relay", refuse to override an intentional relay_better choice or pull
// traffic back onto a degraded/lossy/high-RTT direct link (let probeLoop hysteresis reclaim).
func (e *Engine) allowDirectNATFromRelayLocked(ps *peerState, now time.Time) bool {
	if ps == nil || ps.linkMode != "relay" {
		return true
	}
	if ps.relayReasonBetter {
		return false
	}
	if !ps.lastLinkSwitch.IsZero() && now.Sub(ps.lastLinkSwitch) < 30*time.Second {
		return false
	}
	if ps.directFailStreak > 0 || ps.directLargeFailStreak >= largeProbeFailThreshold {
		return false
	}
	if ps.directRTTMs > 2500 {
		return false
	}
	directLoss := e.peerDirectLossRateLocked(ps)
	if e.cfg.PowerSave || ps.peerPowerSave {
		_, _, slowLoss := e.peerDirectLossAllLocked(ps)
		directLoss = slowLoss
	}
	return directLoss < lossDegradedThreshold
}

func (e *Engine) isLocalBehindNATLocked() bool {
	// Nodes configured with --static-port (fixed public IP or 1:1 cloud EIP like Aliyun ECS)
	// accept inbound UDP on their static WG/control ports even if outbound NAT translates
	// ephemeral egress ports (e.g. :51831 -> :31241); never treat them as behind NAT!
	if e.cfg.StaticPort {
		return false
	}
	localPort := int(e.ctrlPort.Load())
	if e.observedEndpoint == "" || localPort == 0 {
		return false
	}
	_, portStr, err := net.SplitHostPort(e.observedEndpoint)
	if err != nil {
		return false
	}
	return portStr != fmt.Sprintf("%d", localPort)
}

func addrStr(u *net.UDPAddr) string {
	if u == nil {
		return ""
	}
	return u.String()
}

func isIgnoredLANInterface(name string) bool {
	low := strings.ToLower(name)
	for _, pfx := range []string{
		"lo", "wg", "tun", "tap", "docker", "br-", "veth", "ve-", "virbr", "nsu",
		"cni", "flannel", "tailscale", "zt", "utun", "dummy", "ifb", "rmnet",
		"vethernet", "wsl", "bluetooth", "loopback",
	} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

// isPrivateLANIP returns true if ip is an RFC1918 private IPv4 address outside the wg-mesh
// overlay subnet and outside any user-configured ExcludeLANSubnets.
func (e *Engine) isPrivateLANIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(v4)
	if !ok || !addr.Is4() {
		return false
	}
	if !addr.IsPrivate() {
		return false
	}
	// Exclude own wg-mesh overlay subnet
	if e.reg != nil && e.reg.Prefix().Contains(addr) {
		return false
	}
	// Exclude any explicitly configured overlay/non-LAN private subnets
	for _, pfx := range e.excludedLANPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

func (e *Engine) isPrivateLANAddr(u *net.UDPAddr) bool {
	if u == nil {
		return false
	}
	return e.isPrivateLANIP(u.IP)
}

func (e *Engine) refreshSelfEndpointsLocked() {
	port := int(e.ctrlPort.Load())
	if port == 0 {
		return
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				e.selfEndpoints[fmt.Sprintf("%s:%d", v4.String(), port)] = true
			}
		}
	}
}

// localLANEndpoints returns this host's physical/LAN RFC1918 ip:ctrl_port endpoints for LAN-first peering.
func (e *Engine) localLANEndpoints() []string {
	port := e.ActualControlPort()
	if port == 0 {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	var prefixes []netip.Prefix
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		if isIgnoredLANInterface(ifi.Name) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || !e.isPrivateLANIP(v4) {
				continue
			}
			if addr, okAddr := netip.AddrFromSlice(v4); okAddr {
				ones, bits := ipNet.Mask.Size()
				if bits == 32 && ones > 0 && ones <= 32 {
					prefixes = append(prefixes, netip.PrefixFrom(addr, ones).Masked())
				}
			}
			ep := fmt.Sprintf("%s:%d", v4.String(), port)
			if _, dup := seen[ep]; !dup {
				seen[ep] = struct{}{}
				out = append(out, ep)
			}
		}
	}
	for _, rawIP := range e.cfg.ExtraLANIPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil || !addr.IsValid() || !addr.Is4() {
			continue
		}
		ip4 := addr.As4()
		if !e.isPrivateLANIP(net.IP(ip4[:])) {
			continue
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, 24).Masked())
		ep := fmt.Sprintf("%s:%d", addr.String(), port)
		if _, dup := seen[ep]; !dup {
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}
	sort.Strings(out)
	e.mu.Lock()
	e.localLANPrefixes = prefixes
	for _, ep := range out {
		e.selfEndpoints[ep] = true
	}
	e.mu.Unlock()
	return out
}

func (e *Engine) mergeLANEndpointsLocked(ps *peerState, incoming []string) []string {
	if len(ps.lanEndpoints) >= maxLANEndpointsPerPeer {
		return nil
	}
	existing := make(map[string]struct{}, len(ps.lanEndpoints))
	for _, ep := range ps.lanEndpoints {
		existing[ep] = struct{}{}
	}
	var added []string
	for _, raw := range incoming {
		if len(ps.lanEndpoints) >= maxLANEndpointsPerPeer {
			break
		}
		clean, ok := registry.ValidateEndpoint(strings.TrimSpace(raw))
		if !ok || e.selfEndpoints[clean] {
			continue
		}
		ap, err := netip.ParseAddrPort(clean)
		if err != nil || !ap.IsValid() || !ap.Addr().Is4() || ap.Port() == 0 {
			continue
		}
		ip4 := ap.Addr().As4()
		// Strictly require RFC1918 private LAN IPv4 (rejects domains, public IPs, loopback, overlay subnets!)
		if !e.isPrivateLANIP(net.IP(ip4[:])) {
			continue
		}
		if _, dup := existing[clean]; dup {
			continue
		}
		existing[clean] = struct{}{}
		ps.lanEndpoints = append(ps.lanEndpoints, clean)
		added = append(added, clean)
	}
	return added
}
