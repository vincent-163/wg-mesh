package tlstransport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	// Internal pool-binding frame tag (disjoint from wg-mesh 0x04..0x0C and 'd'=0x64).
	// Wire format inside TLS framing: [1B 0xFE][8B poolID][1B laneRole][1B laneIdx]
	framePoolBindTag byte = 0xFE
	framePoolBindLen      = 1 + 8 + 1 + 1

	DefaultDataLanes           = 2
	ctrlQueueCap               = 320
	dataHiQueueCap             = 64
	dataLoQueueCap             = 256
	smallInteractiveWGMaxBytes = 160
	dataMaxQueueAge            = 450 * time.Millisecond
	defaultRotateAgeMin   = 20 * time.Minute
	defaultRotateAgeMax   = 30 * time.Minute
	defaultRotateBytesMin = 256 * 1024 * 1024 // 256 MiB
	defaultRotateBytesMax = 384 * 1024 * 1024 // 384 MiB
	idleChannelTTL        = 5 * time.Minute
	writeDeadlinePerFrame = 5 * time.Second

	// Graduated lane hot-rotation: keep old lane alive until replacement lane proves
	// sustained survival + data transfer (preventing premature cutover onto a dead/throttled TCP flow).
	defaultLaneGraduateAge   = 15 * time.Second
	defaultLaneGraduateBytes = 16 * 1024 // 16 KiB continuous TX+RX on replacement lane
	defaultLaneDrainMaxWait  = 60 * time.Second
)

// PacketHandler receives complete wg-mesh datagrams (0x04..0x0C) arriving over an authenticated TLS channel.
// channelID uniquely identifies the logical peer channel ("out:<addr>" or "in:<poolID>").
type PacketHandler func(channelID string, remoteAddr net.Addr, payload []byte)

// ManagerConfig configures the unified TLS transport manager (optional server listener + outbound pools).
type ManagerConfig struct {
	// Server-side REALITY-PSK listener (optional: leave ListenAddr empty on NAT/client-only nodes).
	ListenAddr string
	DestAddr   string
	ServerName string

	// Single-PSK derived REALITY credentials (zero-config across the entire mesh).
	RealityPriv crypto.Key
	RealityPub  crypto.Key
	ShortID     [8]byte

	// Optional additional private keys accepted by the server (e.g. per-node X25519 key).
	ExtraPrivKeys []crypto.Key

	// Data-plane tuning
	DataLanes         int // default 2
	ClientHelloID     utls.ClientHelloID
	LaneGraduateAge   time.Duration // optional override (default 15s)
	LaneGraduateBytes uint64        // optional override (default 16 KiB)
	LaneDrainMaxWait  time.Duration // optional override (default 60s)
	PowerSave         bool          // disable background hot-rotation & relax TCP keepalive

	OnPacket PacketHandler
}

// Stats exposes runtime counters for `wg-mesh status`.
type Stats struct {
	Listening          bool   `json:"listening"`
	ListenAddr         string `json:"listen_addr,omitempty"`
	DestAddr           string `json:"dest_addr,omitempty"`
	ActiveChannels     int    `json:"active_channels"`
	ActiveConns        int    `json:"active_conns"`
	AcceptedConns      uint64 `json:"accepted_conns"`
	FallbackConns      uint64 `json:"fallback_conns"`
	ReplayFallbacks    uint64 `json:"replay_fallbacks"`
	TxCtrlPackets      uint64 `json:"tx_ctrl_packets"`
	TxDataPackets      uint64 `json:"tx_data_packets"`
	RxPackets          uint64 `json:"rx_packets"`
	DroppedTailPackets uint64 `json:"dropped_tail_packets"`
	DroppedStalePkts   uint64 `json:"dropped_stale_packets"`
	LaneRotations      uint64 `json:"lane_rotations"`
}

type queuedPacket struct {
	data       []byte
	enqueuedAt time.Time
}

// laneConn wraps one active TLS 1.3 connection with a dedicated writer goroutine and bounded queue.
type laneConn struct {
	ac        *AuthenticatedConn
	fw        *FrameWriter
	role      byte
	laneIdx   int
	createdAt time.Time
	rotateAt  time.Time
	rotateLim uint64
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	txPkts    atomic.Uint64
	rxPkts    atomic.Uint64

	hiCh chan queuedPacket
	loCh chan queuedPacket

	closeOnce sync.Once
	closed    atomic.Bool
	doneCh    chan struct{}
}

func newLaneConn(ac *AuthenticatedConn, role byte, laneIdx int) *laneConn {
	now := time.Now()
	var rb [2]byte
	_, _ = rand.Read(rb[:])
	ageJitter := time.Duration(rb[0]) * (defaultRotateAgeMax - defaultRotateAgeMin) / 255
	byteJitter := uint64(rb[1]) * (defaultRotateBytesMax - defaultRotateBytesMin) / 255

	lc := &laneConn{
		ac:        ac,
		fw:        NewFrameWriter(ac),
		role:      role,
		laneIdx:   laneIdx,
		createdAt: now,
		rotateAt:  now.Add(defaultRotateAgeMin + ageJitter),
		rotateLim: defaultRotateBytesMin + byteJitter,
		doneCh:    make(chan struct{}),
	}
	if role == LaneRoleCtrl {
		lc.hiCh = make(chan queuedPacket, ctrlQueueCap)
	} else {
		lc.hiCh = make(chan queuedPacket, dataHiQueueCap)
		lc.loCh = make(chan queuedPacket, dataLoQueueCap)
	}
	return lc
}

func (lc *laneConn) Close() {
	lc.closeOnce.Do(func() {
		lc.closed.Store(true)
		close(lc.doneCh)
		_ = lc.ac.Close()
	})
}

func (lc *laneConn) shouldRotate(now time.Time) bool {
	return now.After(lc.rotateAt) || lc.txBytes.Load() >= lc.rotateLim
}

func (lc *laneConn) enqueue(data []byte, highPriority bool, dropTailCounter *atomic.Uint64) bool {
	if lc == nil || lc.closed.Load() {
		return false
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	qp := queuedPacket{data: cp, enqueuedAt: time.Now()}

	if highPriority || lc.loCh == nil {
		select {
		case lc.hiCh <- qp:
			return true
		default:
			if dropTailCounter != nil {
				dropTailCounter.Add(1)
			}
			return false
		}
	}
	select {
	case lc.loCh <- qp:
		return true
	default:
		// Tail-Drop: never block RelayProxyManager or Engine hot path!
		if dropTailCounter != nil {
			dropTailCounter.Add(1)
		}
		return false
	}
}

func (lc *laneConn) writeLoop(mgr *Manager, onDead func(*laneConn)) {
	defer func() {
		lc.Close()
		if onDead != nil {
			onDead(lc)
		}
	}()

	writeItem := func(qp queuedPacket, allowAgeDrop bool) bool {
		if allowAgeDrop && time.Since(qp.enqueuedAt) > dataMaxQueueAge {
			mgr.droppedStale.Add(1)
			return true
		}
		_ = lc.ac.SetWriteDeadline(time.Now().Add(writeDeadlinePerFrame))
		err := lc.fw.WriteFrame(qp.data)
		_ = lc.ac.SetWriteDeadline(time.Time{})
		if err != nil {
			return false
		}
		lc.txBytes.Add(uint64(len(qp.data)))
		lc.txPkts.Add(1)
		if lc.role == LaneRoleCtrl {
			mgr.txCtrlPkts.Add(1)
		} else {
			mgr.txDataPkts.Add(1)
		}
		return true
	}

	for {
		// Always drain high-priority queue (control frames & WG handshake packets) first!
		select {
		case <-lc.doneCh:
			return
		case qp := <-lc.hiCh:
			if !writeItem(qp, false) {
				return
			}
			continue
		default:
		}

		if lc.loCh == nil {
			select {
			case <-lc.doneCh:
				return
			case qp := <-lc.hiCh:
				if !writeItem(qp, false) {
					return
				}
			}
			continue
		}

		select {
		case <-lc.doneCh:
			return
		case qp := <-lc.hiCh:
			if !writeItem(qp, false) {
				return
			}
		case qp := <-lc.loCh:
			if !writeItem(qp, true) {
				return
			}
		}
	}
}

// peerChannel represents a logical bidirectional TLS connection pool to one remote peer
// (1 dedicated control lane + N data lanes, with seamless hot-rotation).
type peerChannel struct {
	id         string
	outbound   bool
	serverAddr string
	serverName string
	poolID     [8]byte

	mu          sync.Mutex
	ctrl        *laneConn
	data        []*laneConn
	remoteAddr  net.Addr
	lastActive  time.Time
	dialingCtrl bool
	dialingData []bool
	closed      bool
}

func (ch *peerChannel) activeConnCountLocked() int {
	n := 0
	if ch.ctrl != nil && !ch.ctrl.closed.Load() {
		n++
	}
	for _, d := range ch.data {
		if d != nil && !d.closed.Load() {
			n++
		}
	}
	return n
}

func (ch *peerChannel) closeAll() {
	ch.mu.Lock()
	if ch.closed {
		ch.mu.Unlock()
		return
	}
	ch.closed = true
	ctrl := ch.ctrl
	ch.ctrl = nil
	data := ch.data
	ch.data = nil
	ch.mu.Unlock()

	if ctrl != nil {
		ctrl.Close()
	}
	for _, d := range data {
		if d != nil {
			d.Close()
		}
	}
}

// Manager manages both the optional inbound REALITY-PSK listener and all outbound TLS connection pools.
type Manager struct {
	cfg       ManagerConfig
	dataLanes int
	listener  *RealityListener

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.RWMutex
	channels map[string]*peerChannel

	laneGradAge   time.Duration
	laneGradBytes uint64
	laneDrainMax  time.Duration

	txCtrlPkts   atomic.Uint64
	txDataPkts   atomic.Uint64
	rxPkts       atomic.Uint64
	droppedTail  atomic.Uint64
	droppedStale atomic.Uint64
	rotations    atomic.Uint64
}

func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.DataLanes <= 0 {
		cfg.DataLanes = DefaultDataLanes
	}
	if cfg.DataLanes > 4 {
		cfg.DataLanes = 4
	}
	if cfg.ClientHelloID.Client == "" {
		cfg.ClientHelloID = utls.HelloChrome_Auto
	}
	ctx, cancel := context.WithCancel(context.Background())
	gradAge := cfg.LaneGraduateAge
	if gradAge <= 0 {
		gradAge = defaultLaneGraduateAge
	}
	gradBytes := cfg.LaneGraduateBytes
	if gradBytes == 0 {
		gradBytes = defaultLaneGraduateBytes
	}
	drainMax := cfg.LaneDrainMaxWait
	if drainMax <= 0 {
		drainMax = defaultLaneDrainMaxWait
	}
	m := &Manager{
		cfg:           cfg,
		dataLanes:     cfg.DataLanes,
		ctx:           ctx,
		cancel:        cancel,
		channels:      make(map[string]*peerChannel),
		laneGradAge:   gradAge,
		laneGradBytes: gradBytes,
		laneDrainMax:  drainMax,
	}

	if cfg.ListenAddr != "" {
		privKeys := make([]crypto.Key, 0, 1+len(cfg.ExtraPrivKeys))
		if !cfg.RealityPriv.IsZero() {
			privKeys = append(privKeys, cfg.RealityPriv)
		}
		privKeys = append(privKeys, cfg.ExtraPrivKeys...)
		ln, err := ListenREALITY(ServerConfig{
			ListenAddr:  cfg.ListenAddr,
			DestAddr:    cfg.DestAddr,
			ServerName:  cfg.ServerName,
			PrivateKeys: privKeys,
			ShortID:     cfg.ShortID,
		})
		if err != nil {
			cancel()
			return nil, err
		}
		m.listener = ln
		go m.acceptLoop()
	}

	go m.maintenanceLoop()
	return m, nil
}

// ListenAddr returns the actual bound TCP listen address if listening, or "".
func (m *Manager) ListenAddr() string {
	if m == nil || m.listener == nil {
		return ""
	}
	return m.listener.Addr().String()
}

// OutboundChannelID returns the deterministic channelID for an outbound remote TLS endpoint.
func OutboundChannelID(serverAddr string) string {
	return "out:" + serverAddr
}

func (m *Manager) Close() error {
	m.cancel()
	var err error
	if m.listener != nil {
		err = m.listener.Close()
	}
	m.mu.Lock()
	chs := make([]*peerChannel, 0, len(m.channels))
	for _, ch := range m.channels {
		chs = append(chs, ch)
	}
	m.channels = make(map[string]*peerChannel)
	m.mu.Unlock()
	for _, ch := range chs {
		ch.closeAll()
	}
	return err
}

func (m *Manager) Stats() Stats {
	st := Stats{
		Listening:          m.listener != nil,
		DestAddr:           m.cfg.DestAddr,
		TxCtrlPackets:      m.txCtrlPkts.Load(),
		TxDataPackets:      m.txDataPkts.Load(),
		RxPackets:          m.rxPkts.Load(),
		DroppedTailPackets: m.droppedTail.Load(),
		DroppedStalePkts:   m.droppedStale.Load(),
		LaneRotations:      m.rotations.Load(),
	}
	if m.listener != nil {
		st.ListenAddr = m.listener.Addr().String()
		st.AcceptedConns = m.listener.AcceptedConns.Load()
		st.FallbackConns = m.listener.FallbackConns.Load()
		st.ReplayFallbacks = m.listener.ReplayFallbacks.Load()
	}
	m.mu.RLock()
	st.ActiveChannels = len(m.channels)
	for _, ch := range m.channels {
		ch.mu.Lock()
		st.ActiveConns += ch.activeConnCountLocked()
		ch.mu.Unlock()
	}
	m.mu.RUnlock()
	return st
}

// EnsureOutbound dials (if not already connected) the control lane for serverAddr/sni
// and asynchronously warms up data lanes, returning its logical channelID.
func (m *Manager) EnsureOutbound(ctx context.Context, serverAddr, sni string) (string, error) {
	if serverAddr == "" {
		return "", errors.New("empty tls server addr")
	}
	if sni == "" {
		sni = m.cfg.ServerName
		if sni == "" {
			if host, _, err := net.SplitHostPort(serverAddr); err == nil {
				sni = host
			}
		}
	}
	chID := OutboundChannelID(serverAddr)

	m.mu.Lock()
	ch, exists := m.channels[chID]
	if !exists {
		var pid [8]byte
		_, _ = rand.Read(pid[:])
		ch = &peerChannel{
			id:          chID,
			outbound:    true,
			serverAddr:  serverAddr,
			serverName:  sni,
			poolID:      pid,
			data:        make([]*laneConn, m.dataLanes),
			dialingData: make([]bool, m.dataLanes),
			lastActive:  time.Now(),
		}
		m.channels[chID] = ch
	}
	m.mu.Unlock()

	ch.mu.Lock()
	if sni != "" && ch.serverName == "" {
		ch.serverName = sni
	}
	hasCtrl := ch.ctrl != nil && !ch.ctrl.closed.Load()
	ch.lastActive = time.Now()
	ch.mu.Unlock()

	if !hasCtrl {
		if err := m.dialLane(ctx, ch, LaneRoleCtrl, 0); err != nil {
			return chID, err
		}
	}
	// Warm up primary data lane in background so data plane is instant when WG traffic starts.
	m.ensureDataLanesAsync(ch, 1)
	return chID, nil
}

// DialRedundantOutbound opens a brand-new, independent outbound TLS connection pool
// (distinct random poolID -> distinct channelID "out:<addr>#<poolID[:4]>") to serverAddr,
// allowing two nodes to hold multiple simultaneous TLS channels in parallel for redundancy
// and gradual warmup before retiring an older unstable channel.
func (m *Manager) DialRedundantOutbound(ctx context.Context, serverAddr, sni string) (string, error) {
	if serverAddr == "" {
		return "", errors.New("empty tls server addr")
	}
	if sni == "" {
		sni = m.cfg.ServerName
		if sni == "" {
			if host, _, err := net.SplitHostPort(serverAddr); err == nil {
				sni = host
			}
		}
	}
	var pid [8]byte
	_, _ = rand.Read(pid[:])
	chID := fmt.Sprintf("out:%s#%s", serverAddr, hex.EncodeToString(pid[:4]))

	ch := &peerChannel{
		id:          chID,
		outbound:    true,
		serverAddr:  serverAddr,
		serverName:  sni,
		poolID:      pid,
		data:        make([]*laneConn, m.dataLanes),
		dialingData: make([]bool, m.dataLanes),
		lastActive:  time.Now(),
	}
	m.mu.Lock()
	m.channels[chID] = ch
	m.mu.Unlock()

	if err := m.dialLane(ctx, ch, LaneRoleCtrl, 0); err != nil {
		m.CloseChannel(chID)
		return "", err
	}
	m.ensureDataLanesAsync(ch, 1)
	return chID, nil
}

// HasActiveChannel returns true if channelID has at least one live TLS connection.
func (m *Manager) HasActiveChannel(channelID string) bool {
	if m == nil || channelID == "" {
		return false
	}
	m.mu.RLock()
	ch := m.channels[channelID]
	m.mu.RUnlock()
	if ch == nil {
		return false
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.activeConnCountLocked() > 0
}

// ChannelQueueFillRatio returns the minimum low-priority data queue occupancy in [0, 1]
// across all live data lanes of channelID (0 = idle, 1 = all data lanes saturated).
func (m *Manager) ChannelQueueFillRatio(channelID string) float64 {
	if m == nil || channelID == "" {
		return 0
	}
	m.mu.RLock()
	ch := m.channels[channelID]
	m.mu.RUnlock()
	if ch == nil {
		return 0
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	minFill := 1.0
	found := false
	for _, d := range ch.data {
		if d == nil || d.closed.Load() || d.loCh == nil || cap(d.loCh) == 0 {
			continue
		}
		found = true
		f := float64(len(d.loCh)) / float64(cap(d.loCh))
		if f < minFill {
			minFill = f
		}
	}
	if !found {
		return 0
	}
	return minFill
}

// CloseChannel closes all TCP/TLS lanes belonging to channelID and removes it from the manager.
// Used when failing over away from a degraded/stalled TLS path so the remote peer receives an
// immediate FIN/EOF instead of remaining pinned to a zombie inbound TLS channel.
func (m *Manager) CloseChannel(channelID string) {
	if m == nil || channelID == "" {
		return
	}
	m.mu.Lock()
	ch := m.channels[channelID]
	if ch != nil {
		delete(m.channels, channelID)
	}
	m.mu.Unlock()
	if ch != nil {
		ch.closeAll()
	}
}

// CloseAllOutbound closes all outbound TCP/TLS channels and removes them from the manager.
// Used when the local host switches networks or changes public egress IP so dead half-open
// TCP sockets from the old uplink are torn down immediately rather than waiting 12-30s for
// TCP_USER_TIMEOUT before reconnecting on the new uplink.
func (m *Manager) CloseAllOutbound() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	var toClose []*peerChannel
	for id, ch := range m.channels {
		if ch != nil && ch.outbound {
			delete(m.channels, id)
			toClose = append(toClose, ch)
		}
	}
	m.mu.Unlock()
	for _, ch := range toClose {
		ch.closeAll()
	}
	return len(toClose)
}

// RemoteAddr returns the remote TCP address of channelID if known.
func (m *Manager) RemoteAddr(channelID string) net.Addr {
	if m == nil || channelID == "" {
		return nil
	}
	m.mu.RLock()
	ch := m.channels[channelID]
	m.mu.RUnlock()
	if ch == nil {
		return nil
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.remoteAddr
}

// SendCtrl enqueues a control/handshake packet onto channelID's dedicated control lane.
func (m *Manager) SendCtrl(channelID string, payload []byte) bool {
	if m == nil || channelID == "" || len(payload) == 0 {
		return false
	}
	m.mu.RLock()
	ch := m.channels[channelID]
	m.mu.RUnlock()
	if ch == nil {
		return false
	}

	ch.mu.Lock()
	ch.lastActive = time.Now()
	ctrl := ch.ctrl
	// Fallback to any live data lane only if control lane is momentarily reconnecting.
	if ctrl == nil || ctrl.closed.Load() {
		for _, d := range ch.data {
			if d != nil && !d.closed.Load() {
				ctrl = d
				break
			}
		}
		if ch.outbound && !ch.dialingCtrl && !ch.closed {
			ch.dialingCtrl = true
			go func() {
				_ = m.dialLane(m.ctx, ch, LaneRoleCtrl, 0)
			}()
		}
	}
	ch.mu.Unlock()

	if ctrl == nil {
		return false
	}
	return ctrl.enqueue(payload, true, &m.droppedTail)
}

// SendData enqueues a single-layer WireGuard datagram (0x0A/0x0B/0x0C) onto channelID's
// data lane pool using flowHash (e.g. CircuitID for relays) for strict per-circuit ordering
// and zero cross-circuit HOL blocking. WireGuard handshake packets (types 1/2/3) are routed
// to the high-priority lane queue and never tail-dropped by bulk data traffic.
func (m *Manager) SendData(channelID string, flowHash uint32, payload []byte) bool {
	if m == nil || channelID == "" || len(payload) == 0 {
		return false
	}
	m.mu.RLock()
	ch := m.channels[channelID]
	m.mu.RUnlock()
	if ch == nil {
		return false
	}

	highPrio := isHighPriorityWGPayload(payload)
	smallInteractive := !highPrio && len(payload) <= smallInteractiveWGMaxBytes

	ch.mu.Lock()
	ch.lastActive = time.Now()
	var chosen *laneConn
	nLanes := len(ch.data)
	if nLanes > 0 {
		primaryIdx := int(flowHash % uint32(nLanes))
		if d := ch.data[primaryIdx]; d != nil && !d.closed.Load() {
			chosen = d
			// For direct traffic (flowHash == 0), spill over to secondary lane if primary queue > 75% full.
			if flowHash == 0 && !highPrio && d.loCh != nil && len(d.loCh)*4 >= cap(d.loCh)*3 {
				for i := 0; i < nLanes; i++ {
					if i == primaryIdx {
						continue
					}
					if alt := ch.data[i]; alt != nil && !alt.closed.Load() && (alt.loCh == nil || len(alt.loCh) < len(d.loCh)) {
						chosen = alt
						break
					}
				}
			}
		} else {
			for i := 0; i < nLanes; i++ {
				if d := ch.data[i]; d != nil && !d.closed.Load() {
					chosen = d
					break
				}
			}
		}
	}
	// While data lanes are warming up (or if chosen data lane's high-priority queue is full for a WG handshake),
	// allow WG handshakes onto ctrl lane so WireGuard rekeys never stall behind a congested/blackholed data lane!
	if highPrio && chosen != nil && len(chosen.hiCh) >= cap(chosen.hiCh) && ch.ctrl != nil && !ch.ctrl.closed.Load() {
		chosen = ch.ctrl
	}
	if chosen == nil && ch.ctrl != nil && !ch.ctrl.closed.Load() {
		chosen = ch.ctrl
	}
	// Route small interactive WG datagrams (ICMP ping, TCP ACK, SSH keystrokes, WG keepalives)
	// via hiCh whenever hiCh has >=50% headroom reserved for handshakes, so saturated bulk uploads
	// (e.g. Hysteria2 Brutal filling loCh) never tail-drop interactive probes or control ACKs.
	useHiPrio := highPrio || (smallInteractive && chosen != nil && chosen.hiCh != nil && len(chosen.hiCh)*2 < cap(chosen.hiCh))
	outbound := ch.outbound
	ch.mu.Unlock()

	if outbound {
		m.ensureDataLanesAsync(ch, m.dataLanes)
	}
	if chosen == nil {
		return false
	}
	return chosen.enqueue(payload, useHiPrio, &m.droppedTail)
}

// isHighPriorityWGPayload checks whether a wg-mesh 0x0A/0x0B/0x0C packet carries a WireGuard
// handshake/cookie message (msgType 1=Init, 2=Resp, 3=Cookie) rather than bulk transport data (4).
func isHighPriorityWGPayload(pkt []byte) bool {
	if len(pkt) < 2 {
		return false
	}
	var wgType byte
	switch pkt[0] {
	case crypto.PacketRawDirectWG:
		if len(pkt) > crypto.RawDirectWGHdrSize {
			wgType = pkt[crypto.RawDirectWGHdrSize]
		}
	case crypto.PacketRawRelayFwd, crypto.PacketRawRelayDlv:
		if len(pkt) > crypto.RawRelayWGHdrSize {
			wgType = pkt[crypto.RawRelayWGHdrSize]
		}
	default:
		// Control / PQ handshake packets are always high priority.
		return true
	}
	return wgType == 1 || wgType == 2 || wgType == 3
}

func (m *Manager) ensureDataLanesAsync(ch *peerChannel, desired int) {
	ch.mu.Lock()
	if ch.closed || !ch.outbound {
		ch.mu.Unlock()
		return
	}
	if desired > len(ch.data) {
		desired = len(ch.data)
	}
	var toDial []int
	for i := 0; i < desired; i++ {
		if (ch.data[i] == nil || ch.data[i].closed.Load()) && !ch.dialingData[i] {
			ch.dialingData[i] = true
			toDial = append(toDial, i)
		}
	}
	ch.mu.Unlock()

	for _, idx := range toDial {
		laneIdx := idx
		go func() {
			_ = m.dialLane(m.ctx, ch, LaneRoleData, laneIdx)
		}()
	}
}

func (m *Manager) dialLane(ctx context.Context, ch *peerChannel, role byte, laneIdx int) error {
	defer func() {
		ch.mu.Lock()
		if role == LaneRoleCtrl {
			ch.dialingCtrl = false
		} else if laneIdx >= 0 && laneIdx < len(ch.dialingData) {
			ch.dialingData[laneIdx] = false
		}
		ch.mu.Unlock()
	}()

	ch.mu.Lock()
	if ch.closed {
		ch.mu.Unlock()
		return net.ErrClosed
	}
	serverAddr := ch.serverAddr
	sni := ch.serverName
	poolID := ch.poolID
	ch.mu.Unlock()

	ac, err := DialREALITY(ctx, ClientConfig{
		ServerAddr:    serverAddr,
		ServerName:    sni,
		ServerPub:     m.cfg.RealityPub,
		ShortID:       m.cfg.ShortID,
		LaneRole:      role,
		ClientHelloID: m.cfg.ClientHelloID,
		DialTimeout:   10 * time.Second,
		PowerSave:     m.cfg.PowerSave,
	})
	if err != nil {
		return err
	}

	lc := newLaneConn(ac, role, laneIdx)

	// Send initial pool-binding frame [0xFE][8B poolID][1B role][1B laneIdx] (with AnyTLS initial padding)
	// so the server seamlessly groups Ctrl + Data lanes + hot-rotated lanes into one logical peerChannel!
	var bindFrame [framePoolBindLen]byte
	bindFrame[0] = framePoolBindTag
	copy(bindFrame[1:9], poolID[:])
	bindFrame[9] = role
	bindFrame[10] = byte(laneIdx)
	_ = ac.SetWriteDeadline(time.Now().Add(writeDeadlinePerFrame))
	if err := lc.fw.WriteFrame(bindFrame[:]); err != nil {
		lc.Close()
		return err
	}
	_ = ac.SetWriteDeadline(time.Time{})

	var oldLane *laneConn
	ch.mu.Lock()
	if ch.closed {
		ch.mu.Unlock()
		lc.Close()
		return net.ErrClosed
	}
	ch.remoteAddr = ac.RemoteAddr
	ch.lastActive = time.Now()
	if role == LaneRoleCtrl {
		oldLane = ch.ctrl
		ch.ctrl = lc
	} else {
		if laneIdx >= len(ch.data) {
			ext := make([]*laneConn, laneIdx+1)
			copy(ext, ch.data)
			ch.data = ext
		}
		oldLane = ch.data[laneIdx]
		ch.data[laneIdx] = lc
	}
	ch.mu.Unlock()

	go lc.writeLoop(m, func(dead *laneConn) { m.onLaneDead(ch, dead) })
	go m.readLoop(ch, lc)

	// Graceful graduated hot-rotation: keep old lane alive until replacement lane proves
	// sustained survival + data volume; if replacement dies early, seamlessly restore oldLane!
	if oldLane != nil && oldLane != lc {
		go m.retireOldLaneWhenProven(ch, role, laneIdx, oldLane, lc)
	}
	return nil
}

func (m *Manager) retireOldLaneWhenProven(ch *peerChannel, role byte, laneIdx int, oldLane, newLane *laneConn) {
	if oldLane == nil || newLane == nil || oldLane == newLane {
		return
	}
	deadline := time.Now().Add(m.laneDrainMax)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			oldLane.Close()
			return
		case <-oldLane.doneCh:
			return
		case <-newLane.doneCh:
			// Replacement lane died before graduating! Restore oldLane if it is still alive.
			if !oldLane.closed.Load() {
				ch.mu.Lock()
				if !ch.closed {
					if role == LaneRoleCtrl && (ch.ctrl == nil || ch.ctrl == newLane) {
						ch.ctrl = oldLane
					} else if role == LaneRoleData && laneIdx >= 0 && laneIdx < len(ch.data) && (ch.data[laneIdx] == nil || ch.data[laneIdx] == newLane) {
						ch.data[laneIdx] = oldLane
					}
				}
				ch.mu.Unlock()
			}
			return
		case now := <-ticker.C:
			provenAge := now.Sub(newLane.createdAt) >= m.laneGradAge
			provenBytes := newLane.txBytes.Load()+newLane.rxBytes.Load() >= m.laneGradBytes
			if (provenAge && provenBytes) || now.After(deadline) {
				oldLane.Close()
				return
			}
		}
	}
}

func (m *Manager) acceptLoop() {
	for {
		ac, err := m.listener.Accept(m.ctx)
		if err != nil {
			return
		}
		go m.handleInboundConn(ac)
	}
}

func (m *Manager) handleInboundConn(ac *AuthenticatedConn) {
	// Read first frame with timeout to receive pool-binding frame (or fallback to per-conn ID).
	_ = ac.SetReadDeadline(time.Now().Add(10 * time.Second))
	firstBuf := make([]byte, 2048)
	firstFrame, err := ReadFrame(ac, firstBuf)
	_ = ac.SetReadDeadline(time.Time{})
	if err != nil {
		_ = ac.Close()
		return
	}

	var poolID [8]byte
	role := ac.LaneRole
	laneIdx := 0
	var earlyPayload []byte

	if len(firstFrame) == framePoolBindLen && firstFrame[0] == framePoolBindTag {
		copy(poolID[:], firstFrame[1:9])
		if firstFrame[9] == LaneRoleCtrl || firstFrame[9] == LaneRoleData {
			role = firstFrame[9]
		}
		laneIdx = int(firstFrame[10])
		if laneIdx < 0 || laneIdx >= 4 {
			laneIdx = 0
		}
	} else {
		// Direct frame without pool-bind (backward/simple client compatibility)
		_, _ = rand.Read(poolID[:])
		earlyPayload = append([]byte(nil), firstFrame...)
	}

	chID := "in:" + hex.EncodeToString(poolID[:])

	m.mu.Lock()
	ch, exists := m.channels[chID]
	if !exists {
		ch = &peerChannel{
			id:         chID,
			outbound:   false,
			poolID:     poolID,
			data:       make([]*laneConn, m.dataLanes),
			remoteAddr: ac.RemoteAddr,
			lastActive: time.Now(),
		}
		m.channels[chID] = ch
	}
	m.mu.Unlock()

	lc := newLaneConn(ac, role, laneIdx)

	var oldLane *laneConn
	ch.mu.Lock()
	if ch.closed {
		ch.mu.Unlock()
		lc.Close()
		return
	}
	ch.remoteAddr = ac.RemoteAddr
	ch.lastActive = time.Now()
	if role == LaneRoleCtrl {
		oldLane = ch.ctrl
		ch.ctrl = lc
	} else {
		if laneIdx >= len(ch.data) {
			ext := make([]*laneConn, laneIdx+1)
			copy(ext, ch.data)
			ch.data = ext
		}
		oldLane = ch.data[laneIdx]
		ch.data[laneIdx] = lc
	}
	ch.mu.Unlock()

	go lc.writeLoop(m, func(dead *laneConn) { m.onLaneDead(ch, dead) })

	if oldLane != nil && oldLane != lc {
		go m.retireOldLaneWhenProven(ch, role, laneIdx, oldLane, lc)
	}

	if len(earlyPayload) > 0 && m.cfg.OnPacket != nil {
		m.rxPkts.Add(1)
		m.cfg.OnPacket(ch.id, ac.RemoteAddr, earlyPayload)
	}
	m.readLoop(ch, lc)
}

func (m *Manager) readLoop(ch *peerChannel, lc *laneConn) {
	defer func() {
		lc.Close()
		m.onLaneDead(ch, lc)
	}()

	buf := make([]byte, maxFramePayload)
	for {
		payload, err := ReadFrame(lc.ac, buf)
		if err != nil {
			return
		}
		if len(payload) == 0 {
			continue
		}
		if len(payload) == framePoolBindLen && payload[0] == framePoolBindTag {
			continue
		}
		ch.mu.Lock()
		ch.lastActive = time.Now()
		remote := ch.remoteAddr
		ch.mu.Unlock()

		lc.rxBytes.Add(uint64(len(payload)))
		lc.rxPkts.Add(1)
		m.rxPkts.Add(1)
		if m.cfg.OnPacket != nil {
			// Pass a copy because Engine may dispatch PQ handshakes asynchronously.
			cp := make([]byte, len(payload))
			copy(cp, payload)
			m.cfg.OnPacket(ch.id, remote, cp)
		}
	}
}

func (m *Manager) onLaneDead(ch *peerChannel, dead *laneConn) {
	ch.mu.Lock()
	if ch.ctrl == dead {
		ch.ctrl = nil
	}
	for i, d := range ch.data {
		if d == dead {
			ch.data[i] = nil
		}
	}
	ch.mu.Unlock()
}

func (m *Manager) maintenanceLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case now := <-ticker.C:
			m.runMaintenance(now)
		}
	}
}

func (m *Manager) runMaintenance(now time.Time) {
	m.mu.RLock()
	chs := make([]*peerChannel, 0, len(m.channels))
	for _, ch := range m.channels {
		chs = append(chs, ch)
	}
	m.mu.RUnlock()

	var toClose []*peerChannel
	var toPrune []string
	for _, ch := range chs {
		ch.mu.Lock()
		activeConns := ch.activeConnCountLocked()
		idle := now.Sub(ch.lastActive) > idleChannelTTL
		deadIdle := activeConns == 0 && now.Sub(ch.lastActive) > 60*time.Second
		isRedundantOut := ch.outbound && indexByte(ch.id, '#') >= 0
		if (!ch.outbound && (deadIdle || idle)) || (isRedundantOut && (deadIdle || idle)) || (ch.outbound && !isRedundantOut && activeConns == 0 && idle) {
			toPrune = append(toPrune, ch.id)
			toClose = append(toClose, ch)
			ch.mu.Unlock()
			continue
		}
		// Seamless hot-rotation of aged/high-volume outbound data lanes to evade long-flow throttling
		// (disabled in PowerSave mode to avoid idle TCP/TLS handshakes and radio wakeups).
		var rotateIdxs []int
		if ch.outbound && !ch.closed && !idle && !m.cfg.PowerSave {
			for i, d := range ch.data {
				if d != nil && !d.closed.Load() && d.shouldRotate(now) && !ch.dialingData[i] {
					ch.dialingData[i] = true
					rotateIdxs = append(rotateIdxs, i)
				}
			}
		}
		ch.mu.Unlock()

		for _, idx := range rotateIdxs {
			laneIdx := idx
			go func() {
				if err := m.dialLane(m.ctx, ch, LaneRoleData, laneIdx); err == nil {
					m.rotations.Add(1)
					log.Printf("[tls] hot-rotated data lane #%d for %s", laneIdx, ch.serverAddr)
				}
			}()
		}
	}

	if len(toPrune) > 0 {
		m.mu.Lock()
		for _, id := range toPrune {
			delete(m.channels, id)
		}
		m.mu.Unlock()
		for _, ch := range toClose {
			ch.closeAll()
		}
	}
}

// ParseTLSBootstrap parses a "tls://host:port[?sni=example.com]" bootstrap URL.
// Returns (serverAddr, sni, true) if s has the "tls://" prefix.
func ParseTLSBootstrap(raw string) (serverAddr string, sni string, ok bool) {
	const pfx = "tls://"
	if len(raw) <= len(pfx) || raw[:len(pfx)] != pfx {
		return "", "", false
	}
	rest := raw[len(pfx):]
	query := ""
	if qIdx := indexByte(rest, '?'); qIdx >= 0 {
		query = rest[qIdx+1:]
		rest = rest[:qIdx]
	}
	host, port, err := net.SplitHostPort(rest)
	if err != nil || host == "" || port == "" {
		return "", "", false
	}
	serverAddr = net.JoinHostPort(host, port)
	if query != "" {
		for _, kv := range splitAmp(query) {
			if len(kv) > 4 && kv[:4] == "sni=" {
				sni = kv[4:]
			}
		}
	}
	return serverAddr, sni, true
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func splitAmp(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '&' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

// FormatTLSBootstrap formats an endpoint and optional SNI into canonical "tls://host:port?sni=..." form.
func FormatTLSBootstrap(serverAddr, sni string) string {
	if sni == "" {
		return fmt.Sprintf("tls://%s", serverAddr)
	}
	return fmt.Sprintf("tls://%s?sni=%s", serverAddr, sni)
}
