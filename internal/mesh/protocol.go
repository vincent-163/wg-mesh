package mesh

import (
	"encoding/json"
	"errors"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	// Inner framed message tags carried inside encrypted TransportSession packets.
	FrameControlJSON      byte = 0x10 // JSON ControlMsg
	FrameRelayWGForward   byte = 0x11 // [1B tag][32B destPub][raw WireGuard UDP packet]
	FrameRelayWGDeliver   byte = 0x12 // [1B tag][32B srcPub][raw WireGuard UDP packet]
	FrameRelayCtrlForward byte = 0x13 // [1B tag][32B destPub][raw PQ handshake/transport packet]
	FrameRelayCtrlDeliver byte = 0x14 // [1B tag][32B srcPub][raw PQ handshake/transport packet]
	FrameDirectWG         byte = 0x15 // [1B tag][raw WireGuard UDP packet over NAT-punched direct UDP]

	// Upper-layer reliable static Classic McEliece PK sync frames (carried over PSK+ephemeral-PQ+X25519 bootstrap session).
	FramePQPubKeyReq   byte = 0x16 // [1B tag][1B flags][32B localPQID][32B wantRemotePQID]
	FramePQPubKeyChunk byte = 0x17 // [1B tag][32B senderPQID][4B totalLen LE][4B offset LE][chunk <= 1100B]
	FramePQPubKeyAck   byte = 0x18 // [1B tag][32B senderPQID][1B complete][2B missingCount LE][missingIdx uint16 LE...]

	// Multi-hop source-routed encrypted control frame (up to MaxMultiHopRelays intermediate hops + final dest).
	// Wire format: [1B 0x19][1B hopIdx][1B hopCount][32B origSrcPub][hopCount*32B path][raw PQ handshake/transport packet]
	FrameMultiHopCtrl byte = 0x19

	MaxMultiHopRelays  = 4
	MaxMultiHopPathLen = MaxMultiHopRelays + 1 // [R1, ..., Rk, B]
)

const (
	MsgRegister             = "register"
	MsgRegisterAck          = "register_ack"
	MsgRegisterReject       = "register_reject"
	MsgPeerExchange         = "peer_exchange"
	MsgPing                 = "ping"
	MsgPong                 = "pong"
	MsgHolePunch            = "hole_punch"
	MsgLinkHint             = "link_hint"
	MsgRelayCircuitOpen     = "relay_circuit_open"      // A -> R: request/refresh secret 32-bit fwdCircuitID for target B
	MsgRelayCircuitAck      = "relay_circuit_ack"       // R -> A: secret 32-bit fwdCircuitID for 0x0B toward B
	MsgRelayCircuitBind     = "relay_circuit_bind"      // R -> B: secret 32-bit dlvCircuitID for 0x0C from A
	MsgRelayCircuitBuild    = "relay_circuit_build"     // A -> R1 -> ... -> Rk: stitch constant-+5B multi-hop circuit to B
	MsgRelayCircuitBuildAck = "relay_circuit_build_ack" // Rk -> ... -> R1 -> A: return hop fwdCircuitID up the chain
)

// ControlMsg is exchanged over authenticated PQ-1RTT transport sessions.
type ControlMsg struct {
	Type string `json:"type"`

	// Register / RegisterAck / RegisterReject
	IP                 string   `json:"ip,omitempty"`
	Hostname           string   `json:"hostname,omitempty"`
	PQKeyID            string   `json:"pq_key_id,omitempty"` // 32-byte SHA-512 fingerprint of (WGPub || ClassicMcEliecePK)
	WGPort             uint16   `json:"wg_port,omitempty"`
	ControlPort        uint16   `json:"control_port,omitempty"`
	LANEndpoints       []string `json:"lan_endpoints,omitempty"` // local private LAN ip:ctrl_port endpoints for LAN-first direct connections
	Reason             string   `json:"reason,omitempty"`
	OwnerPubKey        string   `json:"owner_pubkey,omitempty"`
	OccupiedIPs        []string `json:"occupied_ips,omitempty"`
	ObservedAddress    string   `json:"observed_address,omitempty"`     // STUN-like observed ip:ctrl_port of receiver
	SelfPublicIP       string   `json:"self_public_ip,omitempty"`       // sender's authenticated/consensus public IPv4 (MITM/proxy defense)
	ObservedWGEndpoint string   `json:"observed_wg_endpoint,omitempty"` // observed public ip:wg_port from kernel `wg show` (for 1-layer Cone NAT punching!)
	WGSymmetricNAT      bool     `json:"wg_symmetric_nat,omitempty"`      // true if sender's :51820 NAT port varies per destination
	RawWGCap            bool     `json:"raw_wg_cap,omitempty"`            // supports authenticated 1-layer zero-double-crypto raw WG mux/relay (0x0A/0x0B/0x0C)
	MultiHopCap         bool     `json:"multi_hop_cap,omitempty"`         // supports LSA gossip + FrameMultiHopCtrl + constant-+5B multi-hop circuit stitching
	NativeWGUnavailable bool     `json:"native_wg_unavailable,omitempty"` // true when sender's kernel WG socket cannot receive external UDP (e.g. WSL2 mirrored)
	PowerSave           bool     `json:"power_save,omitempty"`            // true when sender is in battery/low-power leaf mode (no relay, relaxed probes)
	TLSEndpoints        []string `json:"tls_endpoints,omitempty"`         // public ip:port REALITY-PSK TLS endpoints advertised by this node
	TLSSNI              string   `json:"tls_sni,omitempty"`               // REALITY target SNI advertised by this node

	// Authenticated LinkHint (e.g. "direct-nat") so link mode transitions NEVER rely on unauthenticated raw WG packets
	LinkMode string `json:"link_mode,omitempty"`

	// Explicit single-layer / multi-hop relay circuit negotiation (secret rotating 32-bit CircuitIDs, +5B zero-MAC relay)
	CircuitID    uint32   `json:"circuit_id,omitempty"`
	PeerPub      string   `json:"peer_pub,omitempty"`       // destination peer B (in Open/Ack/BuildAck) or origin peer A (in Bind)
	OrigSrcPub   string   `json:"orig_src_pub,omitempty"`   // original source peer A in multi-hop Build/BuildAck
	Path         []string `json:"path,omitempty"`           // ordered [R1, ..., Rk, B] pubkeys in MsgRelayCircuitBuild
	HopIndex     int      `json:"hop_index,omitempty"`      // 0..k-1 index of receiver relay in Path
	CircuitReqID uint64   `json:"circuit_req_id,omitempty"` // per-hop correlation ID for MsgRelayCircuitBuild / BuildAck

	// PeerExchange (Gossip) + Link-State Advertisements (for Dijkstra multi-hop relay routing)
	Peers []GossipPeer `json:"peers,omitempty"`
	LSAs  []NodeLSA    `json:"lsas,omitempty"`

	// Ping / Pong (latency measurement + large-packet random-payload content verification + WGPairPSK sync check)
	PingID        uint64 `json:"ping_id,omitempty"`
	SentUnix      int64  `json:"sent_unix_ns,omitempty"`
	ProbeData     string `json:"probe_data,omitempty"`      // base64 random payload for large-packet delivery verification
	ProbeHash     string `json:"probe_hash,omitempty"`      // base64 SHA-256(request ProbeData raw bytes) echoed in MsgPong
	ProbeRespHash string `json:"probe_resp_hash,omitempty"` // base64 SHA-256(response ProbeData raw bytes) for reverse-path check
	WGPSKTag      string `json:"wg_psk_tag,omitempty"`      // 8-byte truncated SHA-256 tag of committed WGPairPSK for 4s split-brain self-heal

	// HolePunch coordination via relay (strict 1-hop: requester sets HolePunchRelayReq=true;
	// relay forwards with HolePunchForwarded=true & HolePunchRelayReq=false to guarantee loop freedom!)
	TargetPubKey       string `json:"target_pubkey,omitempty"`
	TargetEndpoint     string `json:"target_endpoint,omitempty"`
	HolePunchRelayReq  bool   `json:"hole_punch_relay_req,omitempty"`
	HolePunchForwarded bool   `json:"hole_punch_forwarded,omitempty"`
}

// GossipPeer advertises a known peer and its reachability/RTT for Peer Discovery & Relay path selection.
type GossipPeer struct {
	PublicKey          string   `json:"public_key"`
	PQKeyID            string   `json:"pq_key_id,omitempty"`
	IP                 string   `json:"ip,omitempty"`
	Hostname           string   `json:"hostname,omitempty"`
	ControlEndpoint    string   `json:"control_endpoint,omitempty"`
	ObservedWGEndpoint string   `json:"observed_wg_endpoint,omitempty"` // observed public ip:wg_port of this peer (from kernel `wg show`)
	WGSymmetricNAT     bool     `json:"wg_symmetric_nat,omitempty"`
	RawWGCap           bool     `json:"raw_wg_cap,omitempty"`
	MultiHopCap        bool     `json:"multi_hop_cap,omitempty"`
	LANEndpoints       []string `json:"lan_endpoints,omitempty"`
	WGPort             uint16   `json:"wg_port,omitempty"`
	DirectRTTMs        int64    `json:"direct_rtt_ms,omitempty"`         // RTT from sender to this peer (>0 means sender can relay to it!)
	DirectLossBP       uint16   `json:"direct_loss_bp,omitempty"`        // EWMA blended loss rate in basis points (0..10000 => 0..100%)
	DirectLossFastBP   uint16   `json:"direct_loss_fast_bp,omitempty"`   // Fast-window (15s) EWMA loss BP
	DirectLossSlowBP   uint16   `json:"direct_loss_slow_bp,omitempty"`   // Slow-window (60s) EWMA loss BP
	DirectBwFastBps    uint64   `json:"direct_bw_fast_bps,omitempty"`    // Fast-window (15s) EWMA link bandwidth (bytes/sec)
	DirectBwSlowBps    uint64   `json:"direct_bw_slow_bps,omitempty"`    // Slow-window (60s) EWMA link bandwidth (bytes/sec)
	DirectReachable    bool     `json:"direct_reachable,omitempty"`
	TLSEndpoints       []string `json:"tls_endpoints,omitempty"`
	TLSSNI             string   `json:"tls_sni,omitempty"`
}

// LSAEdge advertises a measured direct neighbor link from NodeLSA.OriginPub to PeerPub.
type LSAEdge struct {
	PeerPub    string `json:"p"`
	RTTMs      int64  `json:"r"`
	LossBP     uint16 `json:"l,omitempty"`  // EWMA blended loss in basis points (0..10000 => 0.00%..100.00%)
	LossFastBP uint16 `json:"lf,omitempty"` // Fast-window (15s) EWMA loss BP
	LossSlowBP uint16 `json:"ls,omitempty"` // Slow-window (60s) EWMA loss BP
	BwFastBps  uint64 `json:"bf,omitempty"` // Fast-window (15s) EWMA link bandwidth (bytes/sec)
	BwSlowBps  uint64 `json:"bs,omitempty"` // Slow-window (60s) EWMA link bandwidth (bytes/sec)
	NAT        bool   `json:"n,omitempty"`
}

// NodeLSA is a compact link-state advertisement flooded in MsgPeerExchange for multi-hop Dijkstra relay routing.
type NodeLSA struct {
	OriginPub   string    `json:"o"`
	Seq         uint64    `json:"s"`
	AllowRelay  bool      `json:"a,omitempty"`
	MultiHopCap bool      `json:"m,omitempty"`
	BehindNAT   bool      `json:"n,omitempty"`
	Edges       []LSAEdge `json:"e,omitempty"`
}

func encodeControlFrame(msg *ControlMsg) ([]byte, error) {
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+len(b))
	out[0] = FrameControlJSON
	copy(out[1:], b)
	return out, nil
}

func encodeRelayFrame(tag byte, peerPub crypto.Key, payload []byte) []byte {
	out := make([]byte, 1+crypto.KeySize+len(payload))
	out[0] = tag
	copy(out[1:1+crypto.KeySize], peerPub[:])
	copy(out[1+crypto.KeySize:], payload)
	return out
}

func decodeRelayFrame(frame []byte) (tag byte, peerPub crypto.Key, payload []byte, err error) {
	if len(frame) < 1+crypto.KeySize {
		return 0, peerPub, nil, errors.New("short relay frame")
	}
	tag = frame[0]
	copy(peerPub[:], frame[1:1+crypto.KeySize])
	payload = frame[1+crypto.KeySize:]
	return tag, peerPub, payload, nil
}

// encodeMultiHopCtrlFrame encodes a source-routed encrypted control packet:
// [1B 0x19][1B hopIdx][1B hopCount][32B origSrcPub][hopCount*32B path][payload]
// where path = [R1, ..., Rk, destPub], 2 <= len(path) <= MaxMultiHopPathLen.
func encodeMultiHopCtrlFrame(hopIdx uint8, origSrcPub crypto.Key, path []crypto.Key, payload []byte) ([]byte, error) {
	if len(path) < 2 || len(path) > MaxMultiHopPathLen {
		return nil, errors.New("invalid multi-hop path length")
	}
	if int(hopIdx) >= len(path) {
		return nil, errors.New("invalid multi-hop index")
	}
	hdrLen := 3 + crypto.KeySize + len(path)*crypto.KeySize
	out := make([]byte, hdrLen+len(payload))
	out[0] = FrameMultiHopCtrl
	out[1] = hopIdx
	out[2] = uint8(len(path))
	copy(out[3:3+crypto.KeySize], origSrcPub[:])
	off := 3 + crypto.KeySize
	for _, k := range path {
		copy(out[off:off+crypto.KeySize], k[:])
		off += crypto.KeySize
	}
	copy(out[off:], payload)
	return out, nil
}

// decodeMultiHopCtrlFrame validates and decodes a FrameMultiHopCtrl frame, enforcing loop freedom
// (origSrcPub and all entries in path must be non-zero and pairwise distinct).
func decodeMultiHopCtrlFrame(frame []byte) (hopIdx uint8, origSrcPub crypto.Key, path []crypto.Key, payload []byte, err error) {
	if len(frame) < 3+crypto.KeySize || frame[0] != FrameMultiHopCtrl {
		return 0, origSrcPub, nil, nil, errors.New("short or invalid multi-hop ctrl frame")
	}
	hopIdx = frame[1]
	hopCount := int(frame[2])
	if hopCount < 2 || hopCount > MaxMultiHopPathLen {
		return 0, origSrcPub, nil, nil, errors.New("invalid multi-hop count")
	}
	if int(hopIdx) >= hopCount {
		return 0, origSrcPub, nil, nil, errors.New("multi-hop index out of range")
	}
	hdrLen := 3 + crypto.KeySize + hopCount*crypto.KeySize
	if len(frame) <= hdrLen {
		return 0, origSrcPub, nil, nil, errors.New("empty multi-hop payload")
	}
	copy(origSrcPub[:], frame[3:3+crypto.KeySize])
	if origSrcPub.IsZero() {
		return 0, origSrcPub, nil, nil, errors.New("zero multi-hop origSrcPub")
	}
	path = make([]crypto.Key, hopCount)
	off := 3 + crypto.KeySize
	for i := 0; i < hopCount; i++ {
		copy(path[i][:], frame[off:off+crypto.KeySize])
		off += crypto.KeySize
		if path[i].IsZero() || path[i] == origSrcPub {
			return 0, origSrcPub, nil, nil, errors.New("loop or zero key in multi-hop path")
		}
		for j := 0; j < i; j++ {
			if path[j] == path[i] {
				return 0, origSrcPub, nil, nil, errors.New("duplicate hop in multi-hop path")
			}
		}
	}
	payload = frame[hdrLen:]
	return hopIdx, origSrcPub, path, payload, nil
}
