package mesh

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	// Large-packet random payload probe parameters:
	// Request: 840B raw random -> 1120B base64 -> ~1232B encrypted UDP (~1260B IPv4).
	// Response: 750B raw random -> 1000B base64 + ProbeHash + ProbeRespHash + WGPSKTag
	//           -> ~1269B encrypted UDP (~1297B IPv4).
	// Both directions stay strictly under WireGuard MTU 1376 AND PPPoE MTU 1492 (~200B headroom;
	// previously 900B raw in Pong expanded to 1469B UDP / 1497B IPv4 and was blackholed on every
	// 1492B PPPoE link!) while still reliably detecting ISP/GFW >1200B UDP QoS drops.
	largeProbeRawBytes         = 840
	largeProbeRespRawBytes     = 750
	largeProbeMaxRawBytes      = 1024
	largeProbeMinRespRawBytes  = 600
	largeProbePeriodicInterval = 12 * time.Second
	largeProbeFailThreshold    = 2

	// Flat (non-exponential) short cooldowns so UDP and TLS paths can rotate promptly without flapping.
	directWGBackoffDuration           = 120 * time.Second
	directWGPersistentBackoffDuration = 15 * time.Minute
	directTLSBackoffDuration          = 60 * time.Second
	directUDPBackoffDuration          = 60 * time.Second
	flatRelayedRetryInterval          = 15 * time.Second
	flatDirectRecoveryInterval        = 20 * time.Second
	loopbackDataPlaneGrace        = 45 * time.Second
	// WireGuard idle tunnels send 32B PersistentKeepalive frames every 25s plus 148B handshake initiations
	// at REKEY_AFTER_TIME (120s), totaling ~276-308B of pure protocol overhead over ~2 minutes (which DOES
	// increment Linux kernel TxBytes!). Use 215s (3m35s) for idle tunnels so healthy idle peers are never
	// falsely killed, and require >1536B TxBytes growth sustained for 45s with 0 Rx/HS progress before
	// declaring an active-traffic blackhole.
	loopbackDataPlaneStaleHS      = 215 * time.Second
	nativeDirectWGStaleHS         = 215 * time.Second
	loopbackDataPlaneProgressIdle = 45 * time.Second
	activeTxStallThresholdBytes   = 1536
	activeTxStallConfirmDuration  = 45 * time.Second
	directLoopbackGrace           = 30 * time.Second
	relayOfflineDropGrace         = 45 * time.Second
)

// sendLargeProbeOnSession immediately sends a random large-packet MsgPing over a specific direct activeSession
// (used right after PQ-1RTT handshake completion so UDP and TLS paths are both verified end-to-end).
func (e *Engine) sendLargeProbeOnSession(peerPub crypto.Key, as *activeSession) {
	if as == nil {
		return
	}
	now := time.Now()
	pid := e.pingSeq.Add(1)
	pingMsg, expectHash := buildLargeProbePing(pid, now)
	pingFrame, err := encodeControlFrame(pingMsg)
	if err != nil {
		return
	}
	e.mu.Lock()
	ps, ok := e.peers[peerPub]
	if !ok || as.sess == nil || (as.remoteAddr == nil && as.tlsChannelID == "") {
		e.mu.Unlock()
		return
	}
	pp := pendingPing{
		sentAt:     now,
		isLarge:    true,
		expectHash: expectHash,
	}
	if ps.directPaths != nil {
		if dp := ps.directPaths[directPathKeyForSession(as)]; dp != nil {
			if dp.pendingLarge == nil {
				dp.pendingLarge = make(map[uint64]pendingPing)
			}
			dp.pendingLarge[pid] = pp
			dp.lastLargeProbeSentAt = now
		}
	}
	if ps.directSession == as {
		if ps.pendingLargeProbes == nil {
			ps.pendingLargeProbes = make(map[uint64]pendingPing)
		}
		ps.pendingLargeProbes[pid] = pp
	}
	pkt := as.sess.Encrypt(pingFrame)
	addr := as.remoteAddr
	tlsChan := as.tlsChannelID
	e.mu.Unlock()
	if len(pkt) > 0 {
		e.sendDirectCtrl(addr, tlsChan, pkt)
	}
}

type pendingPing struct {
	sentAt     time.Time
	isLarge    bool
	expectHash [32]byte
}

// buildLargeProbePing constructs a MsgPing carrying cryptographically random payload bytes
// and returns the expected SHA-256 digest of the raw payload for content integrity verification.
func buildLargeProbePing(pid uint64, now time.Time) (*ControlMsg, [32]byte) {
	raw := make([]byte, largeProbeRawBytes)
	_, _ = rand.Read(raw)
	sum := sha256.Sum256(raw)
	return &ControlMsg{
		Type:      MsgPing,
		PingID:    pid,
		SentUnix:  now.UnixNano(),
		ProbeData: base64.StdEncoding.EncodeToString(raw),
	}, sum
}

// buildPongForPing constructs a MsgPong for req. If req carries a random large-packet probe,
// the pong returns SHA-256(req.ProbeData) AND a freshly generated random large-packet payload
// with its own SHA-256 digest so both forward and reverse large-packet delivery are verified.
func buildPongForPing(req *ControlMsg) *ControlMsg {
	resp := &ControlMsg{
		Type:     MsgPong,
		PingID:   req.PingID,
		SentUnix: req.SentUnix,
	}
	if req.ProbeData == "" {
		return resp
	}
	reqRaw, err := base64.StdEncoding.DecodeString(req.ProbeData)
	if err != nil || len(reqRaw) == 0 || len(reqRaw) > largeProbeMaxRawBytes {
		return resp
	}
	reqSum := sha256.Sum256(reqRaw)
	resp.ProbeHash = base64.StdEncoding.EncodeToString(reqSum[:])

	respRaw := make([]byte, largeProbeRespRawBytes)
	_, _ = rand.Read(respRaw)
	respSum := sha256.Sum256(respRaw)
	resp.ProbeData = base64.StdEncoding.EncodeToString(respRaw)
	resp.ProbeRespHash = base64.StdEncoding.EncodeToString(respSum[:])
	return resp
}

// verifyLargeProbePong validates content integrity of a MsgPong answering a large-packet MsgPing.
// Legacy peers that do not understand ProbeData return an empty ProbeHash; because the outer
// Noise/PQ AEAD already authenticated the large MsgPing before the legacy peer could reply,
// legacy replies are accepted in forward-compatible mode.
func verifyLargeProbePong(pp pendingPing, resp *ControlMsg) (ok bool, bidirectional bool, reason string) {
	if !pp.isLarge {
		return true, false, ""
	}
	if resp.ProbeHash == "" {
		return true, false, "legacy_peer"
	}
	gotHash, err := base64.StdEncoding.DecodeString(resp.ProbeHash)
	if err != nil || len(gotHash) != sha256.Size || subtle.ConstantTimeCompare(gotHash, pp.expectHash[:]) != 1 {
		return false, false, "request_hash_mismatch"
	}
	if resp.ProbeData == "" && resp.ProbeRespHash == "" {
		return true, false, ""
	}
	if resp.ProbeData == "" || resp.ProbeRespHash == "" {
		return false, false, "incomplete_response_probe"
	}
	respRaw, err := base64.StdEncoding.DecodeString(resp.ProbeData)
	if err != nil || len(respRaw) < largeProbeMinRespRawBytes || len(respRaw) > largeProbeMaxRawBytes {
		return false, false, "invalid_response_payload"
	}
	wantRespHash, err := base64.StdEncoding.DecodeString(resp.ProbeRespHash)
	if err != nil || len(wantRespHash) != sha256.Size {
		return false, false, "invalid_response_hash"
	}
	gotRespSum := sha256.Sum256(respRaw)
	if subtle.ConstantTimeCompare(gotRespSum[:], wantRespHash) != 1 {
		return false, false, "response_hash_mismatch"
	}
	return true, true, ""
}
