package crypto

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Wire packet type for authenticated control-plane transport frames (0x04; disjoint from 'd'=0x64 DHT).
	PacketTransportData byte = 0x04

	MAC1Size    = 16
	TAI64NSize  = 12
	AEADTagSize = 16

	// MaxHandshakeSkew is the maximum acceptable clock drift for TAI64N timestamps (±120s = 4m window).
	MaxHandshakeSkew = 120 * time.Second

	// DefaultSessionMaxLifetime is the hard upper lifetime (REJECT_AFTER_TIME) of a PQ TransportSession.
	// Kept well above Engine's default PQRekeyIntv (8m + 0..59s jitter) so periodic in-place rekeys
	// always complete before a session hard-expires.
	DefaultSessionMaxLifetime   = 15 * time.Minute
	DefaultBootstrapMaxLifetime = 2 * time.Minute

	// RejectAfterMessages caps transport nonces well below 2^64 (WireGuard-style safety margin).
	RejectAfterMessages uint64 = 1 << 60
)

var (
	ErrInvalidPacket     = errors.New("invalid packet")
	ErrMAC1Failed        = errors.New("mac1 authentication failed")
	ErrDecryptFailed     = errors.New("aead decryption failed")
	ErrReplayDetected    = errors.New("replay packet detected")
	ErrTimestampSkew     = errors.New("handshake timestamp outside allowed window")
	ErrHandshakeComplete = errors.New("handshake already completed")
	ErrSessionExpired    = errors.New("transport session expired or nonce limit reached")
)

var lastLocalTAI64NSecs atomic.Int64
var lastLocalTAI64NNsec atomic.Int64
var tai64nMu sync.Mutex

// TAI64N creates a 12-byte WireGuard-style TAI64N timestamp (8B big-endian secs + 4B nsec).
func TAI64N(t time.Time) [TAI64NSize]byte {
	const tai64EpochOffset uint64 = 4611686018427387914 // 2^62 + 10
	var out [TAI64NSize]byte
	secs := uint64(t.Unix()) + tai64EpochOffset
	nsec := uint32(t.Nanosecond())
	binary.BigEndian.PutUint64(out[0:8], secs)
	binary.BigEndian.PutUint32(out[8:12], nsec)
	return out
}

// NextTAI64N produces a strictly monotonically increasing local TAI64N timestamp so rapid
// back-to-back handshakes never emit duplicate timestamps and pass per-peer monotonic checks.
func NextTAI64N() [TAI64NSize]byte {
	tai64nMu.Lock()
	defer tai64nMu.Unlock()
	now := time.Now()
	s := now.Unix()
	ns := int64(now.Nanosecond())
	prevS := lastLocalTAI64NSecs.Load()
	prevNS := lastLocalTAI64NNsec.Load()
	if s < prevS || (s == prevS && ns <= prevNS) {
		s = prevS
		ns = prevNS + 1
		if ns >= 1_000_000_000 {
			s++
			ns = 0
		}
	}
	lastLocalTAI64NSecs.Store(s)
	lastLocalTAI64NNsec.Store(ns)
	return TAI64N(time.Unix(s, ns))
}

// ParseTAI64N decodes a 12-byte TAI64N timestamp back to time.Time.
func ParseTAI64N(b []byte) (time.Time, error) {
	const tai64EpochOffset uint64 = 4611686018427387914
	if len(b) != TAI64NSize {
		return time.Time{}, ErrInvalidPacket
	}
	secs := binary.BigEndian.Uint64(b[0:8])
	nsec := binary.BigEndian.Uint32(b[8:12])
	if secs < tai64EpochOffset || nsec >= 1_000_000_000 {
		return time.Time{}, ErrTimestampSkew
	}
	return time.Unix(int64(secs-tai64EpochOffset), int64(nsec)), nil
}

// ValidateTimestamp verifies that a TAI64N timestamp is within MaxHandshakeSkew of now.
func ValidateTimestamp(ts [TAI64NSize]byte, now time.Time) error {
	t, err := ParseTAI64N(ts[:])
	if err != nil {
		return err
	}
	diff := now.Sub(t)
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxHandshakeSkew {
		return fmt.Errorf("%w: skew=%v", ErrTimestampSkew, diff)
	}
	return nil
}

// VerifyMAC1 verifies the trailing 16-byte WireGuard-style BLAKE2s MAC1 in constant time.
func VerifyMAC1(mac1Key Key, pkt []byte) bool {
	if len(pkt) <= MAC1Size {
		return false
	}
	body := pkt[:len(pkt)-MAC1Size]
	got := pkt[len(pkt)-MAC1Size:]
	expected := ComputeMAC1(mac1Key, body)
	return subtle.ConstantTimeCompare(got, expected[:]) == 1
}

func makeNonce(n uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	// WireGuard/Noise uses 4 zero bytes + 8-byte little-endian counter
	binary.LittleEndian.PutUint64(nonce[4:], n)
	return nonce
}

// TransportSession provides authenticated ChaCha20-Poly1305 encryption with a 2048-packet
// RFC 6479 sliding replay window, hard lifetime expiry, and nonce ceiling.
type TransportSession struct {
	LocalIndex    uint32
	RemoteIndex   uint32
	RemotePub     Key
	RemotePQKeyID Key  // 32-byte SHA-512 commitment to peer's (WGPub || ClassicMcEliecePK)
	WGPairPSK     Key  // Per-peer 32-byte PQ-derived WireGuard PresharedKey (set on full PQ handshakes)
	IsBootstrap   bool // True for Phase 0 PSK+ephemeral-PQ sessions (restricted strictly to PK sync)
	IsPQFull      bool // True for Phase 1 1-RTT sntrup761+mceliece348864f+x25519 sessions
	CreatedAt     time.Time
	MaxLifetime   time.Duration // Optional override; defaults to DefaultSessionMaxLifetime / DefaultBootstrapMaxLifetime

	sendMu    sync.Mutex
	sendAEAD  cipher.AEAD
	sendNonce uint64

	recvMu     sync.Mutex
	recvAEAD   cipher.AEAD
	recvMax    uint64
	recvWindow [32]uint64 // 2048-packet sliding window (RFC 6479 / WireGuard standard)
	recvInit   bool
}

const replayWindowSize = 2048 // 32 * 64 bits

func newTransportSession(localIdx, remoteIdx uint32, remotePub, kSend, kRecv Key) (*TransportSession, error) {
	sendAEAD, err := chacha20poly1305.New(kSend[:])
	if err != nil {
		return nil, err
	}
	recvAEAD, err := chacha20poly1305.New(kRecv[:])
	if err != nil {
		return nil, err
	}
	return &TransportSession{
		LocalIndex:  localIdx,
		RemoteIndex: remoteIdx,
		RemotePub:   remotePub,
		CreatedAt:   time.Now(),
		sendAEAD:    sendAEAD,
		recvAEAD:    recvAEAD,
	}, nil
}

func (s *TransportSession) maxLifetime() time.Duration {
	if s.MaxLifetime > 0 {
		return s.MaxLifetime
	}
	if s.IsBootstrap {
		return DefaultBootstrapMaxLifetime
	}
	return DefaultSessionMaxLifetime
}

// IsExpired reports whether the session has exceeded its hard lifetime or nonce ceiling.
func (s *TransportSession) IsExpired() bool {
	if s == nil {
		return true
	}
	if !s.CreatedAt.IsZero() && time.Since(s.CreatedAt) > s.maxLifetime() {
		return true
	}
	s.sendMu.Lock()
	exhausted := s.sendNonce >= RejectAfterMessages
	s.sendMu.Unlock()
	return exhausted
}

// Encrypt wraps plaintext into a WireGuard-like transport packet:
//
//	[0]     Type = 0x04
//	[1..5]  ReceiverIndex (uint32 LE)
//	[5..13] Counter (uint64 LE)
//	[13..]  ChaCha20-Poly1305 ciphertext + 16B tag
//
// Returns nil if the session has expired or reached RejectAfterMessages.
func (s *TransportSession) Encrypt(plaintext []byte) []byte {
	if s == nil || s.sendAEAD == nil {
		return nil
	}
	if !s.CreatedAt.IsZero() && time.Since(s.CreatedAt) > s.maxLifetime() {
		return nil
	}
	s.sendMu.Lock()
	if s.sendNonce >= RejectAfterMessages {
		s.sendMu.Unlock()
		return nil
	}
	counter := s.sendNonce
	s.sendNonce++
	s.sendMu.Unlock()

	nonce := makeNonce(counter)
	header := make([]byte, 13, 13+len(plaintext)+AEADTagSize)
	header[0] = PacketTransportData
	binary.LittleEndian.PutUint32(header[1:5], s.RemoteIndex)
	binary.LittleEndian.PutUint64(header[5:13], counter)
	return s.sendAEAD.Seal(header, nonce[:], plaintext, header[:13])
}

// Decrypt authenticates and decrypts a transport packet, enforcing lifetime, nonce ceiling, and replay protection.
func (s *TransportSession) Decrypt(pkt []byte) ([]byte, error) {
	if s == nil || s.recvAEAD == nil {
		return nil, ErrInvalidPacket
	}
	if !s.CreatedAt.IsZero() && time.Since(s.CreatedAt) > s.maxLifetime() {
		return nil, ErrSessionExpired
	}
	if len(pkt) < 13+AEADTagSize || pkt[0] != PacketTransportData {
		return nil, ErrInvalidPacket
	}
	recvIdx := binary.LittleEndian.Uint32(pkt[1:5])
	if recvIdx != s.LocalIndex {
		return nil, ErrInvalidPacket
	}
	counter := binary.LittleEndian.Uint64(pkt[5:13])
	if counter >= RejectAfterMessages {
		return nil, ErrSessionExpired
	}

	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	// Check replay window BEFORE expensive decrypt (only commit after successful AEAD open!)
	if s.recvInit {
		if counter <= s.recvMax {
			diff := s.recvMax - counter
			if diff >= replayWindowSize {
				return nil, ErrReplayDetected
			}
			block := (counter >> 6) & 31
			bit := uint64(1) << (counter & 63)
			if (s.recvWindow[block] & bit) != 0 {
				return nil, ErrReplayDetected
			}
		}
	}

	nonce := makeNonce(counter)
	pt, err := s.recvAEAD.Open(nil, nonce[:], pkt[13:], pkt[:13])
	if err != nil {
		return nil, ErrDecryptFailed
	}

	// Commit counter into 2048-packet RFC 6479 sliding window
	if !s.recvInit {
		s.recvInit = true
		s.recvMax = counter
		s.recvWindow = [32]uint64{}
		s.recvWindow[(counter>>6)&31] = uint64(1) << (counter & 63)
	} else if counter > s.recvMax {
		oldBlock := s.recvMax >> 6
		newBlock := counter >> 6
		deltaBlocks := newBlock - oldBlock
		if deltaBlocks >= 32 {
			s.recvWindow = [32]uint64{}
		} else {
			for b := oldBlock + 1; b <= newBlock; b++ {
				s.recvWindow[b&31] = 0
			}
		}
		s.recvWindow[newBlock&31] |= uint64(1) << (counter & 63)
		s.recvMax = counter
	} else {
		s.recvWindow[(counter>>6)&31] |= uint64(1) << (counter & 63)
	}
	return pt, nil
}
