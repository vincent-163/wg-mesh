package tlstransport

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// Wire frame format inside TLS 1.3 Application Data:
	//   [2B payloadLen BE][1B padLen][payloadLen bytes payload][padLen bytes random padding]
	// When payloadLen == 0, the frame is a pure padding / cover-traffic / keepalive frame and is
	// discarded by the receiver after draining padLen bytes.
	frameHeaderSize = 3
	maxFramePayload = 16384 // Well above max WireGuard / PQ handshake datagram size
	initialPadCount = 12    // AnyTLS-style mandatory random padding on the first 12 frames per connection
)

var (
	ErrFrameTooLarge = errors.New("tls frame payload exceeds maximum size")
)

var padBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, frameHeaderSize+maxFramePayload+255)
		return &b
	},
}

// FrameWriter writes length-prefixed frames onto a TLS stream with AnyTLS-style
// initial handshake padding and small-packet jitter padding.
type FrameWriter struct {
	w         io.Writer
	frameSeq  uint64
	disablePd bool
}

func NewFrameWriter(w io.Writer) *FrameWriter {
	return &FrameWriter{w: w}
}

// computePadLen returns the number of random padding bytes (0..255) to append to this frame.
// - First 12 frames of every connection ALWAYS receive dynamic random padding to break fixed
//   PQInit(1367B)/PQResp(1220B)/WGHandshake(148B/92B) length fingerprints.
// - Small steady-state packets (<= 96B, e.g. WG 32B keepalive or 4s ping/pong) get 0..64B jitter.
// - Larger steady-state data packets (> 96B after initial 12 frames) get 0B padding (+3B header only).
func (fw *FrameWriter) computePadLen(payloadLen int) int {
	if fw.disablePd {
		return 0
	}
	if fw.frameSeq >= initialPadCount && payloadLen > 96 {
		return 0
	}
	var rb [1]byte
	_, _ = rand.Read(rb[:])
	r := int(rb[0])

	if fw.frameSeq < initialPadCount {
		// Break fixed handshake sizes across [32..255] bytes (capped to keep single-record friendly sizes)
		return 32 + (r % 224)
	}
	// Jitter keepalives and pings (<= 96B) to eliminate periodic constant-length heartbeats
	return r % 65
}

// WriteFrame writes a single datagram frame with optional AnyTLS-style padding.
func (fw *FrameWriter) WriteFrame(payload []byte) error {
	if len(payload) > maxFramePayload {
		return ErrFrameTooLarge
	}
	padLen := fw.computePadLen(len(payload))
	total := frameHeaderSize + len(payload) + padLen

	bp := padBufPool.Get().(*[]byte)
	buf := (*bp)[:total]
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(payload)))
	buf[2] = byte(padLen)
	copy(buf[frameHeaderSize:frameHeaderSize+len(payload)], payload)
	if padLen > 0 {
		_, _ = rand.Read(buf[frameHeaderSize+len(payload) : total])
	}
	_, err := fw.w.Write(buf)
	padBufPool.Put(bp)
	if err == nil {
		fw.frameSeq++
	}
	return err
}

// WriteCoverPadding writes a pure cover-traffic padding frame (payloadLen=0, padLen in [64..255])
// to mimic variable-length browser HTTP/2 initial traffic bursts right after TLS handshake.
func (fw *FrameWriter) WriteCoverPadding() error {
	if fw.disablePd {
		return nil
	}
	var rb [1]byte
	_, _ = rand.Read(rb[:])
	padLen := 64 + int(rb[0]%192)
	total := frameHeaderSize + padLen
	buf := make([]byte, total)
	binary.BigEndian.PutUint16(buf[0:2], 0)
	buf[2] = byte(padLen)
	_, _ = rand.Read(buf[frameHeaderSize:total])
	_, err := fw.w.Write(buf)
	return err
}

// ReadFrame reads the next non-empty application payload from r, transparently skipping
// cover-padding frames (payloadLen == 0). The returned slice is freshly allocated or copied into dst
// if len(dst) >= payloadLen.
func ReadFrame(r io.Reader, dst []byte) ([]byte, error) {
	var hdr [frameHeaderSize]byte
	var discard [255]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		pLen := int(binary.BigEndian.Uint16(hdr[0:2]))
		padLen := int(hdr[2])
		if pLen > maxFramePayload {
			return nil, fmt.Errorf("%w: %d", ErrFrameTooLarge, pLen)
		}
		if pLen == 0 {
			if padLen > 0 {
				if _, err := io.ReadFull(r, discard[:padLen]); err != nil {
					return nil, err
				}
			}
			continue
		}
		var out []byte
		if len(dst) >= pLen {
			out = dst[:pLen]
		} else {
			out = make([]byte, pLen)
		}
		if _, err := io.ReadFull(r, out); err != nil {
			return nil, err
		}
		if padLen > 0 {
			if _, err := io.ReadFull(r, discard[:padLen]); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
}
