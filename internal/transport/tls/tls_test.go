package tlstransport

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

// startFakeRealSite launches a local TLS 1.3 HTTPS server returning a sentinel response
// so we can deterministically verify REALITY byte-exact transparent fallback without external network.
func startFakeRealSite(t *testing.T, sentinel string) (addr string, closeFn func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "fallback.example.test"},
		DNSNames:              []string{"fallback.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &stdtls.Config{
		MinVersion: stdtls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		Certificates: []stdtls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + sentinel))
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestRealityPSKAuthAndChromeMLKEMFingerprint(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	netKeys := crypto.DeriveNetworkKeys(psk, "192.168.38.0/24")
	if netKeys.TLSRealityPriv.IsZero() || netKeys.TLSRealityPub.IsZero() {
		t.Fatal("derived REALITY keys must be non-zero")
	}

	// Verify uTLS HelloChrome_Auto actually emits X25519MLKEM768 + X25519 + h2 ALPN.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	uProbe := utls.UClient(c1, &utls.Config{ServerName: "swdist.apple.com", InsecureSkipVerify: true}, utls.HelloChrome_Auto)
	if err := uProbe.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	hasMLKEM, hasX25519, hasH2 := false, false, false
	for _, ks := range uProbe.HandshakeState.Hello.KeyShares {
		if ks.Group == utls.X25519MLKEM768 && len(ks.Data) == 1216 {
			hasMLKEM = true
		}
		if ks.Group == utls.X25519 && len(ks.Data) == 32 {
			hasX25519 = true
		}
	}
	for _, proto := range uProbe.HandshakeState.Hello.AlpnProtocols {
		if proto == "h2" {
			hasH2 = true
		}
	}
	if !hasMLKEM || !hasX25519 || !hasH2 {
		t.Fatalf("Chrome fingerprint check failed: mlkem=%v x25519=%v h2=%v", hasMLKEM, hasX25519, hasH2)
	}

	destAddr, closeDest := startFakeRealSite(t, "REAL_FALLBACK_SITE_OK")
	defer closeDest()

	srv, err := ListenREALITY(ServerConfig{
		ListenAddr:  "127.0.0.1:0",
		DestAddr:    destAddr,
		ServerName:  "fallback.example.test",
		PrivateKeys: []crypto.Key{netKeys.TLSRealityPriv},
		ShortID:     netKeys.TLSShortID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Authorized wg-mesh peer connects via uTLS + REALITY-PSK.
	srvDone := make(chan error, 1)
	go func() {
		ac, err := srv.Accept(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		defer ac.Close()
		if ac.LaneRole != LaneRoleCtrl {
			srvDone <- io.ErrUnexpectedEOF
			return
		}
		msg, err := ReadFrame(ac, nil)
		if err != nil {
			srvDone <- err
			return
		}
		fw := NewFrameWriter(ac)
		srvDone <- fw.WriteFrame(append([]byte("echo:"), msg...))
	}()

	cli, err := DialREALITY(ctx, ClientConfig{
		ServerAddr: srv.Addr().String(),
		ServerName: "fallback.example.test",
		ServerPub:  netKeys.TLSRealityPub,
		ShortID:    netKeys.TLSShortID,
		LaneRole:   LaneRoleCtrl,
	})
	if err != nil {
		t.Fatalf("DialREALITY failed: %v", err)
	}
	defer cli.Close()

	fw := NewFrameWriter(cli)
	if err := fw.WriteFrame([]byte("hello-wg-mesh")); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	reply, err := ReadFrame(cli, nil)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if string(reply) != "echo:hello-wg-mesh" {
		t.Fatalf("unexpected reply %q", string(reply))
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("server side err: %v", err)
	}

	// 2. Active probe with standard TLS client (e.g. curl / Chrome / GFW scanner) -> MUST transparently
	// receive the real destination site's certificate & HTTP 200 content!
	probeConn, err := stdtls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", srv.Addr().String(), &stdtls.Config{
		ServerName:         "fallback.example.test",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("active probe fallback dial failed: %v", err)
	}
	defer probeConn.Close()
	if certs := probeConn.ConnectionState().PeerCertificates; len(certs) == 0 || certs[0].Subject.CommonName != "fallback.example.test" {
		t.Fatalf("active probe did not receive real destination cert: %+v", certs)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: fallback.example.test\r\n\r\n"))
	resp, err := io.ReadAll(probeConn)
	if err != nil {
		t.Fatalf("read fallback response: %v", err)
	}
	if !bytes.Contains(resp, []byte("REAL_FALLBACK_SITE_OK")) {
		t.Fatalf("active probe did not receive real fallback body, got: %q", string(resp))
	}
	if srv.FallbackConns.Load() == 0 {
		t.Fatal("expected FallbackConns > 0")
	}

	// 3. Wrong PSK peer -> MUST also fall back to real site (and fail VerifyPeerCertificate on client side!).
	wrongPSK, _ := crypto.GeneratePSK()
	wrongKeys := crypto.DeriveNetworkKeys(wrongPSK, "192.168.38.0/24")
	if _, err := DialREALITY(ctx, ClientConfig{
		ServerAddr: srv.Addr().String(),
		ServerName: "fallback.example.test",
		ServerPub:  wrongKeys.TLSRealityPub,
		ShortID:    wrongKeys.TLSShortID,
	}); err == nil {
		t.Fatal("expected wrong PSK dial to fail VerifyPeerCertificate")
	}
}

func TestRealityReplayTriggersTransparentFallback(t *testing.T) {
	psk, _ := crypto.GeneratePSK()
	netKeys := crypto.DeriveNetworkKeys(psk, "192.168.38.0/24")
	destAddr, closeDest := startFakeRealSite(t, "REPLAY_FALLBACK_SITE")
	defer closeDest()

	srv, err := ListenREALITY(ServerConfig{
		ListenAddr:  "127.0.0.1:0",
		DestAddr:    destAddr,
		ServerName:  "fallback.example.test",
		PrivateKeys: []crypto.Key{netKeys.TLSRealityPriv},
		ShortID:     netKeys.TLSShortID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Capture a valid REALITY ClientHello record on the wire by intercepting via a local pipe.
	c1, c2 := net.Pipe()
	captured := make(chan []byte, 1)
	go func() {
		raw, _, ok := readFirstTLSRecord(c2, 2*time.Second)
		_ = c2.Close()
		if ok {
			captured <- raw
		} else {
			captured <- nil
		}
	}()
	go func() {
		uCfg := &utls.Config{ServerName: "fallback.example.test", InsecureSkipVerify: true}
		uconn := utls.UClient(c1, uCfg, utls.HelloChrome_Auto)
		if err := uconn.BuildHandshakeState(); err != nil {
			_ = c1.Close()
			return
		}
		ephPriv, _ := extractClientEphemeralX25519Key(uconn)
		srvPub, _ := ecdhPublicFromKey(netKeys.TLSRealityPub)
		shared, _ := ephPriv.ECDH(srvPub)
		hello := uconn.HandshakeState.Hello
		authKey, _, _ := deriveRealityKeys(shared, hello.Random)
		var pt [16]byte
		pt[0] = realityProtoVersion
		pt[1] = LaneRoleCtrl
		binary.BigEndian.PutUint32(pt[4:8], uint32(time.Now().Unix()))
		copy(pt[8:16], netKeys.TLSShortID[:])
		aad, _ := zeroSessionIDInHandshake(hello.Raw)
		sid := sealSessionIDForTest(t, authKey, hello.Random[20:32], pt[:], aad)
		hello.SessionId = sid
		copy(hello.Raw[39:71], sid)
		_ = uconn.Handshake()
		_ = c1.Close()
	}()

	rawCH := <-captured
	if len(rawCH) == 0 {
		t.Fatal("failed to capture valid ClientHello")
	}

	// Send captured ClientHello FIRST time -> accepted (server starts TLS 1.3 ServerHello).
	conn1, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn1.Write(rawCH)
	buf1 := make([]byte, 128)
	_ = conn1.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn1.Read(buf1)
	_ = conn1.Close()

	// Replay EXACT same ClientHello SECOND time -> server MUST detect replay and proxy to fallback site!
	conn2, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn2.Write(rawCH)
	buf2 := make([]byte, 128)
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n2, _ := conn2.Read(buf2)
	_ = conn2.Close()
	if n2 == 0 {
		t.Fatal("expected fallback ServerHello bytes on replayed ClientHello")
	}
	if srv.ReplayFallbacks.Load() == 0 {
		t.Fatal("expected ReplayFallbacks > 0 on replayed ClientHello")
	}
}

func TestFramingInitialPaddingBreaksFixedHandshakeSizes(t *testing.T) {
	var wire bytes.Buffer
	fw := NewFrameWriter(&wire)

	// Send 12 identical 148-byte WireGuard handshake initiation packets; verify wire sizes vary!
	wgInit := make([]byte, 148)
	wgInit[0] = 1
	wireSizes := make(map[int]struct{})
	for i := 0; i < 12; i++ {
		before := wire.Len()
		if err := fw.WriteFrame(wgInit); err != nil {
			t.Fatal(err)
		}
		written := wire.Len() - before
		if written < frameHeaderSize+148+32 {
			t.Fatalf("frame %d expected >=32B initial padding, got total %dB", i, written)
		}
		wireSizes[written] = struct{}{}
	}
	if len(wireSizes) < 4 {
		t.Fatalf("expected randomized padding across initial 12 frames, got only %d distinct sizes", len(wireSizes))
	}

	// Steady-state frame #13 (>96B) should have 0B padding (+3B framing overhead only).
	before := wire.Len()
	bulk := make([]byte, 1200)
	if err := fw.WriteFrame(bulk); err != nil {
		t.Fatal(err)
	}
	if got := wire.Len() - before; got != frameHeaderSize+1200 {
		t.Fatalf("expected steady-state 1200B payload to use 0B padding (%dB), got %dB", frameHeaderSize+1200, got)
	}

	// Read all 13 frames back cleanly.
	r := bytes.NewReader(wire.Bytes())
	for i := 0; i < 12; i++ {
		got, err := ReadFrame(r, nil)
		if err != nil || len(got) != 148 {
			t.Fatalf("read frame %d: len=%d err=%v", i, len(got), err)
		}
	}
	gotBulk, err := ReadFrame(r, nil)
	if err != nil || len(gotBulk) != 1200 {
		t.Fatalf("read bulk frame: len=%d err=%v", len(gotBulk), err)
	}
}

func TestManagerMultiLanePoolAndTailDrop(t *testing.T) {
	psk, _ := crypto.GeneratePSK()
	netKeys := crypto.DeriveNetworkKeys(psk, "192.168.38.0/24")
	destAddr, closeDest := startFakeRealSite(t, "POOL_FALLBACK")
	defer closeDest()

	var srvRxCtrl, srvRxData atomic.Int64
	var srvChannelID atomic.Value
	var srvMgr *Manager
	var err error

	srvMgr, err = NewManager(ManagerConfig{
		ListenAddr:  "127.0.0.1:0",
		DestAddr:    destAddr,
		ServerName:  "fallback.example.test",
		RealityPriv: netKeys.TLSRealityPriv,
		RealityPub:  netKeys.TLSRealityPub,
		ShortID:     netKeys.TLSShortID,
		DataLanes:   2,
		OnPacket: func(channelID string, _ net.Addr, payload []byte) {
			srvChannelID.Store(channelID)
			if payload[0] == crypto.PacketRawDirectWG {
				srvRxData.Add(1)
				srvMgr.SendData(channelID, 0, payload)
			} else {
				srvRxCtrl.Add(1)
				srvMgr.SendCtrl(channelID, payload)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvMgr.Close()

	var cliRxCtrl, cliRxData atomic.Int64
	cliMgr, err := NewManager(ManagerConfig{
		RealityPriv: netKeys.TLSRealityPriv,
		RealityPub:  netKeys.TLSRealityPub,
		ShortID:     netKeys.TLSShortID,
		DataLanes:   2,
		OnPacket: func(_ string, _ net.Addr, payload []byte) {
			if payload[0] == crypto.PacketRawDirectWG {
				cliRxData.Add(1)
			} else {
				cliRxCtrl.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliMgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	chID, err := cliMgr.EnsureOutbound(ctx, srvMgr.ListenAddr(), "fallback.example.test")
	if err != nil {
		t.Fatalf("EnsureOutbound: %v", err)
	}

	// Send 10 control frames + 40 data frames concurrently across 2 lanes.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ctrl := make([]byte, 64)
		ctrl[0] = crypto.PacketTransportData
		for i := 0; i < 10; i++ {
			if !cliMgr.SendCtrl(chID, ctrl) {
				t.Errorf("SendCtrl %d failed", i)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		data := make([]byte, 1+148)
		data[0] = crypto.PacketRawDirectWG
		data[1] = 1 // WG Handshake Init (high priority)
		for i := 0; i < 20; i++ {
			cliMgr.SendData(chID, uint32(i), data)
			time.Sleep(5 * time.Millisecond)
		}
		bulk := make([]byte, 1+1200)
		bulk[0] = crypto.PacketRawDirectWG
		bulk[1] = 4 // WG Transport Data
		for i := 0; i < 20; i++ {
			cliMgr.SendData(chID, uint32(i), bulk)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	wg.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cliRxCtrl.Load() >= 10 && cliRxData.Load() >= 35 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cliRxCtrl.Load() < 10 {
		t.Fatalf("expected 10 echoed ctrl packets, got %d (srvRxCtrl=%d)", cliRxCtrl.Load(), srvRxCtrl.Load())
	}
	if cliRxData.Load() < 35 {
		t.Fatalf("expected >=35 echoed data packets, got %d (srvRxData=%d)", cliRxData.Load(), srvRxData.Load())
	}
	if srvChannelID.Load() == nil {
		t.Fatal("server never observed pooled channelID")
	}
}

func TestManagerMaintenancePrunesIdleZombieChannels(t *testing.T) {
	psk, _ := crypto.GeneratePSK()
	netKeys := crypto.DeriveNetworkKeys(psk, "192.168.38.0/24")
	destAddr, closeDest := startFakeRealSite(t, "PRUNE_FALLBACK")
	defer closeDest()

	srvMgr, err := NewManager(ManagerConfig{
		ListenAddr:  "127.0.0.1:0",
		DestAddr:    destAddr,
		ServerName:  "fallback.example.test",
		RealityPriv: netKeys.TLSRealityPriv,
		RealityPub:  netKeys.TLSRealityPub,
		ShortID:     netKeys.TLSShortID,
		DataLanes:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvMgr.Close()

	cliMgr, err := NewManager(ManagerConfig{
		RealityPriv: netKeys.TLSRealityPriv,
		RealityPub:  netKeys.TLSRealityPub,
		ShortID:     netKeys.TLSShortID,
		DataLanes:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliMgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	redCh, err := cliMgr.DialRedundantOutbound(ctx, srvMgr.ListenAddr(), "fallback.example.test")
	if err != nil {
		t.Fatalf("DialRedundantOutbound: %v", err)
	}
	// Wait until server registers the inbound channel.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srvMgr.Stats().ActiveChannels >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if srvMgr.Stats().ActiveChannels == 0 {
		t.Fatal("expected inbound channel on server")
	}

	// Simulate > idleChannelTTL inactivity while TCP connections remain ESTAB (activeConns > 0).
	future := time.Now().Add(idleChannelTTL + 10*time.Second)
	cliMgr.runMaintenance(future)
	srvMgr.runMaintenance(future)

	if st := cliMgr.Stats(); st.ActiveChannels != 0 || st.ActiveConns != 0 {
		t.Fatalf("expected idle redundant outbound channel pruned, got channels=%d conns=%d (id=%s)",
			st.ActiveChannels, st.ActiveConns, redCh)
	}
	if st := srvMgr.Stats(); st.ActiveChannels != 0 || st.ActiveConns != 0 {
		t.Fatalf("expected idle zombie inbound channel pruned, got channels=%d conns=%d",
			st.ActiveChannels, st.ActiveConns)
	}
}

func TestParseTLSBootstrap(t *testing.T) {
	addr, sni, ok := ParseTLSBootstrap("tls://101.32.101.46:443?sni=swdist.apple.com")
	if !ok || addr != "101.32.101.46:443" || sni != "swdist.apple.com" {
		t.Fatalf("unexpected parse result: ok=%v addr=%q sni=%q", ok, addr, sni)
	}
	addr2, sni2, ok2 := ParseTLSBootstrap("tls://203.0.113.10:8443")
	if !ok2 || addr2 != "203.0.113.10:8443" || sni2 != "" {
		t.Fatalf("unexpected parse result 2: ok=%v addr=%q sni=%q", ok2, addr2, sni2)
	}
	if _, _, ok3 := ParseTLSBootstrap("101.32.101.46:51821"); ok3 {
		t.Fatal("plain UDP endpoint should not parse as tls://")
	}
}

func TestSendDataProtectsSmallInteractivePacketsWhenBulkQueueFull(t *testing.T) {
	mgr := &Manager{
		channels:  make(map[string]*peerChannel),
		dataLanes: 1,
	}
	lc := &laneConn{
		role:   LaneRoleData,
		hiCh:   make(chan queuedPacket, dataHiQueueCap),
		loCh:   make(chan queuedPacket, dataLoQueueCap),
		doneCh: make(chan struct{}),
	}
	mgr.channels["out:test:443"] = &peerChannel{
		id:   "out:test:443",
		data: []*laneConn{lc},
	}

	// Fill loCh completely with 1400B bulk WG data frames (msgType=4).
	bulk := make([]byte, 1400)
	bulk[0] = crypto.PacketRawDirectWG
	bulk[crypto.RawDirectWGHdrSize] = 4
	for i := 0; i < dataLoQueueCap; i++ {
		if !mgr.SendData("out:test:443", 1, bulk) {
			t.Fatalf("bulk enqueue %d failed before queue filled", i)
		}
	}
	// One more bulk packet MUST tail-drop.
	if mgr.SendData("out:test:443", 1, bulk) {
		t.Fatal("expected extra bulk packet to tail-drop once loCh is full")
	}
	if mgr.droppedTail.Load() != 1 {
		t.Fatalf("expected droppedTail=1, got %d", mgr.droppedTail.Load())
	}

	// Small interactive WG packet (e.g. 132B ICMP ping / TCP ACK, msgType=4) MUST succeed via hiCh!
	pingPkt := make([]byte, 132)
	pingPkt[0] = crypto.PacketRawDirectWG
	pingPkt[crypto.RawDirectWGHdrSize] = 4
	for i := 0; i < dataHiQueueCap/2; i++ {
		if !mgr.SendData("out:test:443", 1, pingPkt) {
			t.Fatalf("small interactive packet %d dropped while hiCh had >=50%% headroom", i)
		}
	}
	// Once hiCh reaches 50% capacity, small interactive packets stop using hiCh (leaving 50% strictly for WG handshakes).
	if mgr.SendData("out:test:443", 1, pingPkt) {
		t.Fatal("expected small interactive packet to fall back to full loCh once hiCh reaches 50% cap")
	}
	// WG handshake (msgType=1) MUST still succeed into the reserved upper 50% of hiCh!
	hsPkt := make([]byte, crypto.RawDirectWGHdrSize+148)
	hsPkt[0] = crypto.PacketRawDirectWG
	hsPkt[crypto.RawDirectWGHdrSize] = 1
	if !mgr.SendData("out:test:443", 1, hsPkt) {
		t.Fatal("WG handshake packet must still enqueue into reserved upper 50% of hiCh")
	}
}

func ecdhPublicFromKey(k crypto.Key) (*ecdh.PublicKey, error) {
	return ecdh.X25519().NewPublicKey(k[:])
}

func sealSessionIDForTest(t *testing.T, authKey [16]byte, nonce, pt, aad []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(authKey[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return gcm.Seal(nil, nonce, pt, aad)
}
