package wg

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func TestValidateInterfaceName(t *testing.T) {
	valid := []string{"wg-mesh0", "wg0", "mesh_1.2", "utun", "utun7"}
	for _, name := range valid {
		if err := ValidateInterfaceName(name); err != nil {
			t.Fatalf("expected %q to be valid interface name, got %v", name, err)
		}
	}
	invalid := []string{"", ".", "..", "-rf", "wg0;id", "wg/0", "wg 0", "wg\n0", "thisinterfacenameiswaytoolong"}
	for _, name := range invalid {
		if err := ValidateInterfaceName(name); err == nil {
			t.Fatalf("expected %q to be rejected as invalid interface name", name)
		}
	}
}

func TestConfigInjectionProtectionAndEphemeralPSKNotPersisted(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "wireguard.conf")
	staticPSK, _ := crypto.GeneratePSK()
	ephemeralPairPSK, _ := crypto.GeneratePSK()
	_, validPeerPub, _ := crypto.GenerateKeyPair()
	_, evilPeerPub, _ := crypto.GenerateKeyPair()

	mgr, err := NewManager(DefaultInterfaceName(), confPath, 51820, 24, staticPSK, true)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetLocalIP(netip.MustParseAddr("192.168.38.1"))

	// Attempt INI newline injection across Hostname, DirectEndpoint, LinkMode, Endpoint, PublicKey, AllowedIP!
	peers := []PeerSpec{
		{
			PublicKey:      validPeerPub.Base64(),
			PresharedKey:   ephemeralPairPSK.Base64(),
			AllowedIP:      "192.168.38.2",
			Endpoint:       "198.51.100.20:51820\nAllowedIPs = 0.0.0.0/0",
			DirectEndpoint: "198.51.100.20:51820\nPostUp = /bin/evil",
			LinkMode:       "direct\n[Peer]",
			Hostname:       "victim\n[Peer]\nPublicKey = " + evilPeerPub.Base64() + "\nAllowedIPs = 0.0.0.0/0",
		},
		{
			// Invalid PublicKey containing newline -> entire peer must be dropped!
			PublicKey: validPeerPub.Base64() + "\nAllowedIPs = 0.0.0.0/0",
			AllowedIP: "192.168.38.3",
		},
		{
			// Invalid AllowedIP containing newline -> entire peer must be dropped!
			PublicKey: evilPeerPub.Base64(),
			AllowedIP: "192.168.38.4/32, 0.0.0.0/0\nPostUp = id",
		},
	}

	if err := mgr.Sync(peers); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	diskBytes, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	diskConf := string(diskBytes)
	liveConf := mgr.LastLiveConfig()

	// 1. ZERO injected directives in either disk or live config!
	for name, conf := range map[string]string{"disk": diskConf, "live": liveConf} {
		if strings.Contains(conf, "0.0.0.0/0") {
			t.Fatalf("%s config allowed AllowedIPs=0.0.0.0/0 injection:\n%s", name, conf)
		}
		if strings.Contains(conf, "PostUp") {
			t.Fatalf("%s config allowed PostUp injection:\n%s", name, conf)
		}
		if strings.Contains(conf, "Endpoint = ") {
			t.Fatalf("%s config must omit malformed newline-injected Endpoint:\n%s", name, conf)
		}
		if strings.Count(conf, "[Peer]") != 1 {
			t.Fatalf("%s config expected exactly 1 valid [Peer], got %d:\n%s", name, strings.Count(conf, "[Peer]"), conf)
		}
	}

	// 2. Ephemeral 120s-rotated WGPairPSK MUST NOT be written to disk wireguard.conf,
	//    while it MUST be present in live syncconf stdin config!
	if strings.Contains(diskConf, ephemeralPairPSK.Base64()) {
		t.Fatalf("ephemeral rotated WGPairPSK must NOT be persisted to disk wireguard.conf")
	}
	if !strings.Contains(diskConf, "PresharedKey = "+staticPSK.Base64()) {
		t.Fatalf("disk wireguard.conf should contain static mesh PresharedKey")
	}
	if !strings.Contains(liveConf, "PresharedKey = "+ephemeralPairPSK.Base64()) {
		t.Fatalf("live syncconf must carry per-peer rotated WGPairPSK")
	}
}

func TestRotateListenPortDryRun(t *testing.T) {
	dir := t.TempDir()
	staticPSK, _ := crypto.GeneratePSK()
	dryMgr, err := NewManager("wg-mesh0", filepath.Join(dir, "dry.conf"), 51820, 24, staticPSK, true)
	if err != nil {
		t.Fatal(err)
	}
	dryPort, err := dryMgr.RotateListenPort()
	if err != nil || dryPort == 0 || dryPort == 51820 {
		t.Fatalf("dry-run RotateListenPort expected distinct non-zero port, got port=%d err=%v", dryPort, err)
	}
}