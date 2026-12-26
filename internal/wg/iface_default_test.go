package wg

import (
	"net/netip"
	"testing"
)

func TestMeshRoutePrefixFromLocalIP(t *testing.T) {
	ip := netip.MustParseAddr("192.168.38.5")
	pfx := netip.PrefixFrom(ip, 24).Masked()
	if pfx.String() != "192.168.38.0/24" {
		t.Fatalf("expected masked /24 network, got %s", pfx)
	}
}