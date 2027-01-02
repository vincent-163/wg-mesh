package wg

import "testing"

func TestParseDarwinRouteGet(t *testing.T) {
	sample := `   route to: 192.168.38.0
destination: 192.168.38.0
       mask: 255.255.255.0
  interface: utun4
      flags: <UP,DONE,STATIC,PRCLONING>
`
	ent, ok := parseDarwinRouteGet(sample)
	if !ok || ent.Destination != "192.168.38.0" || ent.Mask != "255.255.255.0" || ent.Interface != "utun4" {
		t.Fatalf("parse route get: %+v ok=%v", ent, ok)
	}
	if _, ok := parseDarwinRouteGet("no interface here\n"); ok {
		t.Fatal("expected miss")
	}
}

func TestParseDarwinRouteGetRejectsBestMatchMismatch(t *testing.T) {
	// route get can resolve via a broader route; destination/mask must match exactly.
	broader := `destination: 192.168.0.0
mask: 255.255.0.0
interface: en0
`
	ent, ok := parseDarwinRouteGet(broader)
	if !ok {
		t.Fatal("expected parsed entry")
	}
	if ent.Destination == "192.168.38.0" && ent.Mask == "255.255.255.0" {
		t.Fatal("broader route should not masquerade as exact /24")
	}
}