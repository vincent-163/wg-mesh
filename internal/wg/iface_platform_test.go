package wg

import "testing"

func TestIsDarwinUtunInterfaceName(t *testing.T) {
	valid := []string{"utun", "utun0", "utun12", "utun99"}
	for _, name := range valid {
		if !IsDarwinUtunInterfaceName(name) {
			t.Fatalf("expected %q to be valid darwin utun name", name)
		}
	}
	invalid := []string{"wg-mesh0", "utunX", "utun-1", "", "tun0"}
	for _, name := range invalid {
		if IsDarwinUtunInterfaceName(name) {
			t.Fatalf("expected %q to be invalid darwin utun name", name)
		}
	}
}