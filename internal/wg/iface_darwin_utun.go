package wg

import "fmt"

// IsDarwinUtunInterfaceName reports whether name is acceptable for wireguard-go CreateTUN on macOS (utun or utunN).
func IsDarwinUtunInterfaceName(name string) bool {
	if name == "utun" {
		return true
	}
	var idx int
	if _, err := fmt.Sscanf(name, "utun%d", &idx); err != nil {
		return false
	}
	return idx >= 0
}