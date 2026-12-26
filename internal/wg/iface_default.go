package wg

import "runtime"

// DefaultInterfaceName is the platform-default WireGuard interface for wg-mesh.
func DefaultInterfaceName() string {
	if runtime.GOOS == "darwin" {
		return "utun"
	}
	return "wg-mesh0"
}

// SanitizeTestInterfaceName maps a Linux-style test interface name to one valid on the current platform.
func SanitizeTestInterfaceName(preferred string) string {
	if runtime.GOOS == "darwin" {
		return "utun"
	}
	return preferred
}