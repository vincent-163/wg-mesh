//go:build !darwin

package wg

import "net/netip"

func platformMeshRouteCleanup(pfx netip.Prefix, iface string, owned bool) {}