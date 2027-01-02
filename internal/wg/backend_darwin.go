//go:build darwin

package wg

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type platformBackend struct {
	dev    *device.Device
	tunDev tun.Device
}

// normalizeDarwinTunName ensures the requested interface name is accepted by macOS utun_control.
// macOS only permits "utun" (auto-assign next free utunN) or "utun<N>". Any Linux-style name such as
// "wg-mesh0" or "wg-mesh37" is transparently mapped to "utun" so CLI flags stay portable across OSes.
func normalizeDarwinTunName(requested string) string {
	if requested == "utun" {
		return "utun"
	}
	if strings.HasPrefix(requested, "utun") && len(requested) > 4 {
		allDigits := true
		for i := 4; i < len(requested); i++ {
			if requested[i] < '0' || requested[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return requested
		}
	}
	return "utun"
}

func configureDarwinInterfaceIP(iface string, oldIP netip.Addr, ip netip.Addr, prefixBits int, mtu int) error {
	if oldIP.IsValid() && oldIP != ip {
		_, _ = exec.Command("/sbin/ifconfig", iface, "inet", oldIP.String(), "delete").CombinedOutput()
	}

	ipStr := ip.String()
	maskStr := prefixBitsToIPv4Mask(prefixBits)

	out, err := exec.Command(
		"/sbin/ifconfig", iface,
		"inet", ipStr, ipStr,
		"netmask", maskStr,
		"mtu", strconv.Itoa(mtu),
		"up",
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig %s %s/%d: %w (%s)", iface, ipStr, prefixBits, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func darwinExactNetRoute(netAddr, maskStr string) (iface string, ok bool) {
	out, err := exec.Command("/sbin/route", "-n", "get", "-net", netAddr, "-netmask", maskStr).CombinedOutput()
	if err != nil {
		return "", false
	}
	ent, parsed := parseDarwinRouteGet(string(out))
	if !parsed || ent.Destination != netAddr || ent.Mask != maskStr {
		return "", false
	}
	return ent.Interface, true
}

// installDarwinMeshRoute adds a mesh-CIDR route via iface. Returns owned=true only when wg-mesh may delete it on shutdown.
func installDarwinMeshRoute(iface string, localIP netip.Addr, prefixBits int) (owned bool, err error) {
	if !localIP.IsValid() {
		return false, nil
	}
	pfx := netip.PrefixFrom(localIP, prefixBits).Masked()
	if !pfx.IsValid() || !pfx.Addr().Is4() {
		return false, nil
	}
	netAddr := pfx.Addr().String()
	maskStr := prefixBitsToIPv4Mask(prefixBits)

	out, err := exec.Command("/sbin/route", "-n", "add", "-net", netAddr, "-netmask", maskStr, "-interface", iface).CombinedOutput()
	if err == nil {
		return true, nil
	}
	msg := strings.TrimSpace(string(out))
	// route add failure text is localized; rely on exact route get instead of English "file exists".
	existing, ok := darwinExactNetRoute(netAddr, maskStr)
	if ok && existing == iface {
		return true, nil
	}
	if ok {
		return false, fmt.Errorf("mesh route %s/%d already exists via %s (conflicts with %s)", netAddr, prefixBits, existing, iface)
	}
	return false, fmt.Errorf("route add -net %s/%d -interface %s: %w (%s)", netAddr, prefixBits, iface, err, msg)
}

func deleteDarwinOwnedMeshRoute(localIP netip.Addr, prefixBits int, iface string) {
	if !localIP.IsValid() || iface == "" {
		return
	}
	pfx := netip.PrefixFrom(localIP, prefixBits).Masked()
	if !pfx.IsValid() || !pfx.Addr().Is4() {
		return
	}
	netAddr := pfx.Addr().String()
	maskStr := prefixBitsToIPv4Mask(prefixBits)
	_, _ = exec.Command("/sbin/route", "-n", "delete", "-net", netAddr, "-netmask", maskStr, "-interface", iface).CombinedOutput()
}

// platformMeshRouteCleanup deletes a mesh route wg-mesh installed; no-op on non-darwin builds.
func platformMeshRouteCleanup(pfx netip.Prefix, iface string, owned bool) {
	if !owned || !pfx.IsValid() || iface == "" {
		return
	}
	deleteDarwinOwnedMeshRoute(pfx.Addr(), pfx.Bits(), iface)
}

func (m *Manager) ensureInterfaceLocked() error {
	if !m.ifaceCreated {
		requested := m.iface
		tunName := normalizeDarwinTunName(requested)
		tunDev, err := tun.CreateTUN(tunName, wgMeshEmbeddedMTU)
		if err != nil {
			return fmt.Errorf("darwin CreateTUN(%s): %w (must run as root/sudo on macOS)", tunName, err)
		}
		realName, err := tunDev.Name()
		if err != nil {
			_ = tunDev.Close()
			return fmt.Errorf("darwin utun Name(): %w", err)
		}
		if realName != "" && realName != m.iface {
			log.Printf("[wg-darwin] mapped requested interface %q -> %s", requested, realName)
			m.iface = realName
		}

		logLevel := device.LogLevelError
		if os.Getenv("WG_MESH_WG_VERBOSE") == "1" {
			logLevel = device.LogLevelVerbose
		}
		logger := device.NewLogger(logLevel, fmt.Sprintf("[wg-go %s] ", m.iface))
		dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)

		m.backend.tunDev = tunDev
		m.backend.dev = dev
		m.ifaceCreated = true
	}

	ipChanged := m.localIP.IsValid() && m.lastAppliedIP != m.localIP
	if ipChanged {
		if m.meshRouteOwned && m.meshRoutePrefix.IsValid() {
			deleteDarwinOwnedMeshRoute(m.meshRoutePrefix.Addr(), m.meshRoutePrefix.Bits(), m.meshRouteIface)
			m.meshRouteOwned = false
			m.meshRoutePrefix = netip.Prefix{}
			m.meshRouteIface = ""
		}
		if err := configureDarwinInterfaceIP(m.iface, m.lastAppliedIP, m.localIP, m.prefixBits, wgMeshEmbeddedMTU); err != nil {
			return err
		}
		m.lastAppliedIP = m.localIP
	}

	wantRoute := netip.PrefixFrom(m.localIP, m.prefixBits).Masked()
	needRoute := m.localIP.IsValid() && wantRoute.IsValid() &&
		(ipChanged || m.meshRoutePrefix != wantRoute || m.meshRouteIface != m.iface || !m.meshRouteOwned)
	if needRoute {
		owned, err := installDarwinMeshRoute(m.iface, m.localIP, m.prefixBits)
		if err != nil {
			return err
		}
		m.meshRoutePrefix = wantRoute
		m.meshRouteIface = m.iface
		m.meshRouteOwned = owned
	}
	return nil
}