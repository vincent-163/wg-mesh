//go:build !windows && !darwin

package wg

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

type platformBackend struct{}

// Close releases platform resources (no-op on Unix where kernel wg interface persists).
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

// RotateListenPort rebinds the WireGuard interface's UDP ListenPort to a fresh ephemeral port
// (`wg set <iface> listen-port 0` followed by `wg show <iface> listen-port`) so that stale
// [ASSURED] upstream NAT conntrack entries pinned to the old source port and old public egress IP
// are immediately bypassed. Remote WireGuard peers natively follow the new source port via roaming.
func (m *Manager) RotateListenPort() (uint16, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	oldPort := m.listenPort
	if m.dryRun {
		var picked uint16
		for i := 0; i < 8; i++ {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
			if err != nil {
				break
			}
			p := uint16(c.LocalAddr().(*net.UDPAddr).Port)
			_ = c.Close()
			if p != 0 && p != oldPort {
				picked = p
				break
			}
		}
		if picked == 0 {
			if oldPort == 65535 || oldPort == 0 {
				picked = 40000
			} else {
				picked = oldPort + 1
			}
		}
		m.listenPort = picked
		return picked, nil
	}

	if !m.ifaceCreated {
		return oldPort, nil
	}

	out, err := m.runWG([]string{"set", m.iface, "listen-port", "0"}, "")
	if err != nil {
		return oldPort, fmt.Errorf("wg set %s listen-port 0: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
	}
	portOut, err := m.runWG([]string{"show", m.iface, "listen-port"}, "")
	if err != nil {
		return oldPort, fmt.Errorf("wg show %s listen-port: %w (%s)", m.iface, err, strings.TrimSpace(string(portOut)))
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(string(portOut)), 10, 16)
	if err != nil || parsed == 0 {
		return oldPort, fmt.Errorf("wg show %s listen-port invalid output %q", m.iface, strings.TrimSpace(string(portOut)))
	}
	m.listenPort = uint16(parsed)
	return m.listenPort, nil
}

func (m *Manager) runWG(args []string, stdin string) ([]byte, error) {
	if m.execWG != nil {
		return m.execWG(args, stdin)
	}
	cmd := exec.Command("wg", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

// Sync writes wireguard.conf (WITHOUT ephemeral rotated WGPairPSK, preserving forward secrecy on disk
// and minimizing flash wear) atomically with chmod 0600. On initial sync it applies full `wg syncconf /dev/stdin`;
// on steady-state updates it applies incremental per-peer `wg set` so rotating one peer's WGPairPSK NEVER
// clobbers another peer's (or its own) kernel-roamed NAT/WSL2 endpoint!
func (m *Manager) Sync(peers []PeerSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}

	sort.Slice(peers, func(i, j int) bool {
		return peers[i].AllowedIP < peers[j].AllowedIP
	})

	diskConf := m.renderConfig(peers, true, false)
	liveConf := m.renderConfig(peers, false, true)

	if m.ifaceCreated && m.syncedOnce && diskConf == m.lastDiskConf && liveConf == m.lastLiveConf {
		return nil
	}

	if diskConf != m.lastDiskConf {
		if err := writeFileAtomic0600(m.confPath, []byte(diskConf)); err != nil {
			return fmt.Errorf("write %s: %w", m.confPath, err)
		}
		m.lastDiskConf = diskConf
	}

	desired := make(map[string]PeerSpec, len(peers))
	for _, p := range peers {
		if norm, ok := m.normalizePeerSpec(p); ok {
			desired[norm.PublicKey] = norm
		}
	}

	if m.dryRun {
		m.lastLiveConf = liveConf
		m.appliedPeers = desired
		m.syncedOnce = true
		return nil
	}

	if err := m.ensureInterfaceLocked(); err != nil {
		return err
	}

	if !m.syncedOnce {
		// Initial sync: configure Interface PrivateKey/ListenPort + initial peers atomically via stdin.
		out, err := m.runWG([]string{"syncconf", m.iface, "/dev/stdin"}, liveConf)
		if err != nil {
			return fmt.Errorf("wg syncconf %s: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
		}
		m.syncedOnce = true
		m.appliedPeers = desired
		m.lastLiveConf = liveConf
		return nil
	}

	if liveConf == m.lastLiveConf {
		return nil
	}

	// Steady-state incremental sync: only touch peers whose fields actually changed,
	// and NEVER pass `endpoint` unless the configured endpoint itself changed to a new non-empty address!
	for pk := range m.appliedPeers {
		if _, keep := desired[pk]; !keep {
			out, err := m.runWG([]string{"set", m.iface, "peer", pk, "remove"}, "")
			if err != nil {
				return fmt.Errorf("wg set remove %s: %w (%s)", pk, err, strings.TrimSpace(string(out)))
			}
			delete(m.appliedPeers, pk)
		}
	}

	orderedKeys := make([]string, 0, len(desired))
	for pk := range desired {
		orderedKeys = append(orderedKeys, pk)
	}
	sort.Strings(orderedKeys)

	for _, pk := range orderedKeys {
		spec := desired[pk]
		prev, existed := m.appliedPeers[pk]
		args := []string{"set", m.iface, "peer", pk}
		stdin := ""
		changed := false

		if !existed || spec.AllowedIP != prev.AllowedIP {
			args = append(args, "allowed-ips", spec.AllowedIP+"/32")
			changed = true
		}
		if !existed || spec.PersistentKeepalive != prev.PersistentKeepalive {
			args = append(args, "persistent-keepalive", strconv.Itoa(spec.PersistentKeepalive))
			changed = true
		}
		if spec.Endpoint != "" && (!existed || spec.Endpoint != prev.Endpoint) {
			args = append(args, "endpoint", spec.Endpoint)
			changed = true
		}
		if !existed || spec.PresharedKey != prev.PresharedKey {
			if spec.PresharedKey != "" {
				args = append(args, "preshared-key", "/dev/stdin")
				stdin = spec.PresharedKey + "\n"
			} else {
				args = append(args, "preshared-key", "/dev/null")
			}
			changed = true
		}

		if changed {
			out, err := m.runWG(args, stdin)
			if err != nil {
				return fmt.Errorf("wg set peer %s: %w (%s)", pk, err, strings.TrimSpace(string(out)))
			}
		}
		m.appliedPeers[pk] = spec
	}
	m.lastLiveConf = liveConf
	return nil
}

// SetPeerEndpoint performs a fast, zero-downtime live endpoint switch (e.g. Direct <-> Local Relay)
// using `wg set <iface> peer <pubkey> endpoint <endpoint>` after strict key and endpoint validation.
func (m *Manager) SetPeerEndpoint(pubKeyB64 string, endpoint string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dryRun || endpoint == "" || !m.ifaceCreated {
		return nil
	}
	pk, err := crypto.ParseKey(pubKeyB64)
	if err != nil {
		return fmt.Errorf("wg set invalid pubkey: %w", err)
	}
	cleanEP, ok := validateStrictEndpoint(endpoint)
	if !ok {
		return fmt.Errorf("%w: %q", ErrInvalidEndpoint, endpoint)
	}
	out, err := m.runWG([]string{"set", m.iface, "peer", pk.Base64(), "endpoint", cleanEP}, "")
	if err != nil {
		return fmt.Errorf("wg set endpoint %s: %w (%s)", cleanEP, err, strings.TrimSpace(string(out)))
	}
	if prev, exists := m.appliedPeers[pk.Base64()]; exists {
		prev.Endpoint = cleanEP
		m.appliedPeers[pk.Base64()] = prev
	}
	return nil
}

// ShowStats parses `wg show <iface> dump` to inspect live WireGuard handshake age and byte counters.
func (m *Manager) ShowStats() (map[string]PeerRuntimeStats, error) {
	m.mu.Lock()
	dry := m.dryRun
	iface := m.iface
	m.mu.Unlock()

	res := make(map[string]PeerRuntimeStats)
	if dry {
		return res, nil
	}
	out, err := exec.Command("wg", "show", iface, "dump").Output()
	if err != nil {
		return res, err
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // skip interface header line
		}
		fields := strings.Split(sc.Text(), "\t")
		if len(fields) < 7 {
			continue
		}
		pub := fields[0]
		ep := fields[2]
		if ep == "(none)" {
			ep = ""
		}
		hsSec, _ := strconv.ParseInt(fields[4], 10, 64)
		rx, _ := strconv.ParseUint(fields[5], 10, 64)
		tx, _ := strconv.ParseUint(fields[6], 10, 64)
		var hsTime time.Time
		if hsSec > 0 {
			hsTime = time.Unix(hsSec, 0)
		}
		res[pub] = PeerRuntimeStats{
			PublicKey:       pub,
			Endpoint:        ep,
			LatestHandshake: hsTime,
			RxBytes:         rx,
			TxBytes:         tx,
		}
	}
	return res, nil
}

func (m *Manager) ensureInterfaceLocked() error {
	if m.ifaceCreated && m.lastAppliedIP == m.localIP {
		return nil
	}
	if err := exec.Command("ip", "link", "show", "dev", m.iface).Run(); err != nil {
		out, err := exec.Command("ip", "link", "add", "dev", m.iface, "type", "wireguard").CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip link add %s: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
		}
	}
	if m.localIP.IsValid() {
		cidr := fmt.Sprintf("%s/%d", m.localIP.String(), m.prefixBits)
		out, _ := exec.Command("ip", "-o", "-4", "addr", "show", "dev", m.iface).Output()
		hasDesired := false
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				existing := fields[3]
				if existing == cidr {
					hasDesired = true
				} else {
					_ = exec.Command("ip", "addr", "del", existing, "dev", m.iface).Run()
				}
			}
		}
		if !hasDesired {
			if out, err := exec.Command("ip", "addr", "add", cidr, "dev", m.iface).CombinedOutput(); err != nil {
				return fmt.Errorf("ip addr add %s dev %s: %w (%s)", cidr, m.iface, err, strings.TrimSpace(string(out)))
			}
		}
	}
	// Set MTU 1376 (16B WG-aligned; leaves safe headroom for 1-layer WG 32B + 5B raw relay header + 28B outer IP/UDP = 1441B <= 1450B!)
	_ = exec.Command("ip", "link", "set", "dev", m.iface, "mtu", "1376").Run()
	if out, err := exec.Command("ip", "link", "set", "up", "dev", m.iface).CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set up %s: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
	}
	m.ifaceCreated = true
	m.lastAppliedIP = m.localIP
	return nil
}
