package wg

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

var (
	ErrInvalidInterface = errors.New("invalid network interface name")
	ErrInvalidEndpoint  = errors.New("invalid wireguard endpoint")
)

// ValidateInterfaceName verifies iface conforms to Linux IFNAMSIZ (1..15) safe ASCII rules
// and cannot smuggle flags or path characters into `ip`/`wg` commands.
func ValidateInterfaceName(name string) error {
	if len(name) == 0 || len(name) > 15 {
		return fmt.Errorf("%w: length %d (must be 1..15)", ErrInvalidInterface, len(name))
	}
	if name == "." || name == ".." || name[0] == '-' {
		return fmt.Errorf("%w: %q", ErrInvalidInterface, name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("%w: invalid char in %q", ErrInvalidInterface, name)
		}
	}
	return nil
}

// SanitizeCommentField stops at the first CR/LF/NUL and keeps only safe printable ASCII
// [a-zA-Z0-9._:/-] so INI comments in wireguard.conf can never contain injected lines or control characters.
func SanitizeCommentField(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s) && sb.Len() < 64; i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 {
			break
		}
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '/'
		if ok {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

func validateStrictEndpoint(ep string) (string, bool) {
	if ep == "" {
		return "", false
	}
	for i := 0; i < len(ep); i++ {
		if ep[i] <= 0x20 || ep[i] >= 0x7f {
			return "", false
		}
	}
	ap, err := netip.ParseAddrPort(ep)
	if err != nil || !ap.IsValid() || ap.Port() == 0 {
		return "", false
	}
	return ap.String(), true
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".wg-conf-tmp-*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// PeerSpec describes a WireGuard peer entry to write into wireguard.conf and sync to kernel wg.
type PeerSpec struct {
	PublicKey           string
	PresharedKey        string // Ephemeral per-peer rotated PQ WGPairPSK (live syncconf ONLY, never written to disk)
	AllowedIP           string // single host IP e.g. "192.168.38.2"
	Endpoint            string // active endpoint (either direct IP:WGPort or local relay 127.0.0.1:RelayPort)
	DirectEndpoint      string // metadata comment only
	LinkMode            string // "direct", "direct-nat", or "relay:<peer>"
	Hostname            string
	PersistentKeepalive int
	DisableKeepalive    bool // when true, keep PersistentKeepalive=0 (disable kernel WG keepalive for offline/idle peers)
}

// PeerRuntimeStats holds live WireGuard kernel metrics from `wg show <iface> dump`.
type PeerRuntimeStats struct {
	PublicKey       string
	Endpoint        string
	LatestHandshake time.Time
	RxBytes         uint64
	TxBytes         uint64
}

// Manager manages the local WireGuard keypair, wireguard.conf file, and kernel wg interface.
type Manager struct {
	mu            sync.Mutex
	iface         string
	confPath      string
	listenPort    uint16
	prefixBits    int
	privateKey    crypto.Key
	publicKey     crypto.Key
	localIP       netip.Addr
	wgPSK         crypto.Key
	dryRun        bool
	closed        bool
	ifaceCreated  bool
	syncedOnce    bool
	lastAppliedIP   netip.Addr
	meshRoutePrefix netip.Prefix // mesh subnet route prefix (macOS)
	meshRouteOwned  bool         // true only when wg-mesh installed the mesh route
	meshRouteIface  string       // utun interface the owned route targets
	lastDiskConf    string
	lastLiveConf  string
	appliedPeers  map[string]PeerSpec
	execWG        func(args []string, stdin string) ([]byte, error)
	backend       platformBackend
}

// NewManager initializes a WireGuard Manager. If wireguard.conf already contains a valid PrivateKey
// (and optionally Address), it reuses them; otherwise it generates a fresh Curve25519 private key locally.
func NewManager(iface string, confPath string, listenPort uint16, prefixBits int, wgPSK crypto.Key, dryRun bool) (*Manager, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return nil, err
	}
	m := &Manager{
		iface:        iface,
		confPath:     confPath,
		listenPort:   listenPort,
		prefixBits:   prefixBits,
		wgPSK:        wgPSK,
		dryRun:       dryRun,
		appliedPeers: make(map[string]PeerSpec),
	}

	if err := os.MkdirAll(filepath.Dir(confPath), 0o700); err != nil {
		return nil, err
	}

	// Try to load existing PrivateKey & Address from wireguard.conf
	priv, existingAddr := loadExistingInterface(confPath)
	if !priv.IsZero() {
		pub, err := crypto.PublicKeyFromPrivate(priv)
		if err != nil {
			return nil, fmt.Errorf("derive pubkey from existing PrivateKey: %w", err)
		}
		m.privateKey = priv
		m.publicKey = pub
		m.localIP = existingAddr
	} else {
		priv, pub, err := crypto.GenerateKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate wg keypair: %w", err)
		}
		m.privateKey = priv
		m.publicKey = pub
	}
	return m, nil
}

func loadExistingInterface(path string) (crypto.Key, netip.Addr) {
	var priv crypto.Key
	var ip netip.Addr
	f, err := os.Open(path)
	if err != nil {
		return priv, ip
	}
	defer f.Close()

	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		if section != "interface" {
			continue
		}
		if eq := strings.IndexByte(line, '='); eq > 0 {
			k := strings.ToLower(strings.TrimSpace(line[:eq]))
			v := strings.TrimSpace(line[eq+1:])
			switch k {
			case "privatekey":
				if parsed, err := crypto.ParseKey(v); err == nil {
					priv = parsed
				}
			case "address":
				first := strings.TrimSpace(strings.Split(v, ",")[0])
				if pfx, err := netip.ParsePrefix(first); err == nil && pfx.Addr().Is4() {
					ip = pfx.Addr()
				} else if addr, err := netip.ParseAddr(first); err == nil && addr.Is4() {
					ip = addr
				}
			}
		}
	}
	return priv, ip
}

func (m *Manager) PrivateKey() crypto.Key { return m.privateKey }
func (m *Manager) PublicKey() crypto.Key  { return m.publicKey }
func (m *Manager) LocalIP() netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.localIP
}
func (m *Manager) InterfaceName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.iface
}
func (m *Manager) ListenPort() uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listenPort
}
func (m *Manager) ConfPath() string { return m.confPath }

// LastLiveConfig returns the most recently rendered live WireGuard config.
func (m *Manager) LastLiveConfig() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastLiveConf
}

func (m *Manager) SetLocalIP(ip netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.localIP = ip
}

func (m *Manager) normalizePeerSpec(p PeerSpec) (PeerSpec, bool) {
	pubKey, err := crypto.ParseKey(p.PublicKey)
	if err != nil || pubKey.IsZero() {
		return PeerSpec{}, false
	}
	allowedAddr, err := netip.ParseAddr(strings.TrimSpace(p.AllowedIP))
	if err != nil || !allowedAddr.Is4() {
		return PeerSpec{}, false
	}
	var pskKey crypto.Key
	if p.PresharedKey != "" {
		if parsed, err := crypto.ParseKey(p.PresharedKey); err == nil && !parsed.IsZero() {
			pskKey = parsed
		}
	}
	if pskKey.IsZero() && !m.wgPSK.IsZero() {
		pskKey = m.wgPSK
	}
	cleanEP := ""
	if ep, ok := validateStrictEndpoint(p.Endpoint); ok {
		cleanEP = ep
	}
	ka := p.PersistentKeepalive
	if p.DisableKeepalive {
		ka = 0
	} else if ka <= 0 {
		ka = 25
	}
	pskStr := ""
	if !pskKey.IsZero() {
		pskStr = pskKey.Base64()
	}
	return PeerSpec{
		PublicKey:           pubKey.Base64(),
		PresharedKey:        pskStr,
		AllowedIP:           allowedAddr.Unmap().String(),
		Endpoint:            cleanEP,
		DirectEndpoint:      p.DirectEndpoint,
		LinkMode:            p.LinkMode,
		Hostname:            p.Hostname,
		PersistentKeepalive: ka,
		DisableKeepalive:    p.DisableKeepalive,
	}, true
}

// renderConfig renders WireGuard INI config with strict per-field validation/sanitization
// to guarantee INI injection (CR/LF/directives) is impossible even if callers supply untrusted input.
func (m *Manager) renderConfig(peers []PeerSpec, includeAddress bool, includeEphemeralPSK bool) string {
	var sb strings.Builder
	sb.WriteString("# Managed by wg-mesh (do not hand-edit; IP->PublicKey bindings are immutable FCFS)\n")
	sb.WriteString("[Interface]\n")
	sb.WriteString("PrivateKey = " + m.privateKey.Base64() + "\n")
	if includeAddress && m.localIP.IsValid() {
		fmt.Fprintf(&sb, "Address = %s/%d\n", m.localIP.String(), m.prefixBits)
	}
	if m.listenPort > 0 {
		fmt.Fprintf(&sb, "ListenPort = %d\n", m.listenPort)
	}
	for _, p := range peers {
		// Strictly validate PublicKey and AllowedIP; reject the entire peer entry if malformed.
		pubKey, err := crypto.ParseKey(p.PublicKey)
		if err != nil || pubKey.IsZero() {
			continue
		}
		allowedAddr, err := netip.ParseAddr(strings.TrimSpace(p.AllowedIP))
		if err != nil || !allowedAddr.Is4() {
			continue
		}

		// Determine safe PresharedKey: disk config NEVER includes ephemeral rotated WGPairPSK.
		var pskKey crypto.Key
		if includeEphemeralPSK && p.PresharedKey != "" {
			if parsed, err := crypto.ParseKey(p.PresharedKey); err == nil && !parsed.IsZero() {
				pskKey = parsed
			}
		}
		if pskKey.IsZero() && !m.wgPSK.IsZero() {
			pskKey = m.wgPSK
		}

		sb.WriteString("\n")
		safeHost := SanitizeCommentField(p.Hostname)
		safeMode := SanitizeCommentField(p.LinkMode)
		safeDirect := ""
		if cleanDirect, ok := validateStrictEndpoint(p.DirectEndpoint); ok {
			safeDirect = cleanDirect
		}
		if safeHost != "" || safeMode != "" {
			fmt.Fprintf(&sb, "# host=%s mode=%s direct=%s\n", safeHost, safeMode, safeDirect)
		}
		sb.WriteString("[Peer]\n")
		sb.WriteString("PublicKey = " + pubKey.Base64() + "\n")
		if !pskKey.IsZero() {
			sb.WriteString("PresharedKey = " + pskKey.Base64() + "\n")
		}
		fmt.Fprintf(&sb, "AllowedIPs = %s/32\n", allowedAddr.Unmap().String())
		if cleanEP, ok := validateStrictEndpoint(p.Endpoint); ok {
			sb.WriteString("Endpoint = " + cleanEP + "\n")
		}
		ka := p.PersistentKeepalive
		if p.DisableKeepalive {
			ka = 0
		} else if ka <= 0 {
			ka = 25
		}
		fmt.Fprintf(&sb, "PersistentKeepalive = %d\n", ka)
	}
	return sb.String()
}
