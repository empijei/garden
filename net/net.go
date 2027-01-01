// Package net provides a hardened replacement for net with mandatory dial
// timeouts and SSRF-blocking IP validation executed inside ControlContext.
package net

import (
	"context"
	"errors"
	"fmt"
	stdlibnet "net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// DefaultDialTimeout is applied to every SafeDialer unless overridden.
const DefaultDialTimeout = 10 * time.Second

// Safe stdlib re-exports. Timeout-free Dial is intentionally omitted.
type (
	Conn         = stdlibnet.Conn
	Listener     = stdlibnet.Listener
	PacketConn   = stdlibnet.PacketConn
	Addr         = stdlibnet.Addr
	IP           = stdlibnet.IP
	IPNet        = stdlibnet.IPNet
	IPMask       = stdlibnet.IPMask
	TCPAddr      = stdlibnet.TCPAddr
	TCPConn      = stdlibnet.TCPConn
	TCPListener  = stdlibnet.TCPListener
	UDPAddr      = stdlibnet.UDPAddr
	UDPConn      = stdlibnet.UDPConn
	UnixAddr     = stdlibnet.UnixAddr
	Resolver     = stdlibnet.Resolver
	Error        = stdlibnet.Error
	OpError      = stdlibnet.OpError
	DNSError     = stdlibnet.DNSError
	ListenConfig = stdlibnet.ListenConfig
)

var (
	DefaultResolver = stdlibnet.DefaultResolver
	ErrClosed       = stdlibnet.ErrClosed
	JoinHostPort    = stdlibnet.JoinHostPort
	SplitHostPort   = stdlibnet.SplitHostPort
	ParseIP         = stdlibnet.ParseIP
	ParseCIDR       = stdlibnet.ParseCIDR
	Listen          = stdlibnet.Listen
	ListenTCP       = stdlibnet.ListenTCP
	ListenUDP       = stdlibnet.ListenUDP
	ResolveTCPAddr  = stdlibnet.ResolveTCPAddr
	ResolveUDPAddr  = stdlibnet.ResolveUDPAddr
	ResolveIPAddr   = stdlibnet.ResolveIPAddr
	Pipe            = stdlibnet.Pipe
	Interfaces      = stdlibnet.Interfaces
	InterfaceAddrs  = stdlibnet.InterfaceAddrs
	LookupHost      = stdlibnet.LookupHost
	LookupIP        = stdlibnet.LookupIP
	LookupAddr      = stdlibnet.LookupAddr
	LookupCNAME     = stdlibnet.LookupCNAME
	LookupTXT       = stdlibnet.LookupTXT
	LookupSRV       = stdlibnet.LookupSRV
)

var defaultBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), // link-local & cloud metadata (169.254.169.254)
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved (includes 255.255.255.255/32)
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// DefaultBlockedPrefixes returns a copy of the IP prefixes blocked by default
// to mitigate SSRF against loopback, RFC1918, link-local, CGNAT, and metadata endpoints.
func DefaultBlockedPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(defaultBlockedPrefixes))
	copy(out, defaultBlockedPrefixes)
	return out
}

// ErrBlockedAddress is returned when a dial target resolves to a disallowed IP.
var ErrBlockedAddress = errors.New("garden/net: dial target address is blocked")

// CheckRemoteIP validates addr against allowed and blocked CIDR prefixes.
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped first so they
// cannot bypass IPv4 blocklists.
func CheckRemoteIP(addr netip.Addr, blocked, allowed []netip.Prefix) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP", ErrBlockedAddress)
	}
	addr = addr.Unmap()
	for _, p := range allowed {
		if p.Contains(addr) {
			return nil
		}
	}
	for _, p := range blocked {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s matches blocked prefix %s", ErrBlockedAddress, addr, p)
		}
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: %s is a non-public address", ErrBlockedAddress, addr)
	}
	return nil
}

// SafeDialer wraps net.Dialer with mandatory timeouts and post-DNS SSRF checks.
type SafeDialer struct {
	mu      sync.RWMutex
	timeout time.Duration
	blocked []netip.Prefix
	allowed []netip.Prefix
}

// NewDialer constructs a SafeDialer with DefaultDialTimeout, 30s KeepAlive,
// and DefaultBlockedPrefixes enforced in ControlContext.
func NewDialer() *SafeDialer {
	return &SafeDialer{
		timeout: DefaultDialTimeout,
		blocked: DefaultBlockedPrefixes(),
	}
}

// AllowPrefixes explicitly permits dialing addresses matching the given prefixes.
func (d *SafeDialer) AllowPrefixes(prefixes ...netip.Prefix) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.allowed = append(d.allowed, prefixes...)
}

// BlockPrefixes appends additional CIDR prefixes to the blocklist.
func (d *SafeDialer) BlockPrefixes(prefixes ...netip.Prefix) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.blocked = append(d.blocked, prefixes...)
}

// SetTimeout configures the dial timeout. Non-positive durations are rejected.
func (d *SafeDialer) SetTimeout(timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("garden/net: dial timeout must be positive")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.timeout = timeout
	return nil
}

// Timeout returns the configured dial timeout.
func (d *SafeDialer) Timeout() time.Duration {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.timeout <= 0 {
		return DefaultDialTimeout
	}
	return d.timeout
}

func (d *SafeDialer) control(_ context.Context, network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		return fmt.Errorf("%w: unsupported network %q", ErrBlockedAddress, network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBlockedAddress, err)
	}
	d.mu.RLock()
	blocked := d.blocked
	allowed := d.allowed
	d.mu.RUnlock()
	return CheckRemoteIP(ap.Addr(), blocked, allowed)
}

// DialContext connects to address on the named network, checking the resolved
// remote IP inside ControlContext immediately before connect(2) to defeat DNS rebinding.
func (d *SafeDialer) DialContext(ctx context.Context, network, address string) (Conn, error) {
	if ctx == nil {
		return nil, errors.New("garden/net: nil context")
	}
	dialer := stdlibnet.Dialer{
		Timeout:        d.Timeout(),
		KeepAlive:      30 * time.Second,
		ControlContext: d.control,
	}
	return dialer.DialContext(ctx, network, address)
}
