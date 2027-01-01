// Package net provides a hardened replacement for net with mandatory dial
// timeouts and SSRF-blocking IP validation executed inside ControlContext.
package net

import (
	"context"
	"errors"
	"fmt"
	stdlibnet "net"
	"net/netip"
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
	UDPAddr      = stdlibnet.UDPAddr
	UnixAddr     = stdlibnet.UnixAddr
	Error        = stdlibnet.Error
	OpError      = stdlibnet.OpError
	DNSError     = stdlibnet.DNSError
	ListenConfig = stdlibnet.ListenConfig
)

var (
	JoinHostPort  = stdlibnet.JoinHostPort
	SplitHostPort = stdlibnet.SplitHostPort
	ParseIP       = stdlibnet.ParseIP
	ParseCIDR     = stdlibnet.ParseCIDR
)

var defaultBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), // link-local & cloud metadata (169.254.169.254)
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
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
	dialer  stdlibnet.Dialer
	blocked []netip.Prefix
	allowed []netip.Prefix
}

// NewDialer constructs a SafeDialer with DefaultDialTimeout, 30s KeepAlive,
// and DefaultBlockedPrefixes enforced in ControlContext.
func NewDialer() *SafeDialer {
	d := &SafeDialer{
		dialer: stdlibnet.Dialer{
			Timeout:   DefaultDialTimeout,
			KeepAlive: 30 * time.Second,
		},
		blocked: DefaultBlockedPrefixes(),
	}
	d.dialer.ControlContext = d.control
	return d
}

// AllowPrefixes explicitly permits dialing addresses matching the given prefixes.
func (d *SafeDialer) AllowPrefixes(prefixes ...netip.Prefix) {
	d.allowed = append(d.allowed, prefixes...)
}

// BlockPrefixes appends additional CIDR prefixes to the blocklist.
func (d *SafeDialer) BlockPrefixes(prefixes ...netip.Prefix) {
	d.blocked = append(d.blocked, prefixes...)
}

// SetTimeout configures the dial timeout. Non-positive durations are rejected.
func (d *SafeDialer) SetTimeout(timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("garden/net: dial timeout must be positive")
	}
	d.dialer.Timeout = timeout
	return nil
}

// Timeout returns the configured dial timeout.
func (d *SafeDialer) Timeout() time.Duration {
	if d.dialer.Timeout <= 0 {
		return DefaultDialTimeout
	}
	return d.dialer.Timeout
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
	return CheckRemoteIP(ap.Addr(), d.blocked, d.allowed)
}

// DialContext connects to address on the named network, checking the resolved
// remote IP inside ControlContext immediately before connect(2) to defeat DNS rebinding.
func (d *SafeDialer) DialContext(ctx context.Context, network, address string) (Conn, error) {
	if ctx == nil {
		return nil, errors.New("garden/net: nil context")
	}
	if d.dialer.Timeout <= 0 {
		d.dialer.Timeout = DefaultDialTimeout
	}
	if d.dialer.ControlContext == nil {
		d.dialer.ControlContext = d.control
	}
	return d.dialer.DialContext(ctx, network, address)
}
