package net_test

import (
	"context"
	"errors"
	stdlibnet "net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/empijei/garden/net"
)

func TestCheckRemoteIP(t *testing.T) {
	blocked := net.DefaultBlockedPrefixes()
	for _, raw := range []string{
		"127.0.0.1",
		"127.0.0.5",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fc00::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	} {
		addr := netip.MustParseAddr(raw)
		if err := net.CheckRemoteIP(addr, blocked, nil); !errors.Is(err, net.ErrBlockedAddress) {
			t.Errorf("CheckRemoteIP(%s) = %v, want ErrBlockedAddress", raw, err)
		}
	}

	for _, raw := range []string{"93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"} {
		addr := netip.MustParseAddr(raw)
		if err := net.CheckRemoteIP(addr, blocked, nil); err != nil {
			t.Errorf("CheckRemoteIP(%s) = %v, want nil", raw, err)
		}
	}

	// Explicit allowlist overrides blocklist.
	if err := net.CheckRemoteIP(netip.MustParseAddr("::ffff:127.0.0.1"), blocked, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}); err != nil {
		t.Errorf("CheckRemoteIP with allowlist failed: %v", err)
	}
}

func TestSafeDialerBlocksSSRFAndAllowsConfiguredLoopback(t *testing.T) {
	ln, err := stdlibnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	d := net.NewDialer()
	if err := d.SetTimeout(0); err == nil {
		t.Fatal("SetTimeout(0) should fail")
	}
	if err := d.SetTimeout(2 * time.Second); err != nil {
		t.Fatalf("SetTimeout(2s): %v", err)
	}

	ctx := context.Background()
	if _, err := d.DialContext(ctx, "tcp", ln.Addr().String()); !errors.Is(err, net.ErrBlockedAddress) {
		t.Fatalf("default dial to loopback = %v, want ErrBlockedAddress", err)
	}

	if _, err := d.DialContext(ctx, "tcp", "169.254.169.254:80"); !errors.Is(err, net.ErrBlockedAddress) {
		t.Fatalf("default dial to metadata IP = %v, want ErrBlockedAddress", err)
	}

	if _, err := d.DialContext(ctx, "tcp", "[::1]:80"); !errors.Is(err, net.ErrBlockedAddress) {
		t.Fatalf("default dial to [::1] = %v, want ErrBlockedAddress", err)
	}

	d.AllowPrefixes(netip.MustParsePrefix("127.0.0.1/32"))
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		if errors.Is(err, net.ErrBlockedAddress) {
			t.Fatalf("allowlisted loopback dial was unexpectedly blocked by SSRF check: %v", err)
		}
		if errors.Is(err, syscall.EPERM) {
			t.Logf("allowlisted dial passed SSRF check (connect blocked by sandbox EPERM): %v", err)
			return
		}
		t.Fatalf("allowlisted loopback dial failed: %v", err)
	}
	_ = conn.Close()
}
