// Package smtp provides a hardened replacement for net/smtp enforcing
// context-bound SSRF-safe dialing, mandatory TLS (TLS 1.3 default, floor 1.2)
// before authentication or mail transmission, and CRLF injection checks on
// envelope addresses.
package smtp

import (
	"context"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	stdsmtp "net/smtp"
	"strings"

	gardentls "github.com/empijei/garden/crypto/tls"
	gardennet "github.com/empijei/garden/net"
)

type (
	Auth       = stdsmtp.Auth
	ServerInfo = stdsmtp.ServerInfo
)

var PlainAuth = stdsmtp.PlainAuth

// Client wraps *net/smtp.Client enforcing TLS and CRLF-free envelope commands.
type Client struct {
	inner  *stdsmtp.Client
	hasTLS bool
}

func validateEnvelopeAddr(addr string) error {
	if addr == "" {
		return errors.New("garden/net/smtp: empty address")
	}
	if strings.ContainsAny(addr, "\r\n\x00<>") {
		return fmt.Errorf("garden/net/smtp: invalid characters in address %q", addr)
	}
	return nil
}

// DialTLS connects to an implicit-TLS (SMTPS, port 465) server using
// garden/net.SafeDialer and garden/crypto/tls.
func DialTLS(ctx context.Context, addr string, tlsCfg *gardentls.Config) (*Client, error) {
	return DialTLSWithDialer(ctx, gardennet.NewDialer(), addr, tlsCfg)
}

// DialTLSWithDialer connects to an implicit-TLS SMTP server using a custom SafeDialer.
func DialTLSWithDialer(ctx context.Context, dialer *gardennet.SafeDialer, addr string, tlsCfg *gardentls.Config) (*Client, error) {
	host, _, err := stdnet.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	conn, err := gardentls.DialContextWithSafeDialer(ctx, dialer, "tcp", addr, tlsCfg)
	if err != nil {
		return nil, err
	}
	c, err := stdsmtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &Client{inner: c, hasTLS: true}, nil
}

// DialStartTLS connects to an SMTP server using garden/net.SafeDialer and
// immediately upgrades the connection with STARTTLS using tlsCfg (TLS 1.3 default).
func DialStartTLS(ctx context.Context, addr string, tlsCfg *gardentls.Config) (*Client, error) {
	return DialStartTLSWithDialer(ctx, gardennet.NewDialer(), addr, tlsCfg)
}

// DialStartTLSWithDialer connects using dialer and immediately upgrades via STARTTLS.
func DialStartTLSWithDialer(ctx context.Context, dialer *gardennet.SafeDialer, addr string, tlsCfg *gardentls.Config) (*Client, error) {
	if ctx == nil {
		return nil, errors.New("garden/net/smtp: nil context")
	}
	if dialer == nil {
		dialer = gardennet.NewDialer()
	}
	host, _, err := stdnet.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c, err := stdsmtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	stdCfg := tlsCfg.CloneStdConfig()
	if stdCfg.ServerName == "" {
		stdCfg.ServerName = host
	}
	if err := c.StartTLS(stdCfg); err != nil {
		_ = c.Close()
		return nil, err
	}
	return &Client{inner: c, hasTLS: true}, nil
}

func (c *Client) Auth(a Auth) error {
	if !c.hasTLS {
		return errors.New("garden/net/smtp: refusing Auth over non-TLS connection")
	}
	return c.inner.Auth(a)
}

func (c *Client) Mail(from string) error {
	if !c.hasTLS {
		return errors.New("garden/net/smtp: refusing Mail over non-TLS connection")
	}
	if err := validateEnvelopeAddr(from); err != nil {
		return err
	}
	return c.inner.Mail(from)
}

func (c *Client) Rcpt(to string) error {
	if err := validateEnvelopeAddr(to); err != nil {
		return err
	}
	return c.inner.Rcpt(to)
}

func (c *Client) Data() (io.WriteCloser, error) { return c.inner.Data() }
func (c *Client) Noop() error                   { return c.inner.Noop() }
func (c *Client) Reset() error                  { return c.inner.Reset() }
func (c *Client) Quit() error                   { return c.inner.Quit() }
func (c *Client) Close() error                  { return c.inner.Close() }

// SendMail sends an email over STARTTLS (TLS 1.3 default, SSRF-safe dialer),
// rejecting CR/LF injection in sender and recipient addresses.
func SendMail(ctx context.Context, addr string, tlsCfg *gardentls.Config, a Auth, from string, to []string, msg []byte) error {
	if err := validateEnvelopeAddr(from); err != nil {
		return err
	}
	if len(to) == 0 {
		return errors.New("garden/net/smtp: empty recipient list")
	}
	for _, rcpt := range to {
		if err := validateEnvelopeAddr(rcpt); err != nil {
			return err
		}
	}
	c, err := DialStartTLS(ctx, addr, tlsCfg)
	if err != nil {
		return err
	}
	defer c.Close()
	if a != nil {
		if err := c.Auth(a); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
