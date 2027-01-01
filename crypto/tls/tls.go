// Package tls provides a hardened replacement for crypto/tls defaulting to
// TLS 1.3 (minimum floor TLS 1.2), restricting TLS 1.2 to ECDHE AEAD cipher
// suites, and omitting InsecureSkipVerify and legacy protocol constants.
package tls

import (
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"errors"
	"net"

	gardennet "github.com/empijei/garden/net"
	gardenos "github.com/empijei/garden/os"
)

// Only TLS 1.2 and TLS 1.3 version constants are exposed.
const (
	VersionTLS12 = stdtls.VersionTLS12
	VersionTLS13 = stdtls.VersionTLS13
)

type (
	Certificate     = stdtls.Certificate
	ClientHelloInfo = stdtls.ClientHelloInfo
	ConnectionState = stdtls.ConnectionState
	Conn            = stdtls.Conn
	ClientAuthType  = stdtls.ClientAuthType
)

const (
	NoClientCert               = stdtls.NoClientCert
	RequestClientCert          = stdtls.RequestClientCert
	RequireAnyClientCert       = stdtls.RequireAnyClientCert
	VerifyClientCertIfGiven    = stdtls.VerifyClientCertIfGiven
	RequireAndVerifyClientCert = stdtls.RequireAndVerifyClientCert
)

var safeTLS12CipherSuites = []uint16{
	stdtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	stdtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	stdtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	stdtls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	stdtls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// Config wraps *crypto/tls.Config without exposing InsecureSkipVerify or
// protocol versions older than TLS 1.2.
type Config struct {
	inner *stdtls.Config
}

// NewConfig returns a hardened TLS Config defaulting to TLS 1.3 minimum.
func NewConfig() *Config {
	return &Config{
		inner: &stdtls.Config{
			MinVersion:   VersionTLS13,
			CipherSuites: safeTLS12CipherSuites,
		},
	}
}

// AllowTLS12 lowers the minimum protocol version from TLS 1.3 to TLS 1.2 with
// strict ECDHE AEAD cipher suites only.
func (c *Config) AllowTLS12() {
	c.inner.MinVersion = VersionTLS12
	c.inner.CipherSuites = append([]uint16(nil), safeTLS12CipherSuites...)
}

func (c *Config) SetServerName(name string)             { c.inner.ServerName = name }
func (c *Config) SetCertificates(certs ...Certificate)  { c.inner.Certificates = certs }
func (c *Config) SetRootCAs(pool *x509.CertPool)        { c.inner.RootCAs = pool }
func (c *Config) SetClientCAs(pool *x509.CertPool)      { c.inner.ClientCAs = pool }
func (c *Config) SetClientAuth(auth ClientAuthType)     { c.inner.ClientAuth = auth }
func (c *Config) SetNextProtos(protos ...string)        { c.inner.NextProtos = protos }
func (c *Config) MinVersion() uint16                    { return c.inner.MinVersion }

func (c *Config) SetGetCertificate(fn func(*ClientHelloInfo) (*Certificate, error)) {
	c.inner.GetCertificate = fn
}

func (c *Config) SetGetConfigForClient(fn func(*ClientHelloInfo) (*Config, error)) {
	if fn == nil {
		c.inner.GetConfigForClient = nil
		return
	}
	c.inner.GetConfigForClient = func(chi *ClientHelloInfo) (*stdtls.Config, error) {
		cfg, err := fn(chi)
		if err != nil || cfg == nil {
			return nil, err
		}
		return cfg.stdConfig(), nil
	}
}

func (c *Config) SetVerifyPeerCertificate(fn func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error) {
	c.inner.VerifyPeerCertificate = fn
}

func (c *Config) SetVerifyConnection(fn func(ConnectionState) error) {
	c.inner.VerifyConnection = fn
}

// CloneStdConfig returns a hardened *crypto/tls.Config clone enforcing
// InsecureSkipVerify=false, MinVersion>=TLS 1.2, and safe TLS 1.2 cipher suites.
func (c *Config) CloneStdConfig() *stdtls.Config {
	return c.stdConfig()
}

func (c *Config) stdConfig() *stdtls.Config {
	if c == nil || c.inner == nil {
		return &stdtls.Config{
			MinVersion:   VersionTLS13,
			CipherSuites: safeTLS12CipherSuites,
		}
	}
	clone := c.inner.Clone()
	clone.InsecureSkipVerify = false
	if clone.MinVersion < VersionTLS12 {
		clone.MinVersion = VersionTLS12
	}
	if len(clone.CipherSuites) == 0 {
		clone.CipherSuites = append([]uint16(nil), safeTLS12CipherSuites...)
	}
	return clone
}

// DialContext connects to addr over TLS using garden/net.NewDialer() (mandatory
// dial timeout and SSRF IP blocklist) and cfg (defaulting to TLS 1.3 min).
func DialContext(ctx context.Context, network, addr string, cfg *Config) (*Conn, error) {
	return DialContextWithSafeDialer(ctx, gardennet.NewDialer(), network, addr, cfg)
}

// DialContextWithSafeDialer dials addr using dialer (SSRF-aware with mandatory
// timeout) and performs a TLS handshake with cfg (defaulting to TLS 1.3 min).
func DialContextWithSafeDialer(ctx context.Context, dialer *gardennet.SafeDialer, network, addr string, cfg *Config) (*Conn, error) {
	if ctx == nil {
		return nil, errors.New("garden/crypto/tls: nil context")
	}
	if dialer == nil {
		dialer = gardennet.NewDialer()
	}
	rawConn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tlsCfg := cfg.stdConfig()
	if tlsCfg.ServerName == "" {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			tlsCfg.ServerName = host
		}
	}
	tlsConn := stdtls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// DialWithDialer dials network address using dialer and then initiates a TLS
// handshake using cfg (defaulting to TLS 1.3 min).
func DialWithDialer(dialer *net.Dialer, network, addr string, cfg *Config) (*Conn, error) {
	return stdtls.DialWithDialer(dialer, network, addr, cfg.stdConfig())
}

// Server returns a new TLS server side connection using conn as the underlying
// transport and hardened cfg.
func Server(conn net.Conn, cfg *Config) *Conn {
	return stdtls.Server(conn, cfg.stdConfig())
}

// Client returns a new TLS client side connection using conn as the underlying
// transport and hardened cfg.
func Client(conn net.Conn, cfg *Config) *Conn {
	return stdtls.Client(conn, cfg.stdConfig())
}

// Listen creates a TLS listener using cfg.
func Listen(network, laddr string, cfg *Config) (net.Listener, error) {
	return stdtls.Listen(network, laddr, cfg.stdConfig())
}

// NewListener wraps inner in a TLS listener using cfg.
func NewListener(inner net.Listener, cfg *Config) net.Listener {
	return stdtls.NewListener(inner, cfg.stdConfig())
}

// LoadX509KeyPair reads and parses a public/private key pair from TrustedPaths.
func LoadX509KeyPair(certFile, keyFile gardenos.TrustedPath) (Certificate, error) {
	return stdtls.LoadX509KeyPair(certFile.String(), keyFile.String())
}

var X509KeyPair = stdtls.X509KeyPair
