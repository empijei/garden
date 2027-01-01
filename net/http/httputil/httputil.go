// Package httputil provides a hardened ReverseProxy exposing only Rewrite
// (never the deprecated/unsafe Director) backed by garden's SSRF-safe transport.
package httputil

import (
	stdhttp "net/http"
	stdhttputil "net/http/httputil"
	"time"

	gardenhttp "github.com/empijei/garden/net/http"
)

// ProxyRequest aliases net/http/httputil.ProxyRequest.
type (
	ProxyRequest = stdhttputil.ProxyRequest
	BufferPool   = stdhttputil.BufferPool
)

// ReverseProxy wraps *net/http/httputil.ReverseProxy without exposing Director.
type ReverseProxy struct {
	inner *stdhttputil.ReverseProxy
}

// NewReverseProxy creates a ReverseProxy using rewrite and a hardened SSRF-safe
// garden/net/http transport.
func NewReverseProxy(rewrite func(*ProxyRequest)) *ReverseProxy {
	return NewReverseProxyWithClient(gardenhttp.NewClient(), rewrite)
}

// NewReverseProxyWithClient creates a ReverseProxy backed by client's transport.
func NewReverseProxyWithClient(client *gardenhttp.Client, rewrite func(*ProxyRequest)) *ReverseProxy {
	if rewrite == nil {
		panic("garden/net/http/httputil: nil rewrite function")
	}
	if client == nil {
		panic("garden/net/http/httputil: nil client")
	}
	return &ReverseProxy{
		inner: &stdhttputil.ReverseProxy{
			Rewrite:   rewrite,
			Transport: client.Transport(),
		},
	}
}

func (p *ReverseProxy) SetErrorHandler(fn func(gardenhttp.ResponseWriter, *gardenhttp.Request, error)) {
	p.inner.ErrorHandler = fn
}

func (p *ReverseProxy) SetModifyResponse(fn func(*stdhttp.Response) error) {
	p.inner.ModifyResponse = fn
}

func (p *ReverseProxy) SetFlushInterval(d time.Duration) {
	p.inner.FlushInterval = d
}

func (p *ReverseProxy) SetBufferPool(pool BufferPool) {
	p.inner.BufferPool = pool
}

func (p *ReverseProxy) ServeHTTP(w gardenhttp.ResponseWriter, r *gardenhttp.Request) {
	p.inner.ServeHTTP(w, r)
}
