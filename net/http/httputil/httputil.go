// Package httputil provides a hardened ReverseProxy exposing only Rewrite
// (never the deprecated/unsafe Director) backed by garden's SSRF-safe transport.
package httputil

import (
	stdhttputil "net/http/httputil"

	gardenhttp "github.com/empijei/garden/net/http"
)

// ProxyRequest aliases net/http/httputil.ProxyRequest.
type ProxyRequest = stdhttputil.ProxyRequest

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

func (p *ReverseProxy) ServeHTTP(w gardenhttp.ResponseWriter, r *gardenhttp.Request) {
	p.inner.ServeHTTP(w, r)
}
