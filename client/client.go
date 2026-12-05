// Package client lets a Go program make HTTPS requests through an egress
// socket, from a service with PrivateNetwork=yes:
//
//	httpClient := &http.Client{Transport: client.Transport("/run/egress/img.sock")}
//
// Every request goes through the proxy as CONNECT; TLS still runs end to end
// between the program and the real server. Plain http:// requests are
// refused by the proxy.
package client

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
)

// DefaultSocket is $EGRESS_SOCKET, if set.
func DefaultSocket() string { return os.Getenv("EGRESS_SOCKET") }

// Transport returns an http.Transport (a clone of http.DefaultTransport)
// whose every connection goes to the egress proxy at socket.
func Transport(socket string) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	// The proxy's "address" is never dialled: DialContext below always goes
	// to the socket. Proxy only makes the transport speak CONNECT.
	t.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: "egress"})
	t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}
	return t
}
