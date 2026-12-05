package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jsol/egress/client"
)

func mustConfig(t *testing.T, s string) *Config {
	t.Helper()
	c, err := ParseConfig(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestConfig(t *testing.T) {
	c := mustConfig(t, `
# who
unit img.service
unit egress-test@*.service
allow api.loopia.se        # 443
allow *.example.com:8443
allow Upper.Example.org.
`)
	for _, tc := range []struct {
		host, port string
		want       bool
	}{
		{"api.loopia.se", "443", true},
		{"API.loopia.se.", "443", true},
		{"api.loopia.se", "80", false},
		{"evil-api.loopia.se", "443", false},
		{"a.example.com", "8443", true},
		{"a.b.example.com", "8443", true},
		{"example.com", "8443", false},
		{"badexample.com", "8443", false},
		{"a.example.com", "443", false},
		{"upper.example.org", "443", true},
	} {
		if got := c.Allowed(tc.host, tc.port); got != tc.want {
			t.Errorf("Allowed(%s, %s) = %v", tc.host, tc.port, got)
		}
	}
	for unit, want := range map[string]bool{
		"img.service": true, "egress-test@x.service": true, "rootsy.service": false, "img.socket": false,
	} {
		if got := c.UnitAllowed(unit); got != want {
			t.Errorf("UnitAllowed(%s) = %v", unit, got)
		}
	}
}

func TestConfigErrors(t *testing.T) {
	for _, s := range []string{
		"allow a.example.com",               // no unit line
		"unit x.service\nallow",             // missing value
		"unit x.service\nallow a.com:99999", // bad port
		"unit x.service\nallow *",           // bare wildcard
		"unit x.service\nallow a.*.com",     // wildcard inside
		"unit x.service\ndeny a.com",        // unknown keyword
		"unit [\n",                          // bad glob
	} {
		if _, err := ParseConfig(strings.NewReader(s)); err == nil {
			t.Errorf("ParseConfig(%q): no error", s)
		}
	}
}

func TestUnitFromCgroup(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/img.service\n":                            "img.service",
		"0::/system.slice/system-egress.slice/egress@img.service\n": "egress@img.service",
		"0::/system.slice/garage.service/payload\n":                 "garage.service",
		"0::/init.scope\n":                                          "init.scope",
	} {
		got, err := unitFromCgroup(in)
		if err != nil || got != want {
			t.Errorf("unitFromCgroup(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/img.service\n",
		"0::/\n",
		"1:name=systemd:/system.slice/img.service\n", // cgroup v1 only
	} {
		if got, err := unitFromCgroup(in); err == nil {
			t.Errorf("unitFromCgroup(%q) = %q, want an error", in, got)
		}
	}
}

// The real SO_PEERCRED path: the test runs in a user session (or a
// container), never as a system unit, so it must be refused.
func TestPeerUnitRefusesUserProcesses(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := net.Dial("unix", sock)
		if err == nil {
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	unit, err := PeerUnit(c)
	self, _ := os.ReadFile("/proc/self/cgroup")
	switch {
	case strings.Contains(string(self), "/user.slice/") && err == nil:
		t.Fatalf("PeerUnit = %q for a process in a user session; want an error", unit)
	case err == nil && unit == "":
		t.Fatal("PeerUnit returned no unit and no error")
	}
	t.Logf("PeerUnit = %q, %v", unit, err)
}

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"217.208.186.53": true, "1.1.1.1": true, "2606:4700:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false,
		"::1": false, "fe80::1": false, "fd00::1": false, "::ffff:192.168.0.1": false,
		"64:ff9b::c0a8:1": false, "2002:c0a8:1::": false, "203.0.113.5": false,
	} {
		if got := Public(netip.MustParseAddr(s)); got != want {
			t.Errorf("Public(%s) = %v", s, got)
		}
	}
}

// --- end to end: a real Unix socket, the Go client, a TLS server ---------------

type harness struct {
	sock    string
	srv     *Server
	backend *httptest.Server
	done    chan error
}

func start(t *testing.T, cfg string, unit string, mutate func(*Server)) *harness {
	t.Helper()
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello from "+r.Host)
	}))
	t.Cleanup(backend.Close)
	_, port, _ := net.SplitHostPort(backend.Listener.Addr().String())
	cfg = strings.ReplaceAll(cfg, "PORT", port)

	sock := filepath.Join(t.TempDir(), "egress.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		Config:    mustConfig(t, cfg),
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Identify:  func(net.Conn) (string, error) { return unit, nil },
		AddressOK: func(a netip.Addr) bool { return a.IsLoopback() }, // the backend is local
	}
	if mutate != nil {
		mutate(srv)
	}
	h := &harness{sock: sock, srv: srv, backend: backend, done: make(chan error, 1)}
	go func() { h.done <- srv.Serve(l) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})
	return h
}

func (h *harness) get(url string) (*http.Response, string, error) {
	tr := client.Transport(h.sock)
	tr.TLSClientConfig = h.backend.Client().Transport.(*http.Transport).TLSClientConfig
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(url)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b), nil
}

func TestTunnel(t *testing.T) {
	h := start(t, "unit img.service\nallow localhost:PORT\n", "img.service", nil)
	_, port, _ := net.SplitHostPort(h.backend.Listener.Addr().String())
	// httptest's certificate is for 127.0.0.1 and example.com; name the
	// backend "localhost" for the proxy, verify TLS against 127.0.0.1.
	tr := client.Transport(h.sock)
	tc := h.backend.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tc.ServerName = "127.0.0.1"
	tr.TLSClientConfig = tc
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://localhost:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(string(b), "hello from localhost") {
		t.Fatalf("got %d %q", resp.StatusCode, b)
	}
}

func TestDeniedHost(t *testing.T) {
	h := start(t, "unit img.service\nallow other.example:PORT\n", "img.service", nil)
	_, _, err := h.get("https://" + h.backend.Listener.Addr().String() + "/")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("want 403 from the proxy, got %v", err)
	}
}

func TestDeniedUnit(t *testing.T) {
	h := start(t, "unit img.service\nallow localhost:PORT\n", "rootsy.service", nil)
	_, port, _ := net.SplitHostPort(h.backend.Listener.Addr().String())
	_, _, err := h.get("https://localhost:" + port + "/")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("want 403 from the proxy, got %v", err)
	}
}

func TestNonPublicAddressIsRefusedAfterDNS(t *testing.T) {
	// Allowed by name, but "localhost" resolves to loopback: the default
	// address check (Public) must refuse it.
	h := start(t, "unit img.service\nallow localhost:PORT\n", "img.service", func(s *Server) { s.AddressOK = nil })
	_, port, _ := net.SplitHostPort(h.backend.Listener.Addr().String())
	_, _, err := h.get("https://localhost:" + port + "/")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("want 403 from the proxy, got %v", err)
	}
}

func TestPlainHTTPIsRefused(t *testing.T) {
	h := start(t, "unit img.service\nallow localhost:PORT\n", "img.service", nil)
	c, err := net.Dial("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestIdleExitAndShutdown(t *testing.T) {
	h := start(t, "unit img.service\nallow localhost:PORT\n", "img.service",
		func(s *Server) { s.IdleTimeout = 100 * time.Millisecond })
	select {
	case err := <-h.done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no idle exit")
	}
}

func TestIdleTimerWaitsForOpenTunnels(t *testing.T) {
	h := start(t, "unit img.service\nallow localhost:PORT\n", "img.service",
		func(s *Server) { s.IdleTimeout = 100 * time.Millisecond })
	c, err := net.Dial("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(h.backend.Listener.Addr().String())
	io.WriteString(c, "CONNECT localhost:"+port+" HTTP/1.1\r\nHost: localhost:"+port+"\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	// Speak TLS through the tunnel after the idle timeout has passed.
	time.Sleep(300 * time.Millisecond)
	tc := tls.Client(&bufConn{c, br}, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tunnel closed while in use: %v", err)
	}
	tc.Close()
	select {
	case err := <-h.done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no idle exit after the tunnel closed")
	}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }
