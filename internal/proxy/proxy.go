// Package proxy is an HTTPS (CONNECT) egress proxy on a Unix socket, for
// services that have no network of their own: each connection is matched to
// the systemd unit it comes from, and may only reach the hosts its socket's
// config allows, and only at public addresses.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

var errNotPublic = errors.New("not a public address")

// Server serves one socket. Its Serve and Shutdown fit sdsocket.Serve.
type Server struct {
	Config *Config
	Log    *slog.Logger

	// Identify names the unit at the other end; PeerUnit when nil.
	Identify func(net.Conn) (string, error)
	// AddressOK vets each address before connecting; Public when nil.
	AddressOK func(netip.Addr) bool
	// IdleTimeout: Serve returns after this long without connections (0: never).
	// systemd starts it again on the next connection to the socket.
	IdleTimeout time.Duration
	// HeaderTimeout bounds reading the CONNECT request; DialTimeout the upstream connect.
	HeaderTimeout, DialTimeout time.Duration

	mu       sync.Mutex
	listener net.Listener
	conns    map[net.Conn]struct{}
	idle     *time.Timer
	closed   bool
	wg       sync.WaitGroup
}

// Serve accepts connections until the listener is closed by Shutdown or the
// idle timeout; then it returns http.ErrServerClosed.
func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	s.listener = l
	s.conns = map[net.Conn]struct{}{}
	if s.IdleTimeout > 0 {
		s.idle = time.AfterFunc(s.IdleTimeout, s.idleExit)
	}
	s.mu.Unlock()

	for {
		c, err := l.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return http.ErrServerClosed
			}
			return err
		}
		if !s.track(c, true) {
			c.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.track(c, false)
			defer c.Close()
			s.handle(c)
		}()
	}
}

// track adds or removes a connection and keeps the idle timer in step.
func (s *Server) track(c net.Conn, add bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		if s.closed {
			return false
		}
		s.conns[c] = struct{}{}
		if s.idle != nil {
			s.idle.Stop()
		}
	} else {
		delete(s.conns, c)
		if len(s.conns) == 0 && s.idle != nil && !s.closed {
			s.idle.Reset(s.IdleTimeout)
		}
	}
	return true
}

func (s *Server) idleExit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.conns) == 0 && !s.closed {
		s.logger().Info("idle, exiting")
		s.closed = true
		s.listener.Close()
	}
}

// Shutdown stops accepting and waits for open tunnels until ctx ends, then
// closes them.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	if s.listener != nil {
		s.listener.Close()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		for c := range s.conns {
			c.Close()
		}
		s.mu.Unlock()
		<-done
		return ctx.Err()
	}
}

func (s *Server) logger() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (s *Server) handle(c net.Conn) {
	log := s.logger()
	identify := s.Identify
	if identify == nil {
		identify = PeerUnit
	}
	unit, err := identify(c)
	if err != nil {
		log.Warn("deny", "reason", "unknown peer", "err", err)
		reply(c, http.StatusForbidden, "cannot tell which unit you are")
		return
	}
	log = log.With("unit", unit)
	if !s.Config.UnitAllowed(unit) {
		log.Warn("deny", "reason", "unit not allowed on this socket")
		reply(c, http.StatusForbidden, "this unit may not use this socket")
		return
	}

	c.SetDeadline(time.Now().Add(orDefault(s.HeaderTimeout, 30*time.Second)))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		log.Warn("deny", "reason", "bad request", "err", err)
		reply(c, http.StatusBadRequest, "bad request")
		return
	}
	if req.Method != http.MethodConnect {
		log.Warn("deny", "reason", "not CONNECT", "method", req.Method, "url", req.URL.String())
		reply(c, http.StatusMethodNotAllowed, "only CONNECT (HTTPS) is supported")
		return
	}
	host, port, err := net.SplitHostPort(req.Host)
	if err != nil {
		log.Warn("deny", "reason", "bad CONNECT target", "target", req.Host)
		reply(c, http.StatusBadRequest, "CONNECT needs host:port")
		return
	}
	log = log.With("host", host, "port", port)
	if !s.Config.Allowed(host, port) {
		log.Warn("deny", "reason", "host not allowed")
		reply(c, http.StatusForbidden, "host not allowed")
		return
	}

	addressOK := s.AddressOK
	if addressOK == nil {
		addressOK = Public
	}
	// Vet the address actually connected to, after DNS: an allowed name
	// cannot be made to point at the machine itself or the LAN.
	d := net.Dialer{
		Timeout: orDefault(s.DialTimeout, 10*time.Second),
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !addressOK(ap.Addr()) {
				return fmt.Errorf("%s: %w", address, errNotPublic)
			}
			return nil
		},
	}
	up, err := d.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		if errors.Is(err, errNotPublic) {
			log.Warn("deny", "reason", "resolves to a non-public address", "err", err)
			reply(c, http.StatusForbidden, "host resolves to a non-public address")
		} else {
			log.Warn("upstream failed", "err", err)
			reply(c, http.StatusBadGateway, "cannot connect")
		}
		return
	}
	defer up.Close()
	c.SetDeadline(time.Time{})

	start := time.Now()
	log = log.With("addr", up.RemoteAddr().String())
	log.Info("allow")
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	// Bytes the client sent right after its request (e.g. a TLS ClientHello).
	if n := br.Buffered(); n > 0 {
		b, _ := br.Peek(n)
		if _, err := up.Write(b); err != nil {
			return
		}
	}
	sent, received := pipe(c, up)
	log.Info("closed", "sent", sent, "received", received, "duration", time.Since(start).Round(time.Millisecond))
}

// pipe copies both ways until both directions are done, passing each
// side's end of stream on as a half-close.
func pipe(client, up net.Conn) (sent, received int64) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sent, _ = io.Copy(up, client)
		closeWrite(up)
	}()
	received, _ = io.Copy(client, up)
	closeWrite(client)
	wg.Wait()
	return sent, received
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		c.Close()
	}
}

func reply(c net.Conn, code int, msg string) {
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s\n",
		code, http.StatusText(code), len(msg)+1, msg)
}
