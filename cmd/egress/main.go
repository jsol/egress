// Command egress is an HTTPS egress proxy on a systemd-activated Unix socket.
//
//	egress -config /etc/egress/NAME.conf
//
// Run as egress@NAME.service from egress@NAME.socket (/run/egress/NAME.sock).
// For a local try without systemd: -listen PATH -any-peer.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	sdsocket "github.com/jsol/sd_socket"

	"github.com/jsol/egress/internal/proxy"
)

func main() {
	configFile := flag.String("config", "", "the socket's config file (unit and allow lines)")
	idle := flag.Duration("idle", 10*time.Minute, "exit after this long without connections (0: never)")
	listen := flag.String("listen", "", "listen on this Unix socket path instead of a systemd socket (development)")
	anyPeer := flag.Bool("any-peer", false, "skip the unit check: any local process may connect (development only)")
	flag.Parse()

	log := slog.New(newHandler(os.Stderr))
	if err := run(log, *configFile, *idle, *listen, *anyPeer); err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger, configFile string, idle time.Duration, listen string, anyPeer bool) error {
	if configFile == "" {
		return errors.New("-config is required")
	}
	cfg, err := proxy.LoadConfig(configFile)
	if err != nil {
		return err
	}

	var l net.Listener
	if listen != "" {
		os.Remove(listen)
		l, err = net.Listen("unix", listen)
	} else {
		l, err = sdsocket.Listener()
	}
	if err != nil {
		return err
	}
	if _, ok := l.(*net.UnixListener); !ok {
		return fmt.Errorf("listening on %s: the unit check needs a Unix socket", l.Addr())
	}

	srv := &proxy.Server{Config: cfg, Log: log, IdleTimeout: idle}
	if anyPeer {
		log.Warn("-any-peer: every local process may use this proxy")
		srv.Identify = func(net.Conn) (string, error) { return "any-peer", nil }
		cfg.Units = append(cfg.Units, "any-peer")
	}
	log.Info("serving", "socket", l.Addr().String(), "units", strings.Join(cfg.Units, " "), "rules", len(cfg.Rules))
	return sdsocket.Serve(srv, l, 10*time.Second)
}

// newHandler writes slog text lines. Under systemd (JOURNAL_STREAM set) each
// line starts with "<N>", which the journal takes as its priority, so
// denials are warnings there and errors are errors; timestamps are left to
// the journal.
func newHandler(w io.Writer) slog.Handler {
	journal := os.Getenv("JOURNAL_STREAM") != ""
	if journal {
		w = &priorityWriter{w: w}
	}
	return slog.NewTextHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if journal && len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})
}

// priorityWriter prefixes each record (slog's TextHandler writes one record
// per Write) with its journal priority, in the same write.
type priorityWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (p *priorityWriter) Write(b []byte) (int, error) {
	prio := "<6>"
	switch {
	case bytes.Contains(b, []byte("level=ERROR")):
		prio = "<3>"
	case bytes.Contains(b, []byte("level=WARN")):
		prio = "<4>"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.w.Write(append([]byte(prio), b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}
