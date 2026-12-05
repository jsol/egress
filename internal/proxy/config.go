package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
)

// Config is one socket's policy: which systemd units may use it, and which
// hosts they may reach through it.
//
//	# /etc/egress/loopia.conf
//	unit loopia.service
//	allow api.loopia.se          # port 443 when none is given
//	allow *.example.com:8443     # any name below example.com, not example.com itself
type Config struct {
	Units []string // path.Match globs of system unit names
	Rules []Rule
}

// Rule allows one host (or, with a "*." prefix, every name below a domain)
// on one port.
type Rule struct {
	Host string
	Port string
}

// LoadConfig reads a config file.
func LoadConfig(file string) (*Config, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := ParseConfig(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return c, nil
}

// ParseConfig parses "unit GLOB" and "allow HOST[:PORT]" lines; # starts a comment.
func ParseConfig(r io.Reader) (*Config, error) {
	c := &Config{}
	s := bufio.NewScanner(r)
	for n := 1; s.Scan(); n++ {
		line, _, _ := strings.Cut(s.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("line %d: expected \"unit GLOB\" or \"allow HOST[:PORT]\"", n)
		}
		switch fields[0] {
		case "unit":
			if _, err := path.Match(fields[1], ""); err != nil {
				return nil, fmt.Errorf("line %d: bad unit glob: %w", n, err)
			}
			c.Units = append(c.Units, fields[1])
		case "allow":
			rule, err := parseRule(fields[1])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			c.Rules = append(c.Rules, rule)
		default:
			return nil, fmt.Errorf("line %d: unknown keyword %q", n, fields[0])
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(c.Units) == 0 {
		return nil, fmt.Errorf("no \"unit\" line: nobody could use this socket")
	}
	return c, nil
}

func parseRule(s string) (Rule, error) {
	host, port := s, "443"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return Rule{}, fmt.Errorf("bad port in %q", s)
	}
	host = normalize(host)
	name := strings.TrimPrefix(host, "*.")
	if name == "" || strings.Contains(name, "*") || strings.ContainsAny(name, "/ ") {
		return Rule{}, fmt.Errorf("bad host in %q (a name, or *.domain)", s)
	}
	return Rule{Host: host, Port: port}, nil
}

func normalize(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// UnitAllowed reports whether a system unit may use this socket.
func (c *Config) UnitAllowed(unit string) bool {
	for _, g := range c.Units {
		if ok, _ := path.Match(g, unit); ok {
			return true
		}
	}
	return false
}

// Allowed reports whether host:port may be reached.
func (c *Config) Allowed(host, port string) bool {
	host = normalize(host)
	for _, r := range c.Rules {
		if r.Port != port {
			continue
		}
		if suffix, ok := strings.CutPrefix(r.Host, "*"); ok {
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		} else if host == r.Host {
			return true
		}
	}
	return false
}
