package proxy

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
)

// PeerUnit returns the systemd system unit of the process at the other end
// of a Unix socket connection: SO_PEERCRED gives its PID, and the PID's
// cgroup names the unit. Every process of a unit is in the unit's cgroup,
// and unprivileged processes cannot move themselves into another one.
//
// TODO: the PID is read once at connect time; if the peer exits and the PID
// is reused before /proc is read, the wrong cgroup is seen. SO_PEERPIDFD
// (Linux 6.5) closes that gap.
func PeerUnit(c net.Conn) (string, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return "", errors.New("not a Unix socket connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return "", err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return "", err
	}
	if credErr != nil {
		return "", credErr
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", cred.Pid))
	if err != nil {
		return "", err
	}
	return unitFromCgroup(string(data))
}

// unitFromCgroup turns a cgroup v2 /proc/PID/cgroup ("0::/system.slice/img.service")
// into the unit name. Only system units count: a user's own manager can
// name its units anything.
func unitFromCgroup(s string) (string, error) {
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		p, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		for _, part := range strings.Split(strings.Trim(p, "/"), "/") {
			if part == "user.slice" {
				return "", fmt.Errorf("not a system unit (%s)", p)
			}
			if strings.HasSuffix(part, ".slice") {
				continue
			}
			if part == "" {
				break
			}
			return part, nil
		}
		return "", fmt.Errorf("no unit in cgroup %q", p)
	}
	return "", errors.New("no cgroup v2 entry")
}
