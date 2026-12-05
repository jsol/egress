# egress

An HTTPS egress proxy on Unix sockets, for services that have no network of
their own.

A service with `PrivateNetwork=yes` sees only `lo`: nothing it does over IP
leaves the machine, and it cannot even resolve names. Unix sockets are files,
not part of the network namespace, so a socket under `/run` is still
reachable, and that becomes its one way out:

```
img.service (PrivateNetwork=yes, AF_UNIX only)
   │  CONNECT api.example.com:443   over /run/egress/img.sock
   ▼
egress@img.service ── checks: is the caller img.service? is the host allowed?
   │                          does it resolve to a public address?
   ▼
api.example.com:443   (TLS end to end between img and the server)
```

- **Per client.** Each client gets its own socket and config:
  `egress@NAME.socket` listens on `/run/egress/NAME.sock`, and its policy is
  `/etc/egress/NAME.conf`. Each socket activates its own
  `egress@NAME.service`, which exits after 10 idle minutes.
- **Who is calling** comes from the kernel, not from the client:
  `SO_PEERCRED` gives the caller's PID, and its cgroup
  (`/proc/PID/cgroup`, `0::/system.slice/img.service`) names its systemd
  unit. A process cannot leave its unit's cgroup, and processes of a
  user's own systemd manager (`user.slice`) are refused, since a user can
  name their units anything. The socket is 0666 because this check is the
  access control, and it works for dynamic users too.
- **Where it may go:** host names, allowed per socket (`allow api.example.com`,
  `allow *.example.com:8443`). Only `CONNECT` is proxied, so traffic stays
  TLS end to end and the proxy only sees the name. Plain HTTP is refused.
- **Only public addresses**, checked on the address actually connected to,
  after DNS: an allowed name cannot be pointed at the machine itself or the
  LAN. The service unit enforces the same with `IPAddressDeny=`.
- **Logging:** every decision is a journal line (`allow`, `closed` with
  byte counts, `deny` at warning priority with the reason), so journal
  monitoring sees refused attempts.

IP-based filters (`IPAddressAllow=`, nftables) cannot do this: anything
behind a CDN changes addresses all the time, and they cannot see names.

## Configure

```
# /etc/egress/loopia.conf
unit loopia.service
allow api.loopia.se          # port 443 when none is given
```

```sh
sudo install -d /etc/egress    # the package does not create it
sudo systemctl enable --now egress@loopia.socket
```

The client's unit:

```ini
[Service]
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
Environment=EGRESS_SOCKET=/run/egress/loopia.sock
Wants=egress@loopia.socket
After=egress@loopia.socket
```

(`Wants=`/`After=` go in `[Unit]`.)

## Clients

Most HTTP clients take a proxy as a TCP `host:port`, not a Unix socket.

**Go:** the `client` package gives an `http.Transport` that speaks to the
socket:

```go
import "github.com/jsol/egress/client"

hc := &http.Client{Transport: client.Transport(client.DefaultSocket())}
```

**Python** (standard library): an `HTTPSConnection` that connects to the
socket and tunnels with `set_tunnel`:

```python
import http.client, socket

class EgressHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to host through the egress proxy at socket_path."""

    def __init__(self, host, socket_path, port=443, **kw):
        super().__init__("egress", **kw)  # never dialled
        self.set_tunnel(host, port)
        self.socket_path = socket_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)
        self._tunnel()
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._tunnel_host)
```

(It uses `HTTPSConnection`'s private `_tunnel` and `_context`.)

**Programs you can't change** expect `HTTPS_PROXY=http://127.0.0.1:3128`.
A bridge (`systemd-socket-proxyd`) listening on 127.0.0.1:3128 *inside the
service's network namespace* and forwarding to the socket would serve
them; making a socket unit listen in another unit's private namespace
(`JoinsNamespaceOf=`) is not tried yet.

## Try it locally

```sh
go build ./cmd/egress
./egress -config packaging/example.conf -listen /tmp/egress.sock -any-peer
curl -p -x http://egress --unix-socket /tmp/egress.sock https://api.loopia.se/   # curl >= 7.40
```

`-any-peer` skips the unit check (a shell is not a system unit); never use
it in a unit.

## Limits and to do

- The caller's PID is read at connect time; a PID reused between that and
  reading its cgroup would be misattributed. `SO_PEERPIDFD` (Linux 6.5)
  closes that gap.
- No TLS interception, so no URL or method filtering: a client allowed to
  reach a host may do anything there.
- One process per client socket; fine for a handful of services. All
  instances share one dynamic user (`egress`).
- Tested in an Ubuntu 26.04 container (systemd 259): sandboxed clients reach
  allowed hosts, other hosts and other units get 403. `IPAddressDeny=` is not
  enforced in a rootless container (no eBPF), so there only the program's own
  address check applied; not yet tried on a real host.

## Development

```sh
go test -race ./...
~/git/github.com/jsol/deb-tools/build-deb.sh --lint   # dist/egress_*.deb
```

Releases: push a version tag; `.github/workflows/deb.yml` builds it with
[deb-tools](https://github.com/jsol/deb-tools) and publishes it to the apt
repository.
