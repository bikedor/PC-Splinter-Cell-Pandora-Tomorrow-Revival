package relay

import (
	"net"
	"net/netip"
	"strings"
)

// Direct hosts (UBIGS_DIRECT_HOSTS) are trusted machines with a public address, such as a dedicated
// server's game on the VPS: they are never relayed. Players are told such a host's own address (its game
// port at its public IP), and the host is told the players' own addresses, so their game traffic goes
// straight between them and never through a relay port. Every other player is relayed as before.
//
// A game on the server's own machine reaches the lobby from a loopback or local address; when the
// server's advertised address (UBIGS_HOST) is a direct host, such a game is that host, and is shown at
// the advertised address.

// parseDirect reads the direct host list (comma or space separated IPv4 addresses); bad entries are
// logged and skipped. r.hostIP is set.
func (r *Relay) parseDirect(list []string) {
	r.direct = map[netip.Addr]bool{}
	for _, item := range list {
		for _, s := range strings.FieldsFunc(item, func(c rune) bool { return c == ',' || c == ' ' || c == ';' }) {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil || !a.Unmap().Is4() || a.Unmap().IsUnspecified() {
				r.Log.Warnf("direct hosts: %q is not an IPv4 address; skipped", s)
				continue
			}
			r.direct[a.Unmap()] = true
		}
	}
	if len(r.direct) == 0 {
		return
	}
	var names []string
	for a := range r.direct {
		names = append(names, a.String())
	}
	r.Log.Infof("direct hosts (never relayed): %s", strings.Join(names, ", "))
	if r.hostIP.IsValid() && r.direct[r.hostIP] {
		r.local = localAddrs()
		r.Log.Infof("a game on this machine counts as direct host %s", r.hostIP)
	}
}

// localAddrs is this machine's own addresses.
func localAddrs() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return m
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if v, ok := netip.AddrFromSlice(n.IP); ok {
				m[v.Unmap()] = true
			}
		}
	}
	return m
}

// onThisMachine reports whether ip is this machine's (with the advertised address a direct host).
func (r *Relay) onThisMachine(ip netip.Addr) bool {
	if r.local == nil {
		return false
	}
	return ip.IsLoopback() || r.local[ip]
}

// isDirect reports whether a player at ip is a direct host.
func (r *Relay) isDirect(ip netip.Addr) bool {
	ip = ip.Unmap()
	return r.direct[ip] || r.onThisMachine(ip)
}

// publicOf is the address a direct host is shown at.
func (r *Relay) publicOf(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if r.direct[ip] {
		return ip
	}
	if r.onThisMachine(ip) {
		return r.hostIP
	}
	return ip
}

// IsDirect reports whether a player's IP is a direct host's.
func (r *Relay) IsDirect(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.isDirect(a)
}
