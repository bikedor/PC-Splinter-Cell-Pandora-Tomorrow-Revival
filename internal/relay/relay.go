// Package relay forwards the players' peer-to-peer game traffic through the server, so no player learns
// another's address and nobody needs to forward their game port.
//
// Each player gets one relay port when the NAT service sees its game port (its ping). Every other
// player is told that port as the player's address: in the NAT reply (which the game advertises as its
// own address), the room info and member data. A datagram that peer Y sends to player X's relay port is
// forwarded to X's real address from Y's relay port, so X sees every peer at one consistent address,
// the one it was told. Only verified addresses (seen by the NAT service) of players in the same room or
// game are forwarded between, at a capped rate.
//
// Home routers and VPNs let a datagram in only from an address the player has sent to. A joiner sends
// first, to the host's relay port, so replies from that port reach it; but the host has never sent to
// the joiner's relay port, so the joiner's first datagrams would be dropped by the host's router. The
// host's game socket pings the NAT service every 25 s, which keeps its router open for the NAT port: a
// joiner's datagrams go to the host from the NAT port, and what the host sends back to the NAT port goes
// to the joiner from the host's relay port. This is one joiner per host socket at a time (the host sees
// every peer delivered this way at the one NAT address); a second joiner meanwhile gets the direct way.
package relay

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
)

// Defaults.
const (
	DefaultPortMin = 9000
	DefaultPortMax = 9999
	// DefaultIdle frees a relay port nothing used for this long (pings, traffic).
	DefaultIdle = 5 * time.Minute
	// DefaultPacketsPerSecond and DefaultBytesPerSecond cap what a relay port forwards to its player.
	DefaultPacketsPerSecond = 400
	DefaultBytesPerSecond   = 256 * 1024
)

// Config configures the relay.
type Config struct {
	Bind             string // listening address
	Host             string // advertised address (UBIGS_HOST); empty: the address each player reaches
	PortMin, PortMax int
	MaxPerIP         int
	Idle             time.Duration
	PacketsPerSecond float64
	BytesPerSecond   float64
}

// Relay is the running relay.
type Relay struct {
	cfg Config
	Log *logx.Logger
	// Peers reports whether two player addresses may reach each other (same room or game).
	Peers func(a, b string) bool
	// Steer asks the NAT service to have the game socket at host ping a relay port, which opens the
	// host's router for datagrams from it; nil: never.
	Steer func(host netip.AddrPort, port uint16) bool
	// Ping hands the NAT service a 4-byte datagram that reached a relay port: true if it was a ping of
	// the service's (a steered socket pinging), which is not forwarded.
	Ping func(data []byte, from netip.AddrPort, port uint16) bool

	hostIP netip.Addr // resolved Host, if set

	mu      sync.Mutex
	byReal  map[netip.AddrPort]*endpoint
	byPort  map[uint16]*endpoint
	next    int
	routes  map[netip.Addr]netip.Addr
	closed  bool
	allowed map[[2]netip.Addr]time.Time // cache of Peers answers
	warned  map[string]time.Time        // last log of a kind of drop
	// natConn is the NAT service's socket, which every player's game socket keeps open (nil: unused)
	natConn *net.UDPConn
	links   map[netip.AddrPort]*link     // by the host's game socket: the joiner delivered from the NAT port
	last    map[netip.AddrPort]uint16    // the relay port a real socket last had, to give it back
	former  map[uint16]netip.AddrPort    // the real socket a freed relay port belonged to
	pairs   map[[2]netip.AddrPort]string // first datagram logged, by sender and receiver
	opened  map[opening]time.Time        // a real socket sent to a relay port: its router lets that port in
	steered map[opening]time.Time        // last steer of a host socket to a relay port
	holes   map[opening]time.Time        // a relay port players reach a host socket from: last use
	spares  map[netip.AddrPort]*endpoint // by host socket: a port its pings keep open for its next connection
	served  map[netip.AddrPort]time.Time // by host socket: last datagram a joiner sent it
	wg      sync.WaitGroup
	totals  Stats
}

type endpoint struct {
	real   netip.AddrPort
	port   uint16
	conn   *net.UDPConn
	seen   time.Time // last ping or traffic
	tokens float64
	bytes  float64
	refill time.Time
	stats  Stats
	// spareFor is the host socket a spare port is kept open for (real is unset until a connection takes it)
	spareFor netip.AddrPort
	// began is when the socket's current connection started (its first datagram after RestartIdle or
	// ever), toward the socket it sends to, by way; zero once that socket answered
	began  time.Time
	toward netip.AddrPort
	way    string
	// pinged and pingedBefore are the socket's last two NAT pings (a host's sockets ping every 25 s,
	// a joiner's once when it joins)
	pinged, pingedBefore time.Time
	// spare is set on a port a connection took from a host's spares: it reaches the host from its own
	// port, never through the NAT port
	spare bool
	// sent is the socket's last game datagram (not a ping); zero while it has only pinged
	sent time.Time
}

// hosting reports whether the socket keeps pinging the NAT service, as a host's do every 25 s.
// r.mu is held.
func (e *endpoint) hosting(now time.Time) bool {
	return !e.pingedBefore.IsZero() && now.Sub(e.pinged) < time.Minute && e.pinged.Sub(e.pingedBefore) < time.Minute
}

// noteping notes a NAT ping from a socket. r.mu is held.
func (e *endpoint) noteping(now time.Time) {
	e.pingedBefore, e.pinged = e.pinged, now
}

// link is a joiner whose datagrams reach a host from the NAT port.
type link struct {
	joiner netip.AddrPort // the joiner's socket that sent last
	via    *endpoint      // the host's relay port the joiner sends to, and replies come from
	seen   time.Time
}

// opening is a real socket that sent to a relay port.
type opening struct {
	from netip.AddrPort
	port uint16
}

// OpenedFor is how long a socket that sent to a relay port is taken to accept datagrams from it (home
// routers keep a UDP mapping 30 s or more after the last datagram).
const OpenedFor = 30 * time.Second

// LinkIdle frees a host's NAT-port link for another player after this long without traffic. A room
// connection is quiet for the whole match, and the host keeps it at the NAT address all along: the
// player's own later sockets never take it over (2026-12-04: one did after a 4-minute match, the host
// saw the new connection at the old one's address, and the player got "game no longer available").
const LinkIdle = 2 * time.Minute

// Stats count what a relay port forwarded.
type Stats struct {
	Packets, Bytes, Dropped uint64
	// Delay is the total time between receiving and sending the forwarded datagrams.
	Delay time.Duration
}

// New returns a relay; Start begins serving.
func New(cfg Config, log *logx.Logger) (*Relay, error) {
	if cfg.PortMin <= 0 || cfg.PortMax < cfg.PortMin || cfg.PortMax > 65535 {
		return nil, fmt.Errorf("relay: bad port range %d-%d", cfg.PortMin, cfg.PortMax)
	}
	if cfg.Idle <= 0 {
		cfg.Idle = DefaultIdle
	}
	if cfg.PacketsPerSecond <= 0 {
		cfg.PacketsPerSecond = DefaultPacketsPerSecond
	}
	if cfg.BytesPerSecond <= 0 {
		cfg.BytesPerSecond = DefaultBytesPerSecond
	}
	if cfg.MaxPerIP <= 0 {
		cfg.MaxPerIP = 16
	}
	r := &Relay{cfg: cfg, Log: log, byReal: map[netip.AddrPort]*endpoint{}, byPort: map[uint16]*endpoint{},
		next: cfg.PortMin, routes: map[netip.Addr]netip.Addr{}, allowed: map[[2]netip.Addr]time.Time{}, warned: map[string]time.Time{},
		links: map[netip.AddrPort]*link{}, last: map[netip.AddrPort]uint16{}, former: map[uint16]netip.AddrPort{},
		pairs: map[[2]netip.AddrPort]string{}, opened: map[opening]time.Time{}, steered: map[opening]time.Time{}, holes: map[opening]time.Time{},
		spares: map[netip.AddrPort]*endpoint{}, served: map[netip.AddrPort]time.Time{}}
	if cfg.Host != "" {
		if a, err := netip.ParseAddr(cfg.Host); err == nil && a.Unmap().Is4() {
			r.hostIP = a.Unmap()
		} else {
			ips, err := net.LookupIP(cfg.Host)
			if err != nil {
				return nil, fmt.Errorf("relay: resolving %s: %w", cfg.Host, err)
			}
			for _, ip := range ips {
				if v4 := ip.To4(); v4 != nil {
					r.hostIP = netip.AddrFrom4([4]byte(v4))
					break
				}
			}
			if !r.hostIP.IsValid() {
				return nil, fmt.Errorf("relay: %s has no IPv4 address", cfg.Host)
			}
		}
	}
	return r, nil
}

// SetNATConn gives the relay the NAT service's socket, to reach a host's game socket from the port it
// pings (see the package comment).
func (r *Relay) SetNATConn(c *net.UDPConn) {
	r.mu.Lock()
	r.natConn = c
	r.mu.Unlock()
}

// Ports returns the relay's port range.
func (r *Relay) Ports() (int, int) { return r.cfg.PortMin, r.cfg.PortMax }

// hostFor is the relay's address as the player at ip reaches it.
func (r *Relay) hostFor(ip netip.Addr) netip.Addr {
	if r.hostIP.IsValid() {
		return r.hostIP
	}
	if ip.IsLoopback() {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	if a, ok := r.routes[ip]; ok {
		return a
	}
	// the local address the system would send to the player from; no packet is sent
	a := netip.IPv4Unspecified()
	if c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 9))); err == nil {
		if la, ok := c.LocalAddr().(*net.UDPAddr); ok {
			if v, ok := netip.AddrFromSlice(la.IP); ok {
				a = v.Unmap()
			}
		}
		c.Close()
	}
	r.routes[ip] = a
	return a
}

// Observed is the NAT service's hook: the player's verified public address. It returns the relay
// address the player is told instead, allocating a relay port on first sight.
func (r *Relay) Observed(real netip.AddrPort) (netip.AddrPort, bool) {
	real = netip.AddrPortFrom(real.Addr().Unmap(), real.Port())
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return netip.AddrPort{}, false
	}
	e := r.byReal[real]
	if e == nil {
		var err error
		if e, err = r.allocate(real); err != nil {
			r.Log.Warnf("no relay port for %s: %v", real, err)
			return netip.AddrPort{}, false
		}
	}
	e.seen = time.Now()
	e.noteping(e.seen)
	return netip.AddrPortFrom(r.hostFor(real.Addr()), e.port), true
}

// allocate opens a relay port for a player. r.mu is held.
func (r *Relay) allocate(real netip.AddrPort) (*endpoint, error) {
	n := 0
	for _, e := range r.byReal {
		if e.real.Addr() == real.Addr() {
			n++
		}
	}
	if n >= r.cfg.MaxPerIP {
		return nil, errors.New("too many relay ports for the address")
	}
	// a socket that had a port gets it back if it is free: the game keeps advertising the address it was
	// told (a room hosted after the port was freed for idleness still named it, 2026-12-04)
	again, hadPort := r.last[real]
	e, err := r.listen(again, hadPort)
	if err != nil {
		return nil, err
	}
	e.real = real
	r.byReal[real] = e
	r.Log.Infof("relay port %d for %s", e.port, real)
	return e, nil
}

// listen opens a relay port (prefer, if want and it is free) and starts forwarding what arrives on it.
// r.mu is held.
func (r *Relay) listen(prefer uint16, want bool) (*endpoint, error) {
	size := r.cfg.PortMax - r.cfg.PortMin + 1
	for i := 0; i < size; i++ {
		port := r.next
		if want && i == 0 && r.byPort[prefer] == nil {
			port = int(prefer)
		} else {
			r.next++
			if r.next > r.cfg.PortMax {
				r.next = r.cfg.PortMin
			}
		}
		if r.byPort[uint16(port)] != nil {
			continue
		}
		addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(r.cfg.Bind, fmt.Sprint(port)))
		if err != nil {
			return nil, err
		}
		conn, err := net.ListenUDP("udp4", addr)
		if err != nil {
			continue // taken by another program
		}
		now := time.Now()
		e := &endpoint{port: uint16(port), conn: conn, seen: now, refill: now,
			tokens: r.cfg.PacketsPerSecond, bytes: r.cfg.BytesPerSecond}
		r.byPort[e.port] = e
		r.wg.Add(1)
		go r.forward(e)
		return e, nil
	}
	return nil, errors.New("the relay port range is used up")
}

// RestartIdle is how long a player's socket is quiet before what it sends next counts as a new
// connection: Pandora Tomorrow's sockets send many datagrams a second while connected.
const RestartIdle = 10 * time.Second

// restart moves a player's socket that sends to a host again after a quiet spell onto the host's
// spare port, unless the host pinged the socket's own port lately. PT cycles through three sockets,
// one connection per map load, so the fourth connection comes from the first socket, the one that
// reached the host through the NAT port. That path is wrong for it twice over: after a while its hole
// on the host's router is cold (2026-12-05 01:41, its datagrams reached nobody), and when they do get
// through the host takes them for the first, finished connection and ignores them (2026-12-05 02:25,
// 503 datagrams delivered, none answered). The host sees the new connection come from the spare port,
// as it would any new one. A spare the host has not pinged lately is still used, and the host is
// steered to it. r.mu is held.
func (r *Relay) restart(src, dst *endpoint, host netip.AddrPort, now time.Time) *endpoint {
	if src.sent.IsZero() || now.Sub(src.seen) < RestartIdle || src.spareFor.IsValid() || src.hosting(now) || !dst.hosting(now) {
		return src // a socket that has only pinged (2026-12-05 02:54: a first join was moved off the NAT port)
	}
	if t, ok := r.opened[opening{host, src.port}]; ok && now.Sub(t) <= SpareFresh {
		return src // the host pinged its port lately
	}
	sp := r.spares[host]
	if sp == nil {
		if sp = r.newSpare(host); sp == nil {
			return src
		}
	}
	real := src.real
	quiet := now.Sub(src.seen).Round(time.Second)
	delete(r.spares, host)
	sp.spareFor = netip.AddrPort{}
	sp.real, sp.seen, sp.spare = real, now, true
	r.byReal[real] = sp
	delete(r.byPort, src.port)
	src.conn.Close()
	r.former[src.port] = real
	for k, l := range r.links {
		if l.joiner == real || l.via == src {
			delete(r.links, k)
		}
	}
	for k := range r.opened {
		if k.port == src.port {
			delete(r.opened, k)
		}
	}
	for k := range r.holes {
		if k.port == src.port {
			delete(r.holes, k)
		}
	}
	if t, ok := r.opened[opening{host, sp.port}]; ok && now.Sub(t) <= SpareFresh {
		r.Log.Infof("relay port %d for %s (was %d): its socket came back after %v quiet, so its new connection "+
			"takes the spare %s pinged %v ago", sp.port, real, src.port, quiet, host, now.Sub(t).Round(time.Second))
		r.nextSpare(host, now)
	} else {
		r.Log.Infof("relay port %d for %s (was %d): its socket came back after %v quiet, so its new connection "+
			"takes the spare of %s, which it has not pinged lately: steering it there", sp.port, real, src.port, quiet, host)
		r.steer(host, sp.port, now)
	}
	return sp
}

// SpareFresh is how long a spare port the host pinged stays usable: a router or VPN keeps a UDP mapping
// nothing came back on for about 30 s (Linux conntrack's default).
const SpareFresh = 28 * time.Second

// newSpare opens a spare port for a host socket. r.mu is held.
func (r *Relay) newSpare(host netip.AddrPort) *endpoint {
	if r.closed || r.byReal[host] == nil {
		return nil
	}
	e, err := r.listen(0, false)
	if err != nil {
		r.Log.Warnf("no spare relay port for %s: %v", host, err)
		return nil
	}
	e.spareFor = host
	r.spares[host] = e
	r.Log.Infof("spare relay port %d for %s: its pings keep it open for its next connection", e.port, host)
	return e
}

// nextSpare opens the host's next spare once a connection took one, and steers the host's next ping to
// it, so the connection after that finds it warm. r.mu is held.
func (r *Relay) nextSpare(host netip.AddrPort, now time.Time) {
	if ns := r.newSpare(host); ns != nil {
		r.steer(host, ns.port, now)
	}
}

// takeSpare gives the host's spare port to a new connection from a player's socket, if the host pinged
// it recently enough that its router lets it in. r.mu is held.
func (r *Relay) takeSpare(host, from netip.AddrPort, now time.Time) *endpoint {
	e := r.spares[host]
	if e == nil {
		return nil
	}
	t, ok := r.opened[opening{host, e.port}]
	if !ok || now.Sub(t) > SpareFresh {
		return nil
	}
	delete(r.spares, host)
	e.spareFor = netip.AddrPort{}
	e.real = from
	e.seen = now
	e.spare = true
	r.byReal[from] = e
	r.Log.Infof("relay port %d for %s: the spare %s pinged %v ago, so it gets in at once", e.port, from, host,
		now.Sub(t).Round(time.Second))
	r.nextSpare(host, now)
	return e
}

// PeerAddr is the lobby's hook: the relay address standing for the player at playerIP, as the player
// at viewerIP reaches it. A hint naming one of the player's relay ports picks it.
func (r *Relay) PeerAddr(playerIP string, hint netip.AddrPort, viewerIP string) (netip.AddrPort, bool) {
	player, err := netip.ParseAddr(playerIP)
	if err != nil {
		return netip.AddrPort{}, false
	}
	viewer, err := netip.ParseAddr(viewerIP)
	if err != nil {
		return netip.AddrPort{}, false
	}
	player = player.Unmap()
	r.mu.Lock()
	defer r.mu.Unlock()
	var best *endpoint
	if e := r.byPort[hint.Port()]; e != nil && hint.Port() != 0 && e.real.Addr() == player {
		best = e
	} else if e := r.byReal[netip.AddrPortFrom(hint.Addr().Unmap(), hint.Port())]; e != nil && e.real.Addr() == player {
		best = e
	} else if f, ok := r.former[hint.Port()]; ok && hint.Port() != 0 && f.Addr() == player && r.byReal[f] != nil {
		// a relay port the player was told before it was freed: the same socket's port now
		best = r.byReal[f]
	} else if r.ownSocket(player, hint) {
		// a socket the player's own data names at the player's own address (a LAN player, or one not
		// behind NAT): its port now, so peers get the right address before any datagram or ping
		if e, err := r.allocate(netip.AddrPortFrom(player, hint.Port())); err == nil {
			best = e
		} else {
			r.Log.Warnf("no relay port for %s: %v", netip.AddrPortFrom(player, hint.Port()), err)
		}
	}
	if best == nil {
		for _, e := range r.byReal {
			if e.real.Addr() == player && (best == nil || e.seen.After(best.seen)) {
				best = e
			}
		}
	}
	if best == nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(r.hostFor(viewer.Unmap()), best.port), true
}

// ownSocket reports whether hint is a real socket of the player at its own address that has no relay
// port yet. r.mu is held.
func (r *Relay) ownSocket(player netip.Addr, hint netip.AddrPort) bool {
	if r.closed || hint.Port() == 0 || hint.Addr().Unmap() != player {
		return false
	}
	// never a relay address: a port of the relay's own range at the server's address would loop
	if p := int(hint.Port()); p >= r.cfg.PortMin && p <= r.cfg.PortMax {
		return false
	}
	return r.byReal[netip.AddrPortFrom(player, hint.Port())] == nil
}

// HasSocket reports whether a real socket has a relay port.
func (r *Relay) HasSocket(real netip.AddrPort) bool {
	real = netip.AddrPortFrom(real.Addr().Unmap(), real.Port())
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byReal[real] != nil
}

// IsRelayAddr reports whether a is one of the relay's addresses.
func (r *Relay) IsRelayAddr(a netip.AddrPort) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byPort[a.Port()] != nil
}

// peers asks the lobby, with a short cache (it runs per datagram).
func (r *Relay) peers(a, b netip.Addr, now time.Time) bool {
	key := [2]netip.Addr{a, b}
	r.mu.Lock()
	until, ok := r.allowed[key]
	r.mu.Unlock()
	if ok && now.Before(until) {
		return true
	}
	if r.Peers == nil || !r.Peers(a.String(), b.String()) {
		return false
	}
	r.mu.Lock()
	r.allowed[key] = now.Add(2 * time.Second)
	r.mu.Unlock()
	return true
}

// forward relays what arrives on a player's relay port to the player, from the sender's relay port.
func (r *Relay) forward(dst *endpoint) {
	defer r.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, from, err := dst.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		start := time.Now()
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		r.mu.Lock()
		// The game talks from several sockets (its player info names three consecutive ports), and only
		// one of them pings the NAT service. Each real socket gets a relay port of its own, so the reply
		// to a datagram goes back to the socket that sent it: a socket of a player already known (same
		// IP) is given its port on its first datagram here.
		src := r.byReal[from]
		known := src != nil
		if !known {
			for _, e := range r.byReal {
				if e.real.Addr() == from.Addr() {
					known = true
					break
				}
			}
		}
		closed := r.closed
		real := dst.real // unset while dst is a spare port nobody has yet
		r.mu.Unlock()
		// a steered host socket pinging this port: its router now lets the port in
		if n == 4 && r.Ping != nil && r.Ping(buf[:4], from, dst.port) {
			r.mu.Lock()
			r.opened[opening{from, dst.port}] = start
			if e := r.byReal[from]; e != nil {
				e.noteping(start)
			}
			r.mu.Unlock()
			r.first(from, netip.AddrPortFrom(netip.IPv4Unspecified(), dst.port), "ping: its router lets this relay port in")
			continue
		}
		// a player in the same room or game whose NAT ping has not come yet (its first try after the
		// server restarted was dropped, 2026-12-04) counts as verified too
		if !real.IsValid() {
			r.drop(dst, from, "a spare port no connection has yet")
			continue
		}
		if !known && !closed && r.peers(from.Addr(), real.Addr(), start) {
			known = true
		}
		// only verified players of the same room or game, never arbitrary hosts
		if !known || closed || src == dst {
			r.drop(dst, from, "not a player's verified address")
			continue
		}
		if !r.peers(from.Addr(), real.Addr(), start) {
			r.drop(dst, from, "not in the same room or game")
			continue
		}
		newSrc := src == nil
		if src == nil {
			var err error
			r.mu.Lock()
			if src = r.byReal[from]; src == nil && !r.closed {
				// a new connection to a host gets the spare port the host keeps open, if it is fresh:
				// it reaches the host at once instead of waiting up to 25 s for a steered ping
				if src = r.takeSpare(real, from, start); src == nil {
					src, err = r.allocate(from)
				}
			}
			r.mu.Unlock()
			if src == nil {
				why := "the relay is closing"
				if err != nil {
					why = "no relay port for the socket: " + err.Error()
				}
				r.drop(dst, from, why)
				continue
			}
		}
		r.mu.Lock()
		quiet := start.Sub(src.seen)
		src = r.restart(src, dst, real, start)
		r.mu.Unlock()
		if newSrc {
			quiet = 1 << 62 // never sent before
		}
		fresh := quiet >= RestartIdle
		out, way := src.conn, "from its relay port"
		if nc := r.linkFor(from, src, dst, start); nc != nil {
			out, way = nc, "from the NAT port"
		}
		if !r.take(dst, n, start) {
			r.drop(dst, from, "over the rate limit")
			continue
		}
		// noted before the send, so whoever the datagram reaches sees the relay's state with it
		r.mu.Lock()
		r.opened[opening{from, dst.port}] = start
		src.sent = start
		if dst.hosting(start) {
			r.served[real] = start
		}
		if out == src.conn {
			r.holes[opening{real, src.port}] = start
		}
		r.mu.Unlock()
		r.connection(src, dst, from, real, way, fresh, quiet, start)
		if _, err := out.WriteToUDPAddrPort(buf[:n], real); err != nil {
			r.drop(dst, from, err.Error())
			continue
		}
		r.first(from, real, way)
		r.mu.Lock()
		delay := time.Since(start)
		for _, s := range []*Stats{&dst.stats, &r.totals} {
			s.Packets++
			s.Bytes += uint64(n)
			s.Delay += delay
		}
		dst.seen = start
		src.seen = start
		r.mu.Unlock()
	}
}

// public reports whether a is an internet address. Players at one public address (one household on a
// server on the internet) still sit behind their router, which drops datagrams from relay ports the
// host has not sent to: they take the NAT-port link and steering like anyone. Players at one private
// address are on the server's own LAN, where nothing filters.
func public(a netip.Addr) bool {
	return !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified()
}

// linkFor returns the NAT socket when the datagram from a joiner's socket to a host goes from the NAT
// port: the host has not sent to the joiner's relay port lately (its router would drop the datagram)
// and the host's NAT-port link is free, idle, or the joiner's already. Players on the server's own LAN
// reach each other's relay ports directly.
func (r *Relay) linkFor(from netip.AddrPort, src, dst *endpoint, now time.Time) *net.UDPConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.natConn == nil || (from.Addr() == dst.real.Addr() && !public(from.Addr())) {
		return nil
	}
	if t, ok := r.opened[opening{dst.real, src.port}]; ok && now.Sub(t) < OpenedFor {
		return nil
	}
	if src.spare {
		// a connection on a port taken from the host's spares: the host knows the NAT port as an
		// earlier connection's address
		if !src.began.IsZero() { // answered connections need no steer: it would take the spare's ping
			r.steer(dst.real, src.port, now)
		}
		return nil
	}
	l := r.links[dst.real]
	switch {
	case l == nil || (now.Sub(l.seen) > LinkIdle && l.joiner.Addr() != from.Addr()):
		if l != nil && l.joiner != from {
			r.Log.Infof("NAT-port link of %s passes from %s to %s", dst.real, l.joiner, from)
		}
		r.links[dst.real] = &link{joiner: from, via: dst, seen: now}
	case l.joiner == from:
		l.via, l.seen = dst, now
	default:
		// another connection (another joiner, or the joiner's next socket: Pandora Tomorrow opens one
		// when the match loads) must reach the host from an address of its own, or the host takes it
		// for the first one: it goes from its relay port, and the host is steered to ping that port
		r.steer(dst.real, src.port, now)
		return nil
	}
	return r.natConn
}

// steer asks the NAT service, at most every few seconds per port, to make the host's socket ping a
// relay port. r.mu is held.
func (r *Relay) steer(host netip.AddrPort, port uint16, now time.Time) {
	k := opening{host, port}
	if r.Steer == nil || now.Sub(r.steered[k]) < SteerEvery {
		return
	}
	r.steered[k] = now
	go func() {
		if r.Steer(host, port) {
			r.Log.Infof("asked %s to ping relay port %d, so its router lets the port in", host, port)
		} else {
			r.Log.Infof("could not ask %s to ping relay port %d (no NAT connection)", host, port)
		}
	}()
}

// HoleNeeded is how long a relay port a player reached a host from is kept open by the host's pings
// after its last use: a connection comes back on its socket at the next map load (match start, revenge
// round, back to the lobby), which can be a whole match later.
const HoleNeeded = 15 * time.Minute

// HoleCold is when a needed relay port is due a ping from the host: home routers forget a UDP mapping
// after 30 s to a few minutes of silence (2026-12-04: a hole quiet 3 minutes was gone at the match end,
// and the player could not get back to the lobby).
const HoleCold = 40 * time.Second

// NextPing is the NAT service's hook when a host socket pings: the relay port it should ping next, or 0
// for the NAT port (natAge: since the socket's last ping there).
//
// One ping every 25 s, on a router or VPN that only lets in what the host sent to: until a joiner has
// sent to the host the NAT port gets the pings (a first join comes that way). From then on every ping
// keeps a spare port open, which each later connection takes at once (see takeSpare and restart). A
// steered ping lands up to 25 s later and PT gives up on a connection after about 15 s, so a spare
// opened only when a connection needs it is too late half the time (2026-12-05 02:58: pinged one
// second after the joiner gave up). Earlier connections' relay ports get no pings: PT never reuses one.
func (r *Relay) NextPing(host netip.AddrPort, natAge time.Duration) uint16 {
	host = netip.AddrPortFrom(host.Addr().Unmap(), host.Port())
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.served[host]
	if l := r.links[host]; l != nil && (!ok || l.seen.After(t)) {
		t, ok = l.seen, true
	}
	if !ok || now.Sub(t) > HoleNeeded {
		return 0 // no joiner yet: the NAT port, for the first join
	}
	if r.spares[host] == nil && r.newSpare(host) == nil {
		return 0
	}
	return r.spares[host].port
}

// SteerEvery is how often a host socket is asked again to ping a relay port it has not pinged.
const SteerEvery = 5 * time.Second

// HostData is the NAT service's hook for a datagram that is not its own: game data a host sent back to
// the NAT port goes to its linked joiner, from the host's relay port the joiner sends to. It reports
// whether the datagram was the relay's.
func (r *Relay) HostData(data []byte, from netip.AddrPort) bool {
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	now := time.Now()
	r.mu.Lock()
	l := r.links[from]
	if l == nil || r.closed {
		r.mu.Unlock()
		return false
	}
	to, via := l.joiner, l.via
	l.seen = now
	r.mu.Unlock()
	if !r.peers(from.Addr(), to.Addr(), now) {
		r.drop(via, from, "not in the same room or game")
		return true
	}
	if _, err := via.conn.WriteToUDPAddrPort(data, to); err != nil {
		r.drop(via, from, err.Error())
		return true
	}
	r.mu.Lock()
	for _, s := range []*Stats{&via.stats, &r.totals} {
		s.Packets++
		s.Bytes += uint64(len(data))
	}
	via.seen = now
	r.mu.Unlock()
	r.first(from, to, "back from the NAT port")
	r.mu.Lock()
	if e := r.byReal[to]; e != nil {
		r.answered(e, from, now)
	}
	r.mu.Unlock()
	return true
}

// NoAnswer is how long a new connection may go unanswered before the log says so: Pandora Tomorrow
// gives up on a connection after about 15 s.
const NoAnswer = 5 * time.Second

// connection logs the start of a socket's connection (its first datagram ever or after RestartIdle)
// and notes that the socket it sends to answered. Each line names the way the datagrams take, so a
// connection that never reaches its host is visible in the log next to the way it was sent.
func (r *Relay) connection(src, dst *endpoint, from, to netip.AddrPort, way string, fresh bool, quiet time.Duration, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answered(dst, from, now)
	if !fresh {
		return
	}
	src.began, src.toward, src.way = now, to, way
	what := "new socket"
	if quiet < 24*time.Hour {
		what = fmt.Sprintf("after %v quiet", quiet.Round(time.Second))
	}
	r.Log.Infof("connection %s -> %s starts (%s): relay port %d, %s", from, to, what, src.port, way)
}

// answered notes that from sent to e's socket: e's connection toward from is answered. r.mu is held.
func (r *Relay) answered(e *endpoint, from netip.AddrPort, now time.Time) {
	if e.began.IsZero() || e.toward != from {
		return
	}
	r.Log.Infof("connection %s -> %s answered after %v", e.real, from, now.Sub(e.began).Round(time.Millisecond))
	e.began = time.Time{}
}

// Describe lists the relay ports of the sockets at ip, for the lobby's log.
func (r *Relay) Describe(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "unknown address"
	}
	a = a.Unmap()
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	var parts []string
	for real, e := range r.byReal {
		if real.Addr() != a {
			continue
		}
		p := fmt.Sprintf("port %d for :%d (last datagram %v ago", e.port, real.Port(), now.Sub(e.seen).Round(time.Second))
		if !e.began.IsZero() {
			p += fmt.Sprintf(", connection to %s unanswered for %v", e.toward, now.Sub(e.began).Round(time.Second))
		}
		if sp := r.spares[real]; sp != nil {
			if t, ok := r.opened[opening{real, sp.port}]; ok {
				p += fmt.Sprintf(", spare %d pinged %v ago", sp.port, now.Sub(t).Round(time.Second))
			} else {
				p += fmt.Sprintf(", spare %d not pinged yet", sp.port)
			}
		}
		parts = append(parts, p+")")
	}
	if len(parts) == 0 {
		return "none"
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// first logs the first datagram relayed between two sockets each way, and when the way changes.
func (r *Relay) first(from, to netip.AddrPort, way string) {
	key := [2]netip.AddrPort{from, to}
	r.mu.Lock()
	logged := r.pairs[key] == way
	r.pairs[key] = way
	r.mu.Unlock()
	if !logged {
		r.Log.Infof("relaying %s -> %s (%s)", from, to, way)
	}
}

// drop counts a datagram not forwarded, and says why now and then.
func (r *Relay) drop(e *endpoint, from netip.AddrPort, why string) {
	r.mu.Lock()
	e.stats.Dropped++
	r.totals.Dropped++
	now := time.Now()
	key := from.String() + " " + why
	last, seen := r.warned[key]
	if !seen || now.Sub(last) > time.Minute {
		r.warned[key] = now
		r.mu.Unlock()
		r.Log.Infof("dropped a datagram from %s to relay port %d: %s", from, e.port, why)
		return
	}
	r.mu.Unlock()
}

// take spends rate tokens for a datagram to the endpoint's player.
func (r *Relay) take(e *endpoint, size int, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	dt := now.Sub(e.refill).Seconds()
	e.refill = now
	e.tokens = min(r.cfg.PacketsPerSecond, e.tokens+dt*r.cfg.PacketsPerSecond)
	e.bytes = min(r.cfg.BytesPerSecond, e.bytes+dt*r.cfg.BytesPerSecond)
	if e.tokens < 1 || e.bytes < float64(size) {
		return false
	}
	e.tokens--
	e.bytes -= float64(size)
	return true
}

// Forget frees the relay ports of a player address (its game connection ended).
func (r *Relay) Forget(ip string) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.byReal {
		if e.real.Addr() == a.Unmap() {
			r.free(e, "the player left")
		}
	}
}

// Release frees the relay port of an address its player's pings no longer come from (the NAT service's
// hook).
func (r *Relay) Release(real netip.AddrPort) {
	real = netip.AddrPortFrom(real.Addr().Unmap(), real.Port())
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.byReal[real]; e != nil {
		r.free(e, "its pings come from another address")
	}
}

// free closes a relay port. r.mu is held.
func (r *Relay) free(e *endpoint, why string) {
	if e.spareFor.IsValid() {
		delete(r.spares, e.spareFor)
		delete(r.byPort, e.port)
		e.conn.Close()
		for k := range r.opened {
			if k.port == e.port {
				delete(r.opened, k)
			}
		}
		r.Log.Infof("spare relay port %d of %s closed (%s)", e.port, e.spareFor, why)
		return
	}
	if sp := r.spares[e.real]; sp != nil {
		r.free(sp, why)
	}
	delete(r.byReal, e.real)
	delete(r.served, e.real)
	delete(r.byPort, e.port)
	r.last[e.real] = e.port
	r.former[e.port] = e.real
	for k, l := range r.links {
		if k == e.real || l.via == e || l.joiner == e.real {
			delete(r.links, k)
		}
	}
	for k := range r.pairs {
		if k[0] == e.real || k[1] == e.real {
			delete(r.pairs, k)
		}
	}
	for k := range r.opened {
		if k.from == e.real || k.port == e.port {
			delete(r.opened, k)
		}
	}
	for k := range r.steered {
		if k.from == e.real || k.port == e.port {
			delete(r.steered, k)
		}
	}
	for k := range r.holes {
		if k.from == e.real || k.port == e.port {
			delete(r.holes, k)
		}
	}
	e.conn.Close()
	s := e.stats
	avg := time.Duration(0)
	if s.Packets > 0 {
		avg = s.Delay / time.Duration(s.Packets)
	}
	r.Log.Infof("relay port %d of %s closed (%s): %d datagrams, %d bytes forwarded, %d dropped, %v added per datagram",
		e.port, e.real, why, s.Packets, s.Bytes, s.Dropped, avg)
}

// Expire frees ports idle since before now - Idle.
func (r *Relay) Expire(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// a player's sockets go together: one that is quiet (a socket the game uses only to join) keeps its
	// port while any other of the player's is in use, so the address its peers were told stays valid
	latest := map[netip.Addr]time.Time{}
	for _, e := range r.byReal {
		if a := e.real.Addr(); e.seen.After(latest[a]) {
			latest[a] = e.seen
		}
	}
	for _, e := range r.byReal {
		if now.Sub(latest[e.real.Addr()]) > r.cfg.Idle {
			r.free(e, "idle")
		}
	}
	for k, until := range r.allowed {
		if now.After(until) {
			delete(r.allowed, k)
		}
	}
	for k, t := range r.opened {
		if now.Sub(t) > HoleNeeded {
			delete(r.opened, k)
		}
	}
	for k, t := range r.holes {
		if now.Sub(t) > HoleNeeded {
			delete(r.holes, k)
		}
	}
	for k, t := range r.steered {
		if now.Sub(t) > time.Minute {
			delete(r.steered, k)
		}
	}
	if len(r.last) > 4096 {
		r.last = map[netip.AddrPort]uint16{}
	}
	for _, e := range r.byReal {
		if !e.began.IsZero() && now.Sub(e.began) >= NoAnswer {
			r.Log.Warnf("connection %s -> %s has had no answer for %v (sent %s, relay port %d): the host may not "+
				"be getting it", e.real, e.toward, now.Sub(e.began).Round(time.Second), e.way, e.port)
			e.began = time.Time{}
		}
	}
	for k, t := range r.warned {
		if now.Sub(t) > time.Minute {
			delete(r.warned, k)
		}
	}
}

// Run expires idle ports until stop is closed, then closes every port.
func (r *Relay) Run(stop <-chan struct{}) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case now := <-t.C:
			r.Expire(now)
		case <-stop:
			r.Close()
			return
		}
	}
}

// Close closes every relay port.
func (r *Relay) Close() {
	r.mu.Lock()
	r.closed = true
	for _, e := range r.byReal {
		r.free(e, "shutdown")
	}
	r.mu.Unlock()
	r.wg.Wait()
}

// Totals returns what the relay forwarded so far.
func (r *Relay) Totals() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.totals
}

// Endpoints lists the open relay ports and their players, for logs and tests.
func (r *Relay) Endpoints() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.byReal {
		out = append(out, fmt.Sprintf("%d=%s", e.port, e.real))
	}
	sort.Strings(out)
	return out
}
