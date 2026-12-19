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
	// SparePool is how many spare ports per host are kept open between pings (see keepPool); 0: off
	SparePool int
	// Diag switches the log-only diagnostics on (see diag.go)
	Diag Diag
	// Direct lists host IPs that are never relayed (see direct.go); empty: none
	Direct []string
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
	// direct hosts and, when the advertised address is one, this machine's addresses (see direct.go);
	// set in New, read only after
	direct map[netip.Addr]bool
	local  map[netip.Addr]bool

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
	// A host whose router or VPN gives each server port its own public port (NATMAP "different public
	// ports") pings relay port P from a public port of its own, not from the one its game uses with the
	// NAT service; its router only lets P in on that port. hostOut is where a relay port reaches the host
	// (key: host's game address, relay port), hostIn the other way (key: that public port, relay port).
	// 2026-12-08: linebacker on a VPN hosted, every connection but the first went to his NAT-service
	// port and was dropped, and DORIAN_D lost the game at each map load.
	hostOut  map[opening]netip.AddrPort
	hostIn   map[opening]netip.AddrPort
	steered  map[opening]time.Time        // last steer of a host socket to a relay port
	deferred map[opening]time.Time        // last log line of a steer left for later (see steerFor)
	needAt   map[netip.AddrPort]time.Time // by host socket: when a player last had to get in (see needy)
	coldOK   map[netip.AddrPort]time.Time // by host socket: when it last answered a port it never pinged
	// by host socket: when an answer on a port it never pinged was not taken as a port forward,
	// because another player shares its address (see answered)
	coldShared map[netip.AddrPort]time.Time
	holes      map[opening]time.Time          // a relay port players reach a host socket from: last use
	spares     map[netip.AddrPort]*endpoint   // by host socket: a port its pings keep open for its next connection
	pool       map[netip.AddrPort][]*endpoint // by host socket: pinged spares kept open by the relay's keepalives
	served     map[netip.AddrPort]time.Time   // by host socket: last datagram a joiner sent it
	wg         sync.WaitGroup
	totals     Stats
	d          diagState
}

type endpoint struct {
	real netip.AddrPort
	port uint16
	// owner is the player the socket belongs to, lower case, when known (see owners.go)
	owner string
	conn  *net.UDPConn
	seen  time.Time // last ping or traffic
	// active is the socket's last game traffic either way (not its NAT pings): how long a socket was quiet
	// before it sends again is measured from it. With the 5-second ping patch every socket of every player
	// pings the NAT service every 5 s, so measured from seen no socket was ever quiet and no new connection
	// was ever noticed (2026-12-07 evening: 13 connections in 18 hours of 2v2 rooms)
	active time.Time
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
	// held is set on a port a connection moved to after the host did not answer it cold (see rescue):
	// its datagrams wait until the host pinged the port, so nothing unasked reaches the host's router
	held bool
	// coldTry is set on a fresh port a connection moved to after the host did not answer it cold and its
	// next ping would come too late (see rescue): it tries unasked again, and the host is not steered to it
	coldTry   bool
	coldSince time.Time
	// kept and assured: a pooled spare's last keepalive, and whether the two packets that make its
	// router entry two-way went out
	kept    time.Time
	assured bool
	// att is the socket's current connection, for the CONN line; answeredAt and answerWait are when its
	// last connection was answered and after how long; noAnswer is set once its no-answer warning is out
	att        *attempt
	answeredAt time.Time
	answerWait time.Duration
	noAnswer   bool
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

// pingEvery is how often the socket pings, by its last two pings: PingEvery for the stock game, about
// 5 s for a host with the game's ping patch (game-patches/patch_game.py --ping5). r.mu is held.
func (e *endpoint) pingEvery() time.Duration {
	if d := e.pinged.Sub(e.pingedBefore); !e.pingedBefore.IsZero() && d >= MinPingEvery && d < PingEvery {
		return d.Round(time.Second)
	}
	return PingEvery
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
		pairs: map[[2]netip.AddrPort]string{}, opened: map[opening]time.Time{}, hostOut: map[opening]netip.AddrPort{}, hostIn: map[opening]netip.AddrPort{}, steered: map[opening]time.Time{}, deferred: map[opening]time.Time{}, needAt: map[netip.AddrPort]time.Time{}, coldOK: map[netip.AddrPort]time.Time{}, coldShared: map[netip.AddrPort]time.Time{}, holes: map[opening]time.Time{},
		spares: map[netip.AddrPort]*endpoint{}, served: map[netip.AddrPort]time.Time{}, pool: map[netip.AddrPort][]*endpoint{},
		d: newDiag()}
	if cfg.Diag.Steer || cfg.Diag.Silence {
		r.wg.Add(1)
		go r.diagLoop()
	}
	if cfg.SparePool > 0 {
		r.wg.Add(1)
		go r.keepPool()
	}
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
	r.parseDirect(cfg.Direct)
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
	r.notePing(real, 0, e.seen)
	if r.isDirect(real.Addr()) {
		// a direct host advertises its own game port
		return netip.AddrPortFrom(r.publicOf(real.Addr()), real.Port()), true
	}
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
	if src.sent.IsZero() || now.Sub(src.active) < RestartIdle || src.spareFor.IsValid() || src.hosting(now) || !dst.hosting(now) {
		return src // a socket that has only pinged (2026-12-05 02:54: a first join was moved off the NAT port)
	}
	if t, ok := r.opened[opening{host, src.port}]; ok && now.Sub(t) <= SpareFresh {
		return src // the host pinged its port lately
	}
	if pe := r.takePool(host); pe != nil {
		quiet := now.Sub(src.active).Round(time.Second)
		old := src.port
		r.rehome(src, pe, host, now)
		r.Log.Infof("relay port %d for %s (was %d): its socket came back after %v quiet, so its new connection "+
			"takes a spare %s pinged and the relay kept open", pe.port, pe.real, old, quiet, host)
		return pe
	}
	sp := r.spares[host]
	if sp == nil {
		if sp = r.newSpare(host); sp == nil {
			return src
		}
	}
	real := src.real
	quiet := now.Sub(src.active).Round(time.Second)
	r.rehome(src, sp, host, now)
	if t, ok := r.opened[opening{host, sp.port}]; ok && now.Sub(t) <= SpareFresh {
		r.Log.Infof("relay port %d for %s (was %d): its socket came back after %v quiet, so its new connection "+
			"takes the spare %s pinged %v ago", sp.port, real, src.port, quiet, host, now.Sub(t).Round(time.Second))
		r.nextSpare(host, now)
	} else {
		r.Log.Infof("relay port %d for %s (was %d): its socket came back after %v quiet, so its new connection "+
			"takes the spare of %s, which it has not pinged lately: steering it there", sp.port, real, src.port, quiet, host)
		r.steerFor(sp, host, now)
	}
	return sp
}

// rehome moves a player's socket from its relay port onto a spare port of the host (taken out of the
// host's spares if it is one), and closes the old port. r.mu is held.
func (r *Relay) rehome(src, sp *endpoint, host netip.AddrPort, now time.Time) {
	real := src.real
	if r.spares[host] == sp {
		delete(r.spares, host)
	}
	sp.spareFor = netip.AddrPort{}
	sp.real, sp.seen, sp.spare = real, now, true
	sp.att, src.att = src.att, nil
	sp.noAnswer = src.noAnswer
	// the socket's history moves with it: a socket the host answered before is not a spare (2026-12-07
	// 06:00:22, DOR-TEST's 60276 lost it on its move to 9028 and waited as a spare until 06:00:52)
	sp.answeredAt, sp.answerWait = src.answeredAt, src.answerWait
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
}

// ColdWait is how long a connection sent from a relay port the host never pinged waits for an answer
// before it moves (see rescue). A host's game answers a new connection within about 2.6 s (2.0 s at most on 2026-12-05).
const ColdWait = 3500 * time.Millisecond

// PingEvery is how often a host's game pings the NAT service; JoinGiveUp is how long a player's socket
// waits for an answer to a new connection (2026-12-05: 15.1 s in DOR-TEST's capture).
const (
	PingEvery  = 25 * time.Second
	JoinGiveUp = 15 * time.Second
	// MinPingEvery is the shortest ping interval believed of a host (see pingEvery): its sockets' pings
	// arrive together, and those are not an interval
	MinPingEvery = 3 * time.Second
	// NeedGrace is how long after a player's unanswered connection to a host the host's pings stay
	// kept for that player (see needy): PT tries again 4 s after it gives up
	NeedGrace = 20 * time.Second
)

// rescue moves a connection the host has not answered after ColdWait, sent from a relay port the host
// had not pinged, onto another port, and holds its datagrams there until the host's ping lands on it.
// Many routers let such unasked datagrams in, but one that does not also shuts the port for the host's
// own datagrams while they keep coming: 2026-12-05 05:19, the relay sent from port 9010 unanswered, and
// the host's pings to 9010 at 05:19:36 and 05:20:01 never reached the relay (the one at 05:20:26, 50 s
// after the last unasked datagram, did). The datagrams the joiner sends meanwhile are dropped; it sends
// again many times a second. When that ping is not about to land, the connection instead tries again
// unasked from a fresh port (on 2026-12-05 06:08 the wait was 18 s and the player gave up at 15 s), and
// again ColdWait later, until the ping is near enough to wait for. It reports whether the datagram is
// held. r.mu is held.
func (r *Relay) rescue(src, dst *endpoint, host netip.AddrPort, now time.Time) (*endpoint, bool) {
	// a host that answers ports it never pinged (UDP 8888 forwarded) gets every datagram: moving or
	// holding a connection only loses them while the host loads the map (2026-12-07 05:35, DORIAN_D
	// forwarded: linebacker's Revenge-round connection was held on 9024 for a ping 27 s away and
	// he got "the game session is no longer available")
	if t, ok := r.coldOK[host]; ok && now.Sub(t) < ColdOKFor && !r.sharedIP(host.Addr()) {
		if src.held {
			src.held = false
			r.step(src, now, "the host lets unpinged ports in, goes ahead on %d", src.port)
		}
		return src, false
	}
	if src.held {
		if t, ok := r.opened[opening{host, src.port}]; ok && now.Sub(t) < OpenedFor {
			src.held = false
			r.Log.Infof("relay port %d: %s pinged it %v ago, so the waiting connection %s -> %s goes ahead",
				src.port, host, now.Sub(t).Round(time.Second), src.real, host)
			r.step(src, now, "the host pinged %d, goes ahead", src.port)
			return src, false
		}
		src.seen, src.active = now, now // still the same connection, not one coming back after a quiet spell
		if r.waiting(host) == src {
			r.steerFor(src, host, now)
		}
		return src, true
	}
	if src.began.IsZero() || src.toward != host || src.way != "from its relay port" || !dst.hosting(now) {
		return src, false
	}
	since := src.began
	if src.coldSince.After(since) {
		since = src.coldSince
	}
	if now.Sub(since) < ColdWait || now.Sub(src.began) >= JoinGiveUp {
		return src, false
	}
	if t, ok := r.opened[opening{host, src.port}]; ok && (t.After(since) || since.Sub(t) <= SpareFresh) {
		return src, false // the port was open for it: the host is just slow
	}
	old, waited := src.port, now.Sub(src.began).Round(100*time.Millisecond)
	if pe := r.takePool(host); pe != nil {
		r.rehome(src, pe, host, now)
		pe.began, pe.toward, pe.way, pe.sent, pe.active = src.began, src.toward, src.way, src.sent, src.active
		r.Log.Infof("relay port %d for %s (was %d): %s did not answer it for %v from a port it had not pinged, "+
			"so it moves to a spare the host pinged and the relay kept open", pe.port, pe.real, old, host, waited)
		r.step(pe, now, "no answer on %d, moves to kept-open spare %d", old, pe.port)
		return pe, false
	}
	sp, hold := r.spares[host], true
	if sp != nil {
		if t, ok := r.opened[opening{host, sp.port}]; ok && now.Sub(t) <= SpareFresh {
			hold = false
		}
	}
	if hold {
		// the host's next ping, if it lands after the joiner gives up, cannot save the connection: unasked
		// datagrams from a fresh port often get in (2026-12-05 05:58:18, 06:00:20: two at once, both
		// answered) where the first port's did not, so it tries again from one
		every := dst.pingEvery()
		next := dst.pinged.Add(every)
		for !dst.pinged.IsZero() && !next.After(now) {
			next = next.Add(every)
		}
		deadline := src.began.Add(JoinGiveUp)
		inTime := next.Add(time.Second).Before(deadline)
		soon := !next.After(now.Add(ColdWait + time.Second))
		retryJudged := now.Add(ColdWait).Before(deadline)
		// hold when the ping is about to land; otherwise try again from a fresh port while there is time
		// to judge that try (and still hold after it, should the ping then be near enough)
		if !dst.pinged.IsZero() && !(inTime && (soon || !retryJudged)) {
			e, err := r.listen(0, false)
			if err != nil {
				return src, false
			}
			r.rehome(src, e, host, now)
			e.began, e.toward, e.way, e.sent, e.active = src.began, src.toward, src.way, src.sent, src.active
			e.coldTry, e.coldSince = true, now
			r.Log.Infof("relay port %d for %s (was %d): %s did not answer it for %v from a port it had not pinged, "+
				"and its next ping is due in %v, so it tries again from a fresh port",
				e.port, src.real, old, host, waited, next.Sub(now).Round(time.Second))
			r.step(e, now, "no answer on %d, tries fresh port %d (ping due in %v)", old, e.port, next.Sub(now).Round(time.Second))
			return e, false
		}
		if sp == nil {
			if sp = r.newSpare(host); sp == nil {
				return src, false
			}
		}
	}
	r.rehome(src, sp, host, now)
	sp.began, sp.toward, sp.way, sp.sent, sp.active = src.began, src.toward, src.way, src.sent, src.active
	if !hold {
		r.Log.Infof("relay port %d for %s (was %d): %s did not answer it for %v from a port it had not pinged, "+
			"so it moves to the host's spare, pinged lately", sp.port, src.real, old, host, waited)
		r.step(sp, now, "no answer on %d, moves to warm spare %d", old, sp.port)
		r.nextSpare(host, now)
		return sp, false
	}
	sp.held = true
	r.Log.Infof("relay port %d for %s (was %d): %s did not answer it for %v from a port it had not pinged (its "+
		"router may now shut that port), so it moves here and waits for the host's ping", sp.port, src.real, old,
		host, waited)
	r.step(sp, now, "no answer on %d, waits on %d for the host's ping", old, sp.port)
	if r.waiting(host) == sp {
		r.steerFor(sp, host, now)
	}
	return sp, true
}

// PoolKeepalive is how often a pooled spare gets a keepalive; PoolAssureGap is the gap between the two
// packets sent back right after the host's ping, which make its router entry two-way: home routers keep
// a two-way UDP entry far longer than the ~30 s of one nothing came back on (2026-11-15, Chaos Theory
// relay: two-way entries lived 60-116 s, one failed at 39 s, so the keepalive stays well under that).
const (
	PoolKeepalive = 15 * time.Second
	PoolAssureGap = 2500 * time.Millisecond
)

// poolPayload is the keepalive datagram: two zero bytes (some routers drop empty UDP datagrams).
var poolPayload = []byte{0, 0}

// pooled moves a spare the host just pinged into its pool, while the pool has room, and sends the first
// packet back: then the host's next ping can open another spare. Two players reconnecting together at a
// map load each find an open port (2026-12-05 06:46:42: one ping could open one port, the second player
// waited on the next and gave up). r.mu is held.
func (r *Relay) pooled(e *endpoint, host netip.AddrPort, now time.Time) {
	if r.cfg.SparePool <= 0 || e.spareFor != host || r.spares[host] != e || len(r.pool[host]) >= r.cfg.SparePool {
		return
	}
	delete(r.spares, host)
	r.pool[host] = append(r.pool[host], e)
	e.kept, e.assured = now, false
	e.conn.WriteToUDPAddrPort(poolPayload, host)
	r.Log.Infof("relay port %d for %s: pinged, kept open for a connection (%d of %d spares)", e.port, host,
		len(r.pool[host]), r.cfg.SparePool)
}

// takePool takes the host's longest-kept spare from its pool, nil if it has none. r.mu is held.
func (r *Relay) takePool(host netip.AddrPort) *endpoint {
	l := r.pool[host]
	for len(l) > 0 {
		e := l[0]
		l = l[1:]
		if !e.assured {
			continue // not two-way yet: the plain spare logic decides about it
		}
		r.pool[host] = l
		e.spareFor = netip.AddrPort{}
		return e
	}
	return nil
}

// unpool drops a port from its host's pool. r.mu is held.
func (r *Relay) unpool(e *endpoint) {
	l := r.pool[e.spareFor]
	for i, pe := range l {
		if pe == e {
			r.pool[e.spareFor] = append(l[:i:i], l[i+1:]...)
			break
		}
	}
	if len(r.pool[e.spareFor]) == 0 {
		delete(r.pool, e.spareFor)
	}
}

// keepPool sends the second packet and the keepalives that keep pooled spares open.
func (r *Relay) keepPool() {
	defer r.wg.Done()
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		for host, l := range r.pool {
			for _, e := range l {
				gap := PoolKeepalive
				if !e.assured {
					gap = PoolAssureGap
				}
				if now.Sub(e.kept) >= gap {
					e.conn.WriteToUDPAddrPort(poolPayload, host)
					e.kept, e.assured = now, true
				}
			}
		}
		r.mu.Unlock()
	}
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
	if ns := r.newSpare(host); ns != nil && r.waiting(host) == nil {
		r.steer(host, ns.port, now)
	}
}

// waiting returns the connection to a host that has waited longest on a port for the host's ping (see
// rescue): the host's next ping is its. r.mu is held.
func (r *Relay) waiting(host netip.AddrPort) *endpoint {
	var w *endpoint
	ws := false
	for _, e := range r.byReal {
		if !e.held || e.toward != host {
			continue
		}
		// a spare socket of a player the host already answers waits behind everyone else's
		s := r.spare(e.real, host)
		if w == nil || (ws && !s) || (ws == s && e.began.Before(w.began)) {
			w, ws = e, s
		}
	}
	return w
}

// needy reports whether a player the host answers no socket of has a connection to it unanswered, or
// had one within NeedGrace. The host pings one port every 25 s, and the last PORT_ID before a ping
// picks the port, so while a player is still trying to get in, the pings are his: on 2026-12-06
// 06:14-06:15 DOR-TEST's pings went to ports 9051 and 9052, spare sockets of DORIAN_D (already in the
// room), and linebacker needed five tries (70 s) to get in. r.mu is held.
func (r *Relay) needy(host netip.AddrPort, now time.Time) bool {
	for _, e := range r.byReal {
		if e.toward == host && (e.held || !e.began.IsZero()) && !r.spare(e.real, host) {
			r.needAt[host] = now
			return true
		}
	}
	t, ok := r.needAt[host]
	return ok && now.Sub(t) < NeedGrace
}

// steerFor steers the host to the port of a player's connection (see steer). A spare socket of a
// player the host already answers is left for later while another player still has to get in (see
// needy): it is steered once he is in, and takes the host's warm spare when a round needs it (see
// restart). r.mu is held.
func (r *Relay) steerFor(e *endpoint, host netip.AddrPort, now time.Time) {
	if r.spare(e.real, host) && r.needy(host, now) {
		k := opening{host, e.port}
		if now.Sub(r.deferred[k]) >= SteerEvery {
			r.deferred[k] = now
			r.Log.Debugf("relay port %d for %s: not asking %s to ping it yet (a spare socket: %s answers another "+
				"socket of this player, and another player is still getting in)", e.port, e.real, host, host)
		}
		return
	}
	r.steer(host, e.port, now)
}

// takeSpare gives the host's spare port to a new connection from a player's socket, if the host pinged
// it recently enough that its router lets it in. r.mu is held.
func (r *Relay) takeSpare(host, from netip.AddrPort, now time.Time) *endpoint {
	if e := r.takePool(host); e != nil {
		e.real, e.seen, e.spare = from, now, true
		r.byReal[from] = e
		r.Log.Infof("relay port %d for %s: a spare %s pinged and the relay kept open, so it gets in at once", e.port, from, host)
		return e
	}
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
	return r.peerAddr("", playerIP, hint, viewerIP)
}

// peerAddr is PeerAddr, for the player name when name is set (see PeerAddrFor).
func (r *Relay) peerAddr(name, playerIP string, hint netip.AddrPort, viewerIP string) (netip.AddrPort, bool) {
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
	name = r.forName(name, player)
	if r.isDirect(player) && hint.Addr().Unmap() == r.publicOf(player) && player != r.publicOf(player) {
		// a game on this machine names its sockets at the advertised address
		hint = netip.AddrPortFrom(player, hint.Port())
	}
	var best *endpoint
	if e := r.byPort[hint.Port()]; hint.Port() != 0 && mine(e, player, name) {
		best = e
	} else if e := r.byReal[netip.AddrPortFrom(hint.Addr().Unmap(), hint.Port())]; mine(e, player, name) {
		best = e
	} else if f, ok := r.former[hint.Port()]; ok && hint.Port() != 0 && f.Addr() == player && mine(r.byReal[f], player, name) {
		// a relay port the player was told before it was freed: the same socket's port now
		best = r.byReal[f]
	} else if r.ownSocket(player, hint) && name == "" {
		// a socket the player's own data names at the player's own address (a LAN player, or one not
		// behind NAT): its port now, so peers get the right address before any datagram or ping
		if e, err := r.allocate(netip.AddrPortFrom(player, hint.Port())); err == nil {
			best = e
		} else {
			r.Log.Warnf("no relay port for %s: %v", netip.AddrPortFrom(player, hint.Port()), err)
		}
	}
	if best == nil {
		best = r.latest(player, name)
	}
	if best == nil {
		return netip.AddrPort{}, false
	}
	switch {
	case r.isDirect(player):
		// a direct host is reached at its own address
		return netip.AddrPortFrom(r.publicOf(player), best.real.Port()), true
	case r.isDirect(viewer):
		// a direct host reaches players at theirs (it answers where their datagrams come from)
		return best.real, true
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
		raw := from
		src := r.byReal[from]
		if src == nil {
			// the host answering through the public port its router uses for this relay port
			if h, ok := r.hostIn[opening{from, dst.port}]; ok {
				from, src = h, r.byReal[h]
			}
		}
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
		// a steered host socket pinging this port: its router now lets the port in. A ping from a public
		// port the relay doesn't know, from the IP of a host, is that host pinging through the port its
		// router gives this relay port (see hostOut)
		pf := from
		if n == 4 && src == nil {
			r.mu.Lock()
			if h, ok := r.hostByIP(from.Addr(), dst, start); ok {
				pf = h
			}
			r.mu.Unlock()
		}
		if n == 4 && r.Ping != nil && r.Ping(buf[:4], pf, dst.port) {
			r.mu.Lock()
			if pf != raw {
				r.noteHostPort(pf, raw, dst.port)
			}
			from = pf
			r.opened[opening{from, dst.port}] = start
			if e := r.byReal[from]; e != nil {
				e.noteping(start)
			}
			r.notePing(from, dst.port, start)
			r.noteNATMap(raw, dst.port)
			r.pooled(dst, from, start)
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
				r.adopt(src)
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
		quiet := start.Sub(src.active) // zero active (only pinged so far): as good as never sent
		src = r.restart(src, dst, real, start)
		src, held := r.rescue(src, dst, real, start)
		r.mu.Unlock()
		if held {
			r.drop(dst, from, "waiting for the host's ping on its relay port")
			continue
		}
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
		// what the host had sent to this port before this datagram: an answer that is the host's first
		// datagram to the port in a while shows its router lets unpinged ports in (see answered)
		before := r.opened[opening{from, dst.port}]
		r.opened[opening{from, dst.port}] = start
		src.sent = start
		if dst.hosting(start) {
			r.served[real] = start
		}
		to := real
		if out == src.conn {
			r.holes[opening{real, src.port}] = start
			if p, ok := r.hostOut[opening{real, src.port}]; ok {
				to = p
			}
		}
		r.mu.Unlock()
		r.connection(src, dst, from, real, way, fresh, quiet, before, start)
		if _, err := out.WriteToUDPAddrPort(buf[:n], to); err != nil {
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
		dst.seen, dst.active = start, start
		src.seen, src.active = start, start
		r.noteFlow(from, real, start)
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
		if !src.began.IsZero() && !src.coldTry { // answered connections need no steer: it would take the spare's ping
			r.steerFor(src, dst.real, now)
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
		r.steerFor(src, dst.real, now)
		return nil
	}
	return r.natConn
}

// steer asks the NAT service, at most every few seconds per port, to make the host's socket ping a
// relay port. r.mu is held.
func (r *Relay) steer(host netip.AddrPort, port uint16, now time.Time) {
	k := opening{host, port}
	if r.Steer == nil || now.Sub(r.steered[k]) < SteerEvery || r.isDirect(host.Addr()) {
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
	return r.nextPing(host, now)
}

// nextPing is NextPing, with r.mu held.
func (r *Relay) nextPing(host netip.AddrPort, now time.Time) uint16 {
	if r.isDirect(host.Addr()) {
		return 0 // nobody reaches a direct host through a relay port
	}
	t, ok := r.served[host]
	if l := r.links[host]; l != nil && (!ok || l.seen.After(t)) {
		t, ok = l.seen, true
	}
	if !ok || now.Sub(t) > HoleNeeded {
		return 0 // no joiner yet: the NAT port, for the first join
	}
	// a connection waiting on a port for the host's ping comes first (see rescue)
	// (a spare socket of a player the host already answers only when nobody else is getting in: then
	// the ping goes to the host's spare port, where the other player's connection moves)
	if wait := r.waiting(host); wait != nil && !(r.spare(wait.real, host) && r.needy(host, now)) {
		return wait.port
	}
	if r.spares[host] == nil && r.newSpare(host) == nil {
		return 0
	}
	return r.spares[host].port
}

// ColdOKFor is how long a host that answered a port it never pinged is trusted to let unpinged ports in.
const ColdOKFor = 15 * time.Minute

// ColdHoleGone is how long after the host last sent to a relay port an answer there still may have
// come through the hole that send opened: home routers keep one 30 s to a few minutes (see HoleCold),
// so only an answer on a port the host never sent to, or not for longer than this, shows a port forward.
const ColdHoleGone = 5 * time.Minute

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
	r.noteFlow(from, to, now)
	r.mu.Unlock()
	r.first(from, to, "back from the NAT port")
	r.mu.Lock()
	if e := r.byReal[to]; e != nil {
		r.answered(e, from, now, r.opened[opening{from, e.port}])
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
func (r *Relay) connection(src, dst *endpoint, from, to netip.AddrPort, way string, fresh bool, quiet time.Duration, before, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answered(dst, from, now, before)
	if !fresh {
		return
	}
	src.began, src.toward, src.way = now, to, way
	what := "new socket"
	if quiet < 24*time.Hour {
		what = fmt.Sprintf("after %v quiet", quiet.Round(time.Second))
	}
	r.Log.Infof("connection %s -> %s starts (%s): relay port %d, %s", from, to, what, src.port, way)
	src.noAnswer = false
	r.startAttempt(src, from, to, what, way, now)
}

// answered notes that from sent to e's socket: e's connection toward from is answered. before is when
// from last sent to e's relay port (a ping or data) before this datagram, zero if never: the caller
// reads it before noting this datagram in r.opened, which would otherwise make every answer look
// pinged (the first cut of this check never fired: 2026-12-07 River Mall). r.mu is held.
func (r *Relay) answered(e *endpoint, from netip.AddrPort, now, before time.Time) {
	if e.began.IsZero() || e.toward != from {
		return
	}
	r.Log.Infof("connection %s -> %s answered after %v", e.real, from, now.Sub(e.began).Round(time.Millisecond))
	e.answeredAt, e.answerWait = now, now.Sub(e.began)
	// an answer on a port the host never pinged (a first try or a fresh-port retry): its router lets
	// unpinged ports in. Strict hosts never did in any log (DOR-TEST, Wickedness); DORIAN_D with UDP
	// 8888 forwarded answers Revenge reconnects 10-11 s in, on whatever port they come from
	if e.way == "from its relay port" && !e.held {
		if (before.IsZero() || now.Sub(before) > ColdHoleGone) && r.sharedIP(from.Addr()) {
			// two players at one address: the answer may be the other PC's game (a router port forward
			// to it), which then gets every datagram meant for this host on a port the host never used
			// (2026-12-18 17:13: UDP 8888 forwarded to DORIAN_D's PC while DOR-TEST hosted at the same
			// address; DORIAN_D's next connection after a round never reached DOR-TEST). Not taken as
			// the host's port forward: its joiners keep waiting for its own pings.
			if t, ok := r.coldShared[from]; !ok || now.Sub(t) >= ColdOKFor {
				r.coldShared[from] = now
				r.Log.Infof("%s answered relay port %d, which it never pinged, but another player shares its "+
					"address: the answer may be the other PC's (a router port forward to it), so its joiners "+
					"still wait for its own pings", from, e.port)
			}
		} else if before.IsZero() || now.Sub(before) > ColdHoleGone {
			if t, ok := r.coldOK[from]; !ok || now.Sub(t) >= ColdOKFor {
				r.Log.Infof("%s answered relay port %d, which it never pinged: its router lets relay ports "+
					"in without a ping (a port forward), so its joiners are not held for its pings", from, e.port)
			}
			r.coldOK[from] = now
		}
	}
	r.answeredAttempt(e, now)
	e.began = time.Time{}
}

// Describe lists the relay ports of the sockets at ip, for the lobby's log.
func (r *Relay) Describe(ip string) string { return r.describeSockets("", ip) }

// DescribeFor is Describe for the player name's sockets at ip (see owners.go).
func (r *Relay) DescribeFor(name, ip string) string {
	return r.describeSockets(strings.ToLower(name), ip)
}

func (r *Relay) describeSockets(name, ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "unknown address"
	}
	a = a.Unmap()
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	name = r.forName(name, a)
	var parts []string
	for real, e := range r.byReal {
		if !mine(e, a, name) {
			continue
		}
		p := fmt.Sprintf("port %d for :%d (last datagram %v ago", e.port, real.Port(), now.Sub(e.seen).Round(time.Second))
		if !e.began.IsZero() {
			p += fmt.Sprintf(", connection to %s unanswered for %v", e.toward, now.Sub(e.began).Round(time.Second))
		}
		if e.held {
			p += ", waiting for the host's ping"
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
		if r.spares[e.spareFor] == e {
			delete(r.spares, e.spareFor)
		}
		r.unpool(e)
		delete(r.byPort, e.port)
		e.conn.Close()
		for k := range r.opened {
			if k.port == e.port {
				delete(r.opened, k)
			}
		}
		r.forgetHostPorts(netip.AddrPort{}, e.port)
		r.Log.Infof("spare relay port %d of %s closed (%s)", e.port, e.spareFor, why)
		return
	}
	r.finishOn(e, time.Now(), "ended: relay port closed ("+why+")")
	r.forgetDiag(e.real)
	for _, pe := range append([]*endpoint(nil), r.pool[e.real]...) {
		r.free(pe, why)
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
	r.forgetHostPorts(e.real, e.port)
	for k := range r.deferred {
		if k.from == e.real || k.port == e.port {
			delete(r.deferred, k)
		}
	}
	delete(r.needAt, e.real)
	delete(r.coldOK, e.real)
	delete(r.coldShared, e.real)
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
	for k, t := range r.warned {
		if now.Sub(t) > time.Minute {
			delete(r.warned, k)
		}
	}
}

// giveUp warns about connections still unanswered after NoAnswer, and ends those the player gave up
// on. Their start is kept until then, so rescue can still move them: clearing it at the warning stopped
// a third try (2026-12-05 07:19:21, linebacker on port 9017, the host's ping due 17 s later).
func (r *Relay) giveUp(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.byReal {
		if e.began.IsZero() {
			continue
		}
		spare := r.spare(e.real, e.toward)
		if !e.noAnswer && now.Sub(e.began) >= NoAnswer && spare {
			e.noAnswer = true
			r.Log.Debugf("connection %s -> %s has had no answer for %v: a spare socket, the host answers another of the player's",
				e.real, e.toward, now.Sub(e.began).Round(time.Second))
		}
		if !e.noAnswer && now.Sub(e.began) >= NoAnswer {
			e.noAnswer = true
			r.Log.Warnf("connection %s -> %s has had no answer for %v (sent %s, relay port %d): the host may not "+
				"be getting it", e.real, e.toward, now.Sub(e.began).Round(time.Second), e.way, e.port)
		}
		if now.Sub(e.began) >= JoinGiveUp {
			if spare {
				r.finishOn(e, now, "spare: not answered yet, the host answers another socket of this player (it answers this one when a round needs it)")
			} else {
				r.finishOn(e, now, fmt.Sprintf("never answered (the player gives up after %v)", JoinGiveUp))
			}
			e.began = time.Time{}
		}
	}
}

// Run expires idle ports until stop is closed, then closes every port.
func (r *Relay) Run(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case now := <-t.C:
			r.giveUp(now)
			if n%10 == 0 {
				r.Expire(now)
			}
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

// hostByIP is the game address of the host at ip that a datagram to relay port dst is most likely from:
// the host dst's player talks to, the host dst is kept open for, or else the one host at that IP. r.mu
// is held.
func (r *Relay) hostByIP(ip netip.Addr, dst *endpoint, now time.Time) (netip.AddrPort, bool) {
	for _, a := range []netip.AddrPort{dst.toward, dst.spareFor} {
		if a.IsValid() && a.Addr() == ip && r.byReal[a] != nil {
			return a, true
		}
	}
	var found netip.AddrPort
	n := 0
	for a, e := range r.byReal {
		if a.Addr() == ip && e.hosting(now) {
			found, n = a, n+1
		}
	}
	return found, n == 1
}

// noteHostPort notes that host pinged relay port from public port pub (see hostOut). r.mu is held.
func (r *Relay) noteHostPort(host, pub netip.AddrPort, port uint16) {
	k := opening{host, port}
	if old, ok := r.hostOut[k]; ok {
		if old == pub {
			return
		}
		delete(r.hostIn, opening{old, port})
	}
	r.hostOut[k] = pub
	r.hostIn[opening{pub, port}] = host
	r.Log.Infof("relay port %d reaches %s at %s: its router gives this relay port a public port of its own", port,
		host, pub)
}

// forgetHostPorts drops what hostOut knows about host (all its ports) or about relay port port. r.mu is
// held.
func (r *Relay) forgetHostPorts(host netip.AddrPort, port uint16) {
	for k, pub := range r.hostOut {
		if (host.IsValid() && k.from == host) || k.port == port {
			delete(r.hostOut, k)
			delete(r.hostIn, opening{pub, k.port})
		}
	}
}
