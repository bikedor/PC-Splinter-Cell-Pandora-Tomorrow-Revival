// Package nat implements the NAT service: over SRP the game asks for its public address; it is told an
// id and port to ping, and the address its pings arrive from is its public address.
package nat

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/srp"
)

// ClientTimeout is how long a silent client is kept. The game keeps its NAT connection open while it
// is online, silent when it isn't hosting, and uses it again when it next hosts (2026-12-04: a player
// who had joined a room hosted one 16 minutes later; the client had been dropped after 150 s, his pings
// went unknown and his game said "NAT resolution failed"). KeepAlive keeps the game's side open too.
const ClientTimeout = 3 * time.Hour

// KeepAliveEvery is how often a quiet connection gets a bare ACK, so the game, which drops its NAT
// connection after 120 s without anything from the service (it closed one at exactly 120 s,
// 2026-12-04 17:48:54), keeps it.
const KeepAliveEvery = 30 * time.Second

// RetiredTimeout is how long the ping id of a closed connection stays valid. Pandora Tomorrow closes its
// NAT connection (FIN) when it leaves a game, keeps pinging with the id it was given, and on its next
// connection from the same socket pings with the old id still (second LAN test: dorian's and
// linebacker's pings went unknown for the rest of the session once their first connection closed).
const RetiredTimeout = 30 * time.Minute

// HostPort is the UDP port Pandora Tomorrow hosts from; its joining sockets use others.
const HostPort = 8888

// tick is how often silent clients are looked for.
const tick = 10 * time.Second

// Subtypes of NAT messages.
const (
	msgPortID  = "2"
	msgAddress = "3"
)

// Relay gives the address a player is told in relay mode.
type Relay interface {
	// Observed is called with a player's verified public address (its game port, from its ping) and
	// returns the address to tell it instead.
	Observed(real netip.AddrPort) (netip.AddrPort, bool)
	// Release frees what Observed set up for an address the player's pings no longer come from.
	Release(real netip.AddrPort)
}

// hostData is the relay's hook for game data that reaches the NAT port (see the relay package).
type hostData interface {
	HostData(data []byte, from netip.AddrPort) bool
}

// isPing reports whether data is a ping with a ping id the service gave out.
func (s *Server) isPing(data []byte, now time.Time) bool {
	if len(data) != 4 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := binary.BigEndian.Uint32(data)
	if c, _ := s.findExtra(id); c != nil {
		return true
	}
	return s.findPing(id) != nil || s.retiredPing(id, now) != nil
}

// Client is a game's NAT connection.
type Client struct {
	Addr   netip.AddrPort // the SRP connection
	srp    srp.Conn
	pingID uint32
	natReq *gsm.Message
	// pending is set while the request's address hasn't been sent: one ADDRESS per request, since the
	// game leaves unasked-for ones in its receive buffer (536 bytes), which fills up and stalls the link
	pending  bool
	lastSeen time.Time
	// steered is set while the game was told to ping a relay port (see Steer): its first ping there
	// points it back here
	steered bool
	// pingedHere is the last ping that reached this service's port (not a relay port)
	pingedHere time.Time
	// Public is the address the game's last ping came from.
	Public netip.AddrPort
	// kept is the last keepalive sent
	kept time.Time
	// here are the game's sockets that pinged this service's port
	here map[netip.AddrPort]bool
	// steers counts the PORT_IDs sent to move its pings (the PS2 Chaos Theory game ignored every one
	// after the 11th of a login); warnedSym is set once a steered ping came from a public port none of
	// its sockets pings this service from
	steers    int
	warnedSym bool
	// extra are the requests after the first in one segment: a joining game asks for the address of
	// each of its three sockets at once, and joins only when it has all three or they time out (the
	// 15 s every join waited, 2026-12-05). Each gets a ping id of its own, so its socket's ping says
	// which address to send. Never steered: hosting asks for one socket's address.
	extra []*sockReq
}

// sockReq is an extra address request (see Client.extra).
type sockReq struct {
	req     *gsm.Message
	pingID  uint32
	pending bool
	public  netip.AddrPort
}

// MaxExtra caps the extra requests kept per connection (a join asks for two more).
const MaxExtra = 8

// steer notes a PORT_ID sent to move the game's pings, and logs the count at 11 and every 10 after,
// so a game that stops following them shows next to the number it got. s.mu is held.
func (s *Server) steer(c *Client) {
	c.steers++
	if c.steers == 11 || (c.steers > 11 && c.steers%10 == 1) {
		s.Log.Infof("%s has been sent %d PORT_IDs on this NAT connection (the PS2 game ignored them after 11)",
			c.Addr, c.steers)
	}
}

// Server is the NAT service.
type Server struct {
	Log        *logx.Logger
	Port       int // told to the game as where to ping
	MaxClients int
	MaxPerIP   int
	Relay      Relay // nil: relay off
	// NextPing gives the relay port a host socket should ping next to keep it open, 0 for this port
	// (see the relay package); nil: pings stay here.
	NextPing func(host netip.AddrPort, natAge time.Duration) uint16
	// EchoPings sends a joining socket's address-request ping back to it, as Ubisoft's NAT service
	// echoed every ping (ubi-gs-master/homm5/gsnat.py); off by default. Tried 2026-12-05 for the
	// 15 s a PT game waits after it is told its address before it joins a room: the wait stayed
	// (16:39:00 -> 16:39:15, 16:41:15 -> 16:41:31), and the echoed socket, which also carries the
	// first room connection, then pinged this port every 0.25 s and sent game data here instead of
	// to the host, and that join failed. Never to the game port 8888, which hosts.
	EchoPings bool
	// Steered is told every PORT_ID sent to a host's game socket, and the port it names (0: this
	// port), for the relay's log of whether the host follows them; nil: not told
	Steered func(host netip.AddrPort, port uint16)

	mu      sync.Mutex
	conn    *net.UDPConn // the service's socket, once serving
	clients []*Client
	retired map[netip.AddrPort]*retiredID // by the closed connection's address
}

// retiredID is the ping id of a closed connection.
type retiredID struct {
	pingID uint32
	public netip.AddrPort
	until  time.Time
}

// Packet is a datagram to send.
type Packet struct {
	Data []byte
	To   netip.AddrPort
}

func (s *Server) find(addr netip.AddrPort) *Client {
	for _, c := range s.clients {
		if c.Addr == addr {
			return c
		}
	}
	return nil
}

func (s *Server) findPing(id uint32) *Client {
	for _, c := range s.clients {
		if c.pingID == id && c.natReq != nil {
			return c
		}
	}
	return nil
}

// findExtra finds the extra request a ping id was given to. s.mu is held.
func (s *Server) findExtra(id uint32) (*Client, *sockReq) {
	for _, c := range s.clients {
		for _, r := range c.extra {
			if r.pingID == id {
				return c, r
			}
		}
	}
	return nil, nil
}

func (s *Server) remove(c *Client, now time.Time) {
	s.retire(c, now)
	for i, o := range s.clients {
		if o == c {
			s.clients = append(s.clients[:i], s.clients[i+1:]...)
			return
		}
	}
}

// retire keeps a closing client's ping id for RetiredTimeout. s.mu is held.
func (s *Server) retire(c *Client, now time.Time) {
	if c.pingID == 0 {
		return
	}
	if s.retired == nil {
		s.retired = map[netip.AddrPort]*retiredID{}
	}
	s.retired[c.Addr] = &retiredID{pingID: c.pingID, public: c.Public, until: now.Add(RetiredTimeout)}
}

// retiredPing is the retired id a ping carries, if any. s.mu is held.
func (s *Server) retiredPing(id uint32, now time.Time) *retiredID {
	for _, r := range s.retired {
		if r.pingID == id && now.Before(r.until) {
			return r
		}
	}
	return nil
}

// newPingID returns a random nonzero id no other client uses. s.mu is held.
func (s *Server) newPingID() uint32 {
	var b [4]byte
	for {
		rand.Read(b[:])
		id := binary.BigEndian.Uint32(b[:])
		if id == 0 {
			continue
		}
		used := false
		for _, c := range s.clients {
			used = used || c.pingID == id
			for _, r := range c.extra {
				used = used || r.pingID == id
			}
		}
		for _, r := range s.retired {
			used = used || r.pingID == id
		}
		if !used {
			return id
		}
	}
}

func (s *Server) hasRoom(ip netip.Addr) bool {
	if len(s.clients) >= s.MaxClients {
		return false
	}
	n := 0
	for _, c := range s.clients {
		if c.Addr.Addr() == ip {
			n++
		}
	}
	return n < s.MaxPerIP
}

// natReply is a NAT message answering the game's request: [subtype, [socket id, ip, port]]. The game
// reads the ip as a host-order integer (127.0.0.1 is 0x7F000001) with atoi, so it is sent signed.
func natReply(req *gsm.Message, subtype string, ip uint32, port int) ([]byte, error) {
	args, _ := req.Data.List(1)
	socketID, ok := args.At(0)
	if !ok {
		return nil, errors.New("NAT request without a socket id")
	}
	m := gsm.Reply(req, gsm.NAT, dl.List{dl.S(subtype),
		dl.L(socketID, dl.S(strconv.Itoa(int(int32(ip)))), dl.S(strconv.Itoa(port)))})
	return m.Encode()
}

// owners is a Relay that records whose socket an address is (see the relay's owners.go).
type owners interface {
	SetOwner(real netip.AddrPort, name string)
}

// natUser is the login name a game's address request carries (['2', name, game, version]), or "".
func natUser(req *gsm.Message) string {
	if req == nil {
		return ""
	}
	args, ok := req.Data.List(1)
	if !ok {
		return ""
	}
	name, _ := args.Str(1)
	return name
}

// own tells the relay that the socket at real belongs to the game of client c. s.mu is held.
func (s *Server) own(c *Client, real netip.AddrPort) {
	if o, ok := s.Relay.(owners); ok && c != nil {
		if name := natUser(c.natReq); name != "" {
			o.SetOwner(real, name)
		}
	}
}

// HandlePacket handles a datagram and returns what to send.
func (s *Server) HandlePacket(data []byte, from netip.AddrPort, now time.Time) ([]Packet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(data) < srp.HeaderSize {
		return s.handlePing(data, from, now)
	}
	return s.handleSegment(data, from, now)
}

// handlePing handles a ping from the game's own port with the id from PORT_ID: the reply over the SRP
// connection is the address the ping came from (which also keeps the connection alive).
func (s *Server) handlePing(data []byte, from netip.AddrPort, now time.Time) ([]Packet, error) {
	s.Log.Debugf("<- %s PING", from)
	if len(data) != 4 {
		return nil, nil
	}
	if c, r := s.findExtra(binary.BigEndian.Uint32(data)); c != nil {
		return s.extraPing(c, r, data, from, now)
	}
	c := s.findPing(binary.BigEndian.Uint32(data))
	if c == nil {
		r := s.retiredPing(binary.BigEndian.Uint32(data), now)
		if r == nil {
			s.Log.Debugf("unknown ping id %x from %s", data, from)
			return nil, nil
		}
		// a game whose connection closed still pings: nothing to answer over, but its relay port stays
		r.until = now.Add(RetiredTimeout)
		if s.Relay != nil {
			if r.public.IsValid() && r.public != from && r.public.Addr() != from.Addr() {
				s.Relay.Release(r.public)
			}
			s.Relay.Observed(from)
		}
		r.public = from
		return nil, nil
	}
	c.lastSeen = now
	old := c.Public
	c.Public = from
	if c.here == nil {
		c.here = map[netip.AddrPort]bool{}
	}
	if len(c.here) < 16 {
		c.here[from] = true
	}
	told := from
	if s.Relay != nil {
		// a ping with its id from another IP (the game's mapping changed, or a forged source) moves the
		// relay port instead of claiming one more. Another port on the same IP is another socket of the
		// same game: Pandora Tomorrow pings with one id from the socket it joined a room with and from the
		// one it hosts with, every 25 s each, and moving the port each time closed the port its room was
		// advertised at (LAN test: 9001, 9004, 9005 ... 9018 in four minutes). Each keeps its port.
		if old.IsValid() && old != from && old.Addr() != from.Addr() {
			s.Relay.Release(old)
		}
		// every ping keeps the player's relay port
		a, ok := s.Relay.Observed(from)
		if !ok {
			s.Log.Warnf("no relay port for %s", from)
			return nil, nil
		}
		s.own(c, from)
		told = a
	}
	natAge := now.Sub(c.pingedHere)
	c.pingedHere = now
	if !c.pending {
		// a relay port players reach this socket from that is going cold gets the next ping
		if s.NextPing != nil && c.natReq != nil {
			if port := s.NextPing(from, natAge); port != 0 {
				if msg, err := natReply(c.natReq, msgPortID, c.pingID, int(port)); err == nil {
					c.steered = true
					s.steer(c)
					s.steeredHook(from, port)
					s.Log.Debugf("-> %s PORT_ID: ping relay port %d next (keeps it open)", c.Addr, port)
					return []Packet{{c.srp.Respond(nil, msg), c.Addr}}, nil
				}
			}
		}
		// already answered: a bare ACK keeps the connection alive (the game drops it after 120 s)
		return []Packet{{c.srp.Ack(), c.Addr}}, nil
	}
	ip := told.Addr().Unmap()
	if !ip.Is4() {
		s.Log.Warnf("not telling %s its address: %s is not IPv4", c.Addr, told)
		return nil, nil
	}
	msg, err := natReply(c.natReq, msgAddress, binary.BigEndian.Uint32(ip.AsSlice()), int(told.Port()))
	if err != nil {
		return nil, err
	}
	// the game shows this address in its corner when it hosts (2026-12-05: DOR-TEST showed his relay
	// address, DORIAN_D ":0"), so say who was told what
	s.Log.Infof("told %s (pings from %s) its address: %s", c.Addr, from, told)
	c.pending = false
	out := []Packet{{c.srp.Respond(nil, msg), c.Addr}}
	if s.EchoPings && from.Port() != HostPort {
		out = append(out, Packet{append([]byte(nil), data...), from})
		s.Log.Infof("echoed the ping of %s, as its game waits for it before it joins", from)
	}
	return out, nil
}

// extraPing handles a ping with an extra request's id: its socket's address, once per request. s.mu
// is held.
func (s *Server) extraPing(c *Client, r *sockReq, data []byte, from netip.AddrPort, now time.Time) ([]Packet, error) {
	c.lastSeen = now
	told := from
	if s.Relay != nil {
		if r.public.IsValid() && r.public != from && r.public.Addr() != from.Addr() {
			s.Relay.Release(r.public)
		}
		a, ok := s.Relay.Observed(from)
		if !ok {
			s.Log.Warnf("no relay port for %s", from)
			return nil, nil
		}
		s.own(c, from)
		told = a
	}
	r.public = from
	if !r.pending {
		return []Packet{{c.srp.Ack(), c.Addr}}, nil
	}
	ip := told.Addr().Unmap()
	if !ip.Is4() {
		s.Log.Warnf("not telling %s its address: %s is not IPv4", c.Addr, told)
		return nil, nil
	}
	msg, err := natReply(r.req, msgAddress, binary.BigEndian.Uint32(ip.AsSlice()), int(told.Port()))
	if err != nil {
		return nil, err
	}
	r.pending = false
	s.Log.Infof("told %s (pings from %s) the address of another socket: %s", c.Addr, from, told)
	return []Packet{{c.srp.Respond(nil, msg), c.Addr}}, nil
}

func (s *Server) handleSegment(data []byte, from netip.AddrPort, now time.Time) ([]Packet, error) {
	c := s.find(from)
	seg, err := srp.Parse(data)
	if err != nil {
		return nil, err
	}
	s.Log.Debugf("<- %s SRP %s %v", from, srp.FlagNames(seg.Header.Flags&^srp.FlagID), seg.Msg)
	// a new connection from a known address (e.g. the game restarted) starts over
	if c != nil && seg.Header.Has(srp.FlagSYN) {
		s.remove(c, now)
		c = nil
	}
	if c == nil && !seg.Header.Has(srp.FlagFIN) {
		if !s.hasRoom(from.Addr()) {
			s.Log.Warnf("NAT table full, ignoring %s", from)
			return nil, nil
		}
		c = &Client{Addr: from}
		s.clients = append(s.clients, c)
		s.Log.Debugf("added client %s", from)
	}
	if c != nil {
		c.lastSeen = now
	}
	var out []Packet
	switch {
	case seg.Window != nil && c != nil:
		// connect (SYN)
		out = append(out, Packet{c.srp.Respond(seg, nil), from})
	case seg.Msg != nil && c != nil:
		// the address request; the address is sent when the game pings
		if seg.Msg.Header.Type != gsm.NAT {
			return nil, errors.New("not a NAT message")
		}
		c.natReq = seg.Msg
		if !c.pending {
			s.Log.Infof("%s asks for its address (ping id %x, %s)", from, c.pingID, map[bool]string{true: "a new login", false: "again"}[c.pingID == 0])
		}
		c.pending = true
		if c.pingID == 0 {
			// the game pings with the id its last connection from this socket got
			if r := s.retired[c.Addr]; r != nil && now.Before(r.until) {
				c.pingID, c.Public = r.pingID, r.public
				delete(s.retired, c.Addr)
			} else {
				c.pingID = s.newPingID()
			}
		}
		msg, err := natReply(c.natReq, msgPortID, c.pingID, s.Port)
		if err != nil {
			return nil, err
		}
		// the other requests of the segment (the other sockets of a joining game) get PORT_IDs of
		// their own, in the same segment, as the game packed its requests
		// earlier ones are kept: the game's sockets go on pinging with the ids they were given (unknown
		// ids every 25 s, 2026-12-05 17:09:43), and their pings keep their relay ports
		for _, m := range seg.Msgs[1:] {
			if m.Header.Type != gsm.NAT {
				continue
			}
			if len(c.extra) >= MaxExtra {
				c.extra = c.extra[1:]
			}
			r := &sockReq{req: m, pingID: s.newPingID(), pending: true}
			more, err := natReply(m, msgPortID, r.pingID, s.Port)
			if err != nil {
				continue
			}
			c.extra = append(c.extra, r)
			msg = append(msg, more...)
		}
		if len(c.extra) > 0 && len(seg.Msgs) > 1 {
			s.Log.Infof("%s asks for the addresses of %d more sockets", from, len(c.extra))
		}
		out = append(out, Packet{c.srp.Respond(seg, msg), from})
	}
	if seg.Header.Has(srp.FlagFIN) && c != nil {
		s.remove(c, now)
		s.Log.Debugf("removed client %s", from)
	}
	return out, nil
}

// Steer sends the game whose socket's pings come from host an unasked-for PORT_ID naming port, so
// the socket pings that port (with its ping id) and its router lets datagrams from it in. The relay
// uses it to give a second connection to a host an address of its own (see the relay package). It
// reports whether the game has a NAT connection to send it over.
func (s *Server) Steer(host netip.AddrPort, port uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var c *Client
	for _, o := range s.clients {
		// a game pings with one id from its hosting socket and from the sockets it joined with, so its
		// last ping can be from another socket: any socket that pinged here counts (2026-12-05 17:10:42:
		// DOR-TEST hosted from 8888, its join socket 62451 pinged last, and it could not be steered)
		if o.natReq != nil && (o.Public == host || o.here[host]) && (c == nil || o.lastSeen.After(c.lastSeen)) {
			c = o
		}
	}
	if c == nil || s.conn == nil {
		return false
	}
	msg, err := natReply(c.natReq, msgPortID, c.pingID, int(port))
	if err != nil {
		return false
	}
	s.steer(c)
	s.steeredHook(host, port)
	s.Log.Debugf("-> %s PORT_ID: ping port %d", c.Addr, port)
	s.conn.WriteToUDPAddrPort(c.srp.Respond(nil, msg), c.Addr)
	c.steered = true
	return true
}

// Ping handles a ping that reached a relay port instead of this service (a steered socket): it counts
// like one here. It reports whether data was a ping with an id the service gave out.
func (s *Server) Ping(data []byte, from netip.AddrPort, port uint16) bool {
	now := time.Now()
	if !s.isPing(data, now) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Log.Debugf("<- %s PING (at a relay port)", from)
	c := s.findPing(binary.BigEndian.Uint32(data))
	if c == nil || s.conn == nil {
		return true
	}
	c.lastSeen = now
	// a router that gives each server port its own public port (symmetric NAT, often carrier-grade NAT
	// on mobile networks) sends the steered ping from a public port none of the game's sockets pings
	// this service from; players' datagrams to the host then go to the wrong public port
	if c.steered && !c.here[from] && !c.warnedSym {
		for a := range c.here {
			if a.Addr() == from.Addr() {
				c.warnedSym = true
				s.Log.Warnf("%s pinged relay port %d from public port %d, but pings this service from %v: its "+
					"router gives each server port its own public port (symmetric or carrier-grade NAT), and "+
					"players will not get into its rooms through the relay; it should host from another network",
					c.Addr, port, from.Port(), a)
				break
			}
		}
	}
	// answered like any ping, or the game drops its NAT connection after 120 s (2026-12-04: it did,
	// two minutes after it was steered, and it could not be steered again)
	if !c.steered {
		s.conn.WriteToUDPAddrPort(c.srp.Ack(), c.Addr)
		return true
	}
	// the relay port is open now: the next ping goes to the coldest port the host is reached from, or
	// back here (it kept pinging a steered port after that port was freed, 2026-12-04, and its router
	// closed this port for it)
	next := uint16(0)
	if s.NextPing != nil {
		next = s.NextPing(from, now.Sub(c.pingedHere))
	}
	if next == port {
		s.conn.WriteToUDPAddrPort(c.srp.Ack(), c.Addr)
		return true
	}
	target := int(next)
	if next == 0 {
		target = s.Port
		c.steered = false
	}
	msg, err := natReply(c.natReq, msgPortID, c.pingID, target)
	if err != nil {
		s.conn.WriteToUDPAddrPort(c.srp.Ack(), c.Addr)
		return true
	}
	if next != 0 {
		s.steer(c)
	}
	s.steeredHook(from, next)
	s.Log.Debugf("-> %s PORT_ID: ping port %d next", c.Addr, target)
	s.conn.WriteToUDPAddrPort(c.srp.Respond(nil, msg), c.Addr)
	return true
}

// RemoveSilent drops the clients nothing came from for ClientTimeout.
func (s *Server) RemoveSilent(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for a, r := range s.retired {
		if !now.Before(r.until) {
			delete(s.retired, a)
		}
	}
	kept := s.clients[:0]
	for _, c := range s.clients {
		if now.Sub(c.lastSeen) > ClientTimeout {
			s.retire(c, now)
			s.Log.Debugf("expired client %s", c.Addr)
			continue
		}
		kept = append(kept, c)
	}
	s.clients = kept
}

// KeepAlive returns a bare ACK for every connection nothing has come from or gone to for
// KeepAliveEvery.
func (s *Server) KeepAlive(now time.Time) []Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Packet
	for _, c := range s.clients {
		if c.natReq == nil {
			continue // not connected yet
		}
		last := c.lastSeen
		if c.kept.After(last) {
			last = c.kept
		}
		if now.Sub(last) >= KeepAliveEvery {
			c.kept = now
			out = append(out, Packet{c.srp.Ack(), c.Addr})
		}
	}
	return out
}

// Clients returns the number of clients.
func (s *Server) Clients() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

// Serve runs the service on the socket until it is closed.
func (s *Server) Serve(conn *net.UDPConn) {
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
	buf := make([]byte, 2048)
	last := time.Now()
	for {
		conn.SetReadDeadline(time.Now().Add(tick))
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		now := time.Now()
		if now.Sub(last) >= time.Second {
			s.RemoveSilent(now)
			for _, p := range s.KeepAlive(now) {
				conn.WriteToUDPAddrPort(p.Data, p.To)
			}
			last = now
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.Log.Warnf("read: %v", err)
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		// one bad packet must not stop the service
		func() {
			defer func() {
				if r := recover(); r != nil {
					s.Log.Errorf("bad packet from %s: internal error %v", from, r)
				}
			}()
			// game data a host sends back to this port for a joiner the relay delivered from it
			if hd, ok := s.Relay.(hostData); ok && !s.isPing(buf[:n], now) && hd.HostData(buf[:n], from) {
				return
			}
			packets, err := s.HandlePacket(buf[:n], from, now)
			if err != nil {
				s.Log.Warnf("bad packet from %s: %v", from, err)
				return
			}
			for _, p := range packets {
				conn.WriteToUDPAddrPort(p.Data, p.To)
			}
		}()
	}
}

// steeredHook tells Steered about a PORT_ID.
func (s *Server) steeredHook(host netip.AddrPort, port uint16) {
	if s.Steered != nil {
		s.Steered(host, port)
	}
}
