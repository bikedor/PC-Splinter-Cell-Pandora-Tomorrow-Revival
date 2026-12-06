package nat

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/srp"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/testvec"
)

var (
	game     = netip.MustParseAddrPort("127.0.0.1:1024")
	gamePort = netip.MustParseAddrPort("127.0.0.1:8888")
)

func vec(t *testing.T, key string) []byte {
	var s string
	testvec.Get(t, testvec.Load(t), key, &s)
	return testvec.Hex(t, s)
}

func newServer() *Server {
	return &Server{Log: logx.Discard(), Port: 7781, MaxClients: 4096, MaxPerIP: 16}
}

func TestReplyVectors(t *testing.T) {
	req, err := gsm.Decode(vec(t, "nat_request"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := natReply(req, msgPortID, 0xDEADBEEF, 7781); !bytes.Equal(got, vec(t, "nat_port_id")) {
		t.Errorf("PORT_ID %x", got)
	}
	ip := binary.BigEndian.Uint32([]byte{192, 168, 0, 41})
	if got, _ := natReply(req, msgAddress, ip, 8888); !bytes.Equal(got, vec(t, "nat_address")) {
		t.Errorf("ADDRESS %x", got)
	}
}

// connect does the SYN and the address request; it returns the ping id.
func connect(t *testing.T, s *Server, now time.Time) uint32 {
	t.Helper()
	if out, err := s.HandlePacket(vec(t, "srp_syn"), game, now); err != nil || len(out) != 1 {
		t.Fatalf("SYN: %v", err)
	}
	out, err := s.HandlePacket(vec(t, "srp_msg"), game, now)
	if err != nil || len(out) != 1 {
		t.Fatalf("request: %v", err)
	}
	seg, err := srp.Parse(out[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	args, _ := seg.Msg.Data.List(1)
	s1, _ := args.Str(1)
	id, _ := strconv.ParseInt(s1, 10, 32)
	return uint32(int32(id))
}

func ping(id uint32) []byte { return binary.BigEndian.AppendUint32(nil, id) }

func TestPing(t *testing.T) {
	s := newServer()
	id := connect(t, s, time.Unix(0, 0))
	out, err := s.HandlePacket(ping(id), gamePort, time.Unix(25, 0))
	if err != nil || len(out) != 1 || out[0].To != game {
		t.Fatalf("ping: %v %v", out, err)
	}
	seg, _ := srp.Parse(out[0].Data)
	if got := seg.Msg.Data.String(); got != "['3', ['1', '2130706433', '8888']]" {
		t.Fatalf("address %s", got)
	}
	// later pings get a bare ACK: one address per request, or the game's receive buffer fills up
	out, _ = s.HandlePacket(ping(id), gamePort, time.Unix(50, 0))
	if len(out) != 1 || len(out[0].Data) != srp.HeaderSize {
		t.Fatalf("second ping: %v", out)
	}
	h, _ := srp.ParseHeader(out[0].Data)
	if h.Seg != 0xFFFF || h.DataSize != 0 || h.Flags != srp.FlagID|srp.FlagACK || h.Checksum != srp.Checksum(append([]byte{0xb7, 0x1a}, out[0].Data[2:]...)) {
		t.Fatalf("ACK %+v", h)
	}
	// a new request gets its address on the next ping
	s.HandlePacket(vec(t, "srp_msg"), game, time.Unix(60, 0))
	if out, _ := s.HandlePacket(ping(id), gamePort, time.Unix(61, 0)); len(out) != 1 || len(out[0].Data) == srp.HeaderSize {
		t.Fatal("no address for the second request")
	}
	if out, _ := s.HandlePacket(ping(id^1), gamePort, time.Unix(26, 0)); len(out) != 0 {
		t.Fatal("unknown ping answered")
	}
	if out, _ := s.HandlePacket([]byte{0, 0}, gamePort, time.Unix(26, 0)); len(out) != 0 {
		t.Fatal("short ping answered")
	}
}

func TestPingIDs(t *testing.T) {
	s := newServer()
	ids := map[uint32]bool{}
	for i := 0; i < 50; i++ {
		s.clients = append(s.clients, &Client{Addr: netip.AddrPortFrom(game.Addr(), uint16(2000+i)), pingID: s.newPingID()})
	}
	for _, c := range s.clients {
		if c.pingID == 0 || ids[c.pingID] {
			t.Fatal("ping id zero or reused")
		}
		ids[c.pingID] = true
	}
}

func TestExpiry(t *testing.T) {
	s := newServer()
	id := connect(t, s, time.Unix(0, 0))
	s.RemoveSilent(time.Unix(0, 0).Add(ClientTimeout - time.Second))
	if s.Clients() != 1 {
		t.Fatal("expired early")
	}
	s.HandlePacket(ping(id), gamePort, time.Unix(100, 0))
	s.RemoveSilent(time.Unix(0, 0).Add(ClientTimeout + time.Second))
	if s.Clients() != 1 {
		t.Fatal("a ping doesn't keep the client")
	}
	s.RemoveSilent(time.Unix(100, 0).Add(ClientTimeout + time.Second))
	if s.Clients() != 0 {
		t.Fatal("not expired")
	}
}

// A SYN from a known address starts the connection over, and keeps its ping id: Pandora Tomorrow pings
// with the id its first connection from the socket got.
func TestReconnect(t *testing.T) {
	s := newServer()
	old := connect(t, s, time.Now())
	again := connect(t, s, time.Now())
	if s.Clients() != 1 || old != again || s.clients[0].srp.SegmentID != 2 {
		t.Fatal("a SYN from a known address must start over with the same ping id")
	}
}

// After a FIN the game keeps pinging with its id: the pings keep its relay port, and its next connection
// from the same socket gets the id back.
func TestClosedConnectionKeepsPingID(t *testing.T) {
	s := newServer()
	r := portsRelay{}
	s.Relay = r
	id := connect(t, s, time.Now())
	s.HandlePacket(ping(id), gamePort, time.Now())
	s.remove(s.clients[0], time.Now()) // the game's FIN
	if s.Clients() != 0 {
		t.Fatal("not removed")
	}
	delete(r, gamePort)
	if out, _ := s.HandlePacket(ping(id), gamePort, time.Now()); len(out) != 0 {
		t.Fatal("a ping with no connection answered")
	}
	if !r[gamePort] {
		t.Fatal("a ping after the FIN did not keep the relay port")
	}
	if again := connect(t, s, time.Now()); again != id {
		t.Fatalf("new connection got id %x, the game pings with %x", again, id)
	}
	if out, _ := s.HandlePacket(ping(id), gamePort, time.Now()); len(out) != 1 || len(out[0].Data) == srp.HeaderSize {
		t.Fatal("no address for the reconnected game")
	}
	// long closed: the id is gone
	s.remove(s.clients[0], time.Now())
	s.RemoveSilent(time.Now().Add(RetiredTimeout + time.Minute))
	if s.retiredPing(id, time.Now().Add(RetiredTimeout+time.Minute)) != nil || len(s.retired) != 0 {
		t.Fatal("a retired id outlived its timeout")
	}
}

func TestCaps(t *testing.T) {
	s := newServer()
	s.MaxPerIP = 3
	s.MaxClients = 5
	syn := vec(t, "srp_syn")
	for p := 0; p < 10; p++ {
		s.HandlePacket(syn, netip.AddrPortFrom(game.Addr(), uint16(3000+p)), time.Now())
	}
	if s.Clients() != 3 {
		t.Fatalf("per-address cap: %d", s.Clients())
	}
	for i := 0; i < 10; i++ {
		s.HandlePacket(syn, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, byte(i), 1}), 1000), time.Now())
	}
	if s.Clients() != 5 {
		t.Fatalf("total cap: %d", s.Clients())
	}
}

type fakeRelay struct{}

func (fakeRelay) Observed(real netip.AddrPort) (netip.AddrPort, bool) {
	return netip.MustParseAddrPort("203.0.113.5:9001"), true
}

func (fakeRelay) Release(netip.AddrPort) {}

// portsRelay holds a relay port per address, as the relay does.
type portsRelay map[netip.AddrPort]bool

func (r portsRelay) Observed(real netip.AddrPort) (netip.AddrPort, bool) {
	r[real] = true
	return fakeRelay{}.Observed(real)
}

func (r portsRelay) Release(real netip.AddrPort) { delete(r, real) }

// Pings with a client's id from many addresses (forged sources) hold one relay port, not one each.
func TestRelayPortPerClient(t *testing.T) {
	s := newServer()
	r := portsRelay{}
	s.Relay = r
	id := connect(t, s, time.Unix(0, 0))
	for i := range 50 {
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 8888)
		s.HandlePacket(ping(id), from, time.Unix(1, 0))
	}
	if len(r) != 1 {
		t.Fatalf("%d relay ports for one client", len(r))
	}
}

func TestRelayAddress(t *testing.T) {
	s := newServer()
	s.Relay = fakeRelay{}
	id := connect(t, s, time.Unix(0, 0))
	out, _ := s.HandlePacket(ping(id), gamePort, time.Unix(1, 0))
	seg, _ := srp.Parse(out[0].Data)
	ip := int32(binary.BigEndian.Uint32([]byte{203, 0, 113, 5}))
	if got, want := seg.Msg.Data.String(), "['3', ['1', '"+strconv.Itoa(int(ip))+"', '9001']]"; got != want {
		t.Fatalf("relay address %s, want %s", got, want)
	}
}

func FuzzPacket(f *testing.F) {
	f.Add(make([]byte, 20))
	f.Add([]byte{0, 0, 0, 1})
	s := newServer()
	f.Fuzz(func(t *testing.T, b []byte) {
		s.HandlePacket(b, game, time.Now())
	})
}

// Pings with one id from two sockets of the same IP (Pandora Tomorrow's guest and host sockets) keep a
// relay port each instead of moving one back and forth.
func TestPingsFromTwoSockets(t *testing.T) {
	s := newServer()
	r := portsRelay{}
	s.Relay = r
	id := connect(t, s, time.Unix(0, 0))
	other := netip.AddrPortFrom(gamePort.Addr(), 62324)
	for i := range 4 {
		s.HandlePacket(ping(id), gamePort, time.Unix(int64(1+2*i), 0))
		s.HandlePacket(ping(id), other, time.Unix(int64(2+2*i), 0))
	}
	if !r[gamePort] || !r[other] || len(r) != 2 {
		t.Fatalf("relay ports %v", r)
	}
}

// A steered game gets a PORT_ID for the relay port; its first ping there is answered with a PORT_ID
// back to this service, later ones with a bare ACK (or the game drops its NAT connection).
func TestSteer(t *testing.T) {
	g, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(game))
	if err != nil {
		t.Skipf("cannot bind %s: %v", game, err)
	}
	defer g.Close()
	conn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer conn.Close()
	s := newServer()
	s.conn = conn
	now := time.Now()
	id := connect(t, s, now)
	s.HandlePacket(ping(id), gamePort, now) // the address
	read := func() []byte {
		buf := make([]byte, 2048)
		g.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := g.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal("nothing sent to the game")
		}
		return buf[:n]
	}
	portID := func(b []byte) string {
		seg, err := srp.Parse(b)
		if err != nil || seg.Msg == nil {
			t.Fatalf("not a message: %x", b)
		}
		return seg.Msg.Data.String()
	}
	if s.Steer(netip.MustParseAddrPort("127.0.0.1:9999"), 9002) {
		t.Fatal("steered a socket with no NAT connection")
	}
	if !s.Steer(gamePort, 9002) {
		t.Fatal("not steered")
	}
	want := "['2', ['1', '" + strconv.Itoa(int(int32(id))) + "', '9002']]"
	if got := portID(read()); got != want {
		t.Fatalf("steer %s, want %s", got, want)
	}
	if !s.Ping(ping(id), gamePort, 9002) {
		t.Fatal("the steered ping was not taken")
	}
	want = "['2', ['1', '" + strconv.Itoa(int(int32(id))) + "', '7781']]"
	if got := portID(read()); got != want {
		t.Fatalf("after the steered ping %s, want %s", got, want)
	}
	if !s.Ping(ping(id), gamePort, 9002) {
		t.Fatal("ping not taken")
	}
	if b := read(); len(b) != srp.HeaderSize {
		t.Fatalf("a later ping got %x, want a bare ACK", b)
	}
	if s.Ping(ping(id^1), gamePort, 9002) || s.Ping([]byte("data"), gamePort, 9002) {
		t.Fatal("took a datagram that is not a ping of the service")
	}
}

// A ping here goes to a relay port next when the relay says one is cold.
func TestPingRotates(t *testing.T) {
	s := newServer()
	var next uint16 = 9003
	s.NextPing = func(host netip.AddrPort, natAge time.Duration) uint16 { return next }
	now := time.Unix(0, 0)
	id := connect(t, s, now)
	s.HandlePacket(ping(id), gamePort, now) // the address
	out, _ := s.HandlePacket(ping(id), gamePort, now.Add(25*time.Second))
	if len(out) != 1 {
		t.Fatal("no answer")
	}
	seg, err := srp.Parse(out[0].Data)
	if err != nil || seg.Msg == nil {
		t.Fatalf("ping answered with %x, want a PORT_ID", out[0].Data)
	}
	if got, want := seg.Msg.Data.String(), "['2', ['1', '"+strconv.Itoa(int(int32(id)))+"', '9003']]"; got != want {
		t.Fatalf("PORT_ID %s, want %s", got, want)
	}
	next = 0
	out, _ = s.HandlePacket(ping(id), gamePort, now.Add(50*time.Second))
	if len(out) != 1 || len(out[0].Data) != srp.HeaderSize {
		t.Fatal("no bare ACK when nothing is cold")
	}
}

// A quiet connection gets a bare ACK every KeepAliveEvery, so the game does not drop it.
func TestKeepAlive(t *testing.T) {
	s := newServer()
	id := connect(t, s, time.Unix(0, 0))
	s.HandlePacket(ping(id), gamePort, time.Unix(1, 0))
	if p := s.KeepAlive(time.Unix(1, 0).Add(KeepAliveEvery - time.Second)); len(p) != 0 {
		t.Fatalf("%d keepalives before the connection was quiet", len(p))
	}
	at := time.Unix(1, 0).Add(KeepAliveEvery)
	p := s.KeepAlive(at)
	if len(p) != 1 {
		t.Fatalf("%d keepalives for a quiet connection, want 1", len(p))
	}
	h, err := srp.ParseHeader(p[0].Data)
	if err != nil || !h.Has(srp.FlagACK) || h.Seg != 0xFFFF || len(p[0].Data) != srp.HeaderSize {
		t.Fatalf("keepalive %x is not a bare ACK", p[0].Data)
	}
	if p := s.KeepAlive(at.Add(time.Second)); len(p) != 0 {
		t.Fatal("a second keepalive right after the first")
	}
	if p := s.KeepAlive(at.Add(KeepAliveEvery)); len(p) != 1 {
		t.Fatal("no keepalive a period later")
	}
}

// With EchoPings, a joining socket's address-request ping comes back to it (the game waits for it
// before joining); the host port's does not, and later pings are not echoed.
func TestEchoPings(t *testing.T) {
	s := newServer()
	s.EchoPings = true
	id := connect(t, s, time.Unix(0, 0))
	joining := netip.MustParseAddrPort("127.0.0.1:55914")
	out, _ := s.HandlePacket(ping(id), joining, time.Unix(1, 0))
	if len(out) != 2 || out[1].To != joining || !bytes.Equal(out[1].Data, ping(id)) {
		t.Fatalf("handshake ping from a joining socket: %v", out)
	}
	if out, _ := s.HandlePacket(ping(id), joining, time.Unix(25, 0)); len(out) != 1 {
		t.Fatalf("a later ping was echoed: %v", out)
	}
	s.HandlePacket(vec(t, "srp_msg"), game, time.Unix(60, 0))
	if out, _ := s.HandlePacket(ping(id), gamePort, time.Unix(61, 0)); len(out) != 1 {
		t.Fatalf("the host port's ping was echoed: %v", out)
	}
}

// joinSegment is the segment a joining Pandora Tomorrow game sent (2026-12-05, capture 20): three
// address requests, one per socket, in one segment.
const joinSegment = "f45002007c0040300300020000002900dd82fa8bb6ddc8d3bbfed5d8ddf2d7e3d4cbe0d58fdde9f2a599c199d09686f6dcdae096aa00002900dd82fa8bb7ddc8d3bbfed5d8ddf2d7e3d4cbe0d58fdde9f2a599c199d09686f6dcdae096aa00002a00dd82fa8bbfd6d9dcbbfee2d7cce3d790dce8f3a6bfc69aef9787dcdddbe799abc7d0f3d49af1"

// Every request of a segment gets a PORT_ID with a ping id of its own, and each socket's ping gets that
// request's address: the game joins only once it has all three (or after 15 s without).
func TestJoinRequestsAllAnswered(t *testing.T) {
	s := newServer()
	now := time.Unix(0, 0)
	if _, err := s.HandlePacket(vec(t, "srp_syn"), game, now); err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(joinSegment)
	in, err := srp.Parse(b)
	if err != nil || len(in.Msgs) != 3 {
		t.Fatalf("parsed %d messages: %v", len(in.Msgs), err)
	}
	out, err := s.HandlePacket(b, game, now)
	if err != nil || len(out) != 1 {
		t.Fatalf("request: %v %v", out, err)
	}
	seg, err := srp.Parse(out[0].Data)
	if err != nil || len(seg.Msgs) != 3 {
		t.Fatalf("got %d PORT_IDs: %v", len(seg.Msgs), err)
	}
	ids := map[uint32]string{}
	for i, m := range seg.Msgs {
		args, _ := m.Data.List(1)
		sock, _ := args.Str(0)
		want, _ := in.Msgs[i].Data.List(1)
		if w, _ := want.Str(0); sock != w {
			t.Fatalf("PORT_ID %d for socket %s, asked for %s", i, sock, w)
		}
		s1, _ := args.Str(1)
		id, _ := strconv.ParseInt(s1, 10, 32)
		if ids[uint32(int32(id))] != "" {
			t.Fatal("ping id shared")
		}
		ids[uint32(int32(id))] = sock
	}
	port := uint16(61944)
	for id, sock := range ids {
		from := netip.AddrPortFrom(game.Addr(), port)
		port++
		out, err := s.HandlePacket(ping(id), from, now.Add(time.Second))
		if err != nil || len(out) != 1 || len(out[0].Data) == srp.HeaderSize {
			t.Fatalf("no address for socket %s: %v %v", sock, out, err)
		}
		seg, _ := srp.Parse(out[0].Data)
		args, _ := seg.Msg.Data.List(1)
		if got, _ := args.Str(0); got != sock {
			t.Fatalf("address for socket %s, pinged for %s", got, sock)
		}
		if got, _ := args.Str(2); got != strconv.Itoa(int(from.Port())) {
			t.Fatalf("socket %s told port %s, pinged from %d", sock, got, from.Port())
		}
		// once per request
		if out, _ := s.HandlePacket(ping(id), from, now.Add(2*time.Second)); len(out) != 1 || len(out[0].Data) != srp.HeaderSize {
			t.Fatalf("second ping of socket %s not a bare ACK", sock)
		}
	}
}

// A host whose last ping came from one of its join sockets can still be steered: any socket that pinged
// with its id counts.
func TestSteerAfterPingFromAnotherSocket(t *testing.T) {
	s := newServer()
	id := connect(t, s, time.Unix(0, 0))
	s.HandlePacket(ping(id), gamePort, time.Unix(1, 0))
	other := netip.AddrPortFrom(game.Addr(), 62451)
	s.HandlePacket(ping(id), other, time.Unix(2, 0))
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s.conn = conn
	if !s.Steer(gamePort, 9009) {
		t.Fatal("host not steered after a ping from its join socket")
	}
}
