package relay

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
)

func newRelay(t *testing.T, cfg Config) *Relay {
	t.Helper()
	ln, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	// well past the free port found: Windows hands out ports in sequence, and the tests' game sockets
	// (ports of their own, never relay ports) must not fall in the relay's range
	base := ln.LocalAddr().(*net.UDPAddr).Port + 500
	if base > 65000 {
		base -= 2000
	}
	ln.Close()
	if cfg.PortMin == 0 {
		cfg.PortMin, cfg.PortMax = base, base+20
	}
	cfg.Bind = "127.0.0.1"
	r, err := New(cfg, logx.Discard())
	if err != nil {
		t.Fatal(err)
	}
	r.Peers = func(a, b string) bool { return true }
	t.Cleanup(r.Close)
	return r
}

func game(t *testing.T) (*net.UDPConn, netip.AddrPort) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func recv(c *net.UDPConn, d time.Duration) (string, netip.AddrPort, bool) {
	buf := make([]byte, 2048)
	c.SetReadDeadline(time.Now().Add(d))
	n, from, err := c.ReadFromUDPAddrPort(buf)
	return string(buf[:n]), from, err == nil
}

func TestConsistentAddresses(t *testing.T) {
	r := newRelay(t, Config{})
	a, ra := game(t)
	b, rb := game(t)
	c, rc := game(t)
	A, _ := r.Observed(ra)
	B, _ := r.Observed(rb)
	C, _ := r.Observed(rc)
	if again, _ := r.Observed(ra); again != A {
		t.Fatal("a second ping got another port")
	}
	// each game sees each peer at the one address it was told
	b.WriteToUDPAddrPort([]byte("b->a"), A)
	c.WriteToUDPAddrPort([]byte("c->a"), A)
	for i := 0; i < 2; i++ {
		msg, from, ok := recv(a, time.Second)
		if !ok || (msg == "b->a" && from != B) || (msg == "c->a" && from != C) {
			t.Fatalf("%q from %s", msg, from)
		}
	}
	a.WriteToUDPAddrPort([]byte("a->c"), C)
	if msg, from, ok := recv(c, time.Second); !ok || msg != "a->c" || from != A {
		t.Fatalf("%q from %s", msg, from)
	}
	if got, ok := r.PeerAddr("127.0.0.1", B, "127.0.0.1"); !ok || got != B {
		t.Fatalf("PeerAddr with a hint: %s", got)
	}
}

func TestOnlyPeers(t *testing.T) {
	r := newRelay(t, Config{})
	var allow atomic.Bool
	// the lobby: players at 127.0.0.1 share a room once allowed; the stranger at 127.0.0.2 is in none
	r.Peers = func(a, b string) bool { return allow.Load() && a != "127.0.0.2" && b != "127.0.0.2" }
	a, ra := game(t)
	b, rb := game(t)
	A, _ := r.Observed(ra)
	r.Observed(rb)
	b.WriteToUDPAddrPort([]byte("x"), A)
	if _, _, ok := recv(a, 300*time.Millisecond); ok {
		t.Fatal("forwarded between players who aren't in one room")
	}
	// an address the NAT service never saw and in no room with the player
	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skip("no 127.0.0.2 here:", err)
	}
	defer stranger.Close()
	allow.Store(true)
	stranger.WriteToUDPAddrPort([]byte("y"), A)
	if _, _, ok := recv(a, 300*time.Millisecond); ok {
		t.Fatal("forwarded from an unverified address")
	}
	if r.Totals().Dropped != 2 {
		t.Fatalf("dropped %d", r.Totals().Dropped)
	}
}

func TestRateLimit(t *testing.T) {
	r := newRelay(t, Config{PacketsPerSecond: 10, BytesPerSecond: 1 << 20})
	a, ra := game(t)
	b, rb := game(t)
	A, _ := r.Observed(ra)
	r.Observed(rb)
	for i := 0; i < 50; i++ {
		b.WriteToUDPAddrPort([]byte("flood"), A)
	}
	n := 0
	for {
		if _, _, ok := recv(a, 200*time.Millisecond); !ok {
			break
		}
		n++
	}
	if n < 5 || n > 15 {
		t.Fatalf("%d of 50 datagrams forwarded at 10/s", n)
	}
}

func TestExpiryAndCaps(t *testing.T) {
	r := newRelay(t, Config{MaxPerIP: 2, Idle: time.Minute})
	_, ra := game(t)
	_, rb := game(t)
	_, rc := game(t)
	r.Observed(ra)
	r.Observed(rb)
	if _, ok := r.Observed(rc); ok {
		t.Fatal("over the per-address cap")
	}
	r.Expire(time.Now().Add(2 * time.Minute))
	if len(r.Endpoints()) != 0 {
		t.Fatal("idle ports kept")
	}
	if _, ok := r.Observed(rc); !ok {
		t.Fatal("no port after expiry")
	}
	r.Forget("127.0.0.1")
	if len(r.Endpoints()) != 0 {
		t.Fatal("Forget kept ports")
	}
}

func TestRangeUsedUp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("any user can bind port 1 on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can bind port 1")
	}
	r := newRelay(t, Config{})
	r.cfg.PortMin, r.cfg.PortMax, r.next = 1, 1, 1 // a port this user can't bind
	_, ra := game(t)
	if _, ok := r.Observed(ra); ok {
		t.Fatal("allocated from an unusable range")
	}
}

func TestRelease(t *testing.T) {
	r := newRelay(t, Config{})
	_, ra := game(t)
	if _, ok := r.Observed(ra); !ok {
		t.Fatal("no relay port")
	}
	r.Release(ra)
	if e := r.Endpoints(); len(e) != 0 {
		t.Fatalf("still open: %v", e)
	}
}

// The game sends from several sockets and pings the NAT service from one: a reply must reach the socket
// that sent, not the one that pinged.
func TestOtherSockets(t *testing.T) {
	r := newRelay(t, Config{})
	a, ra := game(t)
	a2, _ := game(t) // the same player's second socket, never seen by the NAT service
	b, rb := game(t)
	r.Observed(ra)
	B, _ := r.Observed(rb)
	a2.WriteToUDPAddrPort([]byte("hello"), B)
	msg, from, ok := recv(b, time.Second)
	if !ok || msg != "hello" {
		t.Fatalf("not forwarded: %q", msg)
	}
	A, _ := r.PeerAddr("127.0.0.1", ra, "127.0.0.1")
	if from == A || from == B {
		t.Fatalf("the second socket shares a relay port: %s", from)
	}
	b.WriteToUDPAddrPort([]byte("reply"), from)
	if msg, got, ok := recv(a2, time.Second); !ok || msg != "reply" || got != B {
		t.Fatalf("reply to the second socket: %q from %s, ok %v", msg, got, ok)
	}
	if _, _, ok := recv(a, 200*time.Millisecond); ok {
		t.Fatal("the reply went to the socket that pinged")
	}
}

// A socket the player's own data names gets its relay port before it sends anything.
func TestPeerAddrOwnSocket(t *testing.T) {
	r := newRelay(t, Config{})
	a2, ra2 := game(t)
	b, rb := game(t)
	B, _ := r.Observed(rb)
	A2, ok := r.PeerAddr("127.0.0.1", ra2, "127.0.0.1")
	if !ok || A2 == B {
		t.Fatalf("PeerAddr for an own socket: %s %v", A2, ok)
	}
	if again, _ := r.PeerAddr("127.0.0.1", ra2, "127.0.0.1"); again != A2 {
		t.Fatalf("another port the second time: %s", again)
	}
	b.WriteToUDPAddrPort([]byte("to a2"), A2)
	if msg, from, ok := recv(a2, time.Second); !ok || msg != "to a2" || from != B {
		t.Fatalf("%q from %s", msg, from)
	}
	// a relay address is never taken for a socket
	if got, _ := r.PeerAddr("127.0.0.1", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), B.Port()), "127.0.0.1"); got != B {
		t.Fatalf("a relay port hint: %s", got)
	}
}

// A joiner at another IP reaches the host from the NAT port (which the host's router lets in, as the
// host pings it); the host's answer to the NAT port reaches the joiner from the host's relay port.
func TestNATPortLink(t *testing.T) {
	r := newRelay(t, Config{})
	nc, natAddr := game(t)
	r.SetNATConn(nc)
	h, rh := game(t)
	j, rj := bind(t, "127.0.0.2")
	k, rk := bind(t, "127.0.0.3")
	H, _ := r.Observed(rh)
	J, _ := r.Observed(rj)
	K, _ := r.Observed(rk)

	j.WriteToUDPAddrPort([]byte("hi"), H)
	if got, from, ok := recv(h, time.Second); !ok || got != "hi" || from != natAddr {
		t.Fatalf("host got %q from %v, want hi from the NAT port %v", got, from, natAddr)
	}
	// the host answers the address it saw; the NAT service hands it to the relay
	h.WriteToUDPAddrPort([]byte("yo"), natAddr)
	data, from, ok := recv(nc, time.Second)
	if !ok || !r.HostData([]byte(data), from) {
		t.Fatalf("the relay did not take the host's answer %q from %v", data, from)
	}
	if got, from, ok := recv(j, time.Second); !ok || got != "yo" || from != H {
		t.Fatalf("joiner got %q from %v, want yo from the host's relay port %v", got, from, H)
	}

	// a second joiner while the link is busy goes the direct way, from its own relay port
	k.WriteToUDPAddrPort([]byte("me too"), H)
	if got, from, ok := recv(h, time.Second); !ok || got != "me too" || from != K {
		t.Fatalf("host got %q from %v, want it from the second joiner's relay port %v", got, from, K)
	}
	// and the host's own sending to a peer's relay port is unchanged
	h.WriteToUDPAddrPort([]byte("direct"), J)
	if got, from, ok := recv(j, time.Second); !ok || got != "direct" || from != H {
		t.Fatalf("joiner got %q from %v, want direct from %v", got, from, H)
	}
	// data from a socket with no link is not the relay's
	if r.HostData([]byte("x"), rk) {
		t.Fatal("the relay took data from a socket that is not a linked host")
	}
}

// A socket whose relay port was freed gets it back; if it was taken, a room still naming the old port
// resolves to the socket's new port.
func TestPortGivenBack(t *testing.T) {
	r := newRelay(t, Config{})
	_, ra := game(t)
	_, rb := bind(t, "127.0.0.2")
	A, _ := r.Observed(ra)
	r.Forget(ra.Addr().String())
	if A2, _ := r.Observed(ra); A2 != A {
		t.Fatalf("socket got relay port %v back, want %v", A2, A)
	}
	r.Forget(ra.Addr().String())
	r.mu.Lock()
	r.next = int(A.Port()) // the next player takes the freed port
	r.mu.Unlock()
	if B, _ := r.Observed(rb); B.Port() != A.Port() {
		t.Fatalf("second player got %v, want the freed port %v", B, A)
	}
	A3, _ := r.Observed(ra)
	if A3 == A {
		t.Fatal("two sockets on one relay port")
	}
	if got, ok := r.PeerAddr(ra.Addr().String(), A, "127.0.0.2"); !ok || got.Port() != A3.Port() {
		t.Fatalf("a room naming the old port %v resolves to %v, want the socket's new port %v", A, got, A3)
	}
}

func bind(t *testing.T, ip string) (*net.UDPConn, netip.AddrPort) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	t.Cleanup(func() { c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// A second connection to a host while the first holds the NAT-port link goes from its own relay port,
// and the host is steered to ping that port; once it has, the connection reaches the host directly.
func TestSecondConnectionSteered(t *testing.T) {
	r := newRelay(t, Config{})
	nc, natAddr := game(t)
	r.SetNATConn(nc)
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	j2, rj2 := bind(t, "127.0.0.2")
	steered := make(chan uint16, 4)
	r.Steer = func(host netip.AddrPort, port uint16) bool {
		if host == rh {
			steered <- port
		}
		return true
	}
	ping := []byte{1, 2, 3, 4}
	r.Ping = func(data []byte, from netip.AddrPort, port uint16) bool { return string(data) == string(ping) }
	H, _ := r.Observed(rh)
	r.Observed(rj1)
	J2, _ := r.Observed(rj2)

	j1.WriteToUDPAddrPort([]byte("first"), H)
	if got, from, ok := recv(h, time.Second); !ok || got != "first" || from != natAddr {
		t.Fatalf("host got %q from %v, want first from the NAT port", got, from)
	}
	j2.WriteToUDPAddrPort([]byte("second"), H)
	select {
	case p := <-steered:
		if p != J2.Port() {
			t.Fatalf("host steered to port %d, want the second connection's relay port %d", p, J2.Port())
		}
	case <-time.After(time.Second):
		t.Fatal("host not steered for the second connection")
	}
	if got, from, ok := recv(h, time.Second); !ok || got != "second" || from != J2 {
		t.Fatalf("host got %q from %v, want second from the second connection's relay port %v", got, from, J2)
	}
	// the host's steered ping is the NAT service's, not data for the joiner
	h.WriteToUDPAddrPort(ping, J2)
	if got, _, ok := recv(j2, 300*time.Millisecond); ok {
		t.Fatalf("the host's ping %q was forwarded to the joiner", got)
	}
	// the host answers each connection at the address it saw
	h.WriteToUDPAddrPort([]byte("to second"), J2)
	if got, from, ok := recv(j2, time.Second); !ok || got != "to second" || from != H {
		t.Fatalf("second connection got %q from %v, want it from %v", got, from, H)
	}
	h.WriteToUDPAddrPort([]byte("to first"), natAddr)
	data, from, ok := recv(nc, time.Second)
	if !ok || !r.HostData([]byte(data), from) {
		t.Fatal("the relay did not take the host's answer to the first connection")
	}
	if got, _, ok := recv(j1, time.Second); !ok || got != "to first" {
		t.Fatalf("first connection got %q", got)
	}
}

// A room connection quiet for a whole match keeps the NAT-port link: the same player's next socket
// goes from its own relay port; only another player takes over an idle link.
func TestLinkOwnerKept(t *testing.T) {
	r := newRelay(t, Config{})
	nc, natAddr := game(t)
	r.SetNATConn(nc)
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	j2, rj2 := bind(t, "127.0.0.2")
	k, rk := bind(t, "127.0.0.3")
	H, _ := r.Observed(rh)
	r.Observed(rj1)
	J2, _ := r.Observed(rj2)
	r.Observed(rk)
	j1.WriteToUDPAddrPort([]byte("room"), H)
	recv(h, time.Second)
	r.mu.Lock()
	r.links[rh].seen = time.Now().Add(-LinkIdle - time.Second) // a whole match later
	r.mu.Unlock()
	j2.WriteToUDPAddrPort([]byte("match"), H)
	if got, from, ok := recv(h, time.Second); !ok || got != "match" || from != J2 {
		t.Fatalf("host got %q from %v, want match from the new socket's relay port %v", got, from, J2)
	}
	k.WriteToUDPAddrPort([]byte("other player"), H)
	if got, from, ok := recv(h, time.Second); !ok || got != "other player" || from != natAddr {
		t.Fatalf("host got %q from %v, want it from the NAT port (the idle link passes to another player)", got, from)
	}
}

// The host's pings go to the NAT port until a joiner has sent to it, then keep a spare port open
// every time; the relay ports of earlier connections get none.
func TestNextPing(t *testing.T) {
	r := newRelay(t, Config{})
	nc, _ := game(t)
	r.SetNATConn(nc)
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	j2, rj2 := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rj1)
	J2, _ := r.Observed(rj2)
	if p := r.NextPing(rh, time.Minute); p != 0 {
		t.Fatalf("next ping %d with nobody linked, want 0 (the NAT port)", p)
	}
	j1.WriteToUDPAddrPort([]byte("room"), H) // the NAT-port link
	recv(h, time.Second)
	j2.WriteToUDPAddrPort([]byte("match"), H) // its own relay port
	recv(h, time.Second)
	spare := r.NextPing(rh, 0)
	if spare == 0 || spare == J2.Port() || spare == H.Port() {
		t.Fatalf("next ping %d with a joiner linked, want a spare port", spare)
	}
	if p := r.NextPing(rh, time.Minute); p != spare {
		t.Fatalf("next ping %d, want the spare %d: every ping keeps it warm once a joiner came", p, spare)
	}
	r.mu.Lock()
	r.links[rh].seen = time.Now().Add(-2 * time.Minute) // back in the room, a match later
	r.mu.Unlock()
	if p := r.NextPing(rh, 2*time.Minute); p != spare {
		t.Fatalf("next ping %d with the link quiet, want the spare %d", p, spare)
	}
	r.mu.Lock()
	r.links[rh].seen = time.Now().Add(-HoleNeeded - time.Minute)
	r.mu.Unlock()
	if p := r.NextPing(rh, time.Hour); p != 0 {
		t.Fatalf("next ping %d with no joiner for %v, want 0 (the NAT port)", p, HoleNeeded)
	}
}

// A new connection to a host takes the spare port the host pinged a moment ago, and reaches the host
// from it straight away.
func TestSpareTaken(t *testing.T) {
	r := newRelay(t, Config{})
	nc, _ := game(t)
	r.SetNATConn(nc)
	r.Ping = func(data []byte, from netip.AddrPort, port uint16) bool { return true }
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	j2, _ := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rj1)
	j1.WriteToUDPAddrPort([]byte("lobby"), H) // the NAT-port link
	recv(h, time.Second)
	spare := r.NextPing(rh, 0)
	if spare == 0 {
		t.Fatal("no spare port")
	}
	S := netip.AddrPortFrom(H.Addr(), spare)
	h.WriteToUDPAddrPort([]byte{1, 2, 3, 4}, S) // the host's ping opens it
	time.Sleep(50 * time.Millisecond)
	j2.WriteToUDPAddrPort([]byte("match"), H)
	got, from, ok := recv(h, time.Second)
	if !ok || got != "match" || from.Port() != spare {
		t.Fatalf("the new connection reached the host as %q from %v, want it from the spare port %d", got, from, spare)
	}
	if p := r.NextPing(rh, 0); p == 0 || p == spare {
		t.Fatalf("next ping %d after the spare was taken, want a new spare", p)
	}
}

func TestHasSocket(t *testing.T) {
	r := newRelay(t, Config{})
	_, rh := game(t)
	if r.HasSocket(rh) {
		t.Fatal("a socket with no relay port yet")
	}
	r.Observed(rh)
	if !r.HasSocket(rh) {
		t.Fatal("the socket's relay port not found")
	}
}

// A joiner's socket that comes back after a quiet spell (Pandora Tomorrow's fourth connection reuses
// its first socket) takes the host's fresh spare port instead of the cold NAT-port path.
func TestRestartTakesSpare(t *testing.T) {
	r := newRelay(t, Config{})
	nc, _ := game(t)
	r.SetNATConn(nc)
	r.Ping = func(data []byte, from netip.AddrPort, port uint16) bool { return true }
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	J1, _ := r.Observed(rj1)
	j1.WriteToUDPAddrPort([]byte("lobby"), H) // the NAT-port link
	recv(h, time.Second)
	spare := r.NextPing(rh, 0)
	if spare == 0 {
		t.Fatal("no spare port")
	}
	h.WriteToUDPAddrPort([]byte{1, 2, 3, 4}, netip.AddrPortFrom(H.Addr(), spare))
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	r.byReal[rj1].seen, r.byReal[rj1].active = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)
	r.mu.Unlock()
	j1.WriteToUDPAddrPort([]byte("again"), H)
	got, from, ok := recv(h, time.Second)
	if !ok || got != "again" || from.Port() != spare {
		t.Fatalf("the returning socket reached the host as %q from %v, want it from the spare port %d", got, from, spare)
	}
	h.WriteToUDPAddrPort([]byte("reply"), from)
	if got, from, ok := recv(j1, time.Second); !ok || got != "reply" || from != H {
		t.Fatalf("the joiner got %q from %v, want the reply from the host's port %v", got, from, H)
	}
	if a, ok := r.PeerAddr(rj1.Addr().String(), J1, rh.Addr().String()); !ok || a.Port() != spare {
		t.Fatalf("the joiner's old address %v now resolves to %v, want the spare port %d", J1, a, spare)
	}
}

// Describe lists a player's relay ports with an unanswered connection, for the lobby's match-start log.
func TestDescribe(t *testing.T) {
	r := newRelay(t, Config{})
	_, rh := game(t)
	j, rj := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	J, _ := r.Observed(rj)
	if got := r.Describe("127.0.0.3"); got != "none" {
		t.Fatalf("Describe of an address with no ports = %q, want none", got)
	}
	r.mu.Lock()
	r.byReal[rj].seen, r.byReal[rj].active = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute) // quiet: its next datagram starts a connection
	r.mu.Unlock()
	j.WriteToUDPAddrPort([]byte("hello"), H)
	time.Sleep(50 * time.Millisecond)
	got := r.Describe(rj.Addr().String())
	if !strings.Contains(got, fmt.Sprintf("port %d for :%d", J.Port(), rj.Port())) || !strings.Contains(got, "unanswered") {
		t.Fatalf("Describe = %q, want port %d with an unanswered connection", got, J.Port())
	}
}

// The NAT-port link's socket coming back after a match never goes through the NAT port again (the host
// takes it for the finished first connection): it takes the spare even when the host has not pinged it
// lately, and the host is steered there.
func TestRestartStaleSpare(t *testing.T) {
	r := newRelay(t, Config{})
	nc, natAddr := game(t)
	r.SetNATConn(nc)
	var steered atomic.Int32
	r.Steer = func(host netip.AddrPort, port uint16) bool { steered.Store(int32(port)); return true }
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rh) // a host pings every 25 s
	r.Observed(rj1)
	j1.WriteToUDPAddrPort([]byte("lobby"), H)
	if _, from, _ := recv(h, time.Second); from != natAddr {
		t.Fatalf("first connection came from %v, want the NAT port %v", from, natAddr)
	}
	time.Sleep(50 * time.Millisecond) // the relay notes the datagram after sending it
	r.mu.Lock()
	r.byReal[rj1].seen, r.byReal[rj1].active = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)
	r.mu.Unlock()
	j1.WriteToUDPAddrPort([]byte("again"), H)
	got, from, ok := recv(h, time.Second)
	if !ok || got != "again" || from == natAddr || from == H {
		t.Fatalf("the returning socket reached the host as %q from %v, want it from a spare port", got, from)
	}
	time.Sleep(50 * time.Millisecond)
	if p := steered.Load(); p != int32(from.Port()) {
		t.Fatalf("host steered to %d, want the spare %d", p, from.Port())
	}
}

// A joiner's socket whose first connection comes a while after its NAT ping (the join took 15 s) is
// a first connection, not a returning one: it goes through the NAT port, which the host pinged lately.
func TestFirstConnectionAfterPing(t *testing.T) {
	r := newRelay(t, Config{})
	nc, natAddr := game(t)
	r.SetNATConn(nc)
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rh) // a host pings every 25 s
	r.Observed(rj1)
	r.mu.Lock()
	r.byReal[rj1].seen, r.byReal[rj1].active = time.Now().Add(-15*time.Second), time.Now().Add(-15*time.Second)
	r.mu.Unlock()
	j1.WriteToUDPAddrPort([]byte("join"), H)
	if got, from, ok := recv(h, time.Second); !ok || got != "join" || from != natAddr {
		t.Fatalf("first connection reached the host as %q from %v, want it from the NAT port %v", got, from, natAddr)
	}
}

// A connection the host does not answer from a port it never pinged moves to another port and waits
// there until the host pings it: a router that drops unasked datagrams can shut the first port for the
// host's own pings while they keep coming (2026-12-05 05:19).
func TestRescueColdConnection(t *testing.T) {
	r := newRelay(t, Config{})
	nc, natAddr := game(t)
	r.SetNATConn(nc)
	var steered atomic.Int32
	r.Steer = func(host netip.AddrPort, port uint16) bool { steered.Store(int32(port)); return true }
	r.Ping = func(b []byte, from netip.AddrPort, port uint16) bool { return string(b) == "PING" }
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rh) // a host pings every 25 s
	r.Observed(rj1)
	j1.WriteToUDPAddrPort([]byte("lobby"), H)
	if _, from, _ := recv(h, time.Second); from != natAddr {
		t.Fatalf("first connection came from %v, want the NAT port %v", from, natAddr)
	}
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	r.byReal[rj1].seen, r.byReal[rj1].active = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)
	r.mu.Unlock()
	j1.WriteToUDPAddrPort([]byte("again"), H)
	_, cold, ok := recv(h, time.Second)
	if !ok || cold == natAddr {
		t.Fatalf("the returning connection reached the host from %v, want a spare port", cold)
	}
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	r.byReal[rj1].began = time.Now().Add(-ColdWait - time.Second) // unanswered all along
	r.byReal[rh].pinged = time.Now().Add(-22 * time.Second)       // its next ping is about to land
	r.mu.Unlock()
	j1.WriteToUDPAddrPort([]byte("held"), H)
	if got, from, ok := recv(h, 300*time.Millisecond); ok {
		t.Fatalf("host got %q from %v while the connection waits for its ping", got, from)
	}
	r.mu.Lock()
	e := r.byReal[rj1]
	moved, held := e.port, e.held
	r.mu.Unlock()
	if moved == cold.Port() || !held {
		t.Fatalf("connection on port %d (held %v), want it moved off %d and held", moved, held, cold.Port())
	}
	if p := steered.Load(); p != int32(moved) {
		t.Fatalf("host steered to %d, want the new port %d", p, moved)
	}
	if p := r.NextPing(rh, 0); p != moved {
		t.Fatalf("next ping goes to %d, want the waiting port %d", p, moved)
	}
	h.WriteToUDPAddrPort([]byte("PING"), netip.AddrPortFrom(H.Addr(), moved))
	time.Sleep(50 * time.Millisecond)
	j1.WriteToUDPAddrPort([]byte("go"), H)
	got, from, ok := recv(h, time.Second)
	if !ok || got != "go" || from.Port() != moved {
		t.Fatalf("after the ping the host got %q from %v, want \"go\" from port %d", got, from, moved)
	}
	j1.WriteToUDPAddrPort([]byte("go2"), H)
	if got, _, ok := recv(h, time.Second); !ok || got != "go2" {
		t.Fatalf("connection did not keep going: %q", got)
	}
}

// When the host's next ping is not about to land, an unanswered cold connection tries again unasked
// from a fresh port, and the host's ping is not steered there.
func TestRescueColdRetry(t *testing.T) {
	r := newRelay(t, Config{})
	nc, natAddr := game(t)
	r.SetNATConn(nc)
	var steered atomic.Int32
	r.Steer = func(host netip.AddrPort, port uint16) bool { steered.Store(int32(port)); return true }
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rh) // a host pings every 25 s; it just did
	r.Observed(rj1)
	j1.WriteToUDPAddrPort([]byte("lobby"), H)
	if _, from, _ := recv(h, time.Second); from != natAddr {
		t.Fatalf("first connection came from %v, want the NAT port %v", from, natAddr)
	}
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	r.byReal[rj1].seen, r.byReal[rj1].active = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)
	r.mu.Unlock()
	j1.WriteToUDPAddrPort([]byte("again"), H)
	_, cold, ok := recv(h, time.Second)
	if !ok || cold == natAddr {
		t.Fatalf("the returning connection reached the host from %v, want a spare port", cold)
	}
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	r.byReal[rj1].began = time.Now().Add(-ColdWait - time.Second)
	r.mu.Unlock()
	steered.Store(0)
	j1.WriteToUDPAddrPort([]byte("retry"), H)
	got, from, ok := recv(h, time.Second)
	if !ok || got != "retry" || from.Port() == cold.Port() || from == natAddr {
		t.Fatalf("host got %q from %v, want the retry from a fresh port (not %d)", got, from, cold.Port())
	}
	time.Sleep(50 * time.Millisecond)
	if p := steered.Load(); p == int32(from.Port()) {
		t.Fatalf("host steered to the cold retry port %d", p)
	}
	j1.WriteToUDPAddrPort([]byte("more"), H)
	if got, from2, ok := recv(h, time.Second); !ok || got != "more" || from2 != from {
		t.Fatalf("next datagram %q came from %v, want it from the retry port %v (no new move before ColdWait)", got, from2, from)
	}
}

// With a spare pool, a spare the host pinged is kept open (two packets back, then keepalives) and the
// host's next ping opens another: two connections at once both get a pinged port.
func TestSparePool(t *testing.T) {
	r := newRelay(t, Config{SparePool: 2})
	nc, _ := game(t)
	r.SetNATConn(nc)
	r.Steer = func(host netip.AddrPort, port uint16) bool { return true }
	r.Ping = func(b []byte, from netip.AddrPort, port uint16) bool { return string(b) == "PING" }
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rh)
	r.Observed(rj1)
	r.mu.Lock()
	r.served[rh] = time.Now() // a joiner reached the host: pings keep spares open
	r.mu.Unlock()
	var kept []uint16
	for i := 0; i < 2; i++ {
		p := r.NextPing(rh, 0)
		if p == 0 {
			t.Fatalf("ping %d: no spare to ping", i)
		}
		h.WriteToUDPAddrPort([]byte("PING"), netip.AddrPortFrom(H.Addr(), p))
		if got, from, ok := recv(h, time.Second); !ok || got != "\x00\x00" || from.Port() != p {
			t.Fatalf("ping %d: host got %q from %v, want the first keepalive from %d", i, got, from, p)
		}
		kept = append(kept, p)
	}
	if kept[0] == kept[1] {
		t.Fatalf("both pings went to port %d", kept[0])
	}
	time.Sleep(PoolAssureGap + time.Second) // the second packet makes them two-way
	for range kept {
		recv(h, 100*time.Millisecond)
	}
	r.mu.Lock()
	n := len(r.pool[rh])
	r.mu.Unlock()
	if n != 2 {
		t.Fatalf("pool holds %d spares, want 2", n)
	}
	j1.WriteToUDPAddrPort([]byte("lobby"), H) // the room connection takes the NAT-port link
	recv(h, time.Second)
	j2, _ := bind(t, "127.0.0.2")
	j3, _ := bind(t, "127.0.0.2")
	j2.WriteToUDPAddrPort([]byte("a"), H)
	j3.WriteToUDPAddrPort([]byte("b"), H)
	ports := map[string]uint16{}
	for i := 0; i < 2; i++ {
		got, from, ok := recv(h, time.Second)
		if !ok {
			t.Fatalf("host got only %d of the two connections", i)
		}
		ports[got] = from.Port()
	}
	if ports["a"] == ports["b"] || (ports["a"] != kept[0] && ports["a"] != kept[1]) || (ports["b"] != kept[0] && ports["b"] != kept[1]) {
		t.Fatalf("connections came from %v, want the two kept spares %v", ports, kept)
	}
}
