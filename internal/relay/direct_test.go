package relay

import (
	"net/netip"
	"testing"
	"time"
)

var (
	vps     = netip.MustParseAddr("38.49.215.69")
	player1 = netip.MustParseAddr("24.80.1.2")
	player2 = netip.MustParseAddr("86.12.3.4")
)

func ap(a netip.Addr, port uint16) netip.AddrPort { return netip.AddrPortFrom(a, port) }

func TestDirectOffUnchanged(t *testing.T) {
	r := newRelay(t, Config{Host: "38.49.215.69"})
	told, ok := r.Observed(ap(vps, 8888))
	if !ok || told.Port() == 8888 {
		t.Fatalf("without direct hosts the VPS game should get a relay port, got %v", told)
	}
	r.Observed(ap(player1, 50000))
	got, ok := r.PeerAddr(vps.String(), ap(vps, 8888), player1.String())
	if !ok || got != told {
		t.Fatalf("player sees %v, want relay %v", got, told)
	}
	if r.IsDirect(vps.String()) || r.IsDirect("127.0.0.1") {
		t.Fatal("nothing is direct with the list empty")
	}
}

func TestDirectHost(t *testing.T) {
	r := newRelay(t, Config{Host: "38.49.215.69", Direct: []string{"38.49.215.69"}})
	told, ok := r.Observed(ap(vps, 8888))
	if !ok || told != ap(vps, 8888) {
		t.Fatalf("direct host told %v, want its own 38.49.215.69:8888", told)
	}
	p1told, _ := r.Observed(ap(player1, 50000))
	p2told, _ := r.Observed(ap(player2, 61000))
	if p1told.Port() == 50000 || p2told.Port() == 61000 {
		t.Fatal("players must still be relayed")
	}
	// players see the host at its own address
	for _, v := range []netip.Addr{player1, player2} {
		if got, ok := r.PeerAddr(vps.String(), ap(vps, 8888), v.String()); !ok || got != ap(vps, 8888) {
			t.Fatalf("%v sees host at %v, want 38.49.215.69:8888", v, got)
		}
	}
	// the host sees players at theirs
	if got, ok := r.PeerAddr(player1.String(), ap(player1, 50000), vps.String()); !ok || got != ap(player1, 50000) {
		t.Fatalf("host sees player1 at %v", got)
	}
	// players still see each other only through the relay
	if got, ok := r.PeerAddr(player1.String(), ap(player1, 50000), player2.String()); !ok || got != p1told {
		t.Fatalf("player2 sees player1 at %v, want relay %v", got, p1told)
	}
	// no steering of a direct host
	r.mu.Lock()
	r.served[ap(vps, 8888)] = time.Now()
	n := r.nextPing(ap(vps, 8888), time.Now())
	r.mu.Unlock()
	if n != 0 {
		t.Fatalf("direct host asked to ping relay port %d", n)
	}
}

func TestDirectHostOnThisMachine(t *testing.T) {
	r := newRelay(t, Config{Host: "38.49.215.69", Direct: []string{"38.49.215.69"}})
	lo := netip.MustParseAddr("127.0.0.1")
	if !r.IsDirect("127.0.0.1") {
		t.Fatal("a game on this machine should count as the direct host")
	}
	told, _ := r.Observed(ap(lo, 8888))
	if told != ap(vps, 8888) {
		t.Fatalf("local game told %v, want 38.49.215.69:8888", told)
	}
	// a second socket of the game pings later; the room's own socket must still be picked
	r.Observed(ap(lo, 5123))
	r.Observed(ap(player1, 50000))
	if got, ok := r.PeerAddr("127.0.0.1", ap(vps, 8888), player1.String()); !ok || got != ap(vps, 8888) {
		t.Fatalf("player sees local host at %v, want 38.49.215.69:8888", got)
	}
	if got, _ := r.PeerAddr("127.0.0.1", ap(vps, 5123), player1.String()); got != ap(vps, 5123) {
		t.Fatalf("second socket shown at %v", got)
	}
}

func TestDirectLocalNeedsHostListed(t *testing.T) {
	r := newRelay(t, Config{Host: "38.49.215.69", Direct: []string{"203.0.113.7"}})
	if r.IsDirect("127.0.0.1") {
		t.Fatal("this machine is direct only when its advertised address is listed")
	}
	if !r.IsDirect("203.0.113.7") {
		t.Fatal("listed host not direct")
	}
}

func TestDirectBadEntriesSkipped(t *testing.T) {
	r := newRelay(t, Config{Direct: []string{"nonsense, 0.0.0.0 ,::1; 38.49.215.69 ,,"}})
	if len(r.direct) != 1 || !r.direct[vps] {
		t.Fatalf("direct = %v, want only 38.49.215.69", r.direct)
	}
}

func TestDirectHostNotYetSeen(t *testing.T) {
	r := newRelay(t, Config{Direct: []string{"38.49.215.69"}})
	if _, ok := r.PeerAddr(vps.String(), netip.AddrPort{}, player1.String()); ok {
		t.Fatal("a host the NAT service never saw has no address yet")
	}
}
