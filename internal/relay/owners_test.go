package relay

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// home is a household's public address; host and joiner are two PCs behind it (2026-12-18: linebacker
// hosting, DORIAN_D joining, both at 24.69.254.96).
var home = netip.MustParseAddr("24.69.254.96")

type household struct {
	r                *Relay
	host             netip.AddrPort   // linebacker's game socket (public port 8888)
	joiner           []netip.AddrPort // DORIAN_D's three sockets
	hostTold, joinTo []netip.AddrPort
}

func newHousehold(t *testing.T, owners bool) household {
	t.Helper()
	r := newRelay(t, Config{Host: "38.49.215.69"})
	h := household{r: r, host: netip.AddrPortFrom(home, 8888)}
	ht, _ := r.Observed(h.host)
	h.hostTold = []netip.AddrPort{ht}
	if owners {
		r.SetOwner(h.host, "linebacker")
	}
	for _, p := range []uint16{52404, 52405, 52406} {
		s := netip.AddrPortFrom(home, p)
		a, _ := r.Observed(s)
		h.joiner = append(h.joiner, s)
		h.joinTo = append(h.joinTo, a)
		if owners {
			r.SetOwner(s, "DORIAN_D")
		}
	}
	return h
}

func (h household) port(a netip.AddrPort) uint16 {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	return h.r.byReal[a].port
}

// Asked for a named player with no usable hint, the relay gives that player's socket, whichever
// household member was seen last.
func TestOwnersFallbackPicksTheRightPlayer(t *testing.T) {
	h := newHousehold(t, true)
	viewer := "198.51.100.20"
	// the host was seen last
	h.r.Observed(h.host)
	// by IP alone (as before) the joiner is shown at the host's socket: the mix-up this fixes
	if old, _ := h.r.PeerAddr(home.String(), netip.AddrPort{}, viewer); old.Port() != h.port(h.host) {
		t.Fatalf("scenario does not reproduce the mix-up: by IP the joiner is at %v", old)
	}
	got, ok := h.r.PeerAddrFor("dorian_d", home.String(), netip.AddrPort{}, viewer)
	if !ok {
		t.Fatal("no address for the joiner")
	}
	for _, j := range h.joiner {
		if got.Port() == h.port(j) {
			goto joinerOK
		}
	}
	t.Fatalf("joiner shown at %v, which is not one of its sockets (host is %d)", got, h.port(h.host))
joinerOK:
	// the joiner was seen last
	h.r.Observed(h.joiner[0])
	got, ok = h.r.PeerAddrFor("LINEBACKER", home.String(), netip.AddrPort{}, viewer)
	if !ok || got.Port() != h.port(h.host) {
		t.Fatalf("host shown at %v, want its port %d", got, h.port(h.host))
	}
}

// A hint naming the other household member's socket is not taken for this player.
func TestOwnersRejectOtherPlayersHint(t *testing.T) {
	h := newHousehold(t, true)
	viewer := "198.51.100.20"
	if old, _ := h.r.PeerAddr(home.String(), h.joinTo[1], viewer); old.Port() == h.port(h.host) {
		t.Fatal("scenario does not reproduce the mix-up: by IP the joiner's hint picks the host")
	}
	for _, hint := range []netip.AddrPort{h.joinTo[1], h.joiner[1]} {
		got, ok := h.r.PeerAddrFor("linebacker", home.String(), hint, viewer)
		if !ok || got.Port() != h.port(h.host) {
			t.Fatalf("host with the joiner's hint %v shown at %v, want %d", hint, got, h.port(h.host))
		}
	}
	// its own hints still pick the exact socket
	for i, hint := range h.joinTo {
		got, ok := h.r.PeerAddrFor("dorian_d", home.String(), hint, viewer)
		if !ok || got.Port() != h.port(h.joiner[i]) {
			t.Fatalf("joiner socket %d shown at %v, want %d", i, got, h.port(h.joiner[i]))
		}
	}
}

// One player per address: PeerAddrFor answers exactly as PeerAddr, for every kind of hint.
func TestOwnersSinglePlayerUnchanged(t *testing.T) {
	r := newRelay(t, Config{Host: "38.49.215.69"})
	var told []netip.AddrPort
	var socks []netip.AddrPort
	for _, p := range []uint16{8888, 52404, 52405} {
		s := netip.AddrPortFrom(home, p)
		a, _ := r.Observed(s)
		r.SetOwner(s, "dorian_d")
		socks = append(socks, s)
		told = append(told, a)
	}
	hints := append(append([]netip.AddrPort{{}, netip.AddrPortFrom(home, 7000)}, told...), socks...)
	for _, hint := range hints {
		for _, viewer := range []string{"198.51.100.20", home.String()} {
			a, oka := r.PeerAddr(home.String(), hint, viewer)
			b, okb := r.PeerAddrFor("DORIAN_D", home.String(), hint, viewer)
			if a != b || oka != okb {
				t.Fatalf("hint %v viewer %s: PeerAddr %v %v, PeerAddrFor %v %v", hint, viewer, a, oka, b, okb)
			}
		}
	}
}

// Without owners (a game that sends no name) PeerAddrFor works by IP, as before.
func TestOwnersUnknownWorkByIP(t *testing.T) {
	h := newHousehold(t, false)
	viewer := "198.51.100.20"
	for _, hint := range append([]netip.AddrPort{{}}, h.joinTo...) {
		a, oka := h.r.PeerAddr(home.String(), hint, viewer)
		b, okb := h.r.PeerAddrFor("dorian_d", home.String(), hint, viewer)
		if a != b || oka != okb {
			t.Fatalf("hint %v: PeerAddr %v, PeerAddrFor %v", hint, a, b)
		}
	}
}

// A new socket from the household's address gets an owner only when one player is there.
func TestOwnersAdopt(t *testing.T) {
	h := newHousehold(t, true)
	h.r.mu.Lock()
	e, err := h.r.allocate(netip.AddrPortFrom(home, 61000))
	if err != nil {
		h.r.mu.Unlock()
		t.Fatal(err)
	}
	h.r.adopt(e)
	owner := e.owner
	h.r.mu.Unlock()
	if owner != "" {
		t.Fatalf("a socket at a shared address adopted %q", owner)
	}
	r := newRelay(t, Config{})
	s := netip.AddrPortFrom(home, 8888)
	r.Observed(s)
	r.SetOwner(s, "Dorian_D")
	r.mu.Lock()
	e, _ = r.allocate(netip.AddrPortFrom(home, 61000))
	r.adopt(e)
	owner = e.owner
	r.mu.Unlock()
	if owner != "dorian_d" {
		t.Fatalf("a new socket of the only player at the address adopted %q", owner)
	}
}

// The log names each socket after its owner, not whoever at the address last joined a lobby.
func TestOwnersNames(t *testing.T) {
	h := newHousehold(t, true)
	h.r.SetName(home.String(), "linebacker")
	h.r.SetName(home.String(), "DORIAN_D") // the last to join a lobby
	h.r.mu.Lock()
	host, joiner := h.r.who(h.host), h.r.who(h.joiner[0])
	h.r.mu.Unlock()
	if host != "linebacker" || joiner != "DORIAN_D" {
		t.Fatalf("host named %q, joiner %q", host, joiner)
	}
}

// The per-player reports keep to the player's own sockets.
func TestOwnersReports(t *testing.T) {
	h := newHousehold(t, true)
	h.r.mu.Lock()
	h.r.byReal[h.host].held = true // the host's socket waits: only the host is NOT READY
	h.r.byReal[h.host].toward = h.joiner[0]
	h.r.mu.Unlock()
	if v, _ := h.r.ReadinessFor("dorian_d", home.String()); v != "READY" {
		t.Fatalf("joiner %s from the host's socket", v)
	}
	if v, _ := h.r.ReadinessFor("linebacker", home.String()); v != "NOT READY" {
		t.Fatalf("host %s", v)
	}
	d := h.r.DescribeFor("DORIAN_D", home.String())
	if strings.Contains(d, ":8888") || strings.Count(d, "port ") != 3 {
		t.Fatalf("joiner's sockets: %s", d)
	}
	if d := h.r.DescribeFor("linebacker", home.String()); !strings.Contains(d, ":8888") || strings.Count(d, "port ") != 1 {
		t.Fatalf("host's sockets: %s", d)
	}
	if d := h.r.Describe(home.String()); strings.Count(d, "port ") != 4 {
		t.Fatalf("by address: %s", d)
	}
	h.r.mu.Lock()
	h.r.byReal[h.joiner[0]].toward = netip.AddrPortFrom(netip.MustParseAddr("203.0.113.5"), 8888)
	h.r.byReal[h.joiner[0]].answeredAt = time.Now()
	h.r.mu.Unlock()
	since := time.Now().Add(-time.Minute)
	if a, _ := h.r.HostAnsweredFor("linebacker", home.String(), "203.0.113.5", since); a {
		t.Fatal("the joiner's answered connection counted for the host")
	}
	if a, _ := h.r.HostAnsweredFor("dorian_d", home.String(), "203.0.113.5", since); !a {
		t.Fatal("the joiner's answered connection not counted")
	}
}

// SocketOwner reports a socket's owner.
func TestSocketOwner(t *testing.T) {
	h := newHousehold(t, true)
	if o, ok := h.r.SocketOwner(h.host); !ok || o != "linebacker" {
		t.Fatalf("%q %v", o, ok)
	}
	if _, ok := h.r.SocketOwner(netip.AddrPortFrom(home, 1)); ok {
		t.Fatal("unknown socket has a port")
	}
}

// One player at an address whose lobby name differs from its NAT login name: found by IP, as before.
func TestOwnersNameMismatchSinglePlayer(t *testing.T) {
	r := newRelay(t, Config{})
	var told []netip.AddrPort
	for _, p := range []uint16{8888, 52404} {
		s := netip.AddrPortFrom(home, p)
		a, _ := r.Observed(s)
		r.SetOwner(s, "dorian_d")
		told = append(told, a)
	}
	for _, hint := range append([]netip.AddrPort{{}}, told...) {
		a, oka := r.PeerAddr(home.String(), hint, "198.51.100.20")
		b, okb := r.PeerAddrFor("Someone_Else", home.String(), hint, "198.51.100.20")
		if !oka || a != b || oka != okb {
			t.Fatalf("hint %v: PeerAddr %v %v, PeerAddrFor %v %v", hint, a, oka, b, okb)
		}
	}
	if v, _ := r.ReadinessFor("someone_else", home.String()); v != "READY" {
		t.Fatal(v)
	}
	if d := r.DescribeFor("someone_else", home.String()); strings.Count(d, "port ") != 2 {
		t.Fatalf("by name on an unshared address: %s", d)
	}
}

// Two players at one address: an answer on a relay port the host never pinged is not taken as the host's
// port forward (it may come from the other PC, which a router port forward points at), so a joiner keeps
// waiting for the host's own pings (2026-12-18 17:13, DOR-TEST hosting, UDP 8888 forwarded to DORIAN_D).
func TestSharedAddressNoPortForward(t *testing.T) {
	r, _ := diagRelay(t, Diag{})
	_, rh := game(t)
	_, rp := bind(t, rh.Addr().String()) // the joiner, at the host's address
	r.Observed(rh)
	r.Observed(rp)
	r.SetOwner(rh, "dor-test")
	r.SetOwner(rp, "dorian_d")
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.sharedIP(rh.Addr()) {
		t.Fatal("setup: address not shared")
	}
	now := time.Now()
	h, p := r.byReal[rh], r.byReal[rp]
	p.held, p.began, p.toward, p.way, p.coldTry = false, now.Add(-time.Second), rh, "from its relay port", true
	r.answered(p, rh, now, r.opened[opening{rh, p.port}])
	if _, ok := r.coldOK[rh]; ok {
		t.Fatal("an answer at a shared address marked the host as port-forwarded")
	}
	if _, ok := r.coldShared[rh]; !ok {
		t.Fatal("the unused evidence was not noted")
	}
	// a mark from before the address was shared no longer lets connections skip the wait
	r.coldOK[rh] = now.Add(-time.Minute)
	h.pingedBefore, h.pinged = now.Add(-30*time.Second), now.Add(-5*time.Second)
	p.held, p.began, p.sent = true, now.Add(-ColdWait-time.Second), now
	if e, held := r.rescue(p, h, rh, now); !held && e == p && !p.held {
		t.Fatal("a held connection to a host at a shared address went ahead on the old port-forward mark")
	}
	// the same host alone at its address: the mark counts again (as before)
	p.owner = "dor-test"
	if r.sharedIP(rh.Addr()) {
		t.Fatal("setup: still shared")
	}
	p.held = true
	if e, held := r.rescue(p, h, rh, now); e != p || held || p.held {
		t.Fatal("a port-forwarded host alone at its address had its joiner held")
	}
}
