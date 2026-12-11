package relay

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
)

// logBuf collects a relay's log for the diagnostics tests.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logBuf) lines(prefix string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, s := range strings.Split(l.b.String(), "\n") {
		if i := strings.Index(s, prefix); i >= 0 {
			out = append(out, s[i:])
		}
	}
	return out
}

func diagRelay(t *testing.T, d Diag) (*Relay, *logBuf) {
	t.Helper()
	r := newRelay(t, Config{Diag: d})
	lb := &logBuf{}
	r.Log = logx.New(lb, logx.Normal)
	return r, lb
}

// quiet makes sockets' next datagrams start connections, as they do a while after the NAT ping.
func quiet(r *Relay, socks ...netip.AddrPort) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range socks {
		r.byReal[s].seen, r.byReal[s].active = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)
	}
}

// Two players' connections to one host start together: the one answered and the one given up each
// get a CONN line, and the pair a JOIN COLLISION line naming both.
func TestDiagConnAndCollision(t *testing.T) {
	r, lb := diagRelay(t, Diag{Conn: true})
	nc, _ := game(t)
	r.SetNATConn(nc)
	r.Steer = func(netip.AddrPort, uint16) bool { return true }
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	j2, rj2 := bind(t, "127.0.0.3")
	H, _ := r.Observed(rh)
	r.Observed(rh)
	J1, _ := r.Observed(rj1)
	r.Observed(rj2)
	r.SetName("127.0.0.1", "HOSTY")
	r.SetName("127.0.0.2", "ONE")
	r.SetName("127.0.0.3", "TWO")
	quiet(r, rj1, rj2)
	j1.WriteToUDPAddrPort([]byte("one"), H)
	recv(h, time.Second)
	j2.WriteToUDPAddrPort([]byte("two"), H)
	recv(h, time.Second)
	// the host answers the first
	h.WriteToUDPAddrPort([]byte("welcome"), J1)
	if got, _, ok := recv(j1, time.Second); !ok || got != "welcome" {
		t.Fatalf("first joiner got %q", got)
	}
	// the second is given up on
	r.mu.Lock()
	r.byReal[rj2].began = time.Now().Add(-JoinGiveUp - time.Second)
	r.mu.Unlock()
	r.giveUp(time.Now())
	conn := lb.lines("CONN: ")
	if len(conn) != 2 || !strings.Contains(conn[0], "ONE") || !strings.Contains(conn[0], "answered after") ||
		!strings.Contains(conn[1], "TWO") || !strings.Contains(conn[1], "never answered") {
		t.Fatalf("CONN lines: %q", conn)
	}
	if !strings.Contains(conn[1], "-> HOSTY") || !strings.Contains(conn[1], "cold (never pinged)") {
		t.Fatalf("second CONN line should name the host and a cold port: %q", conn[1])
	}
	jc := lb.lines("JOIN COLLISION: ")
	if len(jc) != 1 || !strings.Contains(jc[0], "toward HOSTY, ONE and TWO") {
		t.Fatalf("JOIN COLLISION lines: %q", jc)
	}
	// the warning comes once, and the ended connection is no longer watched
	r.giveUp(time.Now())
	if n := len(lb.lines("CONN: ")); n != 2 {
		t.Fatalf("%d CONN lines after a second check, want 2", n)
	}
}

// The give-up check keeps an unanswered connection's start until the player gives up, so a later
// rescue can still move it (it used to be cleared at the 5 s warning).
func TestDiagGiveUpKeepsStart(t *testing.T) {
	r, lb := diagRelay(t, Diag{})
	nc, _ := game(t)
	r.SetNATConn(nc)
	h, rh := game(t)
	j, rj := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rj)
	quiet(r, rj)
	j.WriteToUDPAddrPort([]byte("x"), H)
	recv(h, time.Second)
	r.mu.Lock()
	r.byReal[rj].began = time.Now().Add(-NoAnswer - time.Second)
	r.mu.Unlock()
	r.giveUp(time.Now())
	r.mu.Lock()
	kept := !r.byReal[rj].began.IsZero()
	r.mu.Unlock()
	if !kept || len(lb.lines("has had no answer")) != 1 {
		t.Fatalf("after the warning: start kept %v, warnings %q", kept, lb.lines("has had no answer"))
	}
	r.giveUp(time.Now())
	if n := len(lb.lines("has had no answer")); n != 1 {
		t.Fatalf("%d no-answer warnings, want 1", n)
	}
}

// A PORT_ID the host does not follow is reported; its NAT-port pings in between are not a miss, and
// followed ones count in the summary.
func TestDiagSteer(t *testing.T) {
	r, lb := diagRelay(t, Diag{Steer: true})
	_, rh := game(t)
	r.Observed(rh)
	r.SetName("127.0.0.1", "HOSTY")
	back := func(d time.Duration) {
		r.mu.Lock()
		r.d.steers[rh].pend[len(r.d.steers[rh].pend)-1].asked = time.Now().Add(-d)
		r.mu.Unlock()
	}
	r.Steered(rh, 9005)
	back(5 * time.Second)
	r.Observed(rh) // a NAT-port ping in between: not a miss
	if w := lb.lines("STEER: "); len(w) != 0 {
		t.Fatalf("a NAT-port ping was reported: %q", w)
	}
	r.mu.Lock()
	r.notePing(rh, 9005, time.Now()) // followed
	r.mu.Unlock()
	r.Steered(rh, 9006)
	back(5 * time.Second)
	r.mu.Lock()
	r.notePing(rh, 9007, time.Now()) // another relay port: a miss
	r.mu.Unlock()
	if w := lb.lines("STEER: "); len(w) != 1 || !strings.Contains(w[0], "pinged relay port 9007") ||
		!strings.Contains(w[0], "relay port 9006") {
		t.Fatalf("STEER lines: %q", w)
	}
	r.Steered(rh, 9008)
	back(SteerLost + time.Second)
	r.mu.Lock()
	r.steerTick(time.Now()) // not followed in time
	r.steerSummary(rh, r.d.steers[rh], time.Now())
	r.mu.Unlock()
	if w := lb.lines("STEER: "); len(w) != 2 || !strings.Contains(w[1], "has not pinged relay port 9008") {
		t.Fatalf("STEER lines: %q", w)
	}
	if s := lb.lines("STEER summary: "); len(s) != 1 || !strings.Contains(s[0], "followed 1 PORT_IDs") ||
		!strings.Contains(s[0], "another relay port 1") {
		t.Fatalf("STEER summary: %q", s)
	}
}

// One side of a busy pair going quiet while the other still sends is reported, and its return.
func TestDiagSilence(t *testing.T) {
	r, lb := diagRelay(t, Diag{Silence: true})
	a := netip.MustParseAddrPort("10.0.0.1:1000")
	b := netip.MustParseAddrPort("10.0.0.2:2000")
	now := time.Now()
	r.mu.Lock()
	for i := 0; i < 40; i++ {
		r.noteFlow(a, b, now.Add(-5*time.Second))
		r.noteFlow(b, a, now)
	}
	r.silenceTick(now)
	r.silenceTick(now) // once
	r.noteFlow(a, b, now.Add(time.Second))
	r.mu.Unlock()
	s := lb.lines("SILENCE: ")
	if len(s) != 2 || !strings.Contains(s[0], "10.0.0.1:1000 stopped sending to 10.0.0.2 10.0.0.2:2000") ||
		!strings.Contains(s[1], "sends to 10.0.0.2 10.0.0.2:2000 again after 6s") {
		t.Fatalf("SILENCE lines: %q", s)
	}
}

// NATMAP says once whether a host keeps one public port for every relay port, and when that changes.
func TestDiagNATMap(t *testing.T) {
	r, lb := diagRelay(t, Diag{NATMap: true})
	r.mu.Lock()
	for _, p := range []uint16{9001, 9002, 9003} {
		r.noteNATMap(netip.MustParseAddrPort("10.0.0.1:8888"), p)
	}
	r.noteNATMap(netip.MustParseAddrPort("10.0.0.1:8888"), 9004)
	r.noteNATMap(netip.MustParseAddrPort("10.0.0.1:5555"), 9005)
	r.mu.Unlock()
	n := lb.lines("NATMAP: ")
	if len(n) != 2 || !strings.Contains(n[0], "keeps one public port, 8888") || !strings.Contains(n[1], "public port 5555, not its usual 8888") {
		t.Fatalf("NATMAP lines: %q", n)
	}
}

// Readiness tells a player whose connection is unanswered from one whose connections are through.
func TestReadiness(t *testing.T) {
	r, _ := diagRelay(t, Diag{})
	nc, _ := game(t)
	r.SetNATConn(nc)
	h, rh := game(t)
	j, rj := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	J, _ := r.Observed(rj)
	quiet(r, rj)
	j.WriteToUDPAddrPort([]byte("x"), H)
	recv(h, time.Second)
	if v, why := r.Readiness("127.0.0.2"); v != "NOT READY" || !strings.Contains(why, "unanswered") {
		t.Fatalf("unanswered: %s (%s)", v, why)
	}
	h.WriteToUDPAddrPort([]byte("y"), J)
	recv(j, time.Second)
	if v, _ := r.Readiness("127.0.0.2"); v != "READY" {
		t.Fatalf("answered at once: %s", v)
	}
	r.mu.Lock()
	r.byReal[rj].answerWait = 5 * time.Second
	r.mu.Unlock()
	if v, _ := r.Readiness("127.0.0.2"); v != "LATE" {
		t.Fatalf("answered after 5 s just now: %s", v)
	}
	_ = net.IPv4zero
}

// A joiner's second socket, unanswered while the host answers its first, is a spare: no NOT READY, no
// warning, and its CONN line says spare instead of never answered.
func TestDiagSpareSocket(t *testing.T) {
	r, lb := diagRelay(t, Diag{Conn: true, Silence: true})
	nc, _ := game(t)
	r.SetNATConn(nc)
	h, rh := game(t)
	j1, rj1 := bind(t, "127.0.0.2")
	j2, rj2 := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	J1, _ := r.Observed(rj1)
	r.Observed(rj2)
	quiet(r, rj1)
	quiet(r, rj2)
	j1.WriteToUDPAddrPort([]byte("x"), H)
	recv(h, time.Second)
	h.WriteToUDPAddrPort([]byte("y"), J1)
	recv(j1, time.Second)
	j2.WriteToUDPAddrPort([]byte("z"), H)
	recv(h, time.Second)
	if v, why := r.Readiness("127.0.0.2"); v != "READY" {
		t.Fatalf("spare socket made the player %s (%s)", v, why)
	}
	r.mu.Lock()
	r.byReal[rj2].began = time.Now().Add(-JoinGiveUp - time.Second)
	r.mu.Unlock()
	r.giveUp(time.Now())
	if w := lb.lines("has had no answer"); len(w) != 0 {
		t.Fatalf("warned about a spare socket: %q", w)
	}
	conn := lb.lines("CONN: ")
	if len(conn) == 0 || !strings.Contains(conn[len(conn)-1], "spare") {
		t.Fatalf("CONN lines %q", conn)
	}
}

// While a player the host answers no socket of is still getting in, the host is not steered to the
// spare sockets of a player it already answers: its one ping every 25 s is the new player's
// (2026-12-06 06:14: linebacker needed five tries while DOR-TEST pinged DORIAN_D's spare sockets).
func TestSteerSpareWaits(t *testing.T) {
	r, _ := diagRelay(t, Diag{Conn: true})
	_, rh := game(t)
	_, rd1 := bind(t, "127.0.0.2")
	_, rd2 := bind(t, "127.0.0.2")
	_, rl := bind(t, "127.0.0.3")
	steered := make(chan uint16, 8)
	r.Steer = func(host netip.AddrPort, port uint16) bool { steered <- port; return true }
	for _, a := range []netip.AddrPort{rh, rd1, rd2, rl} {
		r.Observed(a)
	}
	got := func() uint16 {
		select {
		case p := <-steered:
			return p
		case <-time.After(200 * time.Millisecond):
			return 0
		}
	}
	now := time.Now()
	r.mu.Lock()
	d1, d2, l := r.byReal[rd1], r.byReal[rd2], r.byReal[rl]
	d1.toward, d1.answeredAt = rh, now
	d2.toward, d2.began = rh, now.Add(-2*time.Second)
	l.toward, l.began = rh, now
	r.steerFor(d2, rh, now)
	r.mu.Unlock()
	if p := got(); p != 0 {
		t.Fatalf("host steered to port %d, a spare socket's, while another player is getting in", p)
	}
	r.mu.Lock()
	r.steerFor(l, rh, now)
	r.mu.Unlock()
	if p := got(); p != l.port {
		t.Fatalf("host steered to port %d, want the new player's %d", p, l.port)
	}
	// both waiting for the host's ping: the new player's connection gets it, though the spare waited longer
	r.mu.Lock()
	d2.held, l.held = true, true
	w := r.waiting(rh)
	if next := r.nextPing(rh, now); w != l || next == d2.port {
		r.mu.Unlock()
		t.Fatalf("waiting connection on port %d, next ping %d: want the new player's port %d", w.port, next, l.port)
	}
	// the new player is in: after NeedGrace the spare socket is steered again
	d2.held, l.held = false, false
	l.began, l.answeredAt = time.Time{}, now
	r.steerFor(d2, rh, now.Add(time.Second))
	r.mu.Unlock()
	if p := got(); p != 0 {
		t.Fatalf("host steered to spare port %d within NeedGrace of the other player getting in", p)
	}
	r.mu.Lock()
	r.steerFor(d2, rh, now.Add(NeedGrace+time.Second))
	r.mu.Unlock()
	if p := got(); p != d2.port {
		t.Fatalf("host steered to port %d, want the spare socket's %d once nobody is getting in", p, d2.port)
	}
}

// A host with the game's 5 s ping patch is timed by its own pings.
func TestPingEvery(t *testing.T) {
	t0 := time.Now()
	for _, c := range []struct{ gap, want time.Duration }{
		{5 * time.Second, 5 * time.Second}, {25 * time.Second, PingEvery}, {10 * time.Millisecond, PingEvery},
		{50 * time.Second, PingEvery},
	} {
		e := &endpoint{pingedBefore: t0, pinged: t0.Add(c.gap)}
		if got := e.pingEvery(); got != c.want {
			t.Errorf("pings %v apart: pingEvery %v, want %v", c.gap, got, c.want)
		}
	}
	if got := (&endpoint{pinged: t0}).pingEvery(); got != PingEvery {
		t.Errorf("one ping: pingEvery %v, want %v", got, PingEvery)
	}
}

// A socket sent back to the NAT port that keeps pinging its relay port is not warned about.
func TestDiagSteerBackToNATPort(t *testing.T) {
	r, lb := diagRelay(t, Diag{Steer: true})
	_, rh := game(t)
	r.Observed(rh)
	r.Steered(rh, 0)
	r.mu.Lock()
	r.steerTick(time.Now().Add(SteerLost + time.Second))
	r.mu.Unlock()
	if w := lb.lines("STEER: "); len(w) != 0 {
		t.Fatalf("warned: %q", w)
	}
	r.Steered(rh, 9001)
	r.mu.Lock()
	r.steerTick(time.Now().Add(SteerLost + time.Second))
	r.mu.Unlock()
	if w := lb.lines("STEER: "); len(w) != 1 {
		t.Fatalf("a relay port not pinged: STEER lines %q, want 1", w)
	}
}

// A player's socket answered by another host (an earlier room) does not make his sockets spare for
// this host (2026-12-06: linebacker came from DORIAN_D's room to DOR-TEST's).
func TestSpareOtherHost(t *testing.T) {
	r, _ := diagRelay(t, Diag{})
	_, rh := game(t)
	_, ro := bind(t, "127.0.0.2")
	_, rn := bind(t, "127.0.0.2")
	r.Observed(ro)
	r.Observed(rn)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byReal[ro].toward, r.byReal[ro].answeredAt = netip.MustParseAddrPort("127.0.0.9:8888"), time.Now()
	if r.spare(rn, rh) {
		t.Fatal("a socket another host answered made the player's new socket spare")
	}
	r.byReal[ro].toward = rh
	if !r.spare(rn, rh) {
		t.Fatal("a socket this host answered did not make the player's other socket spare")
	}
}

// HostAnswered tells a join the host answered from one it never did.
func TestHostAnswered(t *testing.T) {
	r, _ := diagRelay(t, Diag{Silence: true})
	_, rh := game(t)
	_, rp := bind(t, "127.0.0.2")
	r.Observed(rh)
	r.Observed(rp)
	since := time.Now()
	if ok, known := r.HostAnswered("127.0.0.2", rh.Addr().String(), since); ok || !known {
		t.Fatalf("before any answer: answered %v known %v", ok, known)
	}
	r.mu.Lock()
	r.d.flows[[2]netip.AddrPort{rh, rp}] = &flow{last: time.Now(), n: 1}
	r.mu.Unlock()
	if ok, _ := r.HostAnswered("127.0.0.2", rh.Addr().String(), since); !ok {
		t.Fatal("the host sent to the player's socket, but HostAnswered says no")
	}
	if ok, _ := r.HostAnswered("127.0.0.2", rh.Addr().String(), time.Now().Add(time.Second)); ok {
		t.Fatal("an answer before the join counted")
	}
}

// A socket the host answered before is not a spare when it reconnects for the next map.
func TestSpareAnsweredSocket(t *testing.T) {
	r, _ := diagRelay(t, Diag{})
	_, rh := game(t)
	_, ra := bind(t, "127.0.0.2")
	_, rb := bind(t, "127.0.0.2")
	r.Observed(ra)
	r.Observed(rb)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.byReal[ra].toward, r.byReal[ra].answeredAt = rh, now
	r.byReal[rb].toward, r.byReal[rb].answeredAt = rh, now.Add(-time.Minute)
	if r.spare(rb, rh) {
		t.Fatal("a socket the host answered in the last round counted as a spare")
	}
	r.byReal[rb].answeredAt = time.Time{}
	if !r.spare(rb, rh) {
		t.Fatal("a never-answered socket of an answered player is a spare")
	}
}

// A host that answered a port it never pinged gets no held or moved connections.
func TestColdOKNoRescue(t *testing.T) {
	r, _ := diagRelay(t, Diag{})
	_, rh := game(t)
	_, rp := bind(t, "127.0.0.2")
	r.Observed(rh)
	r.Observed(rp)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	h, p := r.byReal[rh], r.byReal[rp]
	h.pingedBefore, h.pinged = now.Add(-30*time.Second), now.Add(-5*time.Second)
	p.began, p.toward, p.way, p.sent = now.Add(-ColdWait-time.Second), rh, "from its relay port", now
	r.coldOK[rh] = now.Add(-time.Minute)
	if e, held := r.rescue(p, h, rh, now); e != p || held {
		t.Fatalf("rescue moved (%v) or held (%v) a connection to a host that lets unpinged ports in", e != p, held)
	}
	p.held = true
	if e, held := r.rescue(p, h, rh, now); e != p || held || p.held {
		t.Fatal("a held connection to a host that lets unpinged ports in stayed held")
	}
	// the evidence: a first try from a port the host never pinged, answered
	delete(r.coldOK, rh)
	p.held, p.began, p.coldTry = false, now.Add(-time.Second), true
	r.answered(p, rh, now, r.opened[opening{rh, p.port}])
	if _, ok := r.coldOK[rh]; !ok {
		t.Fatal("an answer on a never-pinged fresh port did not mark the host")
	}
	// an answer after the host pinged the port says nothing
	delete(r.coldOK, rh)
	p.began, p.coldTry = now.Add(-time.Second), false
	r.opened[opening{rh, p.port}] = now.Add(-2 * time.Second)
	r.answered(p, rh, now, r.opened[opening{rh, p.port}])
	if _, ok := r.coldOK[rh]; ok {
		t.Fatal("an answer on a port the host had just pinged marked the host")
	}
	// nor one on a port it pinged 90 s ago: a strict router may still have it open
	p.began = now.Add(-time.Second)
	r.opened[opening{rh, p.port}] = now.Add(-90 * time.Second)
	r.answered(p, rh, now, r.opened[opening{rh, p.port}])
	if _, ok := r.coldOK[rh]; ok {
		t.Fatal("an answer on a port the host pinged 90 s ago marked the host")
	}
}

// A socket moved to another relay port keeps its history: answered before, it is still not a spare.
func TestRehomeKeepsAnswered(t *testing.T) {
	r, _ := diagRelay(t, Diag{})
	_, rh := game(t)
	_, ra := bind(t, "127.0.0.2")
	_, rb := bind(t, "127.0.0.2")
	r.Observed(ra)
	r.Observed(rb)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.byReal[ra].toward, r.byReal[ra].answeredAt = rh, now
	b := r.byReal[rb]
	b.toward, b.answeredAt = rh, now.Add(-time.Minute)
	sp, err := r.listen(0, false)
	if err != nil {
		t.Fatal(err)
	}
	r.rehome(b, sp, rh, now)
	sp.toward = rh
	if r.spare(rb, rh) {
		t.Fatal("a socket the host answered before became a spare when it moved")
	}
}

// The host's answer itself goes through the relay's bookkeeping of what the host sent to a port: an
// answer on a port it never pinged must still mark it as letting unpinged ports in (the first cut of
// the check saw every answer as one on a port the host had just opened, so never fired).
func TestColdOKFromRealAnswer(t *testing.T) {
	r, _ := diagRelay(t, Diag{})
	hc, rh := game(t)
	pc, rp := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rp)
	quiet(r, rp)
	pc.WriteToUDPAddrPort([]byte("hello"), H)
	msg, P, ok := recv(hc, 2*time.Second)
	if !ok || msg != "hello" {
		t.Fatalf("host got %q, %v", msg, ok)
	}
	hc.WriteToUDPAddrPort([]byte("answer"), P)
	if msg, _, ok := recv(pc, 2*time.Second); !ok || msg != "answer" {
		t.Fatalf("player got %q, %v", msg, ok)
	}
	r.mu.Lock()
	_, marked := r.coldOK[rh]
	r.mu.Unlock()
	if !marked {
		t.Fatal("the host answered a relay port it never pinged and was not marked as letting unpinged ports in")
	}
	// a host that pinged the port first is not marked by its answer
	hc2, rh2 := game(t)
	H2, _ := r.Observed(rh2)
	quiet(r, rp)
	pc.WriteToUDPAddrPort([]byte("hello2"), H2)
	_, P2, ok := recv(hc2, 2*time.Second)
	if !ok {
		t.Fatal("second host got nothing")
	}
	r.mu.Lock()
	r.opened[opening{rh2, P2.Port()}] = time.Now().Add(-2 * time.Second)
	r.mu.Unlock()
	hc2.WriteToUDPAddrPort([]byte("answer2"), P2)
	recv(pc, 2*time.Second)
	r.mu.Lock()
	_, marked = r.coldOK[rh2]
	r.mu.Unlock()
	if marked {
		t.Fatal("an answer on a port the host had just pinged marked it")
	}
}

// With the 5-second ping patch every socket pings the NAT service every 5 s. Those pings must not count
// as traffic: a socket whose game traffic stopped for longer than RestartIdle starts a new connection
// when it sends again, however recently it pinged (2026-12-07 evening: no connection was ever noticed,
// so joins got no steering priority, no rescue and no diagnostics).
func TestPingsDoNotHideQuiet(t *testing.T) {
	r, lb := diagRelay(t, Diag{Conn: true})
	hc, rh := game(t)
	pc, rp := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rp)
	pc.WriteToUDPAddrPort([]byte("hello"), H)
	_, P, ok := recv(hc, 2*time.Second)
	if !ok {
		t.Fatal("host got nothing")
	}
	hc.WriteToUDPAddrPort([]byte("answer"), P)
	recv(pc, 2*time.Second)
	starts := strings.Count(lb.String(), " starts (")
	// game traffic stopped a minute ago, but the socket kept pinging the NAT service
	r.mu.Lock()
	e := r.byReal[rp]
	e.seen, e.active = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)
	r.mu.Unlock()
	for i := 0; i < 3; i++ {
		r.Observed(rp)
	}
	pc.WriteToUDPAddrPort([]byte("again"), H)
	if _, _, ok := recv(hc, 2*time.Second); !ok {
		t.Fatal("host got nothing the second time")
	}
	if n := strings.Count(lb.String(), " starts ("); n != starts+1 {
		t.Fatalf("the socket sent again after a minute without game traffic (pinging all along): want a new connection, got %d starts after %d\n%s", n, starts, lb.String())
	}
}

// A host whose router or VPN gives each server port its own public port (2026-12-08, linebacker) pings a
// relay port from another public port than the one it uses with the NAT service, and only lets that relay
// port in on that public port. The relay must send that port's traffic there and take what comes back
// from there as the host's.
func TestHostPerPortMapping(t *testing.T) {
	r, lb := diagRelay(t, Diag{Conn: true, NATMap: true})
	r.Ping = func(data []byte, from netip.AddrPort, port uint16) bool { return string(data) == "PING" }
	hc, rh := game(t)             // the host's game socket as the NAT service sees it
	hp, _ := bind(t, "127.0.0.1") // the same socket as its router presents it to one relay port
	pc, rp := bind(t, "127.0.0.2")
	H, _ := r.Observed(rh)
	r.Observed(rp)
	r.mu.Lock()
	r.byReal[rh].pinged = time.Now()
	r.mu.Unlock()
	pc.WriteToUDPAddrPort([]byte("hello"), H)
	_, P, ok := recv(hc, 2*time.Second)
	if !ok {
		t.Fatal("host got nothing")
	}
	// the host pings the player's relay port through its other public port
	hp.WriteToUDPAddrPort([]byte("PING"), P)
	time.Sleep(100 * time.Millisecond)
	pc.WriteToUDPAddrPort([]byte("again"), H)
	if msg, from, ok := recv(hp, 2*time.Second); !ok || msg != "again" || from != P {
		t.Fatalf("after the host pinged relay port %v from its other public port, the player's datagram should reach it there: got %q from %v (%v)\n%s", P, msg, from, ok, lb.String())
	}
	hp.WriteToUDPAddrPort([]byte("answer"), P)
	if msg, _, ok := recv(pc, 2*time.Second); !ok || msg != "answer" {
		t.Fatalf("the host's answer through that port should reach the player: got %q (%v)\n%s", msg, ok, lb.String())
	}
	if !strings.Contains(lb.String(), "reaches") {
		t.Fatalf("no log line about the port mapping\n%s", lb.String())
	}
}
