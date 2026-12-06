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
		r.byReal[s].seen = time.Now().Add(-time.Minute)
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
