package relay

// Log-only diagnostics, after the Chaos Theory PS2 relay's (tools/nat2/udp_reply_server.py: AGE, JOIN
// COLLISION, the NAT-step FAIL lines, SILENCE, NATMAP). Nothing here changes what is forwarded or where:
// each switch only adds log lines, so a session's log can say what happened to every connection without
// a packet capture.
//
//	CONN: one line per connection when it is answered or given up: who joined whom, the relay port it
//	  started on and whether the host had pinged that port (warm) or not (cold), every move on the way
//	  (fresh port, held for the host's ping), and the outcome.
//	JOIN COLLISION: two players' connections to one host started within CollisionWindow of each other,
//	  the case one warm spare cannot cover (2026-12-05 06:46:42, 07:19:11).
//	STEER: a PORT_ID the host did not follow (it pinged another relay port, or not the asked one within
//	  SteerLost; its NAT-port pings in between don't count), and every 10 minutes
//	  how many it followed and how fast. The PC game has followed every one so far; this says if it stops.
//	SILENCE: a player stops sending to a peer that still sends to it, or the other way round, for
//	  SilenceAfter or more; and when it sends again. Tells "the joiner gave up" from "the host stopped".
//	NATMAP: which public port a host's pings to relay ports come from, so a router or VPN that gives
//	  each relay port its own public port shows (CT PS2, 2026-11-29: a Proton VPN host did, and failed).

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Diag switches the log-only diagnostics on (see the top of this file).
type Diag struct {
	Conn, Steer, Silence, NATMap bool
}

// Diagnostics timings.
const (
	// CollisionWindow: two players' connections to one host starting this close together share its one
	// warm spare.
	CollisionWindow = 3 * time.Second
	// SteerGrace: a ping this soon after a PORT_ID may have left before the PORT_ID arrived.
	SteerGrace = time.Second
	// SteerLost: a PORT_ID with no ping at all from the host this long after it is reported.
	SteerLost = PingEvery + 10*time.Second
	// SteerSummaryEvery is how often each host's PORT_ID record is summarised.
	SteerSummaryEvery = 10 * time.Minute
	// SilenceAfter is how long one side of a busy pair must be quiet while the other still sends;
	// SilenceBusy is how many datagrams the pair must have carried (a lobby probe is not a game).
	SilenceAfter = 3 * time.Second
	SilenceBusy  = 50
)

// attempt is one connection from a player's socket to a host, from its first datagram until it is
// answered or given up.
type attempt struct {
	start        time.Time
	player, host netip.AddrPort
	kind         string // "new socket" or "after 2m50s quiet"
	port         uint16
	hole         string
	steps        []string
	partner      *attempt
	outcome      string
	done, paired bool
	moves        int
}

// pending is a PORT_ID the host has not pinged after yet.
type pending struct {
	port  uint16 // 0: the NAT port
	asked time.Time
	asks  int
}

// steerStats is a host's PORT_ID record since its last summary.
type steerStats struct {
	stays                  bool // logged once: sent back to the NAT port, it keeps pinging a relay port
	pend                   []pending
	followed, missed, lost int
	waits                  []time.Duration
	since                  time.Time
}

// natmap is the public ports a host's pings to relay ports came from.
type natmap struct {
	ports  map[uint16]uint16 // relay port -> public port
	logged bool
	one    uint16 // the single public port, once logged as one
}

// flow is one direction of game traffic between two sockets.
type flow struct {
	last   time.Time
	n      int
	silent bool // reported quiet while the other direction went on
}

// diagState is kept on the Relay; every field is guarded by r.mu.
type diagState struct {
	names map[netip.Addr]string
	// display is the lobby's name for each socket owner (lower case, see owners.go)
	display map[string]string
	recent  map[netip.AddrPort][]*attempt // by host: attempts started within CollisionWindow
	steers  map[netip.AddrPort]*steerStats
	nmaps   map[string]*natmap // by owner, or by IP while the owner is unknown
	flows   map[[2]netip.AddrPort]*flow
}

func newDiag() diagState {
	return diagState{names: map[netip.Addr]string{}, display: map[string]string{}, recent: map[netip.AddrPort][]*attempt{},
		steers: map[netip.AddrPort]*steerStats{}, nmaps: map[string]*natmap{}, flows: map[[2]netip.AddrPort]*flow{}}
}

// SetName tells the relay the player name at ip, for its diagnostics (the lobby's hook).
func (r *Relay) SetName(ip, name string) {
	a, err := netip.ParseAddr(ip)
	if err != nil || name == "" {
		return
	}
	r.mu.Lock()
	r.d.names[a.Unmap()] = name
	r.d.display[strings.ToLower(name)] = name
	r.mu.Unlock()
}

// who names the player at a socket. r.mu is held.
func (r *Relay) who(a netip.AddrPort) string {
	if n := r.ownerName(a); n != "" {
		return n
	}
	if n, ok := r.d.names[a.Addr()]; ok {
		return n
	}
	return a.Addr().String()
}

// holeState says whether the host's router lets a relay port in, as far as the relay knows. r.mu is held.
func (r *Relay) holeState(host netip.AddrPort, port uint16, way string, now time.Time) string {
	if way == "from the NAT port" {
		return "the NAT port, which the host pings"
	}
	t, ok := r.opened[opening{host, port}]
	switch {
	case !ok:
		return "cold (never pinged)"
	case now.Sub(t) <= SpareFresh:
		return fmt.Sprintf("warm (pinged %v ago)", now.Sub(t).Round(time.Second))
	default:
		return fmt.Sprintf("cold (pinged %v ago)", now.Sub(t).Round(time.Second))
	}
}

// startAttempt notes a connection's start on src, and pairs it with another player's connection to
// the same host that started just before. r.mu is held.
func (r *Relay) startAttempt(src *endpoint, from, to netip.AddrPort, kind, way string, now time.Time) {
	if old := src.att; old != nil && !old.done {
		if r.spare(old.player, old.host) {
			r.finish(old, now, "spare: not answered yet, its socket started a new connection (the host answers another socket of this player)")
		} else {
			r.finish(old, now, "ended: its socket started a new connection")
		}
	}
	src.att = nil
	if !r.cfg.Diag.Conn {
		return
	}
	a := &attempt{start: now, player: from, host: to, kind: kind, port: src.port, hole: r.holeState(to, src.port, way, now)}
	src.att = a
	kept := r.d.recent[to][:0]
	for _, o := range r.d.recent[to] {
		if now.Sub(o.start) <= CollisionWindow {
			kept = append(kept, o)
			if a.partner == nil && o.partner == nil && o.player.Addr() != from.Addr() {
				a.partner, o.partner = o, a
			}
		}
	}
	r.d.recent[to] = append(kept, a)
}

// step notes a move of a connection on its way (see rescue). r.mu is held.
func (r *Relay) step(e *endpoint, now time.Time, format string, args ...any) {
	if a := e.att; a != nil && !a.done {
		a.steps = append(a.steps, fmt.Sprintf("%.1fs: ", now.Sub(a.start).Seconds())+fmt.Sprintf(format, args...))
		a.moves++
	}
}

// describe is an attempt in a few words, for its CONN and JOIN COLLISION lines. r.mu is held.
func (r *Relay) describe(a *attempt) string {
	s := fmt.Sprintf("port %d %s", a.port, a.hole)
	if len(a.steps) > 0 {
		s += "; " + strings.Join(a.steps, "; ")
	}
	return s + " => " + a.outcome
}

// finish ends an attempt and logs it, and its JOIN COLLISION line once both of a pair ended. r.mu is held.
func (r *Relay) finish(a *attempt, now time.Time, outcome string) {
	if a == nil || a.done {
		return
	}
	a.done, a.outcome = true, outcome
	r.Log.Infof("CONN: %s %s -> %s %s (%s): %s", r.who(a.player), a.player, r.who(a.host), a.host, a.kind, r.describe(a))
	p := a.partner
	if p == nil || !p.done || a.paired {
		return
	}
	a.paired, p.paired = true, true
	first, second := p, a
	if a.start.Before(p.start) {
		first, second = a, p
	}
	r.Log.Infof("JOIN COLLISION: toward %s, %s and %s started %.1fs apart: %s %s; %s %s", r.who(a.host),
		r.who(first.player), r.who(second.player), second.start.Sub(first.start).Seconds(),
		r.who(first.player), r.describe(first), r.who(second.player), r.describe(second))
}

// answeredAttempt ends e's attempt as answered. r.mu is held.
func (r *Relay) answeredAttempt(e *endpoint, now time.Time) {
	if a := e.att; a != nil && !a.done {
		r.finish(a, now, fmt.Sprintf("answered after %v", now.Sub(a.start).Round(time.Millisecond)))
	}
}

// Steered is the NAT service's hook: it sent host a PORT_ID for port (0: the NAT port).
func (r *Relay) Steered(host netip.AddrPort, port uint16) {
	host = netip.AddrPortFrom(host.Addr().Unmap(), host.Port())
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.cfg.Diag.Steer {
		return
	}
	st := r.d.steers[host]
	if st == nil {
		st = &steerStats{since: now}
		r.d.steers[host] = st
	}
	if n := len(st.pend); n > 0 && st.pend[n-1].port == port {
		st.pend[n-1].asks++
		return
	}
	st.pend = append(st.pend, pending{port: port, asked: now, asks: 1})
}

// portName is a ping target in words.
func portName(p uint16) string {
	if p == 0 {
		return "the NAT port"
	}
	return fmt.Sprintf("relay port %d", p)
}

// notePing settles the host's PORT_IDs by a ping it sent to port (0: the NAT port) at t. The PC game
// keeps pinging the NAT port between the pings a PORT_ID redirects (2026-12-05 15:04-15:15: two NAT-port
// pings around each redirected one, 24 of 24 followed), so a NAT-port ping says nothing about a PORT_ID
// for a relay port; only a ping at another relay port, or none at the asked port, does. r.mu is held.
func (r *Relay) notePing(host netip.AddrPort, port uint16, t time.Time) {
	st := r.d.steers[host]
	if st == nil || len(st.pend) == 0 {
		return
	}
	// a ping at any port still asked for follows that PORT_ID; older ones were replaced by it
	for i := len(st.pend) - 1; i >= 0; i-- {
		if p := st.pend[i]; p.port == port && p.asked.Before(t) {
			st.followed++
			st.waits = append(st.waits, t.Sub(p.asked))
			st.pend = st.pend[i+1:]
			return
		}
	}
	n := len(st.pend) - 1
	p := st.pend[n]
	if port == 0 || p.port == 0 || !p.asked.Before(t) || t.Sub(p.asked) <= SteerGrace {
		return
	}
	st.missed++
	r.Log.Warnf("STEER: %s %s pinged %s %v after it was asked to ping %s (asked %d times): it did not follow "+
		"the PORT_ID", r.who(host), host, portName(port), t.Sub(p.asked).Round(time.Second), portName(p.port), p.asks)
	st.pend = nil
}

// steerTick reports a PORT_ID whose port the host has not pinged in SteerLost (it follows one within a
// ping cycle, 25 s), and summarises each host's record. Only the newest PORT_ID can be late: older ones
// were replaced by it. r.mu is held.
func (r *Relay) steerTick(now time.Time) {
	for host, st := range r.d.steers {
		if n := len(st.pend); n > 0 {
			p := st.pend[n-1]
			st.pend = st.pend[n-1:]
			if p.port == 0 && now.Sub(p.asked) >= SteerLost {
				// sent back to the NAT port and still pinging a relay port: a socket the game joined
				// rooms with before it hosted keeps its old spare port (2026-12-06 00:02-00:17,
				// Wickedness's 61125 on port 9005: a warning every 50 s, and nothing was wrong)
				if !st.stays {
					st.stays = true
					r.Log.Debugf("STEER: %s %s keeps pinging a relay port after it was sent back to the NAT port "+
						"(harmless: logged once)", r.who(host), host)
				}
				st.pend = nil
			} else if now.Sub(p.asked) >= SteerLost {
				st.lost++
				r.Log.Warnf("STEER: %s %s has not pinged %s in the %v since it was asked to (asked %d times)",
					r.who(host), host, portName(p.port), now.Sub(p.asked).Round(time.Second), p.asks)
				st.pend = nil
			}
		}
		if now.Sub(st.since) >= SteerSummaryEvery {
			r.steerSummary(host, st, now)
		}
	}
}

// steerSummary logs and resets a host's PORT_ID record. r.mu is held.
func (r *Relay) steerSummary(host netip.AddrPort, st *steerStats, now time.Time) {
	if st.followed+st.missed+st.lost > 0 {
		w := ""
		if len(st.waits) > 0 {
			sort.Slice(st.waits, func(i, j int) bool { return st.waits[i] < st.waits[j] })
			w = fmt.Sprintf(" (ping after median %v, slowest %v)", st.waits[len(st.waits)/2].Round(time.Second),
				st.waits[len(st.waits)-1].Round(time.Second))
		}
		r.Log.Infof("STEER summary: %s %s in the last %v: followed %d PORT_IDs%s, pinged another relay port %d, "+
			"not followed in %v %d",
			r.who(host), host, now.Sub(st.since).Round(time.Minute), st.followed, w, st.missed, SteerLost, st.lost)
	}
	st.followed, st.missed, st.lost, st.waits, st.since = 0, 0, 0, nil, now
}

// noteNATMap notes the public port a host's ping to a relay port came from. r.mu is held.
func (r *Relay) noteNATMap(from netip.AddrPort, port uint16) {
	if !r.cfg.Diag.NATMap {
		return
	}
	ip := from.Addr()
	key := ip.String()
	if h, ok := r.hostIn[opening{from, port}]; ok && r.byReal[h] != nil && r.byReal[h].owner != "" {
		key = "@" + r.byReal[h].owner
	} else if e := r.byReal[from]; e != nil && e.owner != "" {
		key = "@" + e.owner
	}
	m := r.d.nmaps[key]
	if m == nil {
		m = &natmap{ports: map[uint16]uint16{}}
		r.d.nmaps[key] = m
	}
	if prev, ok := m.ports[port]; ok && prev != from.Port() {
		r.Log.Infof("NATMAP: %s %s pings relay port %d from public port %d now (was %d)", r.who(from), ip, port,
			from.Port(), prev)
	}
	m.ports[port] = from.Port()
	if m.logged {
		if m.one != 0 && from.Port() != m.one {
			r.Log.Infof("NATMAP: %s %s pinged relay port %d from public port %d, not its usual %d", r.who(from), ip,
				port, from.Port(), m.one)
			m.one = 0
		}
		return
	}
	if len(m.ports) < 3 {
		return
	}
	m.logged = true
	pub := map[uint16]bool{}
	var parts []string
	for rp, pp := range m.ports {
		pub[pp] = true
		parts = append(parts, fmt.Sprintf("%d:%d", rp, pp))
	}
	sort.Strings(parts)
	if len(pub) == 1 {
		m.one = from.Port()
		r.Log.Infof("NATMAP: %s %s keeps one public port, %d, for every relay port it pings (%d so far)", r.who(from),
			ip, m.one, len(m.ports))
		return
	}
	r.Log.Infof("NATMAP: %s %s pings relay ports from different public ports (relay:public %s): its router gives "+
		"each server port its own public port", r.who(from), ip, strings.Join(parts, " "))
}

// noteFlow counts a datagram relayed from one socket to another, for the SILENCE lines. r.mu is held.
func (r *Relay) noteFlow(from, to netip.AddrPort, now time.Time) {
	if !r.cfg.Diag.Silence {
		return
	}
	k := [2]netip.AddrPort{from, to}
	f := r.d.flows[k]
	if f == nil {
		f = &flow{}
		r.d.flows[k] = f
	}
	if f.silent {
		f.silent = false
		r.Log.Infof("SILENCE: %s %s sends to %s %s again after %v", r.who(from), from, r.who(to), to,
			now.Sub(f.last).Round(100*time.Millisecond))
	}
	f.last = now
	f.n++
}

// silenceTick reports a busy pair where one side went quiet while the other still sends. r.mu is held.
func (r *Relay) silenceTick(now time.Time) {
	for k, f := range r.d.flows {
		back := r.d.flows[[2]netip.AddrPort{k[1], k[0]}]
		quiet := now.Sub(f.last)
		if back == nil {
			if quiet > time.Minute {
				delete(r.d.flows, k)
			}
			continue
		}
		if quiet > 2*time.Minute && now.Sub(back.last) > 2*time.Minute {
			delete(r.d.flows, k) // both quiet: the connection ended
			continue
		}
		if f.silent || f.n+back.n < SilenceBusy || quiet < SilenceAfter || now.Sub(back.last) > time.Second {
			continue
		}
		f.silent = true
		role := ""
		if e := r.byReal[k[0]]; e != nil && e.hosting(now) {
			role = " (the host)"
		} else if e := r.byReal[k[1]]; e != nil && e.hosting(now) {
			role = " (to its host)"
		}
		r.Log.Infof("SILENCE: %s %s%s stopped sending to %s %s %v ago, which still sends to it", r.who(k[0]), k[0],
			role, r.who(k[1]), k[1], quiet.Round(100*time.Millisecond))
	}
}

// diagLoop runs the diagnostics that watch the clock: lost PORT_IDs, summaries, silences.
func (r *Relay) diagLoop() {
	defer r.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for range t.C {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		now := time.Now()
		if r.cfg.Diag.Steer {
			r.steerTick(now)
		}
		if r.cfg.Diag.Silence {
			r.silenceTick(now)
		}
		r.mu.Unlock()
	}
}

// Readiness is a player's state at a match start, for the lobby's log: "NOT READY" when one of its
// sockets has a connection unanswered or waiting for the host's ping, "LATE" when one was answered
// only within the last 10 s after waiting 3 s or more, "READY" otherwise; with the reason.
func (r *Relay) Readiness(ip string) (string, string) { return r.readiness("", ip) }

// ReadinessFor is Readiness for the player name's sockets at ip (see owners.go).
func (r *Relay) ReadinessFor(name, ip string) (string, string) {
	return r.readiness(strings.ToLower(name), ip)
}

func (r *Relay) readiness(name, ip string) (string, string) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "READY", ""
	}
	a = a.Unmap()
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	name = r.forName(name, a)
	verdict, why := "READY", ""
	for real, e := range r.byReal {
		if !mine(e, a, name) {
			continue
		}
		if (e.held || !e.began.IsZero()) && r.spare(real, e.toward) {
			continue // a spare socket the host answers when a round needs it
		}
		switch {
		case e.held:
			verdict, why = "NOT READY", fmt.Sprintf("port %d waiting for %s's ping", e.port, r.who(e.toward))
		case !e.began.IsZero():
			verdict, why = "NOT READY", fmt.Sprintf("port %d unanswered by %s for %v", e.port, r.who(e.toward),
				now.Sub(e.began).Round(100*time.Millisecond))
		case verdict == "READY" && !e.answeredAt.IsZero() && now.Sub(e.answeredAt) <= 10*time.Second &&
			e.answerWait >= 3*time.Second:
			verdict, why = "LATE", fmt.Sprintf("port %d answered %v ago after %v", e.port,
				now.Sub(e.answeredAt).Round(100*time.Millisecond), e.answerWait.Round(100*time.Millisecond))
		}
		if verdict == "NOT READY" {
			break
		}
	}
	return verdict, why
}

// spare reports whether the host already answers another socket of player: a joining PT game sends
// from all three of its sockets, and the host answers each only when a round needs it (2026-12-05:
// DOR-TEST's 60884 and 60885 went unanswered at the join, then got answers just before match 1 and
// the Revenge round, while 60883 played). Such a connection is waiting, not failing. r.mu is held.
func (r *Relay) spare(player, host netip.AddrPort) bool {
	// a socket the host answered before is one the game plays on, not a spare: PT moves to another
	// socket at each map load (2026-12-07 05:35, linebacker's 1761 played match 2 and reconnected for
	// the Revenge round; counted as a spare, it waited behind a never-answered one and showed READY)
	if e := r.byReal[player]; e != nil && e.toward == host && !e.answeredAt.IsZero() {
		return false
	}
	for k, f := range r.d.flows {
		if k[0] == host && k[1] != player && k[1].Addr() == player.Addr() && f.n > 0 {
			return true
		}
	}
	for real, e := range r.byReal {
		// answered by this host: a connection another host answered (an earlier room) says nothing
		if real != player && real.Addr() == player.Addr() && e.toward == host && !e.answeredAt.IsZero() {
			return true
		}
	}
	return false
}

// HostAnswered is the lobby's hook when a player leaves a room soon after joining it: whether the host
// at hostIP sent anything to any of the player's sockets since the join. known is false when the relay
// cannot tell (the flow log is off, or an address does not parse).
func (r *Relay) HostAnswered(playerIP, hostIP string, since time.Time) (answered, known bool) {
	return r.hostAnswered("", playerIP, hostIP, since)
}

// HostAnsweredFor is HostAnswered for the player name's sockets at playerIP (see owners.go).
func (r *Relay) HostAnsweredFor(name, playerIP, hostIP string, since time.Time) (answered, known bool) {
	return r.hostAnswered(strings.ToLower(name), playerIP, hostIP, since)
}

func (r *Relay) hostAnswered(name, playerIP, hostIP string, since time.Time) (answered, known bool) {
	p, err1 := netip.ParseAddr(playerIP)
	h, err2 := netip.ParseAddr(hostIP)
	if err1 != nil || err2 != nil {
		return false, false
	}
	p, h = p.Unmap(), h.Unmap()
	r.mu.Lock()
	defer r.mu.Unlock()
	name = r.forName(name, p)
	for _, e := range r.byReal {
		if mine(e, p, name) && e.toward.Addr() == h && e.answeredAt.After(since) {
			return true, true
		}
	}
	if !r.cfg.Diag.Silence {
		return false, false
	}
	for k, f := range r.d.flows {
		if k[0].Addr() == h && k[1].Addr() == p && f.last.After(since) && (name == "" || mine(r.byReal[k[1]], p, name)) {
			return true, true
		}
	}
	return false, true
}

// finishOn ends the connection on e, if one is open. r.mu is held.
func (r *Relay) finishOn(e *endpoint, now time.Time, outcome string) {
	if e.att != nil {
		r.finish(e.att, now, outcome)
	}
}

// forgetDiag drops a closed socket's diagnostics, summarising its PORT_IDs if it hosted. r.mu is held.
func (r *Relay) forgetDiag(real netip.AddrPort) {
	if st := r.d.steers[real]; st != nil {
		r.steerSummary(real, st, time.Now())
		delete(r.d.steers, real)
	}
	delete(r.d.recent, real)
	for k := range r.d.flows {
		if k[0] == real || k[1] == real {
			delete(r.d.flows, k)
		}
	}
}
