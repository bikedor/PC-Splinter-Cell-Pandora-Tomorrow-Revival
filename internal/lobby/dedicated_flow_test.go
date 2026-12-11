package lobby_test

import (
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/lobby"
)

const dedicatedJSON = `[{"id": 501, "name": "DS Frankfurt", "addr": "203.0.113.50:8888",
	"map_id": "MAL15", "map_name": "River Mall", "max_players": 4}]`

func fmtAll(l []dl.List) string { return fmt.Sprint(l) }

// The room is listed once the game answers, stays when its players leave, goes after lobby.DedicatedMisses
// missed answers in a row and comes back when the game answers again.
func TestDedicatedListedWhileAnswering(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	var up atomic.Bool
	l.Probe = func(a netip.AddrPort, timeout time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{}, up.Load()
	}
	list, _ := lobby.ParseDedicated([]byte(dedicatedJSON))
	states := lobby.WatchDedicated(list)
	alice := join(t, s, "127.0.0.2", "alice", "pw")
	alice.msgs()

	l.ProbeDedicated(states)
	if l.HasRoom(501) || len(alice.msgs()) != 0 {
		t.Fatal("listed before the game answered")
	}
	up.Store(true)
	l.ProbeDedicated(states)
	ng := notifs(alice.msgs(), "54")
	if len(ng) != 1 || !strings.Contains(ng[0].String(), "'501'") || !strings.Contains(ng[0].String(), "'DS Frankfurt'") {
		t.Fatalf("NEW_GROUP: %v", ng)
	}

	// alice joins from the list and leaves: the room stays
	alice.lobby("24", dl.S("501"), dl.S(""), dl.S("128"), dl.S("0"), dl.S("72"))
	got := alice.msgs()
	if !strings.Contains(fmtAll(got), "['38', ['24', ['501']]]") {
		t.Fatalf("JOIN_ROOM: %v", got)
	}
	if gi := notifs(got, "53"); len(gi) == 0 || !strings.Contains(gi[0].String(), "203.0.113.50") {
		t.Fatalf("room info on join: %v", gi)
	}
	alice.lobby("8", dl.S("501"))
	alice.msgs()
	if !l.HasRoom(501) {
		t.Fatal("the room closed when its last player left")
	}

	up.Store(false)
	for i := 0; i < lobby.DedicatedMisses-1; i++ {
		l.ProbeDedicated(states)
	}
	if !l.HasRoom(501) {
		t.Fatal("delisted before lobby.DedicatedMisses missed answers")
	}
	l.ProbeDedicated(states)
	if l.HasRoom(501) {
		t.Fatal("still listed after lobby.DedicatedMisses missed answers")
	}
	if rm := notifs(alice.msgs(), "55"); len(rm) != 1 {
		t.Fatalf("GROUP_REMOVE: %v", rm)
	}
	up.Store(true)
	l.ProbeDedicated(states)
	if !l.HasRoom(501) {
		t.Fatal("not listed again after the game answered again")
	}
}

// A full dedicated room turns players away (it has no host to do it); a player already inside can rejoin.
func TestDedicatedRoomFull(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{}, true
	}
	list, _ := lobby.ParseDedicated([]byte(strings.Replace(dedicatedJSON, `"max_players": 4`, `"max_players": 1`, 1)))
	l.ProbeDedicated(lobby.WatchDedicated(list))
	alice := join(t, s, "127.0.0.2", "alice", "pw")
	bob := join(t, s, "127.0.0.3", "bob", "pw")
	alice.msgs()
	bob.msgs()
	alice.lobby("24", dl.S("501"), dl.S(""), dl.S("128"), dl.S("0"), dl.S("72"))
	if got := fmtAll(alice.msgs()); !strings.Contains(got, "['38', ['24', ['501']]]") {
		t.Fatalf("alice: %s", got)
	}
	bob.lobby("24", dl.S("501"), dl.S(""), dl.S("128"), dl.S("0"), dl.S("72"))
	if got := fmtAll(bob.msgs()); !strings.Contains(got, "['39', ['24'") {
		t.Fatalf("bob got into a full room: %s", got)
	}
}

// Nobody hosts a dedicated room: not a player who took the server's name, nor a member sending the host's
// messages. The room info stays as the server's entry made it.
func TestDedicatedRoomHasNoPlayerHost(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{}, true
	}
	list, _ := lobby.ParseDedicated([]byte(strings.Replace(dedicatedJSON, "DS Frankfurt", "dsfra", 1)))
	l.ProbeDedicated(lobby.WatchDedicated(list))
	imp := join(t, s, "127.0.0.2", "dsfra", "pw")
	bob := join(t, s, "127.0.0.3", "bob", "pw")
	imp.msgs()
	bob.msgs()
	for _, p := range []*player{imp, bob} {
		p.lobby("24", dl.S("501"), dl.S(""), dl.S("128"), dl.S("0"), dl.S("72"))
	}
	imp.msgs()
	bob.msgs()
	imp.lobby("31", dl.S("501"), dl.S("8"), dl.S("1"))
	imp.lobby("33", dl.S("501"), dl.B([]byte{1}), dl.S("8888"), dl.S("0"))
	imp.lobby("17", dl.S("501"), dl.S("0"), dl.S("0"))
	got := fmtAll(imp.msgs())
	for _, sub := range []string{"31", "33", "17"} {
		if !strings.Contains(got, "['39', ['"+sub+"', ['13'") {
			t.Errorf("%s not refused: %s", sub, got)
		}
	}
	if b := fmtAll(bob.msgs()); strings.Contains(b, "'56'") || strings.Contains(b, "'62'") || strings.Contains(b, "'53'") {
		t.Fatalf("bob was sent a start or a room change: %s", b)
	}
	// the impostor leaving doesn't close the room either
	imp.lobby("8", dl.S("501"))
	imp.msgs()
	if !l.HasRoom(501) {
		t.Fatal("the room closed when the player with the server's name left")
	}
}

// The room shows the map the game reports: at creation, and after a change (the lobby is told).
func TestDedicatedLiveMap(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	var live atomic.Value
	live.Store("MHO05")
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{Map: live.Load().(string)}, true
	}
	list, _ := lobby.ParseDedicated([]byte(strings.Replace(dedicatedJSON, `"max_players": 4`, `"max_players": 4, "map_names": {"BNK14": "Federal Bank"}`, 1)))
	w := lobby.WatchDedicated(list)
	alice := join(t, s, "127.0.0.2", "alice", "pw")
	alice.msgs()
	l.ProbeDedicated(w)
	if got := fmtAll(alice.msgs()); !strings.Contains(got, "MHO05") {
		t.Fatalf("NEW_GROUP without the live map: %s", got)
	}
	l.ProbeDedicated(w) // same map: nothing sent
	if got := alice.msgs(); len(got) != 0 {
		t.Fatalf("sent without a change: %v", got)
	}
	live.Store("BNK14")
	l.ProbeDedicated(w)
	got := fmtAll(alice.msgs())
	if !strings.Contains(got, "['53', ['501'") || !strings.Contains(got, "BNK14") || !strings.Contains(got, "Federal Bank") {
		t.Fatalf("map change not sent: %s", got)
	}
	live.Store("") // a reply without a map keeps the last one
	l.ProbeDedicated(w)
	if got := alice.msgs(); len(got) != 0 {
		t.Fatalf("sent for a reply without a map: %v", got)
	}
}

// Pandora Tomorrow lists a room only from a GROUP_INFO (53) with flags 64: the lobby gets one when the
// dedicated room opens, and a player entering the lobby later gets one after its NEW_GROUP. A player's
// room still gets only its NEW_GROUP on lobby entry.
func TestDedicatedRoomInfoForTheServerList(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{}, true
	}
	alice := join(t, s, "127.0.0.2", "alice", "pw")
	alice.msgs()
	list, _ := lobby.ParseDedicated([]byte(dedicatedJSON))
	l.ProbeDedicated(lobby.WatchDedicated(list))
	got := fmtAll(alice.msgs())
	if !strings.Contains(got, "['54', ['7', 'DS Frankfurt', '501'") || !strings.Contains(got, "['53', ['501', '64', ['7', 'DS Frankfurt', '501'") {
		t.Fatalf("on opening: %s", got)
	}
	if strings.Index(got, "['53', ['501', '64'") < strings.Index(got, "['54', ['7', 'DS Frankfurt'") {
		t.Fatalf("GROUP_INFO before NEW_GROUP: %s", got)
	}
	// a player room, then bob enters the lobby
	alice.createRoom()
	alice.msgs()
	bob := join(t, s, "127.0.0.3", "bob", "pw")
	got = fmtAll(bob.msgs())
	if !strings.Contains(got, "['54', ['7', 'DS Frankfurt', '501'") || strings.Count(got, "['53', ['501', '64'") != 1 {
		t.Fatalf("lobby entry, dedicated room: %s", got)
	}
	if strings.Contains(got, "['53', ['1000', '64'") {
		t.Fatalf("lobby entry sent a player's room a GROUP_INFO too: %s", got)
	}
}

// The list shows a dedicated room's counts with the server's own slot: 1/5 empty, 2/5 with a player, so
// the game lists it (it skips rooms with 0 players). A player's room shows its counts as they are.
func TestDedicatedRoomCountsServerSlot(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{}, true
	}
	alice := join(t, s, "127.0.0.2", "alice", "pw")
	alice.msgs()
	list, _ := lobby.ParseDedicated([]byte(dedicatedJSON))
	l.ProbeDedicated(lobby.WatchDedicated(list))
	if got := fmtAll(alice.msgs()); !strings.Contains(got, "'5', '5', '1', '0', '0', '1.0', '72'") {
		t.Fatalf("empty dedicated room counts: %s", got)
	}
	bob := join(t, s, "127.0.0.3", "bob", "pw")
	bob.msgs()
	alice.msgs()
	bob.lobby("24", dl.S("501"), dl.S(""), dl.S("128"), dl.S("0"), dl.S("72"))
	if got := fmtAll(bob.msgs()); !strings.Contains(got, "'5', '5', '2', '0', '0', '1.0', '72'") {
		t.Fatalf("dedicated room counts with a player: %s", got)
	}
	if n := l.RoomPlayers(501); n != 1 {
		t.Fatalf("real count %d", n)
	}
}

// A player joining a dedicated room gets the room's host among its members (GROUP_INFO and MEMBER_JOIN,
// player info at the game's address) and GAME_STARTED with the game's address; each can be turned off.
func TestDedicatedJoinHostAndGameStarted(t *testing.T) {
	for _, c := range []struct {
		extra      string
		host, game bool
	}{{"", true, true}, {`, "host_member": false`, false, true}, {`, "game_started": false`, true, false}} {
		s := start(t, nil)
		l := s.Lobby()
		l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
			return lobby.DedicatedStatus{}, true
		}
		list, errs := lobby.ParseDedicated([]byte(strings.Replace(dedicatedJSON, `"max_players": 4`, `"max_players": 4`+c.extra, 1)))
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		l.ProbeDedicated(lobby.WatchDedicated(list))
		bob := join(t, s, "127.0.0.3", "bob", "pw")
		bob.msgs()
		bob.lobby("24", dl.S("501"), dl.S(""), dl.S("128"), dl.S("0"), dl.S("72"))
		got := fmtAll(bob.msgs())
		hostInList := strings.Contains(got, "['DS Frankfurt', '0', '203.0.113.50', '203.0.113.50', b'")
		hostJoin := strings.Contains(got, "['50', ['DS Frankfurt', '0', '501', '203.0.113.50'")
		started := strings.Contains(got, "['56', ['501', b'', '8888', '203.0.113.50', '203.0.113.50']]")
		if hostInList != c.host || hostJoin != c.host || started != c.game {
			t.Fatalf("%q: host in list %v, MEMBER_JOIN %v, GAME_STARTED %v:\n%s", c.extra, hostInList, hostJoin, started, got)
		}
		if c.host && !strings.Contains(got, `203.0.113.50\x00\x00\x00\x00\xcb\x00q2"\xb8`) {
			t.Fatalf("host player info without the game's address: %s", got)
		}
		if l.RoomPlayers(501) != 1 || l.RoomMemberCount(501) != 1 {
			t.Fatalf("the placeholder host counted: %d players, %d members", l.RoomPlayers(501), l.RoomMemberCount(501))
		}
	}
}

// A player's room is untouched: no placeholder host, no GAME_STARTED on join.
func TestPlayerRoomJoinUnchanged(t *testing.T) {
	s := start(t, nil)
	alice := join(t, s, "127.0.0.2", "alice", "pw")
	bob := join(t, s, "127.0.0.3", "bob", "pw")
	alice.msgs()
	room := alice.createRoom()
	bob.msgs()
	bob.lobby("24", dl.S(room), dl.S(""), dl.S("448"), dl.S("0"), dl.S(gsVersion))
	if got := fmtAll(bob.msgs()); strings.Contains(got, "'56'") || strings.Count(got, "['50', [") != 2 {
		t.Fatalf("player room join changed: %s", got)
	}
}

// The room follows the game's state: J (lobby) shows as joinable (offset 16 = 1), I (match) as in
// progress (0). The lobby gets a room update on each change and none in between; a reply without a state
// keeps the last one; a room opened mid-match starts as in progress.
func TestDedicatedFollowsGameState(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	var state atomic.Value
	state.Store("J")
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{Map: "MHO05", State: state.Load().(string)}, true
	}
	list, _ := lobby.ParseDedicated([]byte(dedicatedJSON))
	w := lobby.WatchDedicated(list)
	alice := join(t, s, "127.0.0.2", "alice", "pw")
	alice.msgs()
	updates := func() int { return len(notifs(alice.msgs(), "53")) }
	for i, step := range []struct {
		state    string
		joinable int
		updates  int
	}{
		{"J", 1, 1}, // opens: NEW_GROUP + GROUP_INFO
		{"J", 1, 0},
		{"I", 0, 1}, // match starts
		{"I", 0, 0},
		{"", 0, 0},  // no state: keeps I
		{"J", 1, 1}, // back in the lobby
		{"I", 0, 1},
		{"J", 1, 1},
	} {
		state.Store(step.state)
		l.ProbeDedicated(w)
		if got, n := l.RoomJoinable(501), updates(); got != step.joinable || n != step.updates {
			t.Fatalf("step %d (state %q): joinable %d (want %d), %d room updates (want %d)", i, step.state, got, step.joinable, n, step.updates)
		}
	}
	// delisted mid-match and back while still in a match: opens as in progress
	state.Store("I")
	l.ProbeDedicated(w)
	alice.msgs()
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{}, false
	}
	for i := 0; i < lobby.DedicatedMisses; i++ {
		l.ProbeDedicated(w)
	}
	if l.HasRoom(501) {
		t.Fatal("not delisted")
	}
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{Map: "MHO05", State: "I"}, true
	}
	l.ProbeDedicated(w)
	if got := l.RoomJoinable(501); got != 0 {
		t.Fatalf("reopened mid-match as joinable %d", got)
	}
}
