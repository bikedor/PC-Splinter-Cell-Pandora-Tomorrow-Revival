package lobby_test

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/lobby"
)

// Between maps the headless game answers with mode=Unknown and its fallback map (Mount Hospital) and a
// meaningless state, or (build 75) with state=T and its last good values. The listing keeps the last real
// map and state, the lobby gets no room updates for it, and the answers still count as alive.
func TestDedicatedTravelKeepsListing(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	var cur atomic.Value
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return cur.Load().(lobby.DedicatedStatus), true
	}
	list, _ := lobby.ParseDedicated([]byte(dedicatedJSON))
	w := lobby.WatchDedicated(list)
	alice := join(t, s, "127.0.0.2", "alice", "pw")
	alice.msgs()
	updates := func() int { return len(notifs(alice.msgs(), "53")) }

	playing := lobby.DedicatedStatus{Map: "WAR06", Mode: "Neutralization", State: "I", Players: 2, Max: 4}
	cur.Store(playing)
	l.ProbeDedicated(w)
	updates()
	if l.RoomMap(501) != "WAR06" || l.RoomJoinable(501) != 0 {
		t.Fatalf("start: map %s joinable %d", l.RoomMap(501), l.RoomJoinable(501))
	}
	travel := []lobby.DedicatedStatus{
		{Map: "MHO05", Mode: "Unknown", State: "J", Players: 0, Max: 4},
		{Map: "MHO05", Mode: "Unknown", State: "I", Players: 0, Max: 4},
		{Map: "MHO05", Mode: "unknown", State: "", Players: 0, Max: 4},
		{Map: "WAR06", Mode: "Neutralization", State: "T", Players: 2, Max: 4},
	}
	// more travel answers in a row than the delist limit: still listed
	for i := 0; i < lobby.DedicatedMisses+2; i++ {
		for _, st := range travel {
			cur.Store(st)
			l.ProbeDedicated(w)
			if !l.HasRoom(501) || l.RoomMap(501) != "WAR06" || l.RoomJoinable(501) != 0 {
				t.Fatalf("travel %+v: listed %v map %s joinable %d", st, l.HasRoom(501), l.RoomMap(501), l.RoomJoinable(501))
			}
			if n := updates(); n != 0 {
				t.Fatalf("travel %+v: %d room updates", st, n)
			}
		}
	}
	// the next map's lobby: one update to the real values
	cur.Store(lobby.DedicatedStatus{Map: "SKY08", Mode: "Sabotage", State: "J", Players: 0, Max: 4})
	l.ProbeDedicated(w)
	if l.RoomMap(501) != "SKY08" || l.RoomJoinable(501) != 1 || updates() != 1 {
		t.Fatalf("after travel: map %s joinable %d", l.RoomMap(501), l.RoomJoinable(501))
	}
	// a miss still counts after travel answers (they reset the count, they don't hide misses)
	cur.Store(travel[0])
	l.ProbeDedicated(w)
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{}, false
	}
	for i := 0; i < lobby.DedicatedMisses; i++ {
		l.ProbeDedicated(w)
	}
	if l.HasRoom(501) {
		t.Fatal("not delisted after real misses")
	}
}

// A server first seen between maps opens with the configured map (not the fallback) as joinable.
func TestDedicatedOpensDuringTravel(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{Map: "MHO05", Mode: "Unknown", State: "I"}, true
	}
	list, _ := lobby.ParseDedicated([]byte(dedicatedJSON))
	w := lobby.WatchDedicated(list)
	l.ProbeDedicated(w)
	if !l.HasRoom(501) || l.RoomMap(501) != list[0].MapID || l.RoomJoinable(501) != 1 {
		t.Fatalf("opened: listed %v map %s (configured %s) joinable %d", l.HasRoom(501), l.RoomMap(501), list[0].MapID, l.RoomJoinable(501))
	}
}

func TestDedicatedStatusTravelParse(t *testing.T) {
	for line, want := range map[string]bool{
		"PTDED 1 map=MHO05 mode=Unknown players=0/4 state=J name=SCPT":        true,
		"PTDED 1 map=WAR06 mode=Neutralization players=2/4 state=T name=SCPT": true,
		"PTDED 1 map=WAR06 mode=Neutralization players=2/4 state=I name=SCPT": false,
		"PTDED 1 map=SKY08 mode=Sabotage players=0/4 state=J name=Unknown":    false,
	} {
		st, ok := lobby.ParseDedicatedStatus(line)
		if !ok || lobby.Travelling(st) != want {
			t.Fatalf("%q: travelling %v, want %v", line, lobby.Travelling(st), want)
		}
	}
}
