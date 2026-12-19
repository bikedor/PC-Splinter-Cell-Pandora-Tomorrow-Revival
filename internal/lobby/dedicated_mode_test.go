package lobby_test

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/lobby"
)

// The server list follows the headless game's map, map name and game mode: each probe answer with a
// changed mode (or map) gives one room update, with the mode at room info offset 4; travel answers
// (mode Unknown / state T) and an unchanged answer give none. Station (GAR09) and Orphanage (ORP14) show
// their names.
func TestDedicatedFollowsMapAndMode(t *testing.T) {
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

	cur.Store(lobby.DedicatedStatus{Map: "INI01", Mode: "Neutralization", State: "J", Players: 0, Max: 4})
	l.ProbeDedicated(w)
	updates()
	if l.RoomMap(501) != "INI01" || l.RoomGameType(501) != 3 || l.RoomMapName(501) != "Cinema" {
		t.Fatalf("start: map %s (%s) mode %d", l.RoomMap(501), l.RoomMapName(501), l.RoomGameType(501))
	}
	steps := []struct {
		st      lobby.DedicatedStatus
		mapID   string
		name    string
		mode    int
		updates int
	}{
		{lobby.DedicatedStatus{Map: "INI01", Mode: "Neutralization", State: "J", Max: 4}, "INI01", "Cinema", 3, 0},
		{lobby.DedicatedStatus{Map: "ORP14", Mode: "Extraction", State: "J", Max: 4}, "ORP14", "Orphanage", 1, 1},
		{lobby.DedicatedStatus{Map: "ORP14", Mode: "Sabotage", State: "J", Max: 4}, "ORP14", "Orphanage", 2, 1},
		{lobby.DedicatedStatus{Map: "MHO05", Mode: "Unknown", State: "J", Max: 4}, "ORP14", "Orphanage", 2, 0},
		{lobby.DedicatedStatus{Map: "ORP14", Mode: "Sabotage", State: "T", Max: 4}, "ORP14", "Orphanage", 2, 0},
		{lobby.DedicatedStatus{Map: "ORP14", Mode: "Sabotage", State: "I", Players: 2, Max: 4}, "ORP14", "Orphanage", 2, 1},
		{lobby.DedicatedStatus{Map: "GAR09", Mode: "Neutralization", State: "J", Max: 4}, "GAR09", "Station", 3, 1},
		{lobby.DedicatedStatus{Map: "GAR09", Mode: "Neutralization", State: "J", Max: 4}, "GAR09", "Station", 3, 0},
	}
	for i, c := range steps {
		cur.Store(c.st)
		l.ProbeDedicated(w)
		if l.RoomMap(501) != c.mapID || l.RoomMapName(501) != c.name || l.RoomGameType(501) != c.mode {
			t.Fatalf("step %d %+v: map %s (%s) mode %d, want %s (%s) mode %d", i, c.st,
				l.RoomMap(501), l.RoomMapName(501), l.RoomGameType(501), c.mapID, c.name, c.mode)
		}
		if n := updates(); n != c.updates {
			t.Fatalf("step %d %+v: %d room updates, want %d", i, c.st, n, c.updates)
		}
	}
}

// A room first listed while the game already reports a mode opens with that mode.
func TestDedicatedOpensWithReportedMode(t *testing.T) {
	s := start(t, nil)
	l := s.Lobby()
	l.Probe = func(netip.AddrPort, time.Duration) (lobby.DedicatedStatus, bool) {
		return lobby.DedicatedStatus{Map: "ORP14", Mode: "Extraction", State: "J", Max: 4}, true
	}
	list, _ := lobby.ParseDedicated([]byte(dedicatedJSON))
	w := lobby.WatchDedicated(list)
	l.ProbeDedicated(w)
	if l.RoomMap(501) != "ORP14" || l.RoomMapName(501) != "Orphanage" || l.RoomGameType(501) != 1 {
		t.Fatalf("opened as map %s (%s) mode %d", l.RoomMap(501), l.RoomMapName(501), l.RoomGameType(501))
	}
}
