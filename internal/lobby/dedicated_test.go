package lobby

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/pt"
)

const dedicatedJSON = `[{"id": 501, "name": "DS Frankfurt", "addr": "203.0.113.50:8888",
	"map_id": "MAL15", "map_name": "River Mall", "max_players": 4}]`

func TestParseDedicated(t *testing.T) {
	list, errs := ParseDedicated([]byte(dedicatedJSON))
	if len(errs) > 0 || len(list) != 1 {
		t.Fatal(errs)
	}
	if d := list[0]; d.ID != 501 || d.Lobby != 1 || d.MaxPlayers != 4 {
		t.Fatalf("defaults: %+v", d)
	}
	for _, bad := range []string{
		`[{"id": 1000, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"}]`,
		`[{"id": 501, "name": "x", "addr": "100.70.1.2:8888", "map_id": "A", "map_name": "B"}]`, // carrier NAT
		`[{"id": 501, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B", "probe": "localhost:8889"}]`,
		`[{"id": 501, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B", "probe": "0.0.0.0:8889"}]`,
		`[{"id": 501, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B", "map_names": {"MHO05": ""}}]`,
		`[{"id": 501, "name": "SCPT Dedicated Test", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"}]`, // master over 15
		`[{"id": 501, "name": "x", "master": "abcdefghijklmnop", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"}]`,
		`[{"id": 501, "name": "` + strings.Repeat("n", 33) + `", "master": "ok", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"}]`,
		`[{"id": 1, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"}]`,               // lobby 1's id
		`[{"id": 99, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"}]`,              // below 100
		`[{"id": 501, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B", "lobby": 9}]`, // no such lobby
		`[{"id": 501, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B", "max_players": -1}]`,
		`[{"id": 501, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B", "max_players": 99}]`, // a player room id
		`[{"id": 5, "name": "x", "addr": "192.168.1.5:8888", "map_id": "A", "map_name": "B"}]`,                       // not public
		`[{"id": 5, "name": "x", "addr": "203.0.113.50", "map_id": "A", "map_name": "B"}]`,                           // no port
		`[{"id": 5, "name": "x", "addr": "203.0.113.50:8888", "map_id": "", "map_name": "B"}]`,                       // no map
		`[{"id": 5, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B", "x": 1}]`,              // typo
		`[{"id": 501, "name": "x", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"},
		  {"id": 501, "name": "y", "addr": "203.0.113.51:8888", "map_id": "A", "map_name": "B"}]`, // same id
	} {
		if list, errs := ParseDedicated([]byte(bad)); len(errs) != 1 || len(list) > 1 {
			t.Errorf("accepted %s: %v %v", bad, list, errs)
		}
	}
}

// The room info: the template's unknown fields, the map, the 'D' marker at 0x5F and the public address in
// both entries.
func TestDedicatedBlob(t *testing.T) {
	list, _ := ParseDedicated([]byte(dedicatedJSON))
	info, err := list[0].blob()
	if err != nil {
		t.Fatal(err)
	}
	b := info.Serialize()
	if info.MapID() != "MAL15" || !strings.HasPrefix(info.MapName(), "River Mall") || b[0x5F] != 'D' {
		t.Fatalf("map %q %q, marker %q", info.MapID(), info.MapName(), b[0x5F])
	}
	want := netip.MustParseAddrPort("203.0.113.50:8888")
	if netip.AddrFrom4(info.LocalIP) != want.Addr() || info.LocalPort != 8888 || info.Addr() != want {
		t.Fatalf("addresses: local %v:%d public %v", netip.AddrFrom4(info.LocalIP), info.LocalPort, info.Addr())
	}
	if string(b[96:109]) != "203.0.113.50\x00" || string(b[120:133]) != "203.0.113.50\x00" {
		t.Fatalf("address strings: %q %q", b[96:112], b[120:136])
	}
	if b[4] != 3 || b[16] != 1 || b[143] != 0x3f || b[152] != 0xff || b[156] != 0x64 {
		t.Fatalf("template fields changed: %x", b)
	}
}

// With the relay on, a dedicated room's info still goes out as stored: it has no master connection, so
// players reach the game directly.
func TestDedicatedRoomIsDirect(t *testing.T) {
	list, _ := ParseDedicated([]byte(dedicatedJSON))
	l := &Lobby{Relay: fakeRelay{known: true}, Log: logx.Discard()}
	if err := l.openDedicated(&list[0], "", false); err != nil {
		t.Fatal(err)
	}
	r := l.findRoom(501)
	viewer := ptClient("10.2.2.2", 0)
	got := groupInfoOf(t, r, l.roomList(r, viewer))
	info, _ := list[0].blob()
	if !bytes.Equal(got, info.Serialize()) {
		t.Fatalf("relayed: got\n%x\nwant\n%x", got, info.Serialize())
	}
	if lst, _ := l.roomList(r, viewer).List(); lst[18].String() != "'203.0.113.50'" {
		t.Fatalf("room address %s", lst[18])
	}
	_ = pt.RoomInfoSize
}

// Probe sends PTSTATUS and takes only a reply that starts with "PTDED 1 ".
func TestProbe(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	a := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	reply := make(chan string, 4)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if string(buf[:n]) != DedicatedQuery {
				continue
			}
			if r := <-reply; r != "" {
				pc.WriteToUDPAddrPort([]byte(r), from)
			}
		}
	}()
	reply <- "PTDED 1 map=MHO05 mode=Extraction players=1/4 state=J name=Dedicated server"
	if st, ok := Probe(a, time.Second); !ok || st.Map != "MHO05" || st.Name != "Dedicated server" {
		t.Fatal("answer not taken")
	}
	reply <- "TRAVELLAUNCHER INFOANSWER roomid=501"
	if _, ok := Probe(a, 300*time.Millisecond); ok {
		t.Fatal("wrong reply taken")
	}
	reply <- ""
	if _, ok := Probe(a, 300*time.Millisecond); ok {
		t.Fatal("silence taken")
	}
}

// One bad entry costs only its own room; a file that isn't a list costs all of them, without a panic.
func TestParseDedicatedKeepsGoodEntries(t *testing.T) {
	list, errs := ParseDedicated([]byte(`[{"id": 7}, {"id": 501, "name": "ok", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"}, 5, null]`))
	if len(list) != 1 || list[0].ID != 501 || len(errs) != 3 {
		t.Fatalf("got %v, errors %v", list, errs)
	}
	for _, junk := range []string{"", "{", "{}", "null", `"x"`, "[[[", "\x00\xff"} {
		if list, errs := ParseDedicated([]byte(junk)); len(list) != 0 || (junk != "null" && len(errs) == 0) {
			t.Errorf("%q: %v %v", junk, list, errs)
		}
	}
}

func TestParseDedicatedStatus(t *testing.T) {
	st, ok := ParseDedicatedStatus("PTDED 1 map=MHO05 mode=Extraction players=0/4 state=J name=Dedicated server")
	if !ok || st != (DedicatedStatus{Map: "MHO05", Mode: "Extraction", State: "J", Name: "Dedicated server", Max: 4}) {
		t.Fatalf("%+v %v", st, ok)
	}
	// a trailing NUL or newline, fields missing or in another order, junk values
	st, ok = ParseDedicatedStatus("PTDED 1 state=I map=BNK14\x00\r\n")
	if !ok || st.Map != "BNK14" || st.State != "I" || st.Name != "" {
		t.Fatalf("%+v %v", st, ok)
	}
	st, ok = ParseDedicatedStatus("PTDED 1 map=\x01\x7fA\tB players=x/y name=" + strings.Repeat("n", 200))
	if !ok || st.Map != "A" || st.Players != 0 || len(st.Name) != 63 {
		t.Fatalf("%+v %v", st, ok)
	}
	for _, bad := range []string{"", "PTDED", "PTDED 2 map=X", "ptded 1 map=X", "TRAVELLAUNCHER INFOANSWER roomid=501"} {
		if _, ok := ParseDedicatedStatus(bad); ok {
			t.Errorf("took %q", bad)
		}
	}
}

func TestDedicatedProbeAddr(t *testing.T) {
	list, _ := ParseDedicated([]byte(dedicatedJSON))
	if a, _ := list[0].probeAddr(); a.String() != "203.0.113.50:8889" {
		t.Fatalf("default probe %v", a)
	}
	list, errs := ParseDedicated([]byte(strings.Replace(dedicatedJSON, `"max_players": 4`, `"max_players": 4, "probe": "127.0.0.1:8889"`, 1)))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if a, _ := list[0].probeAddr(); a.String() != "127.0.0.1:8889" {
		t.Fatalf("probe %v", a)
	}
}

// A room name up to 32 characters works with a master of up to 15 (the game's buffers).
func TestDedicatedNameLimits(t *testing.T) {
	ok := `[{"id": 501, "name": "SCPT Dedicated Test", "master": "SCPT-DS1", "addr": "203.0.113.50:8888", "map_id": "A", "map_name": "B"},
		{"id": 502, "name": "` + strings.Repeat("n", 32) + `", "master": "` + strings.Repeat("m", 15) + `", "addr": "203.0.113.51:8888", "map_id": "A", "map_name": "B"},
		{"id": 503, "name": "fifteen-chars15", "addr": "203.0.113.52:8888", "map_id": "A", "map_name": "B"}]`
	list, errs := ParseDedicated([]byte(ok))
	if len(errs) > 0 || len(list) != 3 || list[0].master() != "SCPT-DS1" || list[2].master() != "fifteen-chars15" {
		t.Fatalf("%v %v", list, errs)
	}
	l := &Lobby{Log: logx.Discard()}
	if err := l.openDedicated(&list[0], "", false); err != nil {
		t.Fatal(err)
	}
	if got := l.roomList(l.findRoom(501), nil).String(); !strings.Contains(got, "'SCPT Dedicated Test', '501'") || !strings.Contains(got, "'SCPT-DS1', ''") {
		t.Fatalf("room list: %s", got)
	}
}

// The room shows a map's display name (offset 64) with its id kept (offset 32), from the built-in table,
// and a map_names entry beats it; an unknown id shows as itself. 'D' stays at 0x5F.
func TestDedicatedMapNames(t *testing.T) {
	list, _ := ParseDedicated([]byte(`[{"id": 501, "name": "x", "addr": "203.0.113.50:8888", "map_id": "MHO05", "map_name": "MHO05", "map_names": {"WAR06": "Old Warehouse"}}]`))
	d := &list[0]
	for id, want := range map[string]string{"MHO05": "Mount Hospital", "SKY08": "Vertigo Plaza", "XRM15": "Xbox River Mall",
		"WAR06": "Old Warehouse", "ZZZ99": "ZZZ99"} {
		info, err := d.blobMap(id, d.mapName(id))
		if err != nil {
			t.Fatal(err)
		}
		b := info.Serialize()
		if info.MapID() != id || strings.TrimRight(string(b[64:94]), "\x00") != want || b[0x5F] != 'D' {
			t.Errorf("%s: id %q name %q marker %q", id, info.MapID(), b[64:94], b[0x5F])
		}
	}
}
