package lobby

import (
	"net/netip"
	"testing"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/pt"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/relay"
)

// ptBlobAt is a PT room info naming addr in both copies (what a game told addr by the NAT service sends).
func ptBlobAt(t *testing.T, private, public netip.AddrPort) []byte {
	t.Helper()
	b := ptBlob(t)
	put := func(off int, a netip.AddrPort) {
		for i := off; i < off+16; i++ {
			b[i] = 0
		}
		copy(b[off:], a.Addr().String())
		ip := a.Addr().As4()
		copy(b[off+16:], ip[:])
		b[off+20], b[off+21] = byte(a.Port()>>8), byte(a.Port())
	}
	put(96, private)
	put(120, public)
	return b
}

func directRelay(t *testing.T, direct string) *relay.Relay {
	t.Helper()
	r, err := relay.New(relay.Config{Bind: "127.0.0.1", Host: "38.49.215.69", PortMin: 47000, PortMax: 47040,
		Direct: []string{direct}}, logx.Discard())
	if err != nil {
		t.Fatal(err)
	}
	r.Peers = func(a, b string) bool { return true }
	t.Cleanup(r.Close)
	return r
}

// directSetup: the VPS's windowed game (on the lobby's own machine, so at 127.0.0.1) hosts room 1000,
// and a home player hosts room 1001; two home players watch.
func directSetup(t *testing.T, direct string) (*Lobby, *room, *room, *client, *client, *client, *relay.Relay) {
	t.Helper()
	rl := directRelay(t, direct)
	vpsGame := ptClient("127.0.0.1", FirstRoomID)
	homeHost := ptClient("24.80.1.2", FirstRoomID+1)
	guest := ptClient("86.12.3.4", 0)
	vpsTold, _ := rl.Observed(netip.MustParseAddrPort("127.0.0.1:8888"))
	homeTold, _ := rl.Observed(netip.MustParseAddrPort("24.80.1.2:51000"))
	rl.Observed(netip.MustParseAddrPort("86.12.3.4:62000"))

	mk := func(id int, host *client, blob []byte) *room {
		info, err := pt.DeserializeRoomInfo(blob)
		if err != nil {
			t.Fatal(err)
		}
		return &room{id: id, name: dl.S("room"), master: host.username, ip: host.IP, groupInfo: blob, ptInfo: info}
	}
	vpsRoom := mk(FirstRoomID, vpsGame, ptBlobAt(t, netip.MustParseAddrPort("127.0.0.1:8888"), vpsTold))
	homeRoom := mk(FirstRoomID+1, homeHost, ptBlobAt(t, netip.MustParseAddrPort("192.168.1.20:51000"), homeTold))
	l := &Lobby{Relay: rl, Log: logx.Discard(), clients: []*client{vpsGame, homeHost, guest}, rooms: []*room{vpsRoom, homeRoom}}
	return l, vpsRoom, homeRoom, vpsGame, homeHost, guest, rl
}

func TestDirectHostRoom(t *testing.T) {
	l, vpsRoom, homeRoom, vpsGame, homeHost, guest, _ := directSetup(t, "38.49.215.69")
	want := netip.MustParseAddrPort("38.49.215.69:8888")

	// the room list and GAME_STARTED data name the VPS game's own port
	for _, v := range []*client{guest, homeHost} {
		info, err := pt.DeserializeRoomInfo(groupInfoOf(t, vpsRoom, l.roomList(vpsRoom, v)))
		if err != nil || info.Addr() != want || info.PublicIP != info.LocalIP || info.LocalPort != 8888 {
			t.Fatalf("%s sees the VPS room at %v (%v)", v.IP, info.Addr(), err)
		}
		out, _ := l.gameData(vpsRoom, dl.B(vpsRoom.groupInfo), v).Bin()
		if gi, _ := pt.DeserializeRoomInfo(out); gi.Addr() != want {
			t.Fatalf("GAME_STARTED data for %s names %v", v.IP, gi.Addr())
		}
		if p, _ := l.relayPort(vpsGame, v, dl.S("8888")).Str(); p != "8888" {
			t.Fatalf("GAME_STARTED port for %s is %s, want 8888", v.IP, p)
		}
		if ip, alt := l.memberAddrs(vpsGame, v, FirstRoomID); ip != "38.49.215.69" || alt != "38.49.215.69" {
			t.Fatalf("member address of the VPS game for %s: %s %s", v.IP, ip, alt)
		}
	}
	if !l.directRoom(vpsRoom) || l.directRoom(homeRoom) {
		t.Fatal("only the VPS room is direct")
	}

	// the home player's room is relayed exactly as before: no real address of the home host leaks
	info, _ := pt.DeserializeRoomInfo(groupInfoOf(t, homeRoom, l.roomList(homeRoom, guest)))
	if info.Addr().Addr() != netip.MustParseAddr("38.49.215.69") || info.Addr().Port() < 47000 || info.Addr().Port() > 47040 {
		t.Fatalf("home room shown at %v, want a relay port", info.Addr())
	}
	if ip, _ := l.memberAddrs(homeHost, guest, FirstRoomID+1); ip == "24.80.1.2" {
		t.Fatal("a home host's real address leaked to another player")
	}
	if ip, _ := l.memberAddrs(guest, homeHost, 0); ip == "86.12.3.4" {
		t.Fatal("a player's real address leaked to another player")
	}
}

// With the list empty, the VPS game's room is relayed like any other (the rollback).
func TestDirectHostOff(t *testing.T) {
	l, vpsRoom, _, vpsGame, _, guest, _ := directSetup(t, "")
	info, _ := pt.DeserializeRoomInfo(groupInfoOf(t, vpsRoom, l.roomList(vpsRoom, guest)))
	if info.Addr().Port() == 8888 {
		t.Fatalf("list empty but the VPS room is shown at its game port: %v", info.Addr())
	}
	if l.directRoom(vpsRoom) {
		t.Fatal("no direct room with the list empty")
	}
	if p, _ := l.relayPort(vpsGame, guest, dl.S("8888")).Str(); p == "8888" {
		t.Fatal("GAME_STARTED port not relayed with the list empty")
	}
}

// The match-start log and leave diagnostics skip a direct room (nothing about it goes through the relay).
func TestDirectHostLogs(t *testing.T) {
	l, vpsRoom, _, vpsGame, _, guest, _ := directSetup(t, "38.49.215.69")
	guest.roomID = FirstRoomID
	l.logConnections(vpsRoom, []*client{vpsGame, guest})
	if vpsRoom.ready != nil {
		t.Fatal("readiness recorded for a direct room")
	}
	if c := l.leaveCause(vpsRoom, guest); c != "" {
		t.Fatalf("leave cause %q for a direct room", c)
	}
}
