package lobby

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/netsrv"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/pt"
)

// ptBlob is a Pandora Tomorrow room info: 192.168.1.113:8888 as the private address, 203.0.113.9:40001 as
// the public one.
func ptBlob(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, pt.RoomInfoSize)
	copy(b[32:], "WAR06")
	copy(b[64:], "Warehouse")
	put := func(off int, ip [4]byte, port uint16) {
		copy(b[off:], netip.AddrFrom4(ip).String())
		copy(b[off+16:], ip[:])
		b[off+20], b[off+21] = byte(port>>8), byte(port)
	}
	put(96, [4]byte{192, 168, 1, 113}, 8888)
	put(120, [4]byte{203, 0, 113, 9}, 40001)
	b[143] = 0x3f
	return b
}

// fakeRelay stands in for the relay: the host's players get 198.51.100.7:50000.
type fakeRelay struct{ known bool }

func (f fakeRelay) PeerAddr(playerIP string, hint netip.AddrPort, viewerIP string) (netip.AddrPort, bool) {
	if !f.known {
		return netip.AddrPort{}, false
	}
	return netip.MustParseAddrPort("198.51.100.7:50000"), true
}

func ptClient(ip string, room int) *client {
	return &client{GSClient: &netsrv.GSClient{Conn: &netsrv.Conn{IP: ip}}, username: ip, roomID: room}
}

func ptSetup(t *testing.T, relay Relay) (*Lobby, *room, *client, *client) {
	t.Helper()
	host, guest := ptClient("10.1.1.1", FirstRoomID), ptClient("10.2.2.2", 0)
	blob := ptBlob(t)
	info, err := pt.DeserializeRoomInfo(blob)
	if err != nil {
		t.Fatal(err)
	}
	r := &room{id: FirstRoomID, name: dl.S("room"), master: host.username, ip: host.IP, groupInfo: blob, ptInfo: info}
	return &Lobby{Relay: relay, clients: []*client{host, guest}, rooms: []*room{r}}, r, host, guest
}

// groupInfoOf is the group info bytes of a room list value.
func groupInfoOf(t *testing.T, r *room, v dl.Value) []byte {
	t.Helper()
	l, ok := v.List()
	if !ok {
		t.Fatal("room list is not a list")
	}
	for _, e := range l {
		if b, ok := e.Bin(); ok && len(b) == pt.RoomInfoSize {
			return b
		}
	}
	t.Fatal("no group info in the room list")
	return nil
}

// Relay off: Pandora Tomorrow is peer to peer, so everybody gets the host's blob exactly as it sent it.
func TestPTRoomListPeerToPeer(t *testing.T) {
	l, r, host, guest := ptSetup(t, nil)
	want := ptBlob(t)
	for name, viewer := range map[string]*client{"host": host, "guest": guest, "lobby": nil} {
		if got := groupInfoOf(t, r, l.roomList(r, viewer)); !bytes.Equal(got, want) {
			t.Errorf("%s got a changed blob:\n%x\nwant\n%x", name, got, want)
		}
	}
}

// Relay on: the guest sees the relay address in both copies, the host and the stored room keep the real one,
// and everything else in the blob is untouched.
func TestPTRoomListRelay(t *testing.T) {
	l, r, host, guest := ptSetup(t, fakeRelay{known: true})
	orig := ptBlob(t)

	got := groupInfoOf(t, r, l.roomList(r, guest))
	info, err := pt.DeserializeRoomInfo(got)
	if err != nil {
		t.Fatal(err)
	}
	relay := netip.MustParseAddrPort("198.51.100.7:50000")
	if info.Addr() != relay || info.LocalIP != info.PublicIP || info.LocalPort != 50000 {
		t.Errorf("guest sees %v (private %v:%d, public %v:%d), want the relay address in both", info.Addr(), info.LocalIP, info.LocalPort, info.PublicIP, info.PublicPort)
	}
	if info.MapID() != "WAR06" || got[143] != 0x3f {
		t.Error("the rest of the blob changed")
	}
	if !bytes.Equal(r.groupInfo, orig) {
		t.Error("showing the guest the relay address changed the room's own info")
	}
	if h := groupInfoOf(t, r, l.roomList(r, host)); !bytes.Equal(h, orig) {
		t.Error("the host must see its own addresses")
	}
	// asking again must give the same thing (nothing was consumed or stored)
	if again := groupInfoOf(t, r, l.roomList(r, guest)); !bytes.Equal(again, got) {
		t.Error("second list differs from the first")
	}
}

// Relay on but the host has no relay port yet: nobody is shown its real address.
func TestPTRoomListRelayNoPort(t *testing.T) {
	l, r, _, guest := ptSetup(t, fakeRelay{known: false})
	got := groupInfoOf(t, r, l.roomList(r, guest))
	if bytes.Contains(got, []byte("192.168.1.113")) || bytes.Contains(got, []byte("203.0.113.9")) {
		t.Errorf("the host's real address leaked: %x", got)
	}
}

// GAME_STARTED's data: untouched without the relay, relay addresses with it, other data passed on.
func TestPTGameData(t *testing.T) {
	orig := ptBlob(t)
	l, r, _, guest := ptSetup(t, nil)
	if got, _ := l.gameData(r, dl.B(orig), guest).Bin(); !bytes.Equal(got, orig) {
		t.Error("relay off: game data changed")
	}
	l, r, _, guest = ptSetup(t, fakeRelay{known: true})
	out, _ := l.gameData(r, dl.B(orig), guest).Bin()
	info, err := pt.DeserializeRoomInfo(out)
	if err != nil || info.Addr() != netip.MustParseAddrPort("198.51.100.7:50000") {
		t.Errorf("relay on: game data %v, %v", info, err)
	}
	other := dl.B([]byte("not a room info"))
	if got, _ := l.gameData(r, other, guest).Bin(); string(got) != "not a room info" {
		t.Error("unknown data was changed")
	}
}

// ptPlayer is a Pandora Tomorrow player info for 192.168.1.113, ports 61386-61388.
func ptPlayer(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, pt.PlayerInfoSize)
	b[24], b[28] = 0x62, 0x0f
	for i, off := range []int{44, 68, 92} {
		copy(b[off:], "192.168.1.113")
		copy(b[off+16:], []byte{192, 168, 1, 113})
		port := 61386 + i
		b[off+20], b[off+21] = byte(port>>8), byte(port)
		b[off+22], b[off+23] = 0x22, 0x3f
	}
	return b
}

func TestPTPlayerInfo(t *testing.T) {
	blob := ptPlayer(t)
	hasAddr := func(b []byte) bool { return bytes.Contains(b, []byte{192, 168, 1, 113}) }

	// relay off: the player's room sees its addresses, the rest of the lobby doesn't
	l, r, host, guest := ptSetup(t, nil)
	host.playerInfo = blob
	if got := l.memberData(host, host, r.id); !bytes.Equal(got, blob) {
		t.Error("the player itself got a changed blob")
	}
	if got := l.memberData(host, guest, 1); hasAddr(got) || len(got) != pt.PlayerInfoSize {
		t.Errorf("a lobby viewer got the addresses: %x", got)
	}
	guest.roomID = r.id
	if got := l.memberData(host, guest, r.id); !bytes.Equal(got, blob) {
		t.Errorf("a room member got a changed blob: %x", got)
	}
	// the update the game sends from inside a room goes out lobby-wide: its room-mate still gets it whole
	if got := l.memberData(host, guest, 1); !bytes.Equal(got, blob) {
		t.Errorf("a room-mate got a changed blob in a lobby-wide update: %x", got)
	}
	guest.roomID = 0
	// a blob from before the NAT check has nothing to hide: as sent
	empty := make([]byte, pt.PlayerInfoSize)
	host.playerInfo = empty
	if got := l.memberData(host, guest, 1); !bytes.Equal(got, empty) {
		t.Error("an address-less blob was changed")
	}

	// relay on: everybody else sees the relay address in all three entries
	l, r, host, guest = ptSetup(t, fakeRelay{known: true})
	host.playerInfo = blob
	got := l.memberData(host, guest, r.id)
	p, err := pt.DeserializePlayerInfo(got)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range p.Addrs {
		if a != netip.MustParseAddrPort("198.51.100.7:50000") {
			t.Errorf("relay on, entry %d: %v", i, a)
		}
	}
	if !bytes.Equal(host.playerInfo, blob) {
		t.Error("the stored blob was changed")
	}
	// relay on but no relay port yet: nothing real leaks
	l, r, host, guest = ptSetup(t, fakeRelay{known: false})
	host.playerInfo = blob
	if got := l.memberData(host, guest, r.id); hasAddr(got) {
		t.Errorf("relay without a port leaked the address: %x", got)
	}
}

// portRelay stands in for a relay with a port per socket: 198.51.100.7, port 50000 + the hint's last digit.
type portRelay struct{}

func (portRelay) PeerAddr(playerIP string, hint netip.AddrPort, viewerIP string) (netip.AddrPort, bool) {
	return netip.AddrPortFrom(netip.MustParseAddr("198.51.100.7"), 50000+hint.Port()%10), true
}

// With the relay on, each of a PT player's three sockets is shown its own relay address: the game connects
// to a match from its second socket, and the reply must come back to that socket.
func TestPTPlayerInfoSocketEach(t *testing.T) {
	l, r, host, guest := ptSetup(t, portRelay{})
	host.playerInfo = ptPlayer(t) // ports 61386, 61387, 61388
	p, err := pt.DeserializePlayerInfo(l.memberData(host, guest, r.id))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []uint16{50006, 50007, 50008} {
		if got := p.Addrs[i]; got != netip.AddrPortFrom(netip.MustParseAddr("198.51.100.7"), want) {
			t.Errorf("entry %d: %v, want port %d", i, got, want)
		}
	}
}
