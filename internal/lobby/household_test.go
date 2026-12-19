package lobby

import (
	"net/netip"
	"testing"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/pt"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/relay"
)

// byIPOnly hides the relay's owner knowledge: the lobby then works by IP alone, as before the fix.
type byIPOnly struct{ r *relay.Relay }

func (b byIPOnly) PeerAddr(ip string, hint netip.AddrPort, viewer string) (netip.AddrPort, bool) {
	return b.r.PeerAddr(ip, hint, viewer)
}
func (b byIPOnly) HasSocket(real netip.AddrPort) bool { return b.r.HasSocket(real) }

// Two PCs in one home (2026-12-18): DORIAN_D hosts while his brother linebacker, at the same public
// address, holds the home's public game port 8888, so DORIAN_D's host socket goes out on 52404.
func householdSetup(t *testing.T) (*relay.Relay, *Lobby, *room, *client, *client, *client, netip.AddrPort, netip.AddrPort) {
	t.Helper()
	rl, err := relay.New(relay.Config{Bind: "127.0.0.1", Host: "38.49.215.69", PortMin: 47100, PortMax: 47140}, logx.Discard())
	if err != nil {
		t.Fatal(err)
	}
	rl.Peers = func(a, b string) bool { return true }
	t.Cleanup(rl.Close)
	const home = "24.69.254.96"
	dorian, brother, outsider := ptClient(home, FirstRoomID), ptClient(home, 0), ptClient("198.51.100.20", 0)
	dorian.username, brother.username = "DORIAN_D", "linebacker"
	brotherSock := netip.MustParseAddrPort(home + ":8888")
	hostSock := netip.MustParseAddrPort(home + ":52404")
	hostTold, _ := rl.Observed(hostSock)
	rl.SetOwner(hostSock, "dorian_d")
	rl.Observed(brotherSock) // the brother's game pinged last
	rl.SetOwner(brotherSock, "linebacker")
	rl.Observed(netip.MustParseAddrPort("198.51.100.20:8888"))
	blob := ptBlobAt(t, netip.MustParseAddrPort("192.168.1.113:8888"), hostTold)
	info, err := pt.DeserializeRoomInfo(blob)
	if err != nil {
		t.Fatal(err)
	}
	r := &room{id: FirstRoomID, name: dl.S("room"), master: dorian.username, ip: dorian.IP, groupInfo: blob, ptInfo: info}
	l := &Lobby{Relay: rl, Log: logx.Discard(), clients: []*client{dorian, brother, outsider}, rooms: []*room{r}}
	brotherTold, _ := rl.PeerAddr(home, brotherSock, outsider.IP)
	return rl, l, r, dorian, brother, outsider, hostTold, brotherTold
}

func TestHouseholdHostAdvertisedAtOwnSocket(t *testing.T) {
	rl, l, r, dorian, brother, outsider, hostTold, brotherTold := householdSetup(t)
	if hostTold.Port() == brotherTold.Port() {
		t.Fatal("setup: both PCs on one relay port")
	}
	for _, v := range []*client{outsider, brother} {
		info, err := pt.DeserializeRoomInfo(groupInfoOf(t, r, l.roomList(r, v)))
		if err != nil || info.Addr().Port() != hostTold.Port() {
			t.Fatalf("%s sees DORIAN_D's room at %v, want relay port %d (the brother's is %d)", v.username,
				info.Addr(), hostTold.Port(), brotherTold.Port())
		}
		out, _ := l.gameData(r, dl.B(r.groupInfo), v).Bin()
		if gi, _ := pt.DeserializeRoomInfo(out); gi.Addr().Port() != hostTold.Port() {
			t.Fatalf("GAME_STARTED data for %s names %v", v.username, gi.Addr())
		}
	}
	// the same room through a relay that knows no owners: the brother's socket is advertised (the bug)
	l.Relay = byIPOnly{rl}
	info, _ := pt.DeserializeRoomInfo(groupInfoOf(t, r, l.roomList(r, outsider)))
	if info.Addr().Port() != brotherTold.Port() {
		t.Fatalf("scenario does not reproduce the mix-up: by IP the room shows at %v", info.Addr())
	}
	_ = dorian
}

// Each member of the household is shown at its own sockets to the other and to outsiders.
func TestHouseholdMembersApart(t *testing.T) {
	_, l, _, dorian, brother, outsider, hostTold, brotherTold := householdSetup(t)
	for _, v := range []*client{outsider, brother} {
		if a, ok := l.peerAddr(dorian, netip.AddrPort{}, v.IP); !ok || a.Port() != hostTold.Port() {
			t.Fatalf("DORIAN_D shown to %s at %v, want %d", v.username, a, hostTold.Port())
		}
	}
	for _, v := range []*client{outsider, dorian} {
		if a, ok := l.peerAddr(brother, netip.AddrPort{}, v.IP); !ok || a.Port() != brotherTold.Port() {
			t.Fatalf("linebacker shown to %s at %v, want %d", v.username, a, brotherTold.Port())
		}
	}
}
