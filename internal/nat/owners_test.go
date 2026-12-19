package nat

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/srp"
)

// ownerRelay records whose socket each address is.
type ownerRelay map[netip.AddrPort]string

func (ownerRelay) Observed(real netip.AddrPort) (netip.AddrPort, bool) {
	return netip.MustParseAddrPort("203.0.113.9:9000"), true
}
func (ownerRelay) Release(netip.AddrPort)                      {}
func (o ownerRelay) SetOwner(real netip.AddrPort, name string) { o[real] = name }

func TestNatUser(t *testing.T) {
	// Pandora Tomorrow names its player
	b, _ := hex.DecodeString(joinSegment)
	in, err := srp.Parse(b)
	if err != nil || len(in.Msgs) == 0 || natUser(in.Msgs[0]) == "" {
		t.Fatalf("no login name in the PT join request: %v", err)
	}
	// Heroes V sends none: no owner, as before
	req, err := gsm.Decode(vec(t, "nat_request"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := natUser(req); n != "" {
		t.Fatalf("name %q from a request without one", n)
	}
	if natUser(nil) != "" {
		t.Fatal("name from nothing")
	}
}

// A game whose request has no name gives its socket no owner (the relay then works by IP, as before).
func TestNoOwnerWithoutName(t *testing.T) {
	s := newServer()
	o := ownerRelay{}
	s.Relay = o
	now := time.Unix(0, 0)
	id := connect(t, s, now)
	sock := netip.MustParseAddrPort("198.51.100.7:8888")
	if _, err := s.HandlePacket(ping(id), sock, now); err != nil {
		t.Fatal(err)
	}
	if len(o) != 0 {
		t.Fatalf("owners %v from a nameless request", o)
	}
}

// A joining game's three sockets each get its player as owner.
func TestOwnerFromJoinRequests(t *testing.T) {
	s := newServer()
	o := ownerRelay{}
	s.Relay = o
	now := time.Unix(0, 0)
	if _, err := s.HandlePacket(vec(t, "srp_syn"), game, now); err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(joinSegment)
	in, _ := srp.Parse(b)
	out, err := s.HandlePacket(b, game, now)
	if err != nil || len(out) != 1 {
		t.Fatalf("request: %v", err)
	}
	seg, _ := srp.Parse(out[0].Data)
	port := uint16(50000)
	for _, m := range seg.Msgs {
		args, _ := m.Data.List(1)
		s1, _ := args.Str(1)
		id, _ := strconv.ParseInt(s1, 10, 32)
		sock := netip.AddrPortFrom(game.Addr(), port)
		port++
		if _, err := s.HandlePacket(binary.BigEndian.AppendUint32(nil, uint32(int32(id))), sock, now); err != nil {
			t.Fatal(err)
		}
	}
	want := natUser(in.Msgs[0])
	if want == "" || len(o) != 3 {
		t.Fatalf("owners %v, want 3 sockets of %q", o, want)
	}
	for sock, name := range o {
		if name != want {
			t.Fatalf("%s owned by %q, want %q", sock, name, want)
		}
	}
}
