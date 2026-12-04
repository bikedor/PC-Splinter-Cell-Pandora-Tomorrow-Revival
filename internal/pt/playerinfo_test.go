package pt

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"testing"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Player infos captured from SET_PLAYER_INFO in real sessions: one with junk after an ip string's
// terminator, one from the host PC, and the one sent before the NAT check (no addresses).
var capturedPlayers = map[string][]byte{
	"junk":   unhex("000000000000000000000000000000000000000000000000620000000f5555555555555555555555555555553139322e3136382e312e313839000000c0a801bdfa7f85293139322e3136382e312e313839008529c0a801bdfa8000003139322e3136382e312e313839000000c0a801bdfa818529"),
	"dorian": unhex("000000000000000000000000000000000000000000000000620000000f5555555555555555555555555555553139322e3136382e312e313133000000c0a80171efca223f3139322e3136382e312e313133000000c0a80171efcb2f3f3139322e3136382e312e313133000000c0a80171efcc223f"),
	"empty":  unhex("000000000000000000000000000000000000000000000000620000000f555555555555555555555555555555000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
}

func TestPlayerInfoRead(t *testing.T) {
	p, err := DeserializePlayerInfo(capturedPlayers["junk"])
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"192.168.1.189:64127", "192.168.1.189:64128", "192.168.1.189:64129"} {
		if p.Addrs[i] != netip.MustParseAddrPort(want) {
			t.Errorf("entry %d: %v, want %s", i, p.Addrs[i], want)
		}
	}
	if !p.HasAddrs() {
		t.Error("HasAddrs false")
	}
	e, err := DeserializePlayerInfo(capturedPlayers["empty"])
	if err != nil || e.HasAddrs() {
		t.Errorf("empty blob: %v, has addrs %v", err, e.HasAddrs())
	}
	for _, n := range []int{0, 115, 117, 160} {
		if _, err := DeserializePlayerInfo(make([]byte, n)); err == nil {
			t.Errorf("%d bytes accepted", n)
		}
	}
}

// Unchanged entries come back byte for byte, junk included.
func TestPlayerInfoRoundtrip(t *testing.T) {
	for name, b := range capturedPlayers {
		p, err := DeserializePlayerInfo(b)
		if err != nil {
			t.Fatal(name, err)
		}
		if got := p.Serialize(); !bytes.Equal(got, b) {
			t.Errorf("%s changed:\n%x\n%x", name, got, b)
		}
	}
}

func TestPlayerInfoRewrite(t *testing.T) {
	orig := capturedPlayers["dorian"]
	p, _ := DeserializePlayerInfo(orig)
	relay := netip.MustParseAddrPort("198.51.100.7:50000")
	p.SetAll(relay)
	out := p.Serialize()
	q, err := DeserializePlayerInfo(out)
	if err != nil {
		t.Fatal(err)
	}
	for i, off := range playerEntries {
		if q.Addrs[i] != relay || nullStr(out[off:off+16]) != "198.51.100.7" {
			t.Errorf("entry %d: %v %q", i, q.Addrs[i], nullStr(out[off:off+16]))
		}
	}
	// the header and every entry's last two bytes stay
	if !bytes.Equal(out[:44], orig[:44]) {
		t.Error("header changed")
	}
	for _, off := range playerEntries {
		if !bytes.Equal(out[off+22:off+24], orig[off+22:off+24]) {
			t.Errorf("entry at %d: trailing bytes changed", off)
		}
	}
	p.ClearAddrs()
	c := p.Serialize()
	if bytes.Contains(c, []byte("192.168")) || bytes.Contains(c, []byte{0xc0, 0xa8}) {
		t.Errorf("cleared blob still has an address: %x", c)
	}
	if z, _ := DeserializePlayerInfo(c); z.HasAddrs() {
		t.Error("cleared blob has addresses")
	}
}
