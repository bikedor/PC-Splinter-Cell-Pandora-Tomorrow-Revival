package router

import (
	"bytes"
	"testing"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/accounts"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
)

// A Pandora Tomorrow host's invite comes with an empty room part; the server fills it in the layout the
// game itself uses for a guest's invite: [1, lobby, room, 0], u32 LE each.
func TestFillInvite(t *testing.T) {
	r := &Router{WMLog: logx.Discard(), PlayerGroup: func(string) (int, int, bool) { return 2, 1000, true }}
	c := &client{account: &accounts.Account{Name: "host"}, username: "host"}
	cmd := dl.B([]byte{0x10, 0, 0, 0})
	got, _ := r.fillInvite(c, dl.L(cmd, dl.B(make([]byte, 16)))).List()
	b, _ := got[1].Bin()
	want := []byte{1, 0, 0, 0, 2, 0, 0, 0, 0xe8, 3, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(b, want) {
		t.Fatalf("filled % x, want % x", b, want)
	}
	// a host who was a guest before sends its old room: the current one goes out
	stale := []byte{1, 0, 0, 0, 1, 0, 0, 0, 0xe7, 3, 0, 0, 0, 0, 0, 0}
	got, _ = r.fillInvite(c, dl.L(cmd, dl.B(stale))).List()
	if b, _ := got[1].Bin(); !bytes.Equal(b, want) {
		t.Fatalf("a stale room went out: % x", b)
	}
	// anything else in the payload is passed on as it is
	other := []byte{9, 0, 0, 0, 1, 0, 0, 0, 0xe7, 3, 0, 0, 0, 0, 0, 0}
	got, _ = r.fillInvite(c, dl.L(cmd, dl.B(other))).List()
	if b, _ := got[1].Bin(); !bytes.Equal(b, other) {
		t.Fatalf("an unknown payload was changed: % x", b)
	}
}
