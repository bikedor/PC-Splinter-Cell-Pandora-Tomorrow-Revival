package lobby_test

import (
	"bytes"
	"testing"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/pt"
)

// ptPlayerBlob is a Pandora Tomorrow player info whose three entries are 192.168.1.189:64127-64129.
func ptPlayerBlob() []byte {
	b := make([]byte, pt.PlayerInfoSize)
	for i, off := range []int{44, 68, 92} {
		copy(b[off:], "192.168.1.189")
		copy(b[off+16:], []byte{192, 168, 1, 189})
		port := 64127 + i
		b[off+20], b[off+21] = byte(port>>8), byte(port)
	}
	return b
}

// playerInfoUpdates are the blobs of the PLAYER_INFO_UPDATE (66) notifications about name.
func playerInfoUpdates(l []dl.List, name string) [][]byte {
	var out [][]byte
	for _, m := range notifs(l, "66") {
		args, _ := m.List(1)
		if who, _ := args.Str(0); who == name {
			b, _ := args.Bin(1)
			out = append(out, b)
		}
	}
	return out
}

// The order the PT game was captured in: the guest joins the host's room, then sends SET_PLAYER_INFO
// from inside it. The host (same room) gets the addresses; a lobby player outside the room doesn't.
func TestPTPlayerInfoFlow(t *testing.T) {
	s := start(t, nil)
	host := join(t, s, "127.0.0.2", "host", "pw")
	guest := join(t, s, "127.0.0.3", "guest", "pw")
	other := join(t, s, "127.0.0.4", "other", "pw")
	id := host.createRoom()
	guest.msgs()
	other.msgs()
	guest.lobby("24", dl.S(id), dl.S(""), dl.S("448"), dl.S("0"), dl.S(gsVersion))
	guest.msgs()
	host.msgs()
	other.msgs()

	blob := ptPlayerBlob()
	guest.lobby("42", dl.B(blob))
	if got := playerInfoUpdates(host.msgs(), "guest"); len(got) != 1 || !bytes.Equal(got[0], blob) {
		t.Fatalf("the host (same room) got %x, want the blob as sent", got)
	}
	got := playerInfoUpdates(other.msgs(), "guest")
	if len(got) != 1 || len(got[0]) != pt.PlayerInfoSize {
		t.Fatalf("the lobby player got %x", got)
	}
	if bytes.Contains(got[0], []byte("192.168.1.189")) || bytes.Contains(got[0], []byte{192, 168, 1, 189}) {
		t.Errorf("the lobby player outside the room got the guest's addresses: %x", got[0])
	}
}
