package proxy_test

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/env"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsclient"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/proxy"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/testserver"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/testvec"
)

// The reference's module vectors: ladder rows, profile get and set, from a game at 10.0.0.3; here the
// game is at 127.0.0.3.
func TestModuleVectors(t *testing.T) {
	testserver.NeedLoopbackAliases(t)
	s := testserver.Start(t, nil)
	alice, _ := s.Accounts().Login("alice", "pw")
	s.Accounts().BindSession("alice", "127.0.0.3", alice)
	s.Accounts().SetLadderStats(alice, proxy.LadderKey("HEROES_657d2c2ebadc6a1d", "1"), map[string]int64{"RATING": 1612, "WINS": 3})
	var vs []struct{ Request, Response string }
	testvec.Get(t, testvec.Load(t), "module", &vs)
	c, err := gsclient.New("127.0.0.3", s.Addr(env.PortProxyWM), gsm.PartyRouter)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i, v := range vs {
		c.SendRaw(testvec.Hex(t, v.Request))
		res, err := c.Recv(3 * time.Second)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if got, want := res.MustEncode(), testvec.Hex(t, v.Response); string(got) != string(want) {
			w, _ := gsm.Decode(want, nil)
			t.Errorf("vector %d:\n%s\nwant\n%s", i, res, w)
		}
	}
}

func TestProxyHandshake(t *testing.T) {
	s := testserver.Start(t, nil)
	c, _ := gsclient.New("", s.Addr(env.PortProxy), gsm.PartyRouter)
	defer c.Close()
	res, _ := c.Request(gsm.LOGIN, dl.S("averyveryverylongname"), dl.S("HEROES_657d2c2ebadc6a1d"))
	if res.Data.String() != "[b'f', []]" {
		t.Fatalf("LOGIN %s", res.Data)
	}
	res, _ = c.Request(gsm.JOINWAITMODULE)
	if got := res.Data.String(); !strings.HasPrefix(got, "[b']', ['averyveryverylo', '127.0.0.1', '") {
		t.Fatalf("JOINWAITMODULE %s", got)
	}
}

func TestUnknownModuleClosesConnection(t *testing.T) {
	s := testserver.Start(t, nil)
	c, _ := gsclient.New("", s.Addr(env.PortProxyWM), gsm.PartyRouter)
	defer c.Close()
	c.Send(gsm.PROXY_HANDLER, dl.S("9999"), dl.S("1"), dl.L())
	c.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c.Conn.Read(make([]byte, 10)); err == nil {
		t.Fatalf("got %d bytes, want the connection closed", n)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection still open")
	}
}

func TestProfileSizeLimit(t *testing.T) {
	testserver.NeedLoopbackAliases(t)
	s := testserver.Start(t, nil)
	alice, _ := s.Accounts().Login("alice", "pw")
	s.Accounts().BindSession("alice", "127.0.0.2", alice)
	c, _ := gsclient.New("127.0.0.2", s.Addr(env.PortProxyWM), gsm.PartyRouter)
	defer c.Close()
	blob := make([]byte, proxy.MaxProfileSize+1)
	res, err := c.Request(gsm.PROXY_HANDLER, dl.S("1026"), dl.S("1"), dl.L(dl.S("G"), dl.S("0"), dl.S("alice"), dl.S("0"), dl.S("PUBLIC"), dl.B(blob), dl.S("65537")))
	if err != nil || res.Data.String() != "['1026', '1', ['39', ['0']]]" {
		t.Fatalf("oversized profile: %v %v", res, err)
	}
	// someone else's data can't be written
	other, _ := gsclient.New("127.0.0.9", s.Addr(env.PortProxyWM), gsm.PartyRouter)
	defer other.Close()
	res, _ = other.Request(gsm.PROXY_HANDLER, dl.S("1026"), dl.S("1"), dl.L(dl.S("G"), dl.S("0"), dl.S("alice"), dl.S("0"), dl.S("PUBLIC"), dl.B([]byte("x")), dl.S("1")))
	if res.Data.String() != "['1026', '1', ['39', ['0']]]" {
		t.Fatalf("foreign write: %s", res.Data)
	}
}

// The result names the request it answers: the game ignores the reply to its second query otherwise.
func TestLadderRequestID(t *testing.T) {
	s := testserver.Start(t, nil)
	s.Accounts().Login("alice", "pw")
	c, _ := gsclient.New("", s.Addr(env.PortProxyWM), gsm.PartyRouter)
	defer c.Close()
	for i, id := range []string{"1", "2", "17"} {
		query := dl.L(dl.S(id), dl.S("HEROES_657d2c2ebadc6a1d"), dl.S("1"), dl.S("0"), dl.L(dl.S("1"), dl.Strs("alice", "1")), dl.L(dl.L(), dl.L(), dl.L()))
		res, err := c.Request(gsm.PROXY_HANDLER, dl.S("1281"), dl.S(strconv.Itoa(i+1)), dl.L(dl.S("1"), query))
		if err != nil {
			t.Fatal(err)
		}
		result, _ := res.Data.List(2)
		answer, _ := result.List(1)
		rows, _ := answer.List(1)
		if got, _ := rows.Str(0); got != id {
			t.Fatalf("request %s answered as %s: %s", id, got, res.Data)
		}
	}
}

// Pandora Tomorrow's ladder queries name their columns (requests as the PC game sends them).
func TestColumnQueries(t *testing.T) {
	s := testserver.Start(t, nil)
	alice, _ := s.Accounts().Login("alice", "pw")
	bob, _ := s.Accounts().Login("bob", "pw")
	s.Accounts().Login("carol", "pw")
	s.Accounts().SetLadderStats(bob, "PANDORAPC2/0", map[string]int64{"SPY_SCORE": 300, "SEN_SCORE": 200, "GEN_GAMES": 4, "GEN_WON": 3})
	s.Accounts().SetLadderStats(alice, "PANDORAPC2/0", map[string]int64{"SEN_SCORE": 100})
	c, _ := gsclient.New("", s.Addr(env.PortProxyWM), gsm.PartyRouter)
	defer c.Close()
	ask := func(seq string, query dl.Value) string {
		t.Helper()
		res, err := c.Request(gsm.PROXY_HANDLER, dl.S("1281"), dl.S(seq), dl.L(dl.S("1"), query))
		if err != nil {
			t.Fatal(err)
		}
		return res.Data.String()
	}
	mine := dl.Strs("GEN_LEVEL", "GEN_SCORE", "SPY_LEVEL", "SPY_SCORE", "SEN_LEVEL", "SEN_SCORE", "GEN_GAMES", "NB_DISC")
	got := ask("1", dl.L(dl.S("1"), dl.S("PANDORAPC2"), dl.S("0"), dl.S("0"), dl.L(dl.S("2"), dl.Strs("bob")), dl.L(mine, dl.L(), dl.L())))
	want := "['1281', '1', ['38', ['1', ['1', '3', [['GEN_LEVEL', 'GEN_LEVEL'], ['GEN_SCORE', 'GEN_SCORE'], ['SPY_LEVEL', 'SPY_LEVEL'], ['SPY_SCORE', 'SPY_SCORE'], ['SEN_LEVEL', 'SEN_LEVEL'], ['SEN_SCORE', 'SEN_SCORE'], ['GEN_GAMES', 'GEN_GAMES'], ['NB_DISC', 'NB_DISC']], [['1', '500', '1', '300', '1', '200', '4', '0']]]]]]"
	if got != want {
		t.Errorf("my stats:\n%s\nwant\n%s", got, want)
	}
	// a name with no account: an empty row, not a failure
	got = ask("2", dl.L(dl.S("7"), dl.S("PANDORAPC2"), dl.S("0"), dl.S("1"), dl.L(dl.S("2"), dl.Strs("nobody")), dl.L(mine, dl.L(), dl.L())))
	if !strings.Contains(got, "[['1', '0', '1', '0', '1', '0', '0', '0']]") || !strings.HasPrefix(got, "['1281', '2', ['38', ['1', ['7',") {
		t.Errorf("unknown player: %s", got)
	}
	// the ranking page, by GEN_SCORE: bob 500, alice 100, carol 0
	page := dl.Strs("ALIAS", "GLOBAL_RANK", "GEN_LEVEL", "GEN_SCORE", "GEN_GAMES", "GEN_WON", "GEN_WINRATIO", "GEN_TIME", "SPY_TIME", "SEN_TIME")
	got = ask("3", dl.L(dl.S("5"), dl.S("PANDORAPC2"), dl.S("0"), dl.S("0"), dl.L(dl.S("3"), dl.Strs("0", "31")), dl.L(page, dl.Strs("GEN_SCORE", "0"), dl.L())))
	if !strings.Contains(got, "[['bob', '1', '1', '500', '4', '3', '75', '0', '0', '0'], ['alice', '2', '1', '100', '0', '0', '0', '0', '0', '0'], ['carol', '3', '1', '0', '0', '0', '0', '0', '0', '0']]") ||
		!strings.Contains(got, "['5', '3', [['ALIAS', 'ALIAS']") {
		t.Errorf("ranking page: %s", got)
	}
	// offset past the end: no rows; friends filter: rank order, total = rows
	got = ask("4", dl.L(dl.S("6"), dl.S("PANDORAPC2"), dl.S("0"), dl.S("0"), dl.L(dl.S("3"), dl.Strs("10", "31")), dl.L(page, dl.Strs("GEN_SCORE", "0"), dl.L())))
	if !strings.HasSuffix(got, ", []]]]]") {
		t.Errorf("page past the end: %s", got)
	}
	got = ask("5", dl.L(dl.S("8"), dl.S("PANDORAPC2"), dl.S("0"), dl.S("0"), dl.L(dl.S("4"), dl.Strs("CAROL", "bob")), dl.L(dl.Strs("ALIAS", "GLOBAL_RANK"), dl.L(), dl.L())))
	if !strings.Contains(got, "['8', '2', [['ALIAS', 'ALIAS'], ['GLOBAL_RANK', 'GLOBAL_RANK']], [['bob', '1'], ['carol', '3']]]") {
		t.Errorf("friends filter: %s", got)
	}
	// unknown query type: the failure the game shows as N/A
	if got = ask("6", dl.L(dl.S("9"), dl.S("PANDORAPC2"), dl.S("0"), dl.S("0"), dl.L(dl.S("9"), dl.L()), dl.L(page, dl.L(), dl.L()))); got != "['1281', '6', ['39', ['0']]]" {
		t.Errorf("unknown type: %s", got)
	}
}
