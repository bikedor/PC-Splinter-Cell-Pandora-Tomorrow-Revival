package proxy

import (
	"sort"
	"strconv"
	"strings"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
)

// Column queries are the ladder queries of Pandora Tomorrow (and Chaos Theory): the request names the
// columns it wants, [[columns], [sort field, ...], []], where Heroes V sends [[], [], []] and reads a
// fixed row. Captured from the PT PC game:
//
//	['1', [reqId, 'PANDORAPC2', '0', tab, ['2', [name]], [['GEN_LEVEL', 'GEN_SCORE', 'SPY_LEVEL', ...], [], []]]]
//	['1', [reqId, 'PANDORAPC2', '0', '0', ['3', [offset, count]], [['ALIAS', 'GLOBAL_RANK', ...], ['GEN_SCORE', '0'], []]]]
//
// The answer, and what each query type selects, follow the Chaos Theory revival server's tested ladder
// module (tools/ubigs_router_wm_server.py): ['38', ['1', [reqId, total, [[col, col], ...], rows]]], one
// row of strings per player in the requested column order. Stats are what this server has stored for the
// ladder (Pandora Tomorrow results aren't recorded yet), so every player starts at level 1 and 0 points.

// columnRow is one player in a column query.
type columnRow struct {
	name  string
	id    int64 // 0: not an account
	stats map[string]int64
}

func (r columnRow) value(col string, rank int) string {
	switch col {
	case "ALIAS":
		return r.name
	case "GLOBAL_RANK", "QUERY_RANK":
		return strconv.Itoa(rank)
	}
	if v, ok := r.stats[col]; ok {
		return strconv.FormatInt(v, 10)
	}
	if side, ok := strings.CutSuffix(col, "_WINRATIO"); ok {
		games, won := r.stats[side+"_GAMES"], r.stats[side+"_WON"]
		if games > 0 {
			return strconv.FormatInt(100*won/games, 10)
		}
		return "0"
	}
	if strings.HasSuffix(col, "_LEVEL") {
		// one level per player: every side's level column shows the overall one
		if v, ok := r.stats["GEN_LEVEL"]; ok {
			return strconv.FormatInt(v, 10)
		}
		return "1"
	}
	if col == "GEN_SCORE" {
		return strconv.FormatInt(r.stats["SPY_SCORE"]+r.stats["SEN_SCORE"], 10)
	}
	return "0"
}

// score is a player's value in the sort field, for ranking.
func (r columnRow) score(field string) int64 {
	v, _ := strconv.ParseInt(r.value(field, 0), 10, 64)
	return v
}

// columnQuery answers a column query, or nil for a query type it doesn't know.
func (p *Proxy) columnQuery(c *client, requestID, ladder, queryType string, args dl.List, columns, sortBy []string) (dl.Value, error) {
	entries, err := p.Env.Accounts.Ladder(ladder)
	if err != nil {
		return dl.Value{}, err
	}
	ranked := make([]columnRow, len(entries))
	for i, e := range entries {
		ranked[i] = columnRow{name: e.Account.Name, id: e.Account.ID, stats: e.Stats}
	}
	field := "GEN_SCORE"
	if len(sortBy) > 0 && sortBy[0] != "" {
		field = sortBy[0]
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i].score(field), ranked[j].score(field)
		if a != b {
			return a > b
		}
		return strings.ToUpper(ranked[i].name) < strings.ToUpper(ranked[j].name)
	})
	rankOf := map[int64]int{}
	for i, r := range ranked {
		rankOf[r.id] = i + 1
	}
	argStr := func(i int) string { s, _ := args.Str(i); return s }
	argInt := func(i, def int) int {
		if n, err := strconv.Atoi(argStr(i)); err == nil && n >= 0 {
			return n
		}
		return def
	}
	// byName finds a named player: the asking game's typed name or an account name; unknown names get an
	// empty row under the name asked for
	byName := func(name string) columnRow {
		if a, err := p.player(name, c.IP); err == nil && a != nil {
			for _, r := range ranked {
				if r.id == a.ID {
					r.name = name
					return r
				}
			}
		}
		return columnRow{name: name, stats: map[string]int64{}}
	}
	total := len(ranked)
	var rows []columnRow
	switch queryType {
	case "1": // a page around a player: [name, count]
		count := argInt(1, 19)
		at := 0
		if r := byName(argStr(0)); r.id != 0 {
			at = rankOf[r.id] - 1
		}
		lo := max(0, at-count/2)
		rows = ranked[lo:min(len(ranked), lo+count+1)]
	case "2": // the named players' own stats ("my stats")
		names := []string{}
		for i := range args {
			names = append(names, argStr(i))
		}
		if len(names) == 0 {
			names = []string{c.username}
		}
		for _, n := range names {
			rows = append(rows, byName(n))
		}
	case "3": // a page of the ranking: [offset, count]
		off, count := argInt(0, 0), argInt(1, 19)
		if off < len(ranked) {
			rows = ranked[off:min(len(ranked), off+count+1)]
		}
	case "4": // these players, in rank order (the friends filter)
		want := map[string]bool{}
		for i := range args {
			want[strings.ToUpper(argStr(i))] = true
		}
		for _, r := range ranked {
			if want[strings.ToUpper(r.name)] {
				rows = append(rows, r)
			}
		}
		total = len(rows)
	default:
		return failure("0"), nil
	}
	cols := make([]dl.Value, len(columns))
	for i, col := range columns {
		cols[i] = dl.Strs(col, col)
	}
	out := make([]dl.Value, len(rows))
	for i, r := range rows {
		vals := make([]string, len(columns))
		for j, col := range columns {
			vals[j] = r.value(col, rankOf[r.id])
		}
		out[i] = dl.Strs(vals...)
	}
	return dl.L(dl.S(gsm.ResultSuccess), dl.L(dl.S("1"), dl.L(dl.S(requestID), dl.S(strconv.Itoa(total)), dl.L(cols...), dl.L(out...)))), nil
}
