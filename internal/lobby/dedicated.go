package lobby

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/pt"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/router"
)

// Dedicated is a Pandora Tomorrow dedicated server whose room the lobby server keeps open itself: the
// headless game (shadowstrike_static_retail.exe -server) never logs in to ubi.com, and an online client
// only reaches a game through a ubi room, even with "Join by IP" (it takes the room id from the game's
// info reply and joins that room). The room is listed while the game answers its IP-join info query.
//
// Players reach the game directly at Addr: the room has no master connection, so its room info goes out
// as stored, never rewritten to a relay address.
type Dedicated struct {
	// ID is the room's fixed id (100-999: below the ids of player rooms, above the lobbies'). The headless game names it in
	// its info reply (roomid=), so "Join by IP" finds the room.
	ID int `json:"id"`
	// Name is the room's name in the list (and its master's name).
	Name string `json:"name"`
	// Master is the room's host name (its master, and the placeholder host member's name); default: Name.
	// The game copies it into a 16-byte buffer and drops the whole room if it doesn't fit, so at most
	// MaxDedicatedMaster characters (traced in shadowstrike_static_retail.exe, 0x10B6D7F0, 2026-12-11).
	Master string `json:"master"`
	// Addr is the game's public address, ip:port (port 8888 normally).
	Addr string `json:"addr"`
	// MapID (BNK14, ...) and MapName (Federal Bank, ...) are the map shown in the list.
	MapID   string `json:"map_id"`
	MapName string `json:"map_name"`
	// GameType is the room info's game type (offset 4); 0 keeps the template's (3, from a real host).
	GameType uint32 `json:"game_type"`
	// MaxPlayers defaults to 4.
	MaxPlayers int `json:"max_players"`
	// Lobby is the parent lobby, 1 (Casual) by default.
	Lobby int `json:"lobby"`
	// Probe is where the headless game's status port answers PTSTATUS, ip:port; default: Addr's IP on
	// port 8889. Any IPv4 address works here (127.0.0.1 when the game runs on this machine): only this
	// server asks there, players never see it.
	Probe string `json:"probe"`
	// MapNames are optional display names for map ids (MHO05: "..."), for the map the game reports; a map
	// without one is shown by its id (or by MapName for MapID).
	MapNames map[string]string `json:"map_names"`
	// HostMember (default on) lists a placeholder host in the room's member list, named as the room
	// (its master), with player info at Addr, as a real room lists its host: the game may wait for its
	// host among the members before connecting. Off: members are the joined players only.
	HostMember *bool `json:"host_member"`
	// GameStarted (default on) sends a player who joins the room GAME_STARTED with Addr, as the game's
	// host sends its room's players once its game runs. Off: none.
	GameStarted *bool `json:"game_started"`
	// Blob is an optional whole 160-byte room info, as hex, to start from instead of the template (one
	// captured from a real dedicated host's CREATE_ROOM, for instance). Map, game type, addresses and the
	// dedicated marker are still set from the fields above.
	Blob string `json:"blob"`
}

// ptRoomTemplate is the room info a real PT host sent in CREATE_ROOM (DOR-TEST, 2026-12-05, Federal Bank);
// the fields whose meaning isn't known (game options at 144, the bytes after each address) are kept.
const ptRoomTemplate = "0000000003000000000000000000000001000000000000000000000000000000" +
	"424e4b3134000000000000000000000000000000000000000000000000000000" +
	"4665646572616c2042616e6b0000000000000000000000000000000000000000" +
	"31302e322e302e3200000000000000000a02000222b8000033382e34392e3231" +
	"352e3639000000002631d7452328003f0000000000000000ff00000064000000"

// DedicatedMarker is the byte a dedicated host puts at the end of the map name field (offset 0x5F), so
// clients count the players without the host.
const DedicatedMarker = 'D'

// Dedicated probing: the info query the game answers on its port, and when a room goes.
const (
	DedicatedQuery      = "PTSTATUS" // to the headless game's status port (pt_controller.ini StatusPort)
	DedicatedAnswer     = "PTDED 1 " // its reply: PTDED 1 map=… mode=… players=n/max state=J|I name=…
	DedicatedStatusPort = 8889
	DedicatedEvery      = 2 * time.Second // map, mode and state reach the server list within ~2 s
	DedicatedTimeout    = 1500 * time.Millisecond
	DedicatedMisses     = 15 // missed answers in a row before the room is delisted (15 x 2 s = 30 s, as before)
	// Dedicated room ids sit below the player rooms (FirstRoomID on) and well above the lobbies
	// (router.Lobbies, 1-3): a room id that is a lobby id would answer that lobby's GROUP_INFO_GET.
	minDedicatedID    = 100
	maxDedicatedID    = FirstRoomID - 1
	dedicatedGameName = "PANDORAPC2"
)

// ParseDedicated reads a dedicated server list (a JSON array of Dedicated). It keeps the entries that
// check out and returns one error for each it leaves out, so one bad entry costs only its own room; a
// file that isn't a JSON array gives no entries and one error.
func ParseDedicated(data []byte) ([]Dedicated, []error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, []error{fmt.Errorf("dedicated servers: not a JSON list of entries: %v", err)}
	}
	var list []Dedicated
	var errs []error
	ids := map[int]bool{}
	for n, r := range raw {
		var d Dedicated
		dec := json.NewDecoder(bytes.NewReader(r))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&d); err != nil {
			errs = append(errs, fmt.Errorf("dedicated server entry %d: %v", n+1, err))
			continue
		}
		if err := d.check(); err != nil {
			errs = append(errs, fmt.Errorf("dedicated server entry %d: %v", n+1, err))
			continue
		}
		if ids[d.ID] {
			errs = append(errs, fmt.Errorf("dedicated server entry %d: room id %d is used by an earlier entry", n+1, d.ID))
			continue
		}
		ids[d.ID] = true
		list = append(list, d)
	}
	return list, errs
}

// check validates an entry and fills its defaults.
func (d *Dedicated) check() error {
	if d.ID < minDedicatedID || d.ID > maxDedicatedID {
		return fmt.Errorf("%q: id %d must be %d-%d", d.Name, d.ID, minDedicatedID, maxDedicatedID)
	}
	if d.Name == "" || len(d.Name) > MaxDedicatedName {
		return fmt.Errorf("room %d: name %q: must be 1-%d characters (the game drops a room with a longer name)", d.ID, d.Name, MaxDedicatedName)
	}
	if m := d.master(); len(m) > MaxDedicatedMaster || strings.TrimSpace(m) == "" {
		return fmt.Errorf("room %d: master name %q: must be 1-%d characters (the game drops a room with a longer one); set \"master\" to a short name", d.ID, m, MaxDedicatedMaster)
	}
	if _, err := d.addr(); err != nil {
		return fmt.Errorf("%q: %v", d.Name, err)
	}
	if _, err := d.probeAddr(); err != nil {
		return fmt.Errorf("%q: %v", d.Name, err)
	}
	for id, name := range d.MapNames {
		if id == "" || len(id) > 31 || name == "" || len(name) > 30 {
			return fmt.Errorf("%q: map_names %q: %q: map ids 1-31 characters, names 1-30", d.Name, id, name)
		}
	}
	if d.MapID == "" || len(d.MapID) > 31 || d.MapName == "" || len(d.MapName) > 30 {
		return fmt.Errorf("%q: map_id (1-31 characters) and map_name (1-30) are needed", d.Name)
	}
	if d.MaxPlayers == 0 {
		d.MaxPlayers = 4
	}
	if d.MaxPlayers < 1 || d.MaxPlayers > MaxRoomMembers {
		return fmt.Errorf("%q: max_players must be 1-%d", d.Name, MaxRoomMembers)
	}
	if d.Lobby == 0 {
		d.Lobby = 1
	}
	if !slices.ContainsFunc(router.Lobbies, func(lb router.Lobby) bool { return lb.ID == d.Lobby }) {
		return fmt.Errorf("%q: no lobby %d", d.Name, d.Lobby)
	}
	if _, err := d.blob(); err != nil {
		return fmt.Errorf("%q: %v", d.Name, err)
	}
	return nil
}

// cgnat is carrier-grade NAT space: an ISP's inside address, not reachable from outside.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func (d *Dedicated) addr() (netip.AddrPort, error) {
	a, err := netip.ParseAddrPort(d.Addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("addr %q: want a public ip:port, e.g. 1.2.3.4:8888", d.Addr)
	}
	if !a.Addr().Is4() || a.Port() == 0 || a.Addr().IsPrivate() || a.Addr().IsLoopback() || a.Addr().IsUnspecified() ||
		a.Addr().IsLinkLocalUnicast() || a.Addr().IsMulticast() || cgnat.Contains(a.Addr()) {
		return netip.AddrPort{}, fmt.Errorf("addr %q: want a public IPv4 address and a port", d.Addr)
	}
	return a, nil
}

// blob is the room info: the template (or Blob) with the map, game type, the dedicated marker, and the
// public address in both address entries (a client connects to the second unless the first is on its
// own LAN).
func (d *Dedicated) blob() (*pt.RoomInfo, error) { return d.blobMap(d.MapID, d.MapName) }

// blobMap is the room info with the given map, in its lobby (joinable).
func (d *Dedicated) blobMap(mapID, mapName string) (*pt.RoomInfo, error) {
	return d.blobLive(mapID, mapName, false)
}

func on(b *bool) bool { return b == nil || *b }

// The game's limits for a room's name and its master's name: its record parser copies them into
// 33- and 16-byte buffers and drops the room when one doesn't fit.
const (
	MaxDedicatedName   = 32
	MaxDedicatedMaster = 15
)

// master is the room's host name.
func (d *Dedicated) master() string {
	if d.Master != "" {
		return d.Master
	}
	return d.Name
}

// hostInfo is the placeholder host's member entries: its 116-byte player info with all three sockets at
// the game's address.
func (d *Dedicated) hostInfo() []byte {
	p, _ := pt.DeserializePlayerInfo(make([]byte, pt.PlayerInfoSize))
	a, _ := d.addr()
	p.SetAll(a)
	return p.Serialize()
}

// mapName is the display name for a map id the game reports.
func (d *Dedicated) mapName(id string) string {
	if n := d.MapNames[id]; n != "" {
		return n
	}
	if n := ptMapNames[id]; n != "" {
		return n
	}
	if id == d.MapID && d.MapName != "" {
		return d.MapName
	}
	return id
}

// ptMapNames are the Pandora Tomorrow versus maps' display names by map id, for the map a dedicated
// server's game reports (from the game-side session, 2026-12-11).
var ptMapNames = map[string]string{
	"BNK14": "Federal Bank",
	"DTK02": "Deftech Belew",
	"SDT02": "Deftech Belew 2",
	"INI01": "Cinema",
	"KRA07": "Krauser Lab",
	"MAL15": "River Mall",
	"XRM15": "Xbox River Mall",
	"MHO05": "Mount Hospital",
	"MUS04": "Museum",
	"SCH03": "Schermerhorn",
	"SKY08": "Vertigo Plaza",
	"SQU01": "The Squat",
	"WAR06": "Warehouse",
	"GAR09": "Station",   // PS2 Chaos Theory port (December 18 pack)
	"ORP14": "Orphanage", // PS2 Chaos Theory port (December 18 pack)
}

// dedicatedMode is the room info game mode for a status line's mode (0: unknown, keep what is listed).
func dedicatedMode(s string) uint32 {
	switch strings.ToLower(s) {
	case "extraction":
		return 1
	case "sabotage":
		return 2
	case "neutralization":
		return 3
	}
	return 0
}

// dedicatedModeName is the mode's name for the log.
func dedicatedModeName(m uint32) string {
	switch m {
	case 1:
		return "Extraction"
	case 2:
		return "Sabotage"
	case 3:
		return "Neutralization"
	}
	return fmt.Sprintf("mode %d", m)
}

// probeAddr is where the status port is asked.
func (d *Dedicated) probeAddr() (netip.AddrPort, error) {
	if d.Probe == "" {
		a, err := d.addr()
		if err != nil {
			return netip.AddrPort{}, err
		}
		return netip.AddrPortFrom(a.Addr(), DedicatedStatusPort), nil
	}
	a, err := netip.ParseAddrPort(d.Probe)
	if err != nil || !a.Addr().Is4() || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().IsMulticast() {
		return netip.AddrPort{}, fmt.Errorf("probe %q: want an IPv4 ip:port, e.g. 127.0.0.1:%d", d.Probe, DedicatedStatusPort)
	}
	return a, nil
}

// blobMap is blob with the given map.
func (d *Dedicated) blobLive(mapID, mapName string, inMatch bool) (*pt.RoomInfo, error) {
	raw, _ := hex.DecodeString(ptRoomTemplate)
	if d.Blob != "" {
		b, err := hex.DecodeString(strings.TrimSpace(d.Blob))
		if err != nil || len(b) != pt.RoomInfoSize {
			return nil, fmt.Errorf("blob must be %d bytes of hex", pt.RoomInfoSize)
		}
		raw = b
	}
	if d.GameType != 0 {
		raw[4], raw[5], raw[6], raw[7] = byte(d.GameType), byte(d.GameType>>8), byte(d.GameType>>16), byte(d.GameType>>24)
	}
	clear(raw[32:96])
	copy(raw[32:63], mapID)
	copy(raw[64:94], mapName)
	raw[0x5F] = DedicatedMarker
	// the game state the server list shows (ST): 1 joinable (J, in the lobby), 0 in progress (I, a
	// match): a real host's room info has 1 until its match starts (logs of 2026-12-03)
	raw[16], raw[17], raw[18], raw[19] = 1, 0, 0, 0
	if inMatch {
		raw[16] = 0
	}
	info, err := pt.DeserializeRoomInfo(raw)
	if err != nil {
		return nil, err
	}
	a, err := d.addr()
	if err != nil {
		return nil, err
	}
	info.SetAddr(a)
	return info, nil
}

// dedicatedState is a dedicated server being watched.
type dedicatedState struct {
	Dedicated
	misses   int
	listed   bool
	liveMap  string // the map the game last reported
	liveMode uint32 // the game mode the game last reported (0: none yet)
	inMatch  bool   // the game last reported a match (state=I) rather than its lobby (state=J)
	// travelling: the last answer was from between maps (see DedicatedStatus.travelling)
	travelling bool
	// the last answer logged and when (see dedicatedAnswered)
	lastStatus DedicatedStatus
	lastLogged time.Time
}

// dedicatedMap puts the map the game reports in the room's info when it changed, and tells the lobby.
// l.mu is held.
func (l *Lobby) dedicatedMap(s *dedicatedState) {
	r := l.findRoom(s.ID)
	if r == nil || r.ptInfo == nil || len(r.groupInfo) < 20 {
		return
	}
	mapID := r.ptInfo.MapID()
	if s.liveMap != "" {
		mapID = s.liveMap
	}
	wasInMatch := r.groupInfo[16] == 0
	wasMode := r.ptInfo.GameType()
	mode := wasMode
	if s.liveMode != 0 {
		mode = s.liveMode
	}
	if mapID == r.ptInfo.MapID() && s.inMatch == wasInMatch && mode == wasMode {
		return
	}
	info, err := s.blobLive(mapID, s.mapName(mapID), s.inMatch)
	if err != nil {
		l.Log.Warnf("dedicated room %d: map %q not shown: %v", s.ID, mapID, err)
		return
	}
	info.SetGameType(mode)
	if mapID != r.ptInfo.MapID() {
		l.Log.Infof("dedicated room %d: map now %s (%s)", s.ID, mapID, s.mapName(mapID))
	}
	if mode != wasMode {
		l.Log.Infof("dedicated room %d: mode now %s", s.ID, dedicatedModeName(mode))
	}
	if s.inMatch != wasInMatch {
		state := "J (joinable: lobby)"
		if s.inMatch {
			state = "I (in progress: match)"
		}
		l.Log.Infof("dedicated room %d: state now %s", s.ID, state)
	}
	r.ptInfo, r.groupInfo = info, info.Serialize()
	l.sendRoomUpdate(r, nil)
}

// DedicatedStatus is a headless game's status line.
type DedicatedStatus struct {
	Map, Mode, State, Name string
	Players, Max           int
}

// travelling reports whether the game answered while between maps: state=T (it then repeats its last
// good map and mode), or mode=Unknown (its game objects for the next level don't exist yet, and the map
// it reports is its fallback, Mount Hospital). Such an answer shows the server is alive, nothing more.
func (st DedicatedStatus) travelling() bool {
	return st.State == "T" || strings.EqualFold(st.Mode, "Unknown")
}

// ParseDedicatedStatus reads "PTDED 1 map=MHO05 mode=Extraction players=0/4 state=J name=Dedicated
// server"; false if the line doesn't start with DedicatedAnswer. Fields it can't read stay empty.
func ParseDedicatedStatus(line string) (DedicatedStatus, bool) {
	line = strings.TrimRight(line, "\x00\r\n")
	rest, ok := strings.CutPrefix(line, DedicatedAnswer)
	if !ok {
		return DedicatedStatus{}, false
	}
	var st DedicatedStatus
	if i := strings.Index(rest, "name="); i >= 0 {
		st.Name = clean(rest[i+len("name="):], 63)
		rest = rest[:i]
	}
	for _, f := range strings.Fields(rest) {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "map":
			st.Map = clean(v, 31)
		case "mode":
			st.Mode = clean(v, 31)
		case "state":
			st.State = clean(v, 1)
		case "players":
			n, m, _ := strings.Cut(v, "/")
			st.Players, _ = strconv.Atoi(n)
			st.Max, _ = strconv.Atoi(m)
		}
	}
	return st, true
}

// clean keeps the printable ASCII of s, up to n bytes: the game's text goes into room info and logs.
func clean(s string, n int) string {
	b := make([]byte, 0, min(len(s), n))
	for i := 0; i < len(s) && len(b) < n; i++ {
		if s[i] >= 0x20 && s[i] < 0x7f {
			b = append(b, s[i])
		}
	}
	return strings.TrimSpace(string(b))
}

// Probe asks a headless game's status port for its status; false if it didn't answer in time. Lobby.Probe
// replaces it in tests.
func Probe(a netip.AddrPort, timeout time.Duration) (DedicatedStatus, bool) {
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(a))
	if err != nil {
		return DedicatedStatus{}, false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(DedicatedQuery)); err != nil {
		return DedicatedStatus{}, false
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return DedicatedStatus{}, false
		}
		if st, ok := ParseDedicatedStatus(string(buf[:n])); ok {
			return st, true
		}
	}
}

// RunDedicated keeps the dedicated servers' rooms listed while their games answer, until stop is closed.
func (l *Lobby) RunDedicated(list []Dedicated, stop <-chan struct{}) {
	states := make([]*dedicatedState, len(list))
	for i, d := range list {
		states[i] = &dedicatedState{Dedicated: d}
		a, _ := d.addr()
		pa, _ := d.probeAddr()
		l.Log.Infof("dedicated room %d %q at %s: watching its status port %s (every %v, delisted after %d missed answers)",
			d.ID, d.Name, a, pa, DedicatedEvery, DedicatedMisses)
	}
	t := time.NewTicker(DedicatedEvery)
	defer t.Stop()
	for {
		l.probeDedicated(states)
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// probeDedicated probes every dedicated server once (at the same time) and lists or delists its room.
func (l *Lobby) probeDedicated(states []*dedicatedState) {
	probe := l.Probe
	if probe == nil {
		probe = Probe
	}
	ok := make([]bool, len(states))
	sts := make([]DedicatedStatus, len(states))
	done := make(chan int, len(states))
	for i, s := range states {
		go func() {
			defer func() {
				// a probe that fails in any way is a missed answer, never the server's end
				if e := recover(); e != nil {
					l.Log.Errorf("dedicated room %d: probe failed: %v", s.ID, e)
				}
				done <- i
			}()
			a, _ := s.probeAddr()
			sts[i], ok[i] = probe(a, DedicatedTimeout)
		}()
	}
	for range states {
		<-done
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, s := range states {
		func() {
			defer func() {
				if e := recover(); e != nil {
					l.Log.Errorf("dedicated room %d: listing failed: %v", s.ID, e)
				}
			}()
			l.dedicatedAnswered(s, sts[i], ok[i])
		}()
	}
}

// dedicatedAnswered lists or delists a dedicated server's room after a probe. l.mu is held.
func (l *Lobby) dedicatedAnswered(s *dedicatedState, st DedicatedStatus, answered bool) {
	a, _ := s.probeAddr()
	if answered {
		// every 2 s: logged when the answer changes, and once a minute while it doesn't
		if st != s.lastStatus || time.Since(s.lastLogged) >= time.Minute {
			s.lastStatus, s.lastLogged = st, time.Now()
			l.Log.Debugf("dedicated room %d: probe %s: answered (map %s, mode %s, players %d/%d, state %s)",
				s.ID, a, st.Map, st.Mode, st.Players, st.Max, st.State)
		}
	} else {
		s.lastStatus = DedicatedStatus{}
		l.Log.Debugf("dedicated room %d: probe %s: no answer (%d in a row)", s.ID, a, s.misses+1)
	}
	if answered && st.travelling() {
		// alive, but between maps: the map in this reply is the game's fallback (Mount Hospital) and its
		// state and count mean nothing, so the listing stays as it was
		s.misses = 0
		if !s.travelling {
			s.travelling = true
			l.Log.Debugf("dedicated room %d: between maps (mode %s, state %s): listing kept", s.ID, st.Mode, st.State)
		}
		if !s.listed {
			if err := l.openDedicated(&s.Dedicated, s.liveMap, s.inMatch); err != nil {
				l.Log.Warnf("dedicated room %d: %s answers, but the room can't open: %v", s.ID, a, err)
				return
			}
			s.listed = true
		}
		return
	}
	if answered {
		s.misses = 0
		s.travelling = false
		if st.Map != "" {
			s.liveMap = st.Map
		}
		if m := dedicatedMode(st.Mode); m != 0 {
			s.liveMode = m
		}
		switch st.State {
		case "I":
			s.inMatch = true
		case "J":
			s.inMatch = false
		}
		if !s.listed {
			if err := l.openDedicated(&s.Dedicated, s.liveMap, s.inMatch, s.liveMode); err != nil {
				l.Log.Warnf("dedicated room %d: %s answers, but the room can't open: %v", s.ID, a, err)
				return
			}
			s.listed = true
			return
		}
		l.dedicatedMap(s)
		return
	}
	s.misses++
	if !s.listed && s.misses == DedicatedMisses {
		l.Log.Warnf("dedicated room %d: no answer to %s on UDP %s (is the headless server running, StatusPort on?): stays unlisted until it answers", s.ID, DedicatedQuery, a)
	}
	if s.listed && s.misses >= DedicatedMisses {
		s.listed = false
		if r := l.findRoom(s.ID); r != nil {
			l.Log.Warnf("dedicated room %d: delisted, %s missed %d answers in a row (%d players moved back to the lobby)", s.ID, a, s.misses, len(l.roomMembers(r.id)))
			l.closeRoom(r, l.roomMembers(r.id))
		}
	}
}

// openDedicated opens a dedicated server's room and announces it to its lobby, as CREATE_ROOM does for a
// player's room. The room is in the state a player's room is in once its host's game runs (after
// START_GAME and GAME_READY): a player joining it connects straight to the address in its room info. l.mu
// is held.
// mode, if given and not 0, is the game mode the game reported (else the template's / game_type's).
func (l *Lobby) openDedicated(d *Dedicated, liveMap string, inMatch bool, mode ...uint32) error {
	if r := l.findRoom(d.ID); r != nil {
		return fmt.Errorf("room %d is open already", d.ID)
	}
	mapID, mapName := d.MapID, d.MapName
	if liveMap != "" {
		mapID, mapName = liveMap, d.mapName(liveMap)
	}
	info, err := d.blobLive(mapID, mapName, inMatch)
	if err != nil {
		return err
	}
	if len(mode) > 0 && mode[0] != 0 {
		info.SetGameType(mode[0])
	}
	a, _ := d.addr()
	r := &room{
		id: d.ID, parentID: d.Lobby, name: dl.S(d.Name), gameTitle: dl.S(dedicatedGameName), eventID: 5,
		maxPlayers: d.MaxPlayers, maxVisitors: 0, groupInfo: info.Serialize(), password: dl.S(""),
		gameVersion: dl.S("1.0"), gsVersion: dl.S("72"), altInfo: dl.B([]byte{}), master: d.master(),
		ip: a.Addr().String(), config: LSMAllInfo, ptInfo: info, dedicated: true, ded: d,
	}
	l.rooms = append(l.rooms, r)
	l.Log.Infof("dedicated room %d: created and listed, %q at %s answers (map %s, direct, no relay)", d.ID, d.Name, a, info.MapName())
	for _, m := range l.lobbyMembers(d.Lobby) {
		if m.roomID == 0 {
			lst, _ := l.roomList(r, m).List()
			l.send(m, gsm.LobbyNewGroup, lst)
			l.sendRoomInfo(r, m)
		}
	}
	return nil
}

// sendRoomInfo sends a lobby player a room's GROUP_INFO (flags LSMGroupInfo), as the lobby gets after a
// host changes its room. Pandora Tomorrow fills its server list only from these: a NEW_GROUP alone never
// shows a room (traced in the game, 2026-12-10). A player's room gets one from its host's first changes;
// a dedicated room has no host, so it is sent on opening and to each player entering the lobby. l.mu is
// held.
func (l *Lobby) sendRoomInfo(r *room, m *client) {
	l.send(m, gsm.LobbyGroupInfo, dl.List{dl.S(strconv.Itoa(r.id)), dl.S(strconv.Itoa(LSMGroupInfo)),
		l.roomList(r, m), dl.L(), dl.L()})
}

// dedicatedHost is the placeholder host's entry in a room's member list (GROUP_INFO), if it has one.
func (l *Lobby) dedicatedHost(r *room) (dl.Value, bool) {
	if !r.dedicated || r.ded == nil || !on(r.ded.HostMember) {
		return dl.Value{}, false
	}
	return dl.L(dl.S(gsm.Cap(r.master, MemberNameSize)), dl.S("0"), dl.S(r.ip), dl.S(r.ip), dl.B(r.ded.hostInfo()),
		dl.Strs(strconv.Itoa(r.id)), dl.S("-1"), dl.S(strconv.Itoa(statusGameConnected))), true
}

// dedicatedJoined sends a player who joined a dedicated room what a real room's host gives it: the host
// as a member (MEMBER_JOIN) and the running game (GAME_STARTED with the game's address). l.mu is held.
func (l *Lobby) dedicatedJoined(c *client, r *room) {
	if !r.dedicated || r.ded == nil {
		return
	}
	a, _ := r.ded.addr()
	if on(r.ded.HostMember) {
		l.send(c, gsm.LobbyMemberJoin, dl.List{dl.S(gsm.Cap(r.master, MemberNameSize)), dl.S("0"), dl.S(strconv.Itoa(r.id)),
			dl.S(r.ip), dl.S(r.ip), dl.B(r.ded.hostInfo()), dl.S(strconv.Itoa(statusGameConnected))})
	}
	if on(r.ded.GameStarted) {
		ip := a.Addr().String()
		l.send(c, gsm.LobbyGameStarted, dl.List{dl.S(strconv.Itoa(r.id)), dl.B(nil), dl.S(strconv.Itoa(int(a.Port()))), dl.S(ip), dl.S(ip)})
		l.Log.Infof("dedicated room %d: told %s the game runs at %s (GAME_STARTED)", r.id, c.username, a)
	}
}
