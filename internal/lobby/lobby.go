// Package lobby implements the lobby server: channels, rooms, members and the match flow.
//
// Players' addresses only go where the game needs them for its peer-to-peer connection: to the members
// of the same room. Lobby-wide member lists and room lists carry a placeholder (0.0.0.0) instead, and
// with the relay on every address a player is shown is a relay address.
package lobby

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/accounts"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/env"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/h5"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/logx"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/netsrv"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/pt"
)

// MemberNameSize is the game's buffer for a member name, terminator included (0x004242d0, 0x00424f00).
const MemberNameSize = 36

// FirstRoomID is the id of the first room created.
const FirstRoomID = 1000

// DefaultMaxRooms caps the rooms open at once (Lobby.MaxRooms); a room holds up to a message's worth of
// its creator's data.
const DefaultMaxRooms = 512

// MaxRoomMembers caps a room's players and visitors together (a Heroes V game has up to 8 players), so
// a room and its chat channel can't gather a crowd of connections.
const MaxRoomMembers = 16

// Placeholder stands in for an address a player must not see.
const Placeholder = "0.0.0.0"

// Relay maps players to relay addresses when the relay is on.
type Relay interface {
	// PeerAddr returns the relay address standing for the player at playerIP, as the player at
	// viewerIP reaches it. hint is an address the player's own data names, which picks the player's
	// relay port when several players share an address.
	PeerAddr(playerIP string, hint netip.AddrPort, viewerIP string) (netip.AddrPort, bool)
}

// relayReport is a Relay that can describe a player's relay connections for the log.
type relayReport interface {
	Describe(ip string) string
}

// relayNames is a Relay that names players in its log.
type relayNames interface {
	SetName(ip, name string)
}

// relayReady is a Relay that can say whether a player's connections were through at a match start.
type relayReady interface {
	Readiness(ip string) (verdict, why string)
}

// relayAnswered is a Relay that can tell whether a host sent anything to a player since a time.
type relayAnswered interface {
	HostAnswered(playerIP, hostIP string, since time.Time) (answered, known bool)
}

// relaySocketOwners is a Relay that knows whose a real socket is ("" when unknown).
type relaySocketOwners interface {
	SocketOwner(real netip.AddrPort) (string, bool)
}

// relayOwnerReports are the relay's per-player reports for a named player (see relayOwners).
type relayOwnerReports interface {
	DescribeFor(name, ip string) string
	ReadinessFor(name, ip string) (string, string)
	HostAnsweredFor(name, playerIP, hostIP string, since time.Time) (answered, known bool)
}

// readiness is the relay's Readiness for the player c, by name when the relay knows owners.
func (l *Lobby) readiness(rr relayReady, c *client) (string, string) {
	if ro, ok := l.Relay.(relayOwnerReports); ok && c.username != "" {
		return ro.ReadinessFor(c.username, c.IP)
	}
	return rr.Readiness(c.IP)
}

// relayOwners is a Relay that knows whose socket is whose, so two players behind one public address
// (one home) are told apart (see the relay's owners.go).
type relayOwners interface {
	PeerAddrFor(name, playerIP string, hint netip.AddrPort, viewerIP string) (netip.AddrPort, bool)
}

// peerAddr is Relay.PeerAddr for the player c: by its name too when the relay knows owners.
func (l *Lobby) peerAddr(c *client, hint netip.AddrPort, viewerIP string) (netip.AddrPort, bool) {
	if ro, ok := l.Relay.(relayOwners); ok && c.username != "" {
		return ro.PeerAddrFor(c.username, c.IP, hint, viewerIP)
	}
	return l.Relay.PeerAddr(c.IP, hint, viewerIP)
}

// relayDirect is a Relay that knows direct hosts, which are never relayed.
type relayDirect interface {
	IsDirect(ip string) bool
}

// directRoom reports whether a room's host is a direct host: its players reach it without the relay,
// so the relay's view of their connections says nothing about them.
func (l *Lobby) directRoom(r *room) bool {
	rd, ok := l.Relay.(relayDirect)
	if !ok {
		return false
	}
	for _, m := range l.clients {
		if m.username == r.master {
			return rd.IsDirect(m.IP)
		}
	}
	return false
}

// LeaveAfterJoin: a player who leaves a room this soon after joining it, before a match started, gets
// a JOIN line saying whether the host ever answered it: PT gives up on a host that does not answer
// after about 15 s, but testers also join and leave at once, so the time alone says nothing.
const LeaveAfterJoin = 60 * time.Second

// LeaveAfterStart: a player who leaves a room this soon after its match started most likely failed to
// connect to the host for the new map, which the log says.
const LeaveAfterStart = 60 * time.Second

// connections describes a player's relay connections, or "" without a relay.
func (l *Lobby) connections(c *client) string {
	if rr, ok := l.Relay.(relayReport); ok {
		if ro, ok := l.Relay.(relayOwnerReports); ok && c.username != "" {
			return ro.DescribeFor(c.username, c.IP)
		}
		return rr.Describe(c.IP)
	}
	return "no relay"
}

// logConnections logs every room member's relay connections when a match starts, so a player whose
// connection for the new map never reached the host shows in the log next to the start.
func (l *Lobby) logConnections(r *room, members []*client) {
	if _, ok := l.Relay.(relayReport); !ok {
		return
	}
	if l.directRoom(r) {
		r.ready = nil
		l.Log.Infof("match start in room %d: host %s is a direct host (no relay)", r.id, r.master)
		return
	}
	rr, ready := l.Relay.(relayReady)
	r.ready = map[string]string{}
	var verdicts []string
	for _, m := range members {
		state := ""
		if ready && m.username != r.master {
			v, why := l.readiness(rr, m)
			r.ready[m.username] = v
			if why != "" {
				v += " (" + why + ")"
			}
			state = v + "; "
			verdicts = append(verdicts, m.username+" "+v)
		}
		l.Log.Infof("match start in room %d: %s's relay connections: %s%s", r.id, m.username, state, l.connections(m))
	}
	if len(verdicts) > 0 {
		l.Log.Infof("START: room %d host %s: %s", r.id, r.master, strings.Join(verdicts, ", "))
	}
}

// leaveCause is the likely cause of a leave soon after a match start, from the player's state at the
// start and now.
func (l *Lobby) leaveCause(r *room, c *client) string {
	rr, ok := l.Relay.(relayReady)
	if !ok || l.directRoom(r) {
		return ""
	}
	now, why := l.readiness(rr, c)
	at := r.ready[c.username]
	switch {
	case at == "NOT READY" || now == "NOT READY":
		s := "likely lost connection: at the start " + at
		if now == "NOT READY" {
			s += ", now " + why
		}
		return s
	case at == "LATE":
		return "at the start LATE (answered just before it): likely lost connection, or a spectator slot"
	case at != "":
		return "at the start READY: likely backed out, kicked, or the game dropped it mid-load"
	}
	return ""
}

// relaySockets is a Relay that can tell whether a real socket has a relay port.
type relaySockets interface {
	HasSocket(real netip.AddrPort) bool
}

// ptHostHint is the address that picks a PT host's relay port: its hosting socket (the room info's
// local port, at the host's public address) when that socket has one. The address the game puts in
// its room info is the one the NAT service told it, which is the relay port of whichever of its
// sockets pinged first: a game that had joined a room before pings from that joining socket too, and
// its room was advertised at that socket's port (2026-12-04: joiners reached the old socket, not the
// game's host socket, and got "game no longer available").
func (l *Lobby) ptHostHint(host *client, info *pt.RoomInfo) netip.AddrPort {
	rs, ok := l.Relay.(relaySockets)
	if !ok || info.LocalPort == 0 {
		return info.Addr()
	}
	ip, err := netip.ParseAddr(host.IP)
	if err != nil {
		return info.Addr()
	}
	own := netip.AddrPortFrom(ip.Unmap(), info.LocalPort)
	if so, ok := l.Relay.(relaySocketOwners); ok {
		// two players in one home: the socket at the host's address and game port may be the other
		// player's (only one of their PCs gets the home's public port 8888)
		if owner, has := so.SocketOwner(own); has && (owner == "" || strings.EqualFold(owner, host.username)) {
			return own
		}
		return info.Addr()
	}
	if rs.HasSocket(own) {
		return own
	}
	return info.Addr()
}

// Results receives the results of finished rated matches.
type Results interface {
	MatchFinished(m *Match)
}

// Match is a rated match: its room and the values each player submitted.
type Match struct {
	ID   int
	Room int
	Game string // the game id of the room (its title)
	// Players are the room's players when the match started, by account name.
	Players []string
	// Accounts resolve the names the games use for the players (account and typed names).
	Accounts map[string]*accounts.Account
	// Order and Values are the submitted results by player name, in submission order.
	Order  []string
	Values map[string]dl.List
	// Disputed are the players whose result (value 0) the clients reported differently, without a
	// report from the client that finished the match to settle it.
	Disputed map[string]bool
	reports  map[string]map[*client]dl.List
}

// settle decides each player's values from the clients' reports: the values all reports agree on (by
// result), else the report of the client that finished the match (the host, which stayed to the end;
// a client that quits early reports itself as the winner, as seen in the real game), else none: the
// player is disputed and not rated.
func (m *Match) settle(finisher *client) {
	for name, reports := range m.reports {
		results := map[string]bool{}
		for _, v := range reports {
			r := ""
			if len(v) > 0 {
				r = v[0].String()
			}
			results[r] = true
		}
		if len(results) <= 1 {
			continue
		}
		if v, ok := reports[finisher]; ok {
			m.Values[name] = v
			continue
		}
		m.Disputed[name] = true
	}
}

// Lobby is the lobby server's state.
type Lobby struct {
	Env     *env.Env
	Log     *logx.Logger
	Relay   Relay   // nil: relay off
	Results Results // nil: results are only relayed
	// Left is told a player address that has no lobby connection left (the relay frees its ports).
	Left func(ip string)
	// RoomChanged, if set, is told (on its own goroutine) that a player joined or left a room.
	RoomChanged func(name string)
	// MaxRooms is the most rooms open at once; a CREATE_ROOM beyond it is refused.
	MaxRooms int
	// Probe asks a dedicated server's game for its status (nil: the package's Probe).
	Probe func(a netip.AddrPort, timeout time.Duration) (DedicatedStatus, bool)

	mu          sync.Mutex
	clients     []*client
	rooms       []*room
	nextRoomID  int
	nextMatchID int
	matches     map[int]*Match
	// peers are groups of player addresses allowed to reach each other through the relay: rooms, and
	// started games for a while after their room is gone
	games []*game
}

type game struct {
	ips   map[string]bool
	until time.Time
}

type client struct {
	*netsrv.GSClient
	gone     bool // its connection closed (a leave now is a drop)
	typed    string
	username string
	account  *accounts.Account
	localIP  string
	lobbyID  int       // 0: none
	roomID   int       // 0: none
	joinedAt time.Time // when it joined its room
	visitor  bool
	// playerInfo is the data the game set with SET_PLAYER_INFO
	playerInfo []byte
}

// New returns a lobby.
func New(e *env.Env, log *logx.Logger) *Lobby {
	return &Lobby{Env: e, Log: log, MaxRooms: DefaultMaxRooms, nextRoomID: FirstRoomID, nextMatchID: 1,
		matches: map[int]*Match{}}
}

// Serve serves a lobby connection.
func (l *Lobby) Serve(conn *netsrv.Conn) {
	c := &client{GSClient: &netsrv.GSClient{Conn: conn, Log: l.Log}}
	l.mu.Lock()
	l.clients = append(l.clients, c)
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		for i, o := range l.clients {
			if o == c {
				l.clients = append(l.clients[:i], l.clients[i+1:]...)
				break
			}
		}
		c.gone = true
		l.leaveLobby(c)
		l.closeUnjoined(c)
		for _, o := range l.clients {
			if o.IP == c.IP {
				return
			}
		}
		l.endGame(c)
		if l.Left != nil {
			l.Left(c.IP)
		}
	}()
	c.ServeGS(func(req *gsm.Message) error {
		// shared lobby state and other players' connections
		l.mu.Lock()
		defer l.mu.Unlock()
		res, after, err := l.handle(c, req)
		if err != nil {
			var bad *badRequest
			if errors.As(err, &bad) {
				// an unknown or malformed request must not drop the player, and a request the game waits
				// for an answer to gets its refusal
				l.Log.Warnf("unhandled request from %s: %v", c.name(), err)
				if res := refusal(req, bad.reason); res != nil {
					c.SendMsg(res)
				}
				return nil
			}
			return err
		}
		if res != nil {
			c.SendMsg(res)
		}
		if after != nil {
			after()
		}
		return nil
	})
}

func (c *client) name() string {
	if c.username != "" {
		return c.username
	}
	return c.RemoteAddr().String()
}

// badRequest is a request the lobby refuses (logged, the connection stays), with the reason the game
// is given when it waits for the answer.
type badRequest struct {
	msg    string
	reason int
}

func (e *badRequest) Error() string { return e.msg }

// bad refuses a malformed or unknown request.
func bad(format string, args ...any) error {
	return &badRequest{fmt.Sprintf(format, args...), gsm.LobbyErrUnknown}
}

// refuse refuses a request for a reason the game shows (a gsm.LobbyErr code).
func refuse(reason int, format string, args ...any) error {
	return &badRequest{fmt.Sprintf(format, args...), reason}
}

// answered are the LOBBY_MSG requests the game sends and then waits for the reply to, in a
// CStateWait*Reply state (or, for LOGIN, with nothing else to go on). Each reply decoder reads
// [result, [subtype, [reason, group id]]] for a refusal (CREATE_ROOM: [reason, room name]), shows the
// reason and goes back to the lobby; without a reply the game stays on its waiting screen for good.
// GROUP_INFO_GET is answered by a GROUP_INFO notification, and the rest are notifications.
var answered = map[gsm.LobbyMsg]bool{
	gsm.LobbyGroupLeave: true, gsm.LobbyCreateRoom: true, gsm.LobbyStartGame: true, gsm.LobbyStartMatch: true,
	gsm.LobbyLogin: true, gsm.LobbyJoinLobby: true, gsm.LobbyJoinRoom: true, gsm.LobbySubmitMatch: true,
	gsm.LobbyGroupConfigUpdateRes: true, gsm.LobbyGameReady: true, gsm.LobbySetPlayerInfo: true,
	gsm.LobbyMatchFinish: true,
}

// refusal is the failure reply to a refused request the game waits for, or nil.
func refusal(req *gsm.Message, reason int) *gsm.Message {
	n, ok := req.Data.Int(0)
	if req.Header.Type != gsm.LOBBY_MSG || !ok || !answered[gsm.LobbyMsg(n)] {
		return nil
	}
	args := groupArgs(req)
	echo, ok := args.Str(0)
	if !ok {
		echo = "0"
	}
	if gsm.LobbyMsg(n) == gsm.LobbyCreateRoom {
		// copied into a fixed buffer
		echo, _ = args.Str(1)
		echo = gsm.Cap(echo, gsm.LobbyNameSize)
	}
	return gsm.LobbyFail(req, reason, echo)
}

func (l *Lobby) send(c *client, sub gsm.LobbyMsg, data dl.List) {
	m := gsm.LobbyNotification(sub, data)
	l.Log.Debugf("-> %s %s", c.name(), m)
	c.SendMsg(m)
}

// roomOf finds the room a player's request is about. Pandora Tomorrow names its room 0 once its game has
// started (its room info has no group id field for the server to fill in), so 0 means the player's room.
func (l *Lobby) roomOf(c *client, id int) *room {
	// Pandora Tomorrow names its room 0 once the game has started, and a player who hosts after joining
	// someone else's room can still send that older room's id; these messages are always about the
	// player's own current room.
	if c != nil && c.roomID != 0 {
		if r := l.findRoom(c.roomID); r != nil {
			return r
		}
	}
	return l.findRoom(id)
}

func (l *Lobby) findRoom(id int) *room {
	if id == 0 {
		return nil
	}
	for _, r := range l.rooms {
		if r.id == id {
			return r
		}
	}
	return nil
}

// Members is the number of players in a lobby, the ones in its rooms included (the lobby list shows it).
func (l *Lobby) Members(lobbyID int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.lobbyMembers(lobbyID))
}

// PlayerGroup is where a player is: its lobby and room (0 when not in one); ok is false when the player
// isn't connected to the lobby service.
func (l *Lobby) PlayerGroup(name string) (lobbyID, roomID int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.clients {
		if strings.EqualFold(c.username, name) || strings.EqualFold(c.typed, name) {
			return c.lobbyID, c.roomID, true
		}
	}
	return 0, 0, false
}

// lobbyMembers are the clients in the lobby, the ones in its rooms included.
func (l *Lobby) lobbyMembers(id int) []*client {
	var out []*client
	for _, c := range l.clients {
		if id != 0 && c.lobbyID == id {
			out = append(out, c)
		}
	}
	return out
}

func (l *Lobby) roomMembers(id int) []*client {
	var out []*client
	for _, c := range l.clients {
		if id != 0 && c.roomID == id {
			out = append(out, c)
		}
	}
	return out
}

// shownName is the member's name for a player: the account name, but the typed one for the player
// itself (the game knows itself by it).
func shownName(member, to *client) string {
	if member == to && member.typed != "" {
		return member.typed
	}
	return member.username
}

// inRoom reports whether the viewer sees the subject from inside the same room.
func inRoom(subject, viewer *client, groupID int) bool {
	return viewer == subject || (groupID != 0 && groupID >= FirstRoomID && viewer.roomID == groupID && subject.roomID == groupID)
}

// memberAddrs returns the subject's public and local address as the viewer sees them in a group.
func (l *Lobby) memberAddrs(subject, viewer *client, groupID int) (string, string) {
	real, alt := subject.IP, subject.localIP
	if alt == "" {
		alt = real
	}
	if viewer == subject {
		return real, alt
	}
	if l.Relay != nil {
		if a, ok := l.peerAddr(subject, l.ownHint(subject), viewer.IP); ok {
			return a.Addr().String(), a.Addr().String()
		}
		return Placeholder, Placeholder
	}
	if inRoom(subject, viewer, groupID) {
		return real, alt
	}
	return Placeholder, Placeholder
}

// ownHint is the address the subject's own player data names (with the relay on, its relay address).
func (l *Lobby) ownHint(subject *client) netip.AddrPort {
	if len(subject.playerInfo) == 0 {
		return netip.AddrPort{}
	}
	p, err := h5.DeserializePlayerInfo(subject.playerInfo)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(p.ExtIP.Addr(), p.ExtIP.Port)
}

// playerInfoFor returns a player info entry with the addresses the viewer may see. owner is the
// player the entry is about (nil if unknown).
func (l *Lobby) playerInfoFor(p *h5.PlayerInfo, owner, viewer *client, groupID int) *h5.PlayerInfo {
	if owner != nil && owner == viewer {
		return p
	}
	if l.Relay != nil {
		if owner == nil {
			return p.WithoutAddresses()
		}
		a, ok := l.peerAddr(owner, netip.AddrPortFrom(p.ExtIP.Addr(), p.ExtIP.Port), viewer.IP)
		if !ok {
			return p.WithoutAddresses()
		}
		c := p.WithoutAddresses()
		c.ExtIP.IP = a.Addr().As4()
		c.ExtIP.Port = a.Port()
		c.LocalIP = a.Addr().As4()
		c.LocalPort = a.Port()
		return c
	}
	if owner != nil && inRoom(owner, viewer, groupID) {
		return p
	}
	return p.WithoutAddresses()
}

// memberData returns the subject's member data blob as the viewer sees it.
func (l *Lobby) memberData(subject, viewer *client, groupID int) []byte {
	data := subject.playerInfo
	if len(data) == 0 {
		// the game sets it only after a ladder query; until then use its entry in the room info
		if r := l.findRoom(groupID); r != nil {
			if p := l.roomEntry(r, subject); p != nil {
				return l.playerInfoFor(p, subject, viewer, groupID).Serialize()
			}
		}
		return []byte{}
	}
	if subject == viewer {
		return data
	}
	if p, err := h5.DeserializePlayerInfo(data); err == nil {
		return l.playerInfoFor(p, subject, viewer, groupID).Serialize()
	}
	if p, err := pt.DeserializePlayerInfo(data); err == nil {
		return l.ptPlayerInfoFor(p, data, subject, viewer, groupID)
	}
	// neither a Heroes V nor a Pandora Tomorrow player info: pass it on unchanged
	return data
}

// ptPlayerInfoFor is a Pandora Tomorrow player info as the viewer sees it, by the same rule as Heroes V's:
// with the relay on, the subject's relay address (cleared if it has none yet); with it off, its own
// addresses for the members of its room, and none for anyone else. data is the blob as the game sent it.
//
// "Its room" is the room both are in now, whatever group the message is about: the game sends
// SET_PLAYER_INFO again after joining a room, just before it connects (JOIN_ROOM, then two
// SET_PLAYER_INFO, then GAME_CONNECTED in the captures), and that update goes out lobby-wide.
func (l *Lobby) ptPlayerInfoFor(p *pt.PlayerInfo, data []byte, subject, viewer *client, groupID int) []byte {
	sameRoom := subject.roomID != 0 && subject.roomID == viewer.roomID
	if !p.HasAddrs() {
		return data
	}
	c := *p
	switch {
	case l.Relay != nil:
		// each entry is one of the subject's sockets, and gets the relay address standing for that
		// socket: a reply must come back to the socket that sent, or the game's connection from its
		// second or third socket (the one it joins a match from) never completes
		c.ClearAddrs()
		var any netip.AddrPort
		for i, a := range p.Addrs {
			if a.Port() == 0 {
				continue
			}
			if ra, ok := l.peerAddr(subject, a, viewer.IP); ok {
				c.Addrs[i] = ra
				if !any.IsValid() {
					any = ra
				}
			}
		}
		if any.IsValid() {
			for i, a := range p.Addrs {
				if a.Port() != 0 && c.Addrs[i].Port() == 0 {
					c.Addrs[i] = any
				}
			}
		}
	case sameRoom || inRoom(subject, viewer, groupID):
		return data
	default:
		c.ClearAddrs()
	}
	return c.Serialize()
}

// roomEntry is the subject's entry in the room info, if any.
func (l *Lobby) roomEntry(r *room, subject *client) *h5.PlayerInfo {
	if r.info == nil {
		return nil
	}
	for _, p := range r.info.PlayerInfos {
		if name := string(p.Username); name == subject.username || (subject.typed != "" && name == subject.typed) {
			return p
		}
	}
	return nil
}

// entryOwner finds the room member a room info entry is about.
func (l *Lobby) entryOwner(r *room, p *h5.PlayerInfo) *client {
	name := string(p.Username)
	for _, c := range l.roomMembers(r.id) {
		if c.username == name || (c.typed != "" && c.typed == name) {
			return c
		}
	}
	return nil
}

func (l *Lobby) master(r *room) *client {
	if r.dedicated {
		// its master is the server's name, never a player's: a player who took that name isn't its host
		return nil
	}
	for _, c := range l.roomMembers(r.id) {
		if c.username == r.master {
			return c
		}
	}
	return nil
}

// hostOf is the room's host for the addresses shown to others: its master, or the creator until it has
// joined. A room is announced the moment it is created, before its creator joins it, and that NEW_GROUP
// went out with the host's real addresses (2026-12-04: the other player pinged the host's own address,
// got no answer and never listed the room).
func (l *Lobby) hostOf(r *room) *client {
	if m := l.master(r); m != nil {
		return m
	}
	if r.creator != nil && r.creator.username == r.master {
		return r.creator
	}
	return nil
}

// roomList is the room's data as the viewer sees it, with its group info rebuilt from the room info.
func (l *Lobby) roomList(r *room, viewer *client) dl.Value {
	if r.ptInfo != nil {
		return l.ptRoomList(r, viewer)
	}
	if r.info == nil {
		// opaque room info: as the game sent it, with the host's address
		return r.list(r.groupInfo, r.ip)
	}
	r.groupInfo = r.info.Serialize()
	master := l.master(r)
	inside := viewer != nil && viewer.roomID == r.id
	ip := r.ip
	info := r.info
	switch {
	case l.Relay != nil:
		ip = Placeholder
		info = l.relayView(r, r.info, viewer)
		if master != nil && viewer != nil {
			if master == viewer {
				ip = r.ip
			} else if a, ok := l.peerAddr(master, netip.AddrPortFrom(r.info.HostIP.Addr(), r.info.HostIP.Port), viewer.IP); ok {
				ip = a.Addr().String()
			}
		}
	case inside || (master != nil && master == viewer):
	default:
		ip = Placeholder
		info = r.info.WithoutAddresses()
	}
	return r.list(info.Serialize(), ip)
}

// relayView is a room info as the viewer sees it with the relay on: every player's addresses, the
// host's included, are relay addresses (the viewer's own entry stays as it is).
func (l *Lobby) relayView(r *room, src *h5.RoomInfo, viewer *client) *h5.RoomInfo {
	c := *src
	c.PlayerInfos = make([]*h5.PlayerInfo, len(src.PlayerInfos))
	for i, p := range src.PlayerInfos {
		c.PlayerInfos[i] = l.playerInfoFor(p, l.entryOwner(r, p), viewer, r.id)
	}
	c.HostIP.IP = [4]byte{}
	master := l.hostOf(r)
	if master != nil && viewer != nil {
		if master == viewer {
			c.HostIP = src.HostIP
		} else if a, ok := l.peerAddr(master, netip.AddrPortFrom(src.HostIP.Addr(), src.HostIP.Port), viewer.IP); ok {
			c.HostIP.IP = a.Addr().As4()
			c.HostIP.Port = a.Port()
		}
	}
	return &c
}

// ptRoomList is roomList for a Pandora Tomorrow room. Its room info is the host's blob as the game
// sent it: the host is reached peer-to-peer at the addresses in it, so with the relay off it goes out
// unchanged (r.groupInfo is kept as the host last sent it). With the relay on, everyone but the host
// is shown relay addresses instead.
func (l *Lobby) ptRoomList(r *room, viewer *client) dl.Value {
	master := l.hostOf(r)
	if l.Relay == nil || r.ptInfo == nil || master == nil || master == viewer {
		return r.list(r.groupInfo, r.ip)
	}
	ip := Placeholder
	if viewer != nil {
		if a, ok := l.peerAddr(master, l.ptHostHint(master, r.ptInfo), viewer.IP); ok {
			ip = a.Addr().String()
		}
	}
	return r.list(l.ptRelayBlob(r, r.ptInfo, viewer), ip)
}

// ptRelayBlob is a PT room info as the viewer sees it with the relay on: the host's address, both copies
// of it, is the relay address standing for the host (zeroed if the host has none yet). The room's own
// info is left as it is.
func (l *Lobby) ptRelayBlob(r *room, src *pt.RoomInfo, viewer *client) []byte {
	out := *src
	out.ClearAddr()
	if master := l.hostOf(r); master != nil && viewer != nil {
		if a, ok := l.peerAddr(master, l.ptHostHint(master, src), viewer.IP); ok {
			out.SetAddr(a)
		}
	}
	return out.Serialize()
}

// gameData is GAME_STARTED's data for a viewer: the host's room info, with relay addresses when the
// relay is on (the game puts its own private address in it).
func (l *Lobby) gameData(r *room, data dl.Value, viewer *client) dl.Value {
	b, ok := data.Bin()
	if l.Relay == nil || !ok || len(b) == 0 {
		return data
	}
	if info, err := h5.DeserializeRoomInfo(b); err == nil {
		return dl.B(l.relayView(r, info, viewer).Serialize())
	}
	if info, err := pt.DeserializeRoomInfo(b); err == nil {
		return dl.B(l.ptRelayBlob(r, info, viewer))
	}
	// neither a Heroes V nor a Pandora Tomorrow room info: pass it on unchanged
	return data
}

// memberInfo is the subject's entry in a GROUP_INFO member list (`MemberJoined` struct).
func (l *Lobby) memberInfo(subject, viewer *client, groupID int) dl.Value {
	ip, alt := l.memberAddrs(subject, viewer, groupID)
	visitor := "0"
	if subject.visitor {
		visitor = "1"
	}
	return dl.L(dl.S(gsm.Cap(shownName(subject, viewer), MemberNameSize)), dl.S(visitor), dl.S(ip), dl.S(alt),
		dl.B(l.memberData(subject, viewer, groupID)), dl.Strs(strconv.Itoa(groupID)), dl.S("-1"),
		dl.S(strconv.Itoa(l.status(groupID))))
}

func (l *Lobby) status(groupID int) int {
	if l.findRoom(groupID) != nil {
		return statusGameConnected
	}
	return statusNone
}

// memberJoin is MEMBER_JOIN data of the subject for the viewer.
func (l *Lobby) memberJoin(subject, viewer *client, groupID int) dl.List {
	ip, alt := l.memberAddrs(subject, viewer, groupID)
	visitor := "0"
	if subject.visitor {
		visitor = "1"
	}
	return dl.List{dl.S(gsm.Cap(shownName(subject, viewer), MemberNameSize)), dl.S(visitor), dl.S(strconv.Itoa(groupID)),
		dl.S(ip), dl.S(alt), dl.B(l.memberData(subject, viewer, groupID)), dl.S(strconv.Itoa(l.status(groupID)))}
}

// sendGroupInfo sends GROUP_INFO of a lobby (its rooms and members) or a room (its data and members).
func (l *Lobby) sendGroupInfo(c *client, groupID, flags int) {
	var data dl.Value
	var children []dl.Value
	var members []*client
	if r := l.findRoom(groupID); r != nil {
		data = l.roomList(r, c)
		members = l.roomMembers(groupID)
	} else {
		data = dl.L()
		for _, r := range l.rooms {
			if r.parentID == groupID {
				children = append(children, l.roomList(r, c))
			}
		}
		members = l.lobbyMembers(groupID)
	}
	list := make([]dl.Value, len(members))
	for i, m := range members {
		list[i] = l.memberInfo(m, c, groupID)
	}
	if r := l.findRoom(groupID); r != nil {
		if host, ok := l.dedicatedHost(r); ok {
			list = append(list, host)
		}
	}
	l.send(c, gsm.LobbyGroupInfo, dl.List{dl.S(strconv.Itoa(groupID)), dl.S(strconv.Itoa(flags)), data,
		dl.L(children...), dl.L(list...)})
}

// sendRoomUpdate sends the room data (members come with MEMBER_JOIN/MEMBER_LEAVE) to its lobby's
// players who are not in another room.
func (l *Lobby) sendRoomUpdate(r *room, exclude *client) {
	for _, m := range l.lobbyMembers(r.parentID) {
		if m != exclude && (m.roomID == 0 || m.roomID == r.id) {
			l.send(m, gsm.LobbyGroupInfo, dl.List{dl.S(strconv.Itoa(r.id)), dl.S(strconv.Itoa(LSMGroupInfo)),
				l.roomList(r, m), dl.L(), dl.L()})
		}
	}
}

func (l *Lobby) sendMemberJoin(c *client, groupID int, members []*client) {
	for _, m := range members {
		if m != c {
			l.send(m, gsm.LobbyMemberJoin, l.memberJoin(c, m, groupID))
		}
	}
}

func (l *Lobby) sendMemberLeave(c *client, groupID int, members []*client) {
	for _, m := range members {
		if m != c {
			l.send(m, gsm.LobbyMemberLeave, dl.List{dl.S(c.username), dl.S(strconv.Itoa(groupID))})
		}
	}
}

// joinRoomMembers runs after the join reply: the room's members (the player included) to the player,
// the player to the members.
func (l *Lobby) joinRoomMembers(c *client, r *room) {
	for _, m := range l.roomMembers(r.id) {
		l.send(c, gsm.LobbyMemberJoin, l.memberJoin(m, c, r.id))
	}
	l.sendMemberJoin(c, r.id, l.roomMembers(r.id))
	l.sendRoomUpdate(r, c)
	l.dedicatedJoined(c, r)
}

// roomChanged tells RoomChanged that the client joined or left a room.
func (l *Lobby) roomChanged(c *client) {
	if l.RoomChanged != nil && c.username != "" {
		go l.RoomChanged(c.username)
	}
}

// leaveRoom removes the client from its room; the room goes away with its master or last player.
func (l *Lobby) leaveRoom(c *client) {
	r := l.findRoom(c.roomID)
	if c.roomID != 0 {
		l.roomChanged(c)
	}
	c.roomID = 0
	if r == nil {
		return
	}
	if c.visitor {
		r.nbVisitors = max(0, r.nbVisitors-1)
	} else {
		r.nbPlayers = max(0, r.nbPlayers-1)
	}
	if r.dedicated {
		how := "left"
		if c.gone {
			how = "dropped (connection closed)"
		}
		l.Log.Infof("dedicated room %d: %s %s, %d/%d players", r.id, c.username, how, r.nbPlayers, r.maxPlayers)
	}
	c.visitor = false
	l.logEarlyLeave(r, c)
	if since := time.Since(r.started); !r.started.IsZero() && since < LeaveAfterStart && r.master != c.username {
		cause := l.leaveCause(r, c)
		if cause != "" {
			cause = "; " + cause
		}
		l.Log.Warnf("%s left room %d %v after its match started: the host dropped it or it backed out "+
			"(its relay connections: %s)%s", c.username, r.id, since.Round(100*time.Millisecond), l.connections(c), cause)
	}
	remaining := l.roomMembers(r.id)
	if !r.dedicated && (r.master == c.username || len(remaining) == 0) {
		l.closeRoom(r, remaining)
		return
	}
	r.noteLeft(c.username)
	l.sendMemberLeave(c, r.id, remaining)
	l.sendRoomUpdate(r, nil)
}

// logEarlyLeave logs a JOIN line for a player leaving a room within LeaveAfterJoin of joining it, before
// any match started since the join: whether the host answered it, so a failed join shows in the log.
func (l *Lobby) logEarlyLeave(r *room, c *client) {
	ra, ok := l.Relay.(relayAnswered)
	since := time.Since(c.joinedAt)
	if !ok || r.dedicated || l.directRoom(r) || c.joinedAt.IsZero() || r.master == c.username || since >= LeaveAfterJoin || r.started.After(c.joinedAt) {
		return
	}
	var host *client
	for _, m := range l.clients {
		if m.username == r.master {
			host = m
		}
	}
	if host == nil {
		return
	}
	answered, known := false, false
	if ro, ok := l.Relay.(relayOwnerReports); ok && c.username != "" {
		answered, known = ro.HostAnsweredFor(c.username, c.IP, host.IP, c.joinedAt)
	} else {
		answered, known = ra.HostAnswered(c.IP, host.IP, c.joinedAt)
	}
	switch {
	case !known:
		return
	case answered:
		l.Log.Infof("JOIN: %s left room %d %v after joining it; the host %s answered it (got in)",
			c.username, r.id, since.Round(100*time.Millisecond), r.master)
	default:
		l.Log.Warnf("JOIN: %s left room %d %v after joining it; the host %s never answered any of its sockets "+
			"(join failed; its relay connections: %s)", c.username, r.id, since.Round(100*time.Millisecond),
			r.master, l.connections(c))
	}
}

// closeRoom removes a room; its remaining members are back in the lobby, which is told.
func (l *Lobby) closeRoom(r *room, remaining []*client) {
	for i, o := range l.rooms {
		if o == r {
			l.rooms = append(l.rooms[:i], l.rooms[i+1:]...)
			break
		}
	}
	for _, m := range remaining {
		m.roomID = 0
		l.roomChanged(m)
	}
	for _, m := range l.lobbyMembers(r.parentID) {
		l.send(m, gsm.LobbyGroupRemove, dl.List{dl.S(strconv.Itoa(r.id))})
	}
	l.Log.Infof("room %d closed", r.id)
}

// closeUnjoined closes the rooms the client created but isn't in. The game joins its room right after
// creating it, and leaveRoom closes a room only for a member, so these would stay for good.
func (l *Lobby) closeUnjoined(c *client) {
	for _, r := range slices.Clone(l.rooms) {
		if r.creator == c && r.id != c.roomID {
			l.closeRoom(r, l.roomMembers(r.id))
		}
	}
}

// leaveLobby removes the client from its lobby (and room).
func (l *Lobby) leaveLobby(c *client) {
	l.leaveRoom(c)
	id := c.lobbyID
	c.lobbyID = 0
	if id != 0 {
		l.sendMemberLeave(c, id, l.lobbyMembers(id))
	}
}

// announceWindow is how long after a player left its room the host may still announce it.
const announceWindow = time.Minute

// maxLeft caps the players a room remembers as having left.
const maxLeft = 2 * MaxRoomMembers

// noteLeft remembers that the player left the room, for the host's announcement.
func (r *room) noteLeft(name string) {
	now := time.Now()
	if r.left == nil {
		r.left = map[string]time.Time{}
	}
	for n, at := range r.left {
		if now.Sub(at) > announceWindow || len(r.left) >= maxLeft {
			delete(r.left, n)
		}
	}
	r.left[name] = now
}

// roomChannel is the IRC channel of a group, #LobbyGrp<lobby server id>.<group id>.
var roomChannel = regexp.MustCompile(`^#LobbyGrp[0-9]+\.([0-9]+)$`)

// Announces reports whether the game of nick may post the chat announcement text (without its type
// digit) in an IRC channel, besides the ones about itself. A room's host announces the players joining
// and leaving its room in the room's channel ("bob has joined the game", "bob has left the game"), in
// the game's language, starting with the player's name as the host was told it; the players don't
// announce each other. So the host of the room may announce the room's members, and the players who
// left it in the last minute; nobody else may announce anyone.
func (l *Lobby) Announces(nick, channel, text string) bool {
	m := roomChannel.FindStringSubmatch(channel)
	if m == nil {
		return false
	}
	id, err := strconv.Atoi(m[1])
	if err != nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.findRoom(id)
	if r == nil {
		return false
	}
	host := l.master(r)
	if host == nil || !strings.EqualFold(host.username, nick) {
		return false
	}
	about := func(name string) bool {
		return name != "" && strings.HasPrefix(text, gsm.Cap(name, MemberNameSize)+" ")
	}
	for _, c := range l.roomMembers(id) {
		if about(c.username) {
			return true
		}
	}
	for name, at := range r.left {
		if time.Since(at) <= announceWindow && about(name) {
			return true
		}
	}
	return false
}

// Peers reports whether two player addresses are in the same room, or played a game together
// recently; the relay forwards only between such players.
func (l *Lobby) Peers(a, b string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, r := range l.rooms {
		hasA, hasB := false, false
		for _, m := range l.roomMembers(r.id) {
			hasA = hasA || m.IP == a
			hasB = hasB || m.IP == b
		}
		if hasA && hasB {
			return true
		}
	}
	kept := l.games[:0]
	found := false
	for _, g := range l.games {
		if now.Before(g.until) {
			kept = append(kept, g)
			found = found || (g.ips[a] && g.ips[b])
		}
	}
	l.games = kept
	return found
}

// gameLinger is how long the players of a started game may still reach each other through the relay
// after leaving their room, while their match goes on.
const gameLinger = 6 * time.Hour

// noteGame records a started game's players for the relay. l.mu is held.
func (l *Lobby) noteGame(r *room) {
	g := &game{ips: map[string]bool{}, until: time.Now().Add(gameLinger)}
	for _, m := range l.roomMembers(r.id) {
		g.ips[m.IP] = true
	}
	l.games = append(l.games, g)
}

// endGame forgets the started games with the client's address. l.mu is held.
func (l *Lobby) endGame(c *client) {
	kept := l.games[:0]
	for _, g := range l.games {
		if !g.ips[c.IP] {
			kept = append(kept, g)
		}
	}
	l.games = kept
}
