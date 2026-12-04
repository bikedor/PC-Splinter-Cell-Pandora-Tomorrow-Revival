package gsm

import (
	"encoding/binary"
	"os"
	"strconv"
	"unicode/utf8"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
)

// Result codes as the game writes them in LOBBY_MSG and PROXY_HANDLER replies.
const (
	ResultSuccess = "38" // GSSUCCESS
	ResultFail    = "39" // GSFAIL
)

// TypeByte is the 1-byte binary holding a request type, field 0 of router-style replies.
func TypeByte(t Type) dl.Value { return dl.B([]byte{byte(t)}) }

// U32 is a 4-byte little-endian binary.
func U32(v uint32) dl.Value { return dl.B(binary.LittleEndian.AppendUint32(nil, v)) }

// Success is a router-style success reply: GSSUCCESS [request type, data...] (0x00428ea0).
func Success(req *Message, data ...dl.Value) *Message {
	return Reply(req, GSSUCCESS, append(dl.List{TypeByte(req.Header.Type)}, data...))
}

// Fail is a router-style refusal: GSFAIL [request type, [reason (u32 LE)]].
func Fail(req *Message, reason uint32) *Message {
	return Reply(req, GSFAIL, dl.List{TypeByte(req.Header.Type), dl.L(U32(reason))})
}

// StillAlive answers a keepalive with an empty one. The game sends one after 30 s of its own silence and
// drops the connection when nothing arrives from the server for 105 s.
func StillAlive(req *Message) *Message {
	return Reply(req, STILLALIVE, nil)
}

// PlayerInfoSizes are the game's buffers for the PLAYERINFO strings, terminator included (0x0042a990).
var PlayerInfoSizes = [7]int{12, 16, 36, 36, 68, 132, 132}

// UsernameSize is the game's username buffer in the proxy JOINWAITMODULE reply (0x0043f450).
const UsernameSize = 16

// PlayerInfo answers PLAYERINFO: [b'\x13', [nick, real name, five placeholders]], each cut to the
// game's fixed buffer.
func PlayerInfo(req *Message, user string) *Message {
	fields := []string{user, user, "findme3", "findme4", "findme5", "findme6", "findme7"}
	for i, f := range fields {
		fields[i] = Cap(f, PlayerInfoSizes[i])
	}
	return Success(req, dl.Strs(fields...))
}

// JoinWaitModule answers the router's JOINWAITMODULE: [b']', [ip, port (u32 LE)]].
func JoinWaitModule(req *Message, ip string, port int) *Message {
	return Success(req, dl.L(dl.S(ip), U32(uint32(port))))
}

// ProxyJoinWaitModule answers the proxy's JOINWAITMODULE: [b']', [user, ip, port]].
func ProxyJoinWaitModule(req *Message, user, ip string, port int) *Message {
	return Success(req, dl.L(dl.S(Cap(user, UsernameSize)), dl.S(ip), dl.S(strconv.Itoa(port))))
}

// Friend statuses of UPDATEFRIEND. The game keeps (status == 1) per friend (0x00b210f0) and draws such a
// friend disabled (0x009d7610); 10 marks a friend in a room, which enables Join (same as Chaos Theory).
//
// Pandora Tomorrow PC shows a friend sent status 0 or 2 as offline, 8 as online and 10 as playing (LAN
// tests: 2 drew "Status OffLine", 8 the online icon). 10 is flags 0x08 | 0x02 (online, in a game).
// UBIGS_FRIEND_ONLINE, UBIGS_FRIEND_OFFLINE and UBIGS_FRIEND_JOINABLE change the values for testing.
var (
	FriendOnline   = envStatus("UBIGS_FRIEND_ONLINE", 8)
	FriendOffline  = envStatus("UBIGS_FRIEND_OFFLINE", 1)
	FriendJoinable = envStatus("UBIGS_FRIEND_JOINABLE", 10)
)

func envStatus(name string, def uint32) uint32 {
	if v, err := strconv.ParseUint(os.Getenv(name), 0, 32); err == nil {
		return uint32(v)
	}
	return def
}

// UpdateFriend is the UPDATEFRIEND notification [name, status, mood, ?, ?, game] (0x00428c60). game is the
// game id the friend is playing: the game shows a friend as playing it (and offers Join and Invite) only
// when it equals its own id, so it is empty for an offline friend.
func UpdateFriend(name string, status uint32, game string) *Message {
	return Notification(UPDATEFRIEND, PartyRouter, PartyPlayer,
		dl.List{dl.S(name), U32(status), dl.S(""), U32(0), U32(0), dl.S(game)})
}

// LobbyReply is a LOBBY_MSG reply or notification payload: [result, [subtype, data...]].
func LobbyReply(req *Message, data dl.List) *Message {
	return Reply(req, LOBBY_MSG, data)
}

// LobbyResult is the plain success reply [38, [subtype]], echoing the request's subtype field.
func LobbyResult(req *Message) *Message {
	return LobbyReply(req, dl.List{dl.S(ResultSuccess), dl.L(req.Data[0])})
}

// LobbyGroup is the success reply about a group: [38, [subtype, [group id]]], echoing the request's fields.
func LobbyGroup(req *Message) *Message {
	group, _ := req.Data.List(1)
	return LobbyReply(req, dl.List{dl.S(ResultSuccess), dl.L(req.Data[0], dl.L(group[0]))})
}

// Lobby server error codes (GSLE_ERRORLOBBYSRV_*), the reason of a refused LOBBY_MSG request. The game
// names each code (0x00b01ae0) and shows the text of that name from its MatchMakerErrors table; for a
// code without one it shows "Operation failed. Error occured in ubi.com Service <service>. Error code
// <reason>".
const (
	LobbyErrUnknown          = 0x00
	LobbyErrGroupNotExist    = 0x01
	LobbyErrNoMoreMembers    = 0x07 // "The game you're trying to enter is full."
	LobbyErrNotMaster        = 0x0d
	LobbyErrCreateNotAllowed = 0x18
)

// LobbyNameSize is the game's buffer for the room name in a CREATE_ROOM reply, terminator included
// (0x00424d40).
const LobbyNameSize = 36

// LobbyFail is the refusal of a LOBBY_MSG request: [39, [subtype, [reason, echo]]]. The game reads the
// reason first (0x00420a20), then echo: the group id the request was about for most requests (index 1
// once the result isn't 38), the room name for CREATE_ROOM (0x00422500). A decoder that finds a field
// missing drops the reply, and the game would wait for it for good.
func LobbyFail(req *Message, reason int, echo string) *Message {
	return LobbyReply(req, dl.List{dl.S(ResultFail),
		dl.L(req.Data[0], dl.Strs(strconv.Itoa(reason), echo))})
}

// LobbyNotification is a LOBBY_MSG notification from the lobby server: [subtype, data].
func LobbyNotification(sub LobbyMsg, data dl.List) *Message {
	return Notification(LOBBY_MSG, PartyServer, PartyPlayer, dl.List{dl.S(strconv.Itoa(int(sub))), dl.L(data...)})
}

// Cap cuts text so it plus a terminator fits a size-byte buffer of the game, on a UTF-8 character
// boundary when the text is UTF-8.
func Cap(text string, size int) string {
	if len(text) < size {
		return text
	}
	return CutBytes(text, size-1)
}

// CutBytes cuts text to at most n bytes. UTF-8 text is cut on a character boundary; other text (the
// game's own code page) is cut at the byte.
func CutBytes(text string, n int) string {
	if len(text) <= n {
		return text
	}
	cut := text[:n]
	if utf8.ValidString(text) {
		for len(cut) > 0 && !utf8.ValidString(cut) {
			cut = cut[:len(cut)-1]
		}
	}
	return cut
}
