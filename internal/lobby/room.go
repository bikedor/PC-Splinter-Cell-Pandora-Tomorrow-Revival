package lobby

import (
	"strconv"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/dl"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/h5"
	"github.com/DigitalCyberSoft/ubi-gs-go/internal/pt"
)

// Lobby service masks (group config flags).
const (
	LSMPrivate        = 0x1
	LSMGroupInfo      = 0x40
	LSMGroupMembers   = 0x80
	LSMChildGroupInfo = 0x100
	LSMAllInfo        = LSMGroupInfo | LSMGroupMembers | LSMChildGroupInfo
)

// Room update flags of GROUP_CONFIG_UPDATE_RES.
const (
	updateDSFlags      = 0x2 | 0x4 | 0x200 // open, score submission, dedicated server: a dsFlags value first
	updateMaxPlayers   = 0x8
	updateMaxVisitors  = 0x10
	updatePassword     = 0x20
	updateGroupInfo    = 0x40
	updateAltGroupInfo = 0x400
)

// Player statuses in member data.
const (
	statusNone          = 0
	statusGameConnected = 2
)

// groupTypeUbiP2P is the group type of a Heroes V room.
const groupTypeUbiP2P = 7

// room is a game room (a group under a lobby).
type room struct {
	id          int
	parentID    int
	name        dl.Value
	gameTitle   dl.Value
	eventID     int
	maxPlayers  int
	maxVisitors int
	groupInfo   []byte
	password    dl.Value
	gameVersion dl.Value
	gsVersion   dl.Value
	altInfo     dl.Value
	master      string
	nbPlayers   int
	nbVisitors  int
	// ip is the host's address (its lobby connection)
	ip string
	// creator is the connection that created the room; it joins the room next
	creator *client
	config  int
	info    *h5.RoomInfo
	// ptInfo is non-nil when this is a Pandora Tomorrow room (uses a different blob format from Heroes V)
	ptInfo *pt.RoomInfo
	// matchID is the rated match being played, 0 for none
	matchID int
	// started is when the match being played started, zero once it finished (for the leave-after-start log)
	started time.Time
	// ready is each member's state at the match start (READY, LATE, NOT READY: see Relay.Readiness)
	ready map[string]string
	// left are the names of the players who left the room lately (the host announces them), and when
	left map[string]time.Time
	// dedicated: a dedicated server's room the lobby server keeps open itself (see Dedicated); it has no
	// master connection and stays open when its players leave
	dedicated bool
	ded       *Dedicated // the dedicated server's entry, for a dedicated room
}

// list is the room's group data (`RoomInfo` struct) with the given group info and address.
func (r *room) list(groupInfo []byte, ip string) dl.Value {
	return dl.L(
		dl.S(strconv.Itoa(groupTypeUbiP2P)),
		r.name,
		dl.S(strconv.Itoa(r.id)),
		dl.S("1"),
		dl.S(strconv.Itoa(r.parentID)),
		dl.S(strconv.Itoa(r.config)),
		dl.S("1"),
		dl.S(r.master),
		dl.S(""),
		r.gameTitle, // the game hides rooms of other titles
		dl.B(groupInfo),
		dl.S(strconv.Itoa(r.eventID)),
		dl.S(strconv.Itoa(r.maxPlayers+r.hostSlot())),
		dl.S(strconv.Itoa(r.nbPlayers+r.hostSlot())),
		dl.S(strconv.Itoa(r.maxVisitors)),
		dl.S(strconv.Itoa(r.nbVisitors)),
		r.gameVersion,
		r.gsVersion,
		dl.S(ip),
		dl.S(""),
	)
}

// hostSlot is the slot a dedicated room's server takes in the counts shown in the list, as a real
// dedicated host counts itself: Pandora Tomorrow lists a room only if its player count isn't 0, and the
// client's DLL takes the 1 off again for rooms with the dedicated marker. Joins are still limited to
// maxPlayers real players.
func (r *room) hostSlot() int {
	if r.dedicated {
		return 1
	}
	return 0
}
