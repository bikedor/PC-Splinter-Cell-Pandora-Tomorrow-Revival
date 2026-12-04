package pt

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// PlayerInfoSize is the size of Pandora Tomorrow's player info, the data its game sets with
// SET_PLAYER_INFO (lobby message 42) after the ladder query.
//
// Layout (offsets in bytes; checked against every blob in the captured logs, from two PCs):
//
//	 0  unknown, zero in every capture              24
//	24  unknown (0x62 0 0 0, 0x0f, then 0x55 x15)  20 (all zero in some captures, with or without addresses)
//	44  address 1: ip string[16], ip BE u32, port BE u16, 2 more bytes   (24-byte entry)
//	68  address 2: same layout
//	92  address 3: same layout
//
// The three entries are the player's own sockets (its LAN address and three consecutive ports): the game
// fills them from its local interface and port table (shadowstrike_static_retail.exe, FUN_10A6C5E0 and
// FUN_10A6F4C0), the same 24-byte slot layout as the room info's addresses. The ip string may carry junk
// after its terminator, and the last two bytes of an entry vary; both are kept unless the entry is
// rewritten.
const PlayerInfoSize = 116

// playerEntries are the offsets of the three address entries.
var playerEntries = [3]int{44, 68, 92}

// PlayerInfo is a Pandora Tomorrow player info.
type PlayerInfo struct {
	raw [PlayerInfoSize]byte
	// Addrs are the three addresses as read (or as set); a zero one has no address.
	Addrs [3]netip.AddrPort
}

// DeserializePlayerInfo reads a player info. It fails for anything that isn't a Pandora Tomorrow one.
func DeserializePlayerInfo(buf []byte) (*PlayerInfo, error) {
	if len(buf) != PlayerInfoSize {
		return nil, fmt.Errorf("pt player info: expected %d bytes, got %d", PlayerInfoSize, len(buf))
	}
	p := &PlayerInfo{}
	copy(p.raw[:], buf)
	for i, off := range playerEntries {
		var ip [4]byte
		copy(ip[:], buf[off+16:off+20])
		p.Addrs[i] = netip.AddrPortFrom(netip.AddrFrom4(ip), binary.BigEndian.Uint16(buf[off+20:off+22]))
	}
	return p, nil
}

// HasAddrs reports whether any entry holds an address (the game sends the blob before its NAT check too,
// with all three empty).
func (p *PlayerInfo) HasAddrs() bool {
	for _, a := range p.Addrs {
		if a.Addr() != netip.IPv4Unspecified() || a.Port() != 0 {
			return true
		}
	}
	return false
}

// SetAll gives every entry the same address (what a relay does: the player is reachable at one address).
func (p *PlayerInfo) SetAll(a netip.AddrPort) {
	for i := range p.Addrs {
		p.Addrs[i] = a
	}
}

// ClearAddrs empties every entry.
func (p *PlayerInfo) ClearAddrs() { p.SetAll(netip.AddrPortFrom(netip.IPv4Unspecified(), 0)) }

// Serialize is the blob with the current addresses. An entry whose address is unchanged keeps its bytes
// exactly as read.
func (p *PlayerInfo) Serialize() []byte {
	out := p.raw
	for i, off := range playerEntries {
		var ip [4]byte
		copy(ip[:], p.raw[off+16:off+20])
		was := netip.AddrPortFrom(netip.AddrFrom4(ip), binary.BigEndian.Uint16(p.raw[off+20:off+22]))
		if was == p.Addrs[i] {
			continue
		}
		a := p.Addrs[i].Addr()
		ip4 := [4]byte{}
		if a.Is4() {
			ip4 = a.As4()
		}
		putAddr(out[off:off+24], ip4, p.Addrs[i].Port())
	}
	return out[:]
}
