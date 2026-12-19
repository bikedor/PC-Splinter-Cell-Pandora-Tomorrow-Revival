// Package pt reads Pandora Tomorrow's room info, the 160-byte blob its host sends in CREATE_ROOM (and
// GROUP_CONFIG_UPDATE_RES, and GAME_STARTED's data).
//
// Layout (offsets in bytes; checked against a blob captured from a real host and against the game's
// own address handling in shadowstrike_static_retail.exe, 10A6EE00-10A6F4C0):
//
//	  0  flags                                   4
//	  4  game type (LE)                          4
//	  8  unknown                                 8
//	 16  unknown (LE)                            4
//	 20  unknown                                12
//	 32  map id, null padded                    32
//	 64  map name, null padded                  32
//	 96  address 1: ip string[16], ip BE u32, port BE u16, pad   (24-byte entry)
//	120  address 2: same layout                                  (24-byte entry)
//	144  game options                           16
//
// The game's two address entries are 24 bytes apart (the same stride as its NAT result slots). Its
// connect code (FUN_10A6F370) uses the second entry (the public address, from the NAT service) unless
// that public IP equals its own and the first entry's IP lies in one of its local subnets, in which case
// it connects to the first (private) one. So a relay must replace both, or a player on a 192.168.x.x
// network may be sent to someone else's LAN host.
package pt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// RoomInfoSize is the size of the blob.
const RoomInfoSize = 160

// Offsets of the two address entries.
const (
	offLocal  = 96  // address 1 (private)
	offPublic = 120 // address 2 (public)
)

// RoomInfo is a Pandora Tomorrow room info.
type RoomInfo struct {
	raw [RoomInfoSize]byte
	// Private (address 1) and public (address 2) address of the host
	LocalIP    [4]byte
	LocalPort  uint16
	PublicIP   [4]byte
	PublicPort uint16
}

// MapID is the map's id (WAR06, ...).
func (r *RoomInfo) MapID() string { return nullStr(r.raw[32:64]) }

// MapName is the map's name.
func (r *RoomInfo) MapName() string { return nullStr(r.raw[64:96]) }

// Addr is the address other players connect to: the public one, or the private one if there is no
// public one.
func (r *RoomInfo) Addr() netip.AddrPort {
	if r.PublicIP != ([4]byte{}) {
		return netip.AddrPortFrom(netip.AddrFrom4(r.PublicIP), r.PublicPort)
	}
	return netip.AddrPortFrom(netip.AddrFrom4(r.LocalIP), r.LocalPort)
}

// SetAddr replaces both addresses (what a relay does: the host is reachable at one address only).
func (r *RoomInfo) SetAddr(a netip.AddrPort) {
	r.LocalIP, r.PublicIP = a.Addr().As4(), a.Addr().As4()
	r.LocalPort, r.PublicPort = a.Port(), a.Port()
}

// ClearAddr zeroes both addresses.
func (r *RoomInfo) ClearAddr() {
	r.LocalIP, r.PublicIP = [4]byte{}, [4]byte{}
	r.LocalPort, r.PublicPort = 0, 0
}

// DeserializeRoomInfo reads a room info. It fails for anything that isn't a Pandora Tomorrow one
// (Heroes V's is variable-sized).
func DeserializeRoomInfo(buf []byte) (*RoomInfo, error) {
	if len(buf) != RoomInfoSize {
		return nil, fmt.Errorf("pt room info: expected %d bytes, got %d", RoomInfoSize, len(buf))
	}
	r := &RoomInfo{}
	copy(r.raw[:], buf)
	copy(r.LocalIP[:], buf[offLocal+16:offLocal+20])
	r.LocalPort = binary.BigEndian.Uint16(buf[offLocal+20 : offLocal+22])
	copy(r.PublicIP[:], buf[offPublic+16:offPublic+20])
	r.PublicPort = binary.BigEndian.Uint16(buf[offPublic+20 : offPublic+22])
	if r.LocalIP == ([4]byte{}) && r.PublicIP == ([4]byte{}) {
		return nil, errors.New("pt room info: no host address")
	}
	return r, nil
}

// GameType is the room's game mode (offset 4, LE): 1 Extraction, 2 Sabotage, 3 Neutralization. The game
// writes its MatchInfo game mode here (host struct +0x610, map id +0x62C, map name +0x64C) and the server
// list's Game Mode column reads it.
func (r *RoomInfo) GameType() uint32 { return binary.LittleEndian.Uint32(r.raw[4:8]) }

// SetGameType sets the room's game mode (offset 4).
func (r *RoomInfo) SetGameType(v uint32) { binary.LittleEndian.PutUint32(r.raw[4:8], v) }

// Serialize is the blob with the current addresses; everything else is as it was read.
func (r *RoomInfo) Serialize() []byte {
	out := r.raw
	putAddr(out[offLocal:offLocal+24], r.LocalIP, r.LocalPort)
	putAddr(out[offPublic:offPublic+24], r.PublicIP, r.PublicPort)
	return out[:]
}

// putAddr writes an address entry: the IP as text (16 bytes), then big-endian IP and port.
func putAddr(dst []byte, ip [4]byte, port uint16) {
	for i := 0; i < 16; i++ {
		dst[i] = 0
	}
	if ip != ([4]byte{}) {
		copy(dst[:15], netip.AddrFrom4(ip).String())
	}
	copy(dst[16:20], ip[:])
	binary.BigEndian.PutUint16(dst[20:22], port)
}

func nullStr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
