// Package pt decodes and re-encodes the Pandora Tomorrow PC room info blob
// (the binary blob sent in CREATE_ROOM / LOBBY_MSG 12, field index 6).
//
// Structure (160 bytes, all offsets decimal):
//
//	[000+04] flags1        uint32 LE  – always 0 in observed traffic
//	[004+04] game_type     uint32 LE  – 1 = Spy vs Merc, observed
//	[008+08] unk1          8 bytes    – zeros observed
//	[016+04] unk2          uint32 LE  – 1 observed
//	[020+12] unk3          12 bytes   – zeros observed
//	[032+32] map_id        [32]byte   – null-padded ASCII, e.g. "WAR06"
//	[064+32] map_name      [32]byte   – null-padded ASCII, e.g. "Warehouse"
//	[096+16] host_ip_str1  [16]byte   – null-padded ASCII dotted-decimal host IP
//	[112+04] host_ip_be    [4]byte    – host IPv4 big-endian
//	[116+02] host_port_be  uint16 BE  – host UDP game port (e.g. 8888)
//	[118+02] pad1          [2]byte    – zeros observed
//	[120+16] host_ip_str2  [16]byte   – same host IP string repeated (LAN copy)
//	[136+04] host_ip_be2   [4]byte    – same host IP, big-endian
//	[140+02] host_port_be2 uint16 BE  – same port
//	[142+18] trailing      [18]byte   – game-set options; not rewritten
package pt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// RoomInfoSize is the fixed byte length of a Pandora Tomorrow room info blob.
const RoomInfoSize = 160

// RoomInfo is the decoded Pandora Tomorrow room info blob.
type RoomInfo struct {
	// raw is the full 160-byte blob; we rewrite only the IP/port fields.
	raw [RoomInfoSize]byte

	// HostIP is the host's IPv4 address (big-endian in the blob).
	HostIP [4]byte
	// HostPort is the host's UDP game port (big-endian in the blob).
	HostPort uint16
}

// MapID returns the null-terminated map ID string (e.g. "WAR06").
func (r *RoomInfo) MapID() string {
	return nullStr(r.raw[32:64])
}

// MapName returns the null-terminated map display name (e.g. "Warehouse").
func (r *RoomInfo) MapName() string {
	return nullStr(r.raw[64:96])
}

// Addr returns the host's address as a netip.AddrPort.
func (r *RoomInfo) Addr() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4(r.HostIP), r.HostPort)
}

// DeserializeRoomInfo parses a 160-byte Pandora Tomorrow room info blob.
// It returns an error if the buffer is not exactly RoomInfoSize bytes.
func DeserializeRoomInfo(buf []byte) (*RoomInfo, error) {
	if len(buf) != RoomInfoSize {
		return nil, fmt.Errorf("pt room info: expected %d bytes, got %d", RoomInfoSize, len(buf))
	}
	r := &RoomInfo{}
	copy(r.raw[:], buf)
	copy(r.HostIP[:], buf[112:116])
	r.HostPort = binary.BigEndian.Uint16(buf[116:118])
	if r.HostIP == ([4]byte{}) {
		return nil, errors.New("pt room info: host IP is zero")
	}
	return r, nil
}

// Serialize returns the 160-byte blob with the host IP and port rewritten
// to the current values of HostIP and HostPort.
func (r *RoomInfo) Serialize() []byte {
	out := r.raw

	// Rewrite host_ip_be (offset 112) and host_port_be (offset 116)
	copy(out[112:116], r.HostIP[:])
	binary.BigEndian.PutUint16(out[116:118], r.HostPort)

	// Rewrite host_ip_str1 (offset 96, 16 bytes null-padded)
	writeNullStr(out[96:112], r.ipString())

	// Rewrite host_ip_str2 (offset 120, 16 bytes null-padded) and host_ip_be2/port2
	writeNullStr(out[120:136], r.ipString())
	copy(out[136:140], r.HostIP[:])
	binary.BigEndian.PutUint16(out[140:142], r.HostPort)

	return out[:]
}

// ipString returns the dotted-decimal representation of HostIP.
func (r *RoomInfo) ipString() string {
	return netip.AddrFrom4(r.HostIP).String()
}

func nullStr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func writeNullStr(dst []byte, s string) {
	for i := range dst {
		dst[i] = 0
	}
	n := len(s)
	if n > len(dst)-1 {
		n = len(dst) - 1
	}
	copy(dst[:n], s)
}
