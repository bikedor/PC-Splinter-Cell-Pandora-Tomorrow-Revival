package pt

import (
	"net/netip"
	"testing"
)

// capturedBlob is the room info blob observed in a real PT session (192.168.1.113, port 8888).
// Exactly 160 bytes.
var capturedBlob = []byte{
	0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	// [032] map_id: WAR06 (32 bytes, null-padded)
	0x57, 0x41, 0x52, 0x30, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	// [064] map_name: Warehouse (32 bytes, null-padded)
	0x57, 0x61, 0x72, 0x65, 0x68, 0x6f, 0x75, 0x73, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	// [096] host_ip_str1: "192.168.1.113\0\0\0" (16 bytes)
	0x31, 0x39, 0x32, 0x2e, 0x31, 0x36, 0x38, 0x2e, 0x31, 0x2e, 0x31, 0x31, 0x33, 0x00, 0x00, 0x00,
	// [112] host_ip_be: c0 a8 01 71 | [116] host_port_be: 22 b8 (8888) | [118] pad: 00 00
	// [120] host_ip_str2: "192.168.1.113\0\0\0" (16 bytes, overlaps due to no pad gap in real data)
	0xc0, 0xa8, 0x01, 0x71, 0x22, 0xb8, 0x00, 0x00, 0x31, 0x39, 0x32, 0x2e, 0x31, 0x36, 0x38, 0x2e,
	// [128..135] rest of host_ip_str2 + null padding
	0x31, 0x2e, 0x31, 0x31, 0x33, 0x00, 0x00, 0x00,
	// [136] host_ip_be2: c0 a8 01 71 | [140] host_port_be2: 22 b8 | [142] trailing 18 bytes
	0xc0, 0xa8, 0x01, 0x71, 0x22, 0xb8, 0x00, 0x3f,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00,
}

func TestDeserialize(t *testing.T) {
	r, err := DeserializeRoomInfo(capturedBlob)
	if err != nil {
		t.Fatalf("DeserializeRoomInfo: %v", err)
	}
	if r.MapID() != "WAR06" {
		t.Errorf("MapID: got %q, want WAR06", r.MapID())
	}
	if r.MapName() != "Warehouse" {
		t.Errorf("MapName: got %q, want Warehouse", r.MapName())
	}
	want := netip.MustParseAddrPort("192.168.1.113:8888")
	if r.Addr() != want {
		t.Errorf("Addr: got %v, want %v", r.Addr(), want)
	}
}

func TestSerializeRoundtrip(t *testing.T) {
	r, err := DeserializeRoomInfo(capturedBlob)
	if err != nil {
		t.Fatalf("DeserializeRoomInfo: %v", err)
	}
	got := r.Serialize()
	if len(got) != RoomInfoSize {
		t.Fatalf("Serialize length: got %d, want %d", len(got), RoomInfoSize)
	}
	for i, b := range got {
		if b != capturedBlob[i] {
			t.Errorf("byte %d: got 0x%02x, want 0x%02x", i, b, capturedBlob[i])
		}
	}
}

func TestRewriteIP(t *testing.T) {
	r, err := DeserializeRoomInfo(capturedBlob)
	if err != nil {
		t.Fatalf("DeserializeRoomInfo: %v", err)
	}
	// Rewrite to relay address 10.0.0.1:9001
	r.HostIP = [4]byte{10, 0, 0, 1}
	r.HostPort = 9001
	out := r.Serialize()
	r2, err := DeserializeRoomInfo(out)
	if err != nil {
		t.Fatalf("re-deserialize after rewrite: %v", err)
	}
	want := netip.MustParseAddrPort("10.0.0.1:9001")
	if r2.Addr() != want {
		t.Errorf("after rewrite: got %v, want %v", r2.Addr(), want)
	}
	// Map info should be unchanged
	if r2.MapID() != "WAR06" {
		t.Errorf("MapID after rewrite: %q", r2.MapID())
	}
	// IP strings should be rewritten
	if nullStr(out[96:112]) != "10.0.0.1" {
		t.Errorf("ip_str1 after rewrite: %q", nullStr(out[96:112]))
	}
	if nullStr(out[120:136]) != "10.0.0.1" {
		t.Errorf("ip_str2 after rewrite: %q", nullStr(out[120:136]))
	}
}
