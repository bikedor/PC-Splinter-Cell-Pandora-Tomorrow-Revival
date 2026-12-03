package main

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
)

func main() {
	raw := "00011c00db82fa8bbfa4979da4acb5bfcad61353d96821bbfea3969ca3abb4bec9d53fcd40e62031d7e3f799a2aab3bdc8d4ae2882d61f30408f949aa1a9b2bcc7d33db0c06f1e2f3f4ea39da0a8b1bbc6d22fdb7434de2e3e4d5b999fa7b0bac5d144427c5baa2d3d4c5a679ea6afb9c4d0dda15fb0032c3c4b596672a5aeb8c3cfdc0e353ae32b3b4a5865717cadb7c2cedb9da43cc22a3a495764707b85b6c1cdda801e812729394856636f7a848dc0ccd91e1bed8128384755626e79838c94cbd8e66e18e827374654616d78828b939ad72de4bf5c26364553606c77818a929941223844253544525f6b7680899198c3230248243443515e6a757f889097"
	// pad to stated size if short; the log said +28 bytes
	b, _ := hex.DecodeString(raw)
	fmt.Printf("captured %d bytes, header size field says %d\n", len(b), int(b[0])<<16|int(b[1])<<8|int(b[2]))
	msg, err := gsm.Decode(b, nil)
	if err != nil {
		fmt.Println("decode err:", err)
		return
	}
	fmt.Printf("decoded: %s\n", msg)
	out, err := msg.Encode()
	if err != nil {
		fmt.Println("encode err:", err)
		return
	}
	fmt.Printf("re-encoded %d bytes\n", len(out))
	if len(out) == len(b) {
		diff := 0
		for i := range b {
			if out[i] != b[i] {
				diff++
				if diff <= 8 {
					fmt.Printf("  diff at %d: client %02x ours %02x\n", i, b[i], out[i])
				}
			}
		}
		fmt.Printf("byte diffs: %d\n", diff)
	} else {
		fmt.Printf("length mismatch client %d ours %d\n", len(b), len(out))
		n := len(b)
		if len(out) < n {
			n = len(out)
		}
		for i := 0; i < n && i < 16; i++ {
			if out[i] != b[i] {
				fmt.Printf("  diff at %d: client %02x ours %02x\n", i, b[i], out[i])
			}
		}
	}
	_ = strings.TrimSpace
}
