package server_test

import (
	"os"
	"testing"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/gsm"
)

// The tests drive the reference's full key exchange, so they switch on the step 2 reply that Pandora
// Tomorrow builds leave off (UBIGS_KE2_REPLY=1 does the same at run time).
func TestMain(m *testing.M) {
	gsm.KeyExchange2Reply = true
	os.Exit(m.Run())
}
