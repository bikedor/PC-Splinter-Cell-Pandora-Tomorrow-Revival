package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/accounts"
)

func noEcho() func() { return func() {} }

// resetDB makes a database with a plain account (alice, "old") that has friend and lobby data, and a
// token account (homma).
func resetDB(t *testing.T) (string, accounts.Account) {
	t.Helper()
	db := filepath.Join(t.TempDir(), "ubigs.db")
	s, err := accounts.Open(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Login("Alice", "old")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordLobbyLogin(a); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoginWith("homma", "x", accounts.LoginOptions{Verifier: []byte("verifier")}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	return db, a
}

func runReset(t *testing.T, db, input string, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := resetPassword(append([]string{"--db", db}, args...), strings.NewReader(input), &out, noEcho)
	return code, out.String()
}

func login(t *testing.T, db, name, pw string) error {
	t.Helper()
	s, err := accounts.Open(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.LoginWith(name, pw, accounts.LoginOptions{AllowCreate: func(int64) error { t.Fatal("created an account"); return nil }})
	return err
}

func backups(t *testing.T, db string) []string {
	m, _ := filepath.Glob(db + ".bak-*")
	return m
}

func TestResetPassword(t *testing.T) {
	db, a := resetDB(t)
	code, out := runReset(t, db, "alice\nZq9-secret\nZq9-secret\ny\n")
	if code != 0 || !strings.Contains(out, "Done.") || !strings.Contains(out, `Found "Alice"`) {
		t.Fatalf("code %d:\n%s", code, out)
	}
	if strings.Contains(out, "Zq9-secret") {
		t.Fatal("the password was printed")
	}
	if err := login(t, db, "ALICE", "Zq9-secret"); err != nil {
		t.Fatalf("Zq9-secretword refused: %v", err)
	}
	if err := login(t, db, "alice", "old"); err == nil {
		t.Fatal("old password still works")
	}
	// same account, data kept
	s, _ := accounts.Open(db, nil)
	info, _ := s.Info("alice")
	s.Close()
	if info.ID != a.ID || info.LastLobby.IsZero() {
		t.Fatalf("account changed: %+v", info)
	}
	// a backup holding the old password, and a log line without the password
	b := backups(t, db)
	if len(b) != 1 {
		t.Fatalf("backups: %v", b)
	}
	if err := login(t, b[0], "alice", "old"); err != nil {
		t.Fatalf("backup does not hold the old password: %v", err)
	}
	logb, _ := os.ReadFile(filepath.Join(filepath.Dir(db), "password-resets.log"))
	if !strings.Contains(string(logb), "password reset for Alice") || strings.Contains(string(logb), "Zq9-secret") {
		t.Fatalf("log: %q", logb)
	}
}

func TestResetPasswordNameArg(t *testing.T) {
	db, _ := resetDB(t)
	if code, out := runReset(t, db, "p2\np2\nY\n", "alice"); code != 0 {
		t.Fatalf("code %d:\n%s", code, out)
	}
	if err := login(t, db, "alice", "p2"); err != nil {
		t.Fatal(err)
	}
}

func TestResetPasswordNothingChanged(t *testing.T) {
	cases := map[string]string{
		"unknown name": "bob\n",
		"empty name":   "\n",
		"empty pw":     "alice\n\n",
		"mismatch":     "alice\naaa\nbbb\n",
		"cancelled":    "alice\naaa\naaa\nn\n",
		"input ends":   "alice\naaa\n",
		"token":        "homma\n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			db, _ := resetDB(t)
			code, out := runReset(t, db, input)
			if strings.Contains(out, "Done.") {
				t.Fatalf("changed (code %d):\n%s", code, out)
			}
			if err := login(t, db, "alice", "old"); err != nil {
				t.Fatalf("old password broken: %v\n%s", err, out)
			}
			if b := backups(t, db); len(b) != 0 {
				t.Fatalf("backup made with nothing changed: %v", b)
			}
		})
	}
}

func TestResetPasswordNoDB(t *testing.T) {
	db := filepath.Join(t.TempDir(), "missing.db")
	code, out := runReset(t, db, "alice\n")
	if code == 0 || !strings.Contains(out, "No accounts database") {
		t.Fatalf("code %d: %s", code, out)
	}
	if _, err := os.Stat(db); err == nil {
		t.Fatal("created a database")
	}
}

// The server keeps its database open: a reset from the tool meanwhile works, and the server sees it.
func TestResetPasswordWhileServerOpen(t *testing.T) {
	db, _ := resetDB(t)
	srv, err := accounts.Open(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if code, out := runReset(t, db, "alice\nlive\nlive\ny\n"); code != 0 {
		t.Fatalf("code %d:\n%s", code, out)
	}
	if _, err := srv.Login("alice", "live"); err != nil {
		t.Fatalf("running server refused the Zq9-secretword: %v", err)
	}
}
