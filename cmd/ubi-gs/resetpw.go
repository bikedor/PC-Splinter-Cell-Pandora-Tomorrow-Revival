package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DigitalCyberSoft/ubi-gs-go/internal/accounts"
)

// resetPassword is `ubi-gs reset-password`: an admin sets a new password for a player who forgot theirs
// and can't log in to change it in the game. Passwords are hashed, so the old one can't be looked up or
// shown, only replaced. It asks for the username, shows what's on file, asks for the new password twice
// (hidden), confirms, backs the database up beside it and writes. It never creates an account, and
// nothing else about the account (friends, ladder, profile) changes. Safe while the server runs.
// Ported from the PS2 server's Reset player password tool.
func resetPassword(args []string, in io.Reader, out io.Writer, echoOff func() func()) int {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	fs.SetOutput(out)
	db := fs.String("db", env("UBIGS_DB", "ubigs.db"), "accounts database file [UBIGS_DB]")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r := bufio.NewReader(in)
	line := func(prompt string) (string, bool) {
		fmt.Fprint(out, prompt)
		s, err := r.ReadString('\n')
		if err != nil && s == "" {
			return "", false
		}
		return strings.TrimRight(s, "\r\n"), true
	}
	secret := func(prompt string) (string, bool) {
		restore := echoOff()
		s, ok := line(prompt)
		restore()
		fmt.Fprintln(out)
		return s, ok
	}

	if _, err := os.Stat(*db); err != nil {
		fmt.Fprintf(out, "No accounts database at %s (run this from the server's folder, or pass --db).\n", *db)
		return 1
	}
	store, err := accounts.Open(*db, nil)
	if err != nil {
		fmt.Fprintf(out, "Can't open %s: %v\n", *db, err)
		return 1
	}
	defer store.Close()

	name := strings.TrimSpace(fs.Arg(0))
	if name == "" {
		s, ok := line("Username to reset: ")
		if !ok {
			return 1
		}
		name = strings.TrimSpace(s)
	}
	if name == "" {
		fmt.Fprintln(out, "No username entered.")
		return 1
	}
	a, err := store.Info(name)
	if err != nil {
		fmt.Fprintf(out, "Database error: %v\n", err)
		return 1
	}
	if a == nil {
		fmt.Fprintf(out, "No account named %q in %s. Nothing was changed.\n", name, *db)
		return 1
	}
	when := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.Format("2006-01-02 15:04:05")
	}
	fmt.Fprintf(out, "\nFound %q (account %d):\n", a.Name, a.ID)
	fmt.Fprintf(out, "  created:          %s\n", when(a.Created))
	fmt.Fprintf(out, "  last in lobby:    %s\n", when(a.LastLobby))
	if a.Token {
		fmt.Fprintf(out, "\n%v. Nothing was changed.\n", accounts.ErrTokenAccount)
		return 1
	}

	pw1, ok := secret("\nNew password (hidden): ")
	if !ok || strings.TrimSpace(pw1) == "" {
		fmt.Fprintln(out, "Empty password, nothing done.")
		return 1
	}
	pw2, ok := secret("Type it again to confirm: ")
	if !ok || pw1 != pw2 {
		fmt.Fprintln(out, "Those didn't match. Nothing was changed.")
		return 1
	}
	yn, ok := line(fmt.Sprintf("\nSet a new password for %q now? (Y/N) ", a.Name))
	if !ok || !strings.EqualFold(strings.TrimSpace(yn), "y") {
		fmt.Fprintln(out, "Cancelled. Nothing was changed.")
		return 0
	}

	backup := fmt.Sprintf("%s.bak-%s", *db, time.Now().Format("20060102-150405"))
	if err := store.Backup(backup); err != nil {
		fmt.Fprintf(out, "Couldn't back up the database first (%v). Nothing was changed.\n", err)
		return 1
	}
	if err := store.ResetPassword(a.Account, pw1); err != nil {
		fmt.Fprintf(out, "Couldn't set the password: %v. Nothing was changed.\n", err)
		return 1
	}
	logResetLine(*db, a)
	fmt.Fprintf(out, "\nDone. %q can log in with the new password; nothing else about the account changed.\n", a.Name)
	fmt.Fprintf(out, "Backup of the database before the change: %s\n", backup)
	return 0
}

// logResetLine notes the reset (who and when, never the password) in password-resets.log beside the
// database.
func logResetLine(db string, a *accounts.AccountInfo) {
	f, err := os.OpenFile(filepath.Join(filepath.Dir(db), "password-resets.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s password reset for %s (account %d)\n", time.Now().Format("2006-01-02 15:04:05"), a.Name, a.ID)
}
