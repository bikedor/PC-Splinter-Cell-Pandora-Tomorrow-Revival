package accounts

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"time"
)

// AccountInfo is what an admin tool shows about an account.
type AccountInfo struct {
	Account
	Created   time.Time
	LastLobby time.Time // zero: never reached the lobby
	Token     bool      // a token account (HommaRe's login challenge), whose password a plain reset can't set
}

// Info returns what is on file for a name (case-insensitive), or nil if there is no such account.
func (s *Store) Info(name string) (*AccountInfo, error) {
	var out *AccountInfo
	err := s.query(func(db *sql.DB) error {
		var created int64
		var last sql.NullInt64
		a := &AccountInfo{}
		err := db.QueryRow(`SELECT accounts.id, accounts.name, accounts.created, lobby_logins.last,
        verifiers.account IS NOT NULL
      FROM accounts LEFT JOIN lobby_logins ON lobby_logins.account = accounts.id
        LEFT JOIN verifiers ON verifiers.account = accounts.id
      WHERE accounts.name = ?`, name).Scan(&a.ID, &a.Name, &created, &last, &a.Token)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		a.Created = time.Unix(created, 0)
		if last.Valid {
			a.LastLobby = time.Unix(last.Int64, 0)
		}
		out = a
		return nil
	})
	return out, err
}

// ErrTokenAccount: the account logs in with a challenge token, which a password reset can't set.
var ErrTokenAccount = errors.New("this is a token account (Heroes V login challenge); its password can't be reset here")

// ResetPassword sets a new password for a plain account, the way an admin does for a player who forgot
// theirs. Nothing else about the account changes.
func (s *Store) ResetPassword(account Account, password string) error {
	a, err := s.Info(account.Name)
	if err != nil {
		return err
	}
	if a == nil || a.ID != account.ID {
		return errors.New("no such account")
	}
	if a.Token {
		return ErrTokenAccount
	}
	return s.SetPassword(account, password)
}

// Backup writes a consistent copy of the database to dst (which must not exist), safe while the server
// runs.
func (s *Store) Backup(dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return errors.New(dst + " already exists")
	}
	// VACUUM can't run inside a transaction
	return s.query(func(db *sql.DB) error {
		_, err := db.ExecContext(context.Background(), "VACUUM INTO ?", dst)
		return err
	})
}
