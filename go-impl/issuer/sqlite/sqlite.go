// Package sqlite provides optional issuer-local SQLite storage.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	"github.com/mattn/go-sqlite3"
	"mission-bound-authorization/issuer"
)

// Store owns a local database. Open it once for a trusted, dedicated file.
type Store struct{ db *sql.DB }

var _ issuer.Store = (*Store)(nil)
var _ issuer.ConditionalStore = (*Store)(nil)

// Open requires a new file or one initialized by this package in a trusted directory.
// It does not verify or migrate an existing schema, or authenticate records.
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: empty database path", issuer.ErrUnavailable)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, storageError("resolve database path", err)
	}
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: "mode=rwc"}
	db, err := sql.Open("sqlite3", dsn.String())
	if err != nil {
		return nil, storageError("open database", err)
	}
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS missions (
		id TEXT NOT NULL PRIMARY KEY,
		approval_event_id TEXT NOT NULL UNIQUE,
		snapshot BLOB NOT NULL
	) STRICT`)
	if err != nil {
		_ = db.Close()
		return nil, storageError("initialize database", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Insert atomically enforces both unique indexes without replacing an existing row.
func (s *Store) Insert(ctx context.Context, id, event string, wire []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO missions (id, approval_event_id, snapshot) VALUES (?, ?, ?)`, id, event, wire)
	if err == nil {
		return nil
	}
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) && (sqliteErr.ExtendedCode == sqlite3.ErrConstraintPrimaryKey || sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique) {
		return issuer.ErrDuplicate
	}
	return storageError("insert mission", err)
}

// Lookup returns stored bytes without applying issuer admission policy.
func (s *Store) Lookup(ctx context.Context, id string) (string, []byte, error) {
	var event string
	var stored any
	err := s.db.QueryRowContext(ctx, `SELECT approval_event_id, snapshot FROM missions WHERE id = ?`, id).Scan(&event, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, issuer.ErrMissing
	}
	if err != nil {
		return "", nil, storageError("read mission", err)
	}
	wire, ok := stored.([]byte)
	if !ok {
		return "", nil, fmt.Errorf("%w: snapshot is not a BLOB", issuer.ErrCorrupt)
	}
	return event, wire, nil
}

// CompareAndSwap leaves the C15 schema and indexes untouched. The write obtains
// SQLite's writer lock before distinguishing stale from missing in the same transaction.
func (s *Store) CompareAndSwap(ctx context.Context, id string, prior, successor []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError("begin conditional write", err)
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE missions SET snapshot = ? WHERE id = ? AND snapshot = ?`, successor, id, prior)
	if err != nil {
		return storageError("conditional write", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return storageError("conditional write result", err)
	}
	if changed == 0 {
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM missions WHERE id = ?`, id).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return issuer.ErrMissing
		}
		if err != nil {
			return storageError("conditional write lookup", err)
		}
		return issuer.ErrStale
	}
	if err := tx.Commit(); err != nil {
		return storageError("commit conditional write", err)
	}
	return nil
}

func storageError(op string, err error) error {
	var sqliteErr sqlite3.Error
	kind := issuer.ErrUnavailable
	if errors.As(err, &sqliteErr) && (sqliteErr.Code == sqlite3.ErrCorrupt || sqliteErr.Code == sqlite3.ErrNotADB) {
		kind = issuer.ErrCorrupt
	}
	return fmt.Errorf("%s: %w: %w", op, kind, err)
}
