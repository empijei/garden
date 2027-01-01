// Package sql provides a hardened replacement for database/sql modeled on
// empijei/safesql. Query, Exec, and Prepare methods require a TrustedSQL value
// built from compile-time string constants or safe combinators.
package sql

import (
	"context"
	stdsql "database/sql"
	"database/sql/driver"
	"strings"
	"time"

	"github.com/empijei/garden/internal/raw"
)

type stringConstant string

// TrustedSQL represents a SQL statement whose structure is trusted.
// It can only be constructed from compile-time string constants via New,
// composed via Concat/Join, or produced by an explicit conversion subpackage.
type TrustedSQL struct {
	s string
}

func init() {
	raw.TrustedSQL = func(s string) any { return TrustedSQL{s: s} }
}

// New constructs a TrustedSQL from a compile-time string constant.
func New(query stringConstant) TrustedSQL {
	return TrustedSQL{s: string(query)}
}

// String returns the raw SQL text.
func (q TrustedSQL) String() string { return q.s }

// Concat joins TrustedSQL fragments with no separator.
func Concat(parts ...TrustedSQL) TrustedSQL {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.s)
	}
	return TrustedSQL{s: b.String()}
}

// Join joins a slice of TrustedSQL fragments using a TrustedSQL separator.
func Join(parts []TrustedSQL, sep TrustedSQL) TrustedSQL {
	if len(parts) == 0 {
		return TrustedSQL{}
	}
	var b strings.Builder
	b.WriteString(parts[0].s)
	for _, p := range parts[1:] {
		b.WriteString(sep.s)
		b.WriteString(p.s)
	}
	return TrustedSQL{s: b.String()}
}

// Safe stdlib re-exports.
type (
	Rows           = stdsql.Rows
	Row            = stdsql.Row
	Result         = stdsql.Result
	TxOptions      = stdsql.TxOptions
	IsolationLevel = stdsql.IsolationLevel
	DBStats        = stdsql.DBStats
	ColumnType     = stdsql.ColumnType
	NamedArg       = stdsql.NamedArg
	Out            = stdsql.Out
	NullBool       = stdsql.NullBool
	NullByte       = stdsql.NullByte
	NullFloat64    = stdsql.NullFloat64
	NullInt16      = stdsql.NullInt16
	NullInt32      = stdsql.NullInt32
	NullInt64      = stdsql.NullInt64
	NullString     = stdsql.NullString
	NullTime       = stdsql.NullTime
	Null[T any]    = stdsql.Null[T]
	Scanner        = stdsql.Scanner
	RawBytes       = stdsql.RawBytes
)

const (
	LevelDefault         = stdsql.LevelDefault
	LevelReadUncommitted = stdsql.LevelReadUncommitted
	LevelReadCommitted   = stdsql.LevelReadCommitted
	LevelWriteCommitted  = stdsql.LevelWriteCommitted
	LevelRepeatableRead  = stdsql.LevelRepeatableRead
	LevelSnapshot        = stdsql.LevelSnapshot
	LevelSerializable    = stdsql.LevelSerializable
	LevelLinearizable    = stdsql.LevelLinearizable
)

var (
	ErrNoRows   = stdsql.ErrNoRows
	ErrConnDone = stdsql.ErrConnDone
	ErrTxDone   = stdsql.ErrTxDone

	Named    = stdsql.Named
	Register = stdsql.Register
	Drivers  = stdsql.Drivers
)

// DB wraps *database/sql.DB without promoting raw-string query methods.
type DB struct {
	inner *stdsql.DB
}

// Open opens a database specified by its database driver name and DSN.
func Open(driverName, dataSourceName string) (*DB, error) {
	db, err := stdsql.Open(driverName, dataSourceName)
	if err != nil {
		return nil, err
	}
	return &DB{inner: db}, nil
}

// OpenDB opens a database using a Connector.
func OpenDB(c driver.Connector) *DB {
	return &DB{inner: stdsql.OpenDB(c)}
}

func (db *DB) Close() error                                { return db.inner.Close() }
func (db *DB) Ping() error                                 { return db.inner.Ping() }
func (db *DB) PingContext(ctx context.Context) error       { return db.inner.PingContext(ctx) }
func (db *DB) Stats() DBStats                              { return db.inner.Stats() }
func (db *DB) Driver() driver.Driver                       { return db.inner.Driver() }
func (db *DB) SetConnMaxIdleTime(d time.Duration)          { db.inner.SetConnMaxIdleTime(d) }
func (db *DB) SetConnMaxLifetime(d time.Duration)          { db.inner.SetConnMaxLifetime(d) }
func (db *DB) SetMaxIdleConns(n int)                       { db.inner.SetMaxIdleConns(n) }
func (db *DB) SetMaxOpenConns(n int)                       { db.inner.SetMaxOpenConns(n) }

func (db *DB) Unwrap() *stdsql.DB { return db.inner }

func (db *DB) Begin() (*Tx, error) {
	tx, err := db.inner.Begin()
	if err != nil {
		return nil, err
	}
	return &Tx{inner: tx}, nil
}

func (db *DB) BeginTx(ctx context.Context, opts *TxOptions) (*Tx, error) {
	tx, err := db.inner.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Tx{inner: tx}, nil
}

func (db *DB) Conn(ctx context.Context) (*Conn, error) {
	c, err := db.inner.Conn(ctx)
	if err != nil {
		return nil, err
	}
	return &Conn{inner: c}, nil
}

func (db *DB) QueryContext(ctx context.Context, query TrustedSQL, args ...any) (*Rows, error) {
	return db.inner.QueryContext(ctx, query.s, args...)
}

func (db *DB) Query(query TrustedSQL, args ...any) (*Rows, error) {
	return db.inner.Query(query.s, args...)
}

func (db *DB) QueryRowContext(ctx context.Context, query TrustedSQL, args ...any) *Row {
	return db.inner.QueryRowContext(ctx, query.s, args...)
}

func (db *DB) QueryRow(query TrustedSQL, args ...any) *Row {
	return db.inner.QueryRow(query.s, args...)
}

func (db *DB) ExecContext(ctx context.Context, query TrustedSQL, args ...any) (Result, error) {
	return db.inner.ExecContext(ctx, query.s, args...)
}

func (db *DB) Exec(query TrustedSQL, args ...any) (Result, error) {
	return db.inner.Exec(query.s, args...)
}

func (db *DB) PrepareContext(ctx context.Context, query TrustedSQL) (*Stmt, error) {
	st, err := db.inner.PrepareContext(ctx, query.s)
	if err != nil {
		return nil, err
	}
	return &Stmt{inner: st}, nil
}

func (db *DB) Prepare(query TrustedSQL) (*Stmt, error) {
	st, err := db.inner.Prepare(query.s)
	if err != nil {
		return nil, err
	}
	return &Stmt{inner: st}, nil
}

// Tx wraps *database/sql.Tx without promoting raw-string query methods.
type Tx struct {
	inner *stdsql.Tx
}

func (tx *Tx) Commit() error   { return tx.inner.Commit() }
func (tx *Tx) Rollback() error { return tx.inner.Rollback() }

// Unwrap returns the underlying *database/sql.Tx for ecosystem interoperability.
func (tx *Tx) Unwrap() *stdsql.Tx { return tx.inner }

func (tx *Tx) Stmt(stmt *Stmt) *Stmt {
	return &Stmt{inner: tx.inner.Stmt(stmt.inner)}
}

func (tx *Tx) StmtContext(ctx context.Context, stmt *Stmt) *Stmt {
	return &Stmt{inner: tx.inner.StmtContext(ctx, stmt.inner)}
}

func (tx *Tx) QueryContext(ctx context.Context, query TrustedSQL, args ...any) (*Rows, error) {
	return tx.inner.QueryContext(ctx, query.s, args...)
}

func (tx *Tx) Query(query TrustedSQL, args ...any) (*Rows, error) {
	return tx.inner.Query(query.s, args...)
}

func (tx *Tx) QueryRowContext(ctx context.Context, query TrustedSQL, args ...any) *Row {
	return tx.inner.QueryRowContext(ctx, query.s, args...)
}

func (tx *Tx) QueryRow(query TrustedSQL, args ...any) *Row {
	return tx.inner.QueryRow(query.s, args...)
}

func (tx *Tx) ExecContext(ctx context.Context, query TrustedSQL, args ...any) (Result, error) {
	return tx.inner.ExecContext(ctx, query.s, args...)
}

func (tx *Tx) Exec(query TrustedSQL, args ...any) (Result, error) {
	return tx.inner.Exec(query.s, args...)
}

func (tx *Tx) PrepareContext(ctx context.Context, query TrustedSQL) (*Stmt, error) {
	st, err := tx.inner.PrepareContext(ctx, query.s)
	if err != nil {
		return nil, err
	}
	return &Stmt{inner: st}, nil
}

func (tx *Tx) Prepare(query TrustedSQL) (*Stmt, error) {
	st, err := tx.inner.Prepare(query.s)
	if err != nil {
		return nil, err
	}
	return &Stmt{inner: st}, nil
}

// Conn wraps *database/sql.Conn without promoting raw-string query methods.
type Conn struct {
	inner *stdsql.Conn
}

func (c *Conn) Close() error                          { return c.inner.Close() }
func (c *Conn) PingContext(ctx context.Context) error { return c.inner.PingContext(ctx) }

// Unwrap returns the underlying *database/sql.Conn for ecosystem interoperability.
func (c *Conn) Unwrap() *stdsql.Conn { return c.inner }
func (c *Conn) BeginTx(ctx context.Context, opts *TxOptions) (*Tx, error) {
	tx, err := c.inner.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Tx{inner: tx}, nil
}

func (c *Conn) QueryContext(ctx context.Context, query TrustedSQL, args ...any) (*Rows, error) {
	return c.inner.QueryContext(ctx, query.s, args...)
}

func (c *Conn) QueryRowContext(ctx context.Context, query TrustedSQL, args ...any) *Row {
	return c.inner.QueryRowContext(ctx, query.s, args...)
}

func (c *Conn) ExecContext(ctx context.Context, query TrustedSQL, args ...any) (Result, error) {
	return c.inner.ExecContext(ctx, query.s, args...)
}

func (c *Conn) PrepareContext(ctx context.Context, query TrustedSQL) (*Stmt, error) {
	st, err := c.inner.PrepareContext(ctx, query.s)
	if err != nil {
		return nil, err
	}
	return &Stmt{inner: st}, nil
}

// Stmt wraps *database/sql.Stmt.
type Stmt struct {
	inner *stdsql.Stmt
}

func (s *Stmt) Close() error { return s.inner.Close() }
func (s *Stmt) QueryContext(ctx context.Context, args ...any) (*Rows, error) {
	return s.inner.QueryContext(ctx, args...)
}
func (s *Stmt) Query(args ...any) (*Rows, error) { return s.inner.Query(args...) }
func (s *Stmt) QueryRowContext(ctx context.Context, args ...any) *Row {
	return s.inner.QueryRowContext(ctx, args...)
}
func (s *Stmt) QueryRow(args ...any) *Row { return s.inner.QueryRow(args...) }
func (s *Stmt) ExecContext(ctx context.Context, args ...any) (Result, error) {
	return s.inner.ExecContext(ctx, args...)
}
func (s *Stmt) Exec(args ...any) (Result, error) { return s.inner.Exec(args...) }
