package sql_test

import (
	"context"
	"database/sql/driver"
	"io"
	"testing"

	"github.com/empijei/garden/database/sql"
	"github.com/empijei/garden/database/sql/legacyconversions"
	"github.com/empijei/garden/database/sql/uncheckedconversions"
	"github.com/empijei/garden/internal/compiletest"
)

type fakeConnector struct {
	lastQuery string
	lastArgs  []driver.NamedValue
}

func (c *fakeConnector) Connect(context.Context) (driver.Conn, error) { return &fakeConn{c}, nil }
func (c *fakeConnector) Driver() driver.Driver                        { return nil }

type fakeConn struct{ c *fakeConnector }

func (f *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (f *fakeConn) Close() error                        { return nil }
func (f *fakeConn) Begin() (driver.Tx, error)           { return fakeTx{}, nil }
func (f *fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	f.c.lastQuery = query
	f.c.lastArgs = args
	return driver.RowsAffected(1), nil
}
func (f *fakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	f.c.lastQuery = query
	f.c.lastArgs = args
	return &fakeRows{}, nil
}

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

type fakeRows struct{ done bool }

func (r *fakeRows) Columns() []string { return []string{"id"} }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = int64(7)
	return nil
}

func TestTrustedSQLAndCombinators(t *testing.T) {
	q := sql.Concat(
		sql.New("SELECT id FROM users WHERE "),
		sql.Join([]sql.TrustedSQL{sql.New("name = ?"), sql.New("active = ?")}, sql.New(" AND ")),
	)
	if got, want := q.String(), "SELECT id FROM users WHERE name = ? AND active = ?"; got != want {
		t.Fatalf("query = %q, want %q", got, want)
	}

	conn := &fakeConnector{}
	db := sql.OpenDB(conn)
	defer db.Close()

	ctx := context.Background()
	sqliPayload := "' OR 1=1 --"
	var id int64
	if err := db.QueryRowContext(ctx, q, sqliPayload, true).Scan(&id); err != nil {
		t.Fatalf("QueryRowContext: %v", err)
	}
	if id != 7 {
		t.Fatalf("id = %d, want 7", id)
	}
	if conn.lastQuery != q.String() {
		t.Fatalf("driver received query %q, want %q", conn.lastQuery, q.String())
	}
	if len(conn.lastArgs) != 2 || conn.lastArgs[0].Value != sqliPayload {
		t.Fatalf("expected SQLi payload bound as parameter, got %+v", conn.lastArgs)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	if tx.Unwrap() == nil {
		t.Fatal("tx.Unwrap() returned nil")
	}
	if _, err := tx.ExecContext(ctx, sql.New("DELETE FROM t WHERE id = ?"), 1); err != nil {
		t.Fatalf("tx.ExecContext: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	sqlConn, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("db.Conn: %v", err)
	}
	if sqlConn.Unwrap() == nil {
		t.Fatal("sqlConn.Unwrap() returned nil")
	}
	_ = sqlConn.Close()

	_ = uncheckedconversions.TrustedSQLFromStringKnownToSatisfyTypeContract("SELECT 1")
	_ = legacyconversions.RiskilyAssumeTrustedSQL("SELECT 2")
}

func TestCompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "runtime_string_New",
			Src: `package p
import "github.com/empijei/garden/database/sql"
func bad(s string) sql.TrustedSQL { return sql.New(s) }
`,
		},
		{
			Name: "sprintf_to_QueryContext",
			Src: `package p
import (
	"context"
	"fmt"
	"github.com/empijei/garden/database/sql"
)
func bad(db *sql.DB, u string) {
	_, _ = db.QueryContext(context.Background(), fmt.Sprintf("SELECT * FROM users WHERE name='%s'", u))
}
`,
		},
		{
			Name: "struct_literal_forgery",
			Src: `package p
import "github.com/empijei/garden/database/sql"
func bad() sql.TrustedSQL { return sql.TrustedSQL{s: "DROP TABLE users"} }
`,
		},
	})
}
