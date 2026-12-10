package store

import (
	"context"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// newFixture connects to STEP_OCSP_TEST_DATABASE_URL, creates the two step-ca
// tables (as smallstep/nosql does) in a throwaway schema and drops it after.
func newFixture(t *testing.T) fixture {
	t.Helper()
	base := os.Getenv("STEP_OCSP_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("STEP_OCSP_TEST_DATABASE_URL not set")
	}
	ctx := t.Context()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("ocsp_test_%d", time.Now().UnixNano())
	exec := func(sql string) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA " + schema)
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		_ = admin.Close(context.Background())
	})
	for _, tbl := range []string{"x509_certs", "revoked_x509_certs"} {
		exec("CREATE TABLE " + schema + "." + tbl +
			" (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey))")
	}

	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	p, err := NewPostgres(ctx, u.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return fixture{Postgres: p, conn: admin, schema: schema}
}

type fixture struct {
	*Postgres
	conn   *pgx.Conn
	schema string
}

func (f fixture) put(t *testing.T, table string, serial *big.Int, value string) {
	t.Helper()
	_, err := f.conn.Exec(t.Context(),
		"INSERT INTO "+f.schema+"."+table+" (nkey, nvalue) VALUES ($1, $2)",
		[]byte(serial.String()), []byte(value))
	if err != nil {
		t.Fatal(err)
	}
}

func TestLookup_Order(t *testing.T) {
	f := newFixture(t)
	both, issued, none := big.NewInt(1), big.NewInt(2), big.NewInt(3)
	f.put(t, "x509_certs", both, "der")
	f.put(t, "revoked_x509_certs", both, `{"ReasonCode":1,"RevokedAt":"2026-12-09T10:00:00Z"}`)
	f.put(t, "x509_certs", issued, "der")

	for _, c := range []struct {
		serial *big.Int
		want   State
	}{{both, Revoked}, {issued, Good}, {none, Unknown}} {
		st, err := f.Lookup(t.Context(), c.serial)
		if err != nil || st.State != c.want {
			t.Errorf("serial %v: got %v, %v; want %v", c.serial, st.State, err, c.want)
		}
	}
	if err := f.Ping(t.Context()); err != nil {
		t.Errorf("Ping: %v", err)
	}
}

func TestLookup_RevokedFields(t *testing.T) {
	f := newFixture(t)
	s := big.NewInt(123)
	f.put(t, "revoked_x509_certs", s, `{"Serial":"123","ProvisionerID":"p","ReasonCode":1,`+
		`"Reason":"key compromise","RevokedAt":"2026-12-09T10:00:00Z","ExpiresAt":"0001-01-01T00:00:00Z",`+
		`"TokenID":"","MTLS":false,"ACME":false}`)
	st, err := f.Lookup(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	if st.State != Revoked || st.Reason != 1 || !st.RevokedAt.Equal(want) {
		t.Errorf("got %+v", st)
	}
}

func TestLookup_LargeSerial(t *testing.T) {
	f := newFixture(t)
	raw := make([]byte, 20)
	raw[0] = 0xff
	raw[19] = 0x01
	s := new(big.Int).SetBytes(raw)
	f.put(t, "x509_certs", s, "der")
	st, err := f.Lookup(t.Context(), s)
	if err != nil || st.State != Good {
		t.Errorf("got %v, %v", st, err)
	}
}

func TestLookup_MalformedRevokedJSON(t *testing.T) {
	f := newFixture(t)
	s := big.NewInt(7)
	f.put(t, "x509_certs", s, "der")
	f.put(t, "revoked_x509_certs", s, `{not json`)
	st, err := f.Lookup(t.Context(), s)
	if err == nil {
		t.Errorf("want an error, got %+v", st)
	}
}

func TestLookup_ErrorPropagates(t *testing.T) {
	f := newFixture(t)
	s := big.NewInt(9)
	f.put(t, "x509_certs", s, "der")
	f.Close()
	st, err := f.Lookup(t.Context(), s)
	if err == nil {
		t.Errorf("want an error, got %+v", st)
	}
	if err := f.Ping(t.Context()); err == nil {
		t.Error("Ping on a closed pool should fail")
	}
}

func TestNewPostgres_UnreachableDatabase(t *testing.T) {
	p, err := NewPostgres(t.Context(), "postgres://u:p@127.0.0.1:1/db?sslmode=disable", 200*time.Millisecond)
	if err != nil {
		t.Fatalf("constructor must not need the database: %v", err)
	}
	defer p.Close()
	if _, err := p.Lookup(t.Context(), big.NewInt(1)); err == nil {
		t.Error("Lookup against a down database must fail, not report Unknown")
	}
}

func TestNewPostgres_PoolSizeFromDSN(t *testing.T) {
	p, err := NewPostgres(t.Context(), "postgres://u:p@127.0.0.1:1/db?sslmode=disable&pool_max_conns=3", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got := p.pool.Config().MaxConns; got != 3 {
		t.Errorf("MaxConns = %d, want 3", got)
	}
}
