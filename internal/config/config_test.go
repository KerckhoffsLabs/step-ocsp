package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimal = `
database:
  host: db.example
signer:
  kms: "awskms:region=eu-west-1"
  key: "awskms:key-id=abc"
certificates:
  responder: /r.crt
  issuer: /i.crt
`

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func clearEnv(t *testing.T) {
	t.Helper()
	t.Setenv("STEP_OCSP_DB_PASSWORD", "")
	t.Setenv("STEP_OCSP_DB_PASSWORD_FILE", "")
}

func TestLoad_Defaults(t *testing.T) {
	clearEnv(t)
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != ":8080" || c.Server.HealthListen != ":8081" {
		t.Errorf("server = %+v", c.Server)
	}
	d := c.Database
	if d.Port != 5432 || d.Name != "stepca" || d.User != "stepocsp" || d.SSLMode != "require" || d.QueryTimeout != 2*time.Second {
		t.Errorf("database = %+v", d)
	}
	if c.Response.Validity != 15*time.Minute {
		t.Errorf("validity = %v", c.Response.Validity)
	}
	if c.Logging.Output != "stdout" || c.Logging.Format != "json" || c.Logging.Level != "info" {
		t.Errorf("logging = %+v", c.Logging)
	}
}

func TestLoad_UnknownKeyIsError(t *testing.T) {
	clearEnv(t)
	if _, err := Load(write(t, minimal+"bogus: 1\n")); err == nil {
		t.Fatal("want error for an unknown key")
	}
}

func TestValidate_Required(t *testing.T) {
	clearEnv(t)
	for _, tc := range []struct{ name, drop string }{
		{"database.host", "  host: db.example\n"},
		{"signer.kms", "  kms: \"awskms:region=eu-west-1\"\n"},
		{"signer.key", "  key: \"awskms:key-id=abc\"\n"},
		{"certificates.responder", "  responder: /r.crt\n"},
		{"certificates.issuer", "  issuer: /i.crt\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, strings.Replace(minimal, tc.drop, "", 1)))
			if err == nil || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("err = %v, want it to name %s", err, tc.name)
			}
		})
	}
}

func TestValidate_ValidityBounds(t *testing.T) {
	clearEnv(t)
	for v, ok := range map[string]bool{"30s": false, "25h": false, "1m": true, "24h": true} {
		_, err := Load(write(t, minimal+"response:\n  validity: "+v+"\n"))
		if (err == nil) != ok {
			t.Errorf("validity %s: err = %v, want ok=%v", v, err, ok)
		}
	}
}

func TestDSN_PasswordFileAndEnv(t *testing.T) {
	clearEnv(t)
	pf := write(t, "s3cret/pw\n")
	c, err := Load(write(t, minimal+""))
	if err != nil {
		t.Fatal(err)
	}
	c.Database.PasswordFile = pf
	dsn, err := c.Database.DSN()
	if err != nil {
		t.Fatal(err)
	}
	want := "postgres://stepocsp:s3cret%2Fpw@db.example:5432/stepca?pool_max_conns=4&sslmode=require" //nolint:gosec // G101: a test fixture
	if dsn != want {
		t.Errorf("dsn = %q, want %q", dsn, want)
	}

	// The environment beats the YAML.
	t.Setenv("STEP_OCSP_DB_PASSWORD", "fromenv")
	y := strings.Replace(minimal, "  host: db.example\n", "  host: db.example\n  password: fromyaml\n", 1)
	c, err = Load(write(t, y))
	if err != nil {
		t.Fatal(err)
	}
	if dsn, _ = c.Database.DSN(); !strings.Contains(dsn, ":fromenv@") {
		t.Errorf("dsn = %q, want env password", dsn)
	}

	// The file path from the environment beats the YAML's, and a read error leaks no password.
	t.Setenv("STEP_OCSP_DB_PASSWORD", "")
	t.Setenv("STEP_OCSP_DB_PASSWORD_FILE", pf)
	y = strings.Replace(minimal, "  host: db.example\n", "  host: db.example\n  password_file: /nonexistent\n", 1)
	if c, err = Load(write(t, y)); err != nil {
		t.Fatal(err)
	}
	if dsn, _ = c.Database.DSN(); !strings.Contains(dsn, "s3cret%2Fpw") {
		t.Errorf("dsn = %q, want password from env file", dsn)
	}
	c.Database.Password, c.Database.PasswordFile = "topsecret", "/nonexistent"
	if _, err = c.Database.DSN(); err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Errorf("err = %v, want a read error without the password", err)
	}
}

func TestLoad_Documents(t *testing.T) {
	clearEnv(t)
	if _, err := Load(write(t, minimal+"---\n")); err != nil {
		t.Errorf("trailing ---: %v", err)
	}
	if _, err := Load(write(t, minimal+"---\nserver: {listen: ':1'}\n")); err == nil {
		t.Error("second document with content: want error")
	}
}

func TestValidate_PasswordAndFileExclusive(t *testing.T) {
	clearEnv(t)
	y := strings.Replace(minimal, "  host: db.example\n", "  host: db.example\n  password: a\n  password_file: /f\n", 1)
	_, err := Load(write(t, y))
	if err == nil || !strings.Contains(err.Error(), "database.password") {
		t.Fatalf("err = %v, want both-set error", err)
	}
}

func TestLoad_EnvFileBeatsYAMLPassword(t *testing.T) {
	clearEnv(t)
	t.Setenv("STEP_OCSP_DB_PASSWORD_FILE", write(t, "fromfile\n"))
	y := strings.Replace(minimal, "  host: db.example\n", "  host: db.example\n  password: fromyaml\n", 1)
	c, err := Load(write(t, y))
	if err != nil {
		t.Fatal(err)
	}
	if dsn, _ := c.Database.DSN(); !strings.Contains(dsn, ":fromfile@") {
		t.Errorf("dsn = %q, want the env file's password", dsn)
	}
}

func TestLoad_BrokenTrailingDocumentIsDecodeError(t *testing.T) {
	clearEnv(t)
	_, err := Load(write(t, minimal+"---\n: [\n"))
	if err == nil || strings.Contains(err.Error(), "exactly one") {
		t.Errorf("err = %v, want a decode error", err)
	}
}

func TestLogger(t *testing.T) {
	file := filepath.Join(t.TempDir(), "log")
	c := &Config{Logging: Logging{Output: file, Format: "text", Level: "warn"}}
	log, closer, err := c.Logger()
	if err != nil {
		t.Fatal(err)
	}
	log.Info("hidden")
	log.Warn("shown")
	_ = closer.Close()
	b, _ := os.ReadFile(file) //nolint:gosec // G304: a path the test made
	if strings.Contains(string(b), "hidden") || !strings.Contains(string(b), "shown") || !strings.Contains(string(b), "level=WARN") {
		t.Errorf("log file = %q", b)
	}
	for _, bad := range []Logging{{Level: "loud"}, {Format: "xml"}} {
		if _, _, err := (&Config{Logging: bad}).Logger(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestLoad_PoolAndShutdownDefaults(t *testing.T) {
	clearEnv(t)
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Database.MaxConns != 4 || c.Server.ShutdownDelay != 10*time.Second {
		t.Errorf("max_conns %d, shutdown_delay %v", c.Database.MaxConns, c.Server.ShutdownDelay)
	}
	dsn, err := c.Database.DSN()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "pool_max_conns=4") || strings.Contains(dsn, "sslrootcert") {
		t.Errorf("dsn = %s", dsn)
	}
	c, err = Load(write(t, minimal+"server: {shutdown_delay: 0s}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.ShutdownDelay != 0 {
		t.Errorf("an explicit 0s became %v", c.Server.ShutdownDelay)
	}
}

func TestLoad_SSLRootCertAndMaxConnsInDSN(t *testing.T) {
	clearEnv(t)
	body := strings.Replace(minimal, "  host: db.example\n",
		"  host: db.example\n  sslmode: verify-full\n  sslrootcert: /etc/rds.pem\n  max_conns: 12\n", 1)
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	dsn, _ := c.Database.DSN()
	for _, want := range []string{"sslmode=verify-full", "sslrootcert=%2Fetc%2Frds.pem", "pool_max_conns=12"} {
		if !strings.Contains(dsn, want) {
			t.Errorf("dsn %s lacks %s", dsn, want)
		}
	}
}

func TestValidate_PoolAndShutdownBounds(t *testing.T) {
	clearEnv(t)
	for _, n := range []string{"101", "-1"} {
		body := strings.Replace(minimal, "  host: db.example\n", "  host: db.example\n  max_conns: "+n+"\n", 1)
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "database.max_conns") {
			t.Errorf("max_conns %s: err = %v", n, err)
		}
	}
	for _, d := range []string{"61s", "-1s"} {
		if _, err := Load(write(t, minimal+"server: {shutdown_delay: "+d+"}\n")); err == nil || !strings.Contains(err.Error(), "server.shutdown_delay") {
			t.Errorf("shutdown_delay %s: err = %v", d, err)
		}
	}
}
