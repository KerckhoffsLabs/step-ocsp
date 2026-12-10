// Package config loads and validates step-ocsp's YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Bounds of response.validity.
const (
	MinValidity = time.Minute
	MaxValidity = 24 * time.Hour
)

// Default and bounds of server.shutdown_delay, and of database.max_conns.
const (
	DefaultShutdownDelay = 10 * time.Second
	MaxShutdownDelay     = time.Minute
	DefaultMaxConns      = 4
	MaxMaxConns          = 100
)

// Config is the whole configuration file.
type Config struct {
	Server   Server   `yaml:"server"`
	Database Database `yaml:"database"`
	Signer   Signer   `yaml:"signer"`
	Certs    Certs    `yaml:"certificates"`
	Response Response `yaml:"response"`
	Logging  Logging  `yaml:"logging"`
}

// Server holds the listen addresses.
type Server struct {
	// Listen serves OCSP requests.
	Listen string `yaml:"listen"`
	// HealthListen serves /healthz and /readyz on a separate listener.
	HealthListen string `yaml:"health_listen"`
	// ShutdownDelay is how long, after a termination signal, /readyz fails
	// while the listeners stay open, so a load balancer stops routing here
	// before the listeners close. Default 10s, between 0 and 60s.
	ShutdownDelay time.Duration `yaml:"shutdown_delay"`
}

// Database locates step-ca's PostgreSQL database, which is only read.
type Database struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
	Name string `yaml:"name"`
	User string `yaml:"user"`
	// Password is overridden by STEP_OCSP_DB_PASSWORD.
	Password string `yaml:"password"`
	// PasswordFile holds the password, read when the DSN is built. It is
	// overridden by STEP_OCSP_DB_PASSWORD_FILE.
	PasswordFile string `yaml:"password_file"`
	SSLMode      string `yaml:"sslmode"`
	// SSLRootCert is a PEM file of the CAs that sign the server's certificate
	// (the RDS bundle, for example). Needed by sslmode verify-ca and verify-full.
	SSLRootCert string `yaml:"sslrootcert"`
	// MaxConns is the size of the connection pool. Default 4, between 1 and 100.
	MaxConns     int           `yaml:"max_conns"`
	QueryTimeout time.Duration `yaml:"query_timeout"`
}

// Signer names the KMS and the key that signs OCSP responses.
type Signer struct {
	KMS string `yaml:"kms"` // for example "awskms:region=eu-west-1"
	Key string `yaml:"key"` // for example "awskms:key-id=..."
}

// Certs holds PEM file paths.
type Certs struct {
	Responder string `yaml:"responder"`
	Issuer    string `yaml:"issuer"`
}

// Response configures the replies.
type Response struct {
	Validity time.Duration `yaml:"validity"`
}

// Logging configures where and how the server emits logs.
type Logging struct {
	// Output is "stdout", "stderr", or a file path. A file is opened for
	// append and created if absent.
	Output string `yaml:"output"`
	// Format is "json" (default) or "text".
	Format string `yaml:"format"`
	// Level is "debug", "info" (default), "warn", or "error".
	Level string `yaml:"level"`
}

// Load reads and validates a YAML config file, applying env overrides and
// defaults. Unknown keys are an error, so a misspelt setting cannot be
// silently ignored.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the operator's own --config flag
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	// Set before decoding, so that an explicit 0s is kept.
	cfg.Server.ShutdownDelay = DefaultShutdownDelay
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := noFurtherDocuments(dec); errors.Is(err, errMoreDocuments) {
		return nil, fmt.Errorf("config: %s must hold exactly one YAML document (remove any later \"---\" section)", path)
	} else if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg.applyEnv()
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

var errMoreDocuments = errors.New("more than one YAML document")

// noFurtherDocuments reports an error if dec holds another document with any
// content: it would be silently ignored. Empty documents (a bare trailing
// "---", as templating often leaves) hold nothing and are allowed; an explicit
// "null" or "~" is content.
func noFurtherDocuments(dec *yaml.Decoder) error {
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(doc.Content) != 1 || doc.Content[0].Tag != "!!null" || doc.Content[0].Value != "" {
			return errMoreDocuments
		}
	}
}

// applyEnv lets the environment override the database password settings. A
// password from the environment replaces the YAML's password file, and the
// other way round, so the override is the one in effect.
func (c *Config) applyEnv() {
	if v := os.Getenv("STEP_OCSP_DB_PASSWORD"); v != "" {
		c.Database.Password, c.Database.PasswordFile = v, ""
	}
	if v := os.Getenv("STEP_OCSP_DB_PASSWORD_FILE"); v != "" {
		c.Database.Password, c.Database.PasswordFile = "", v
	}
}

func (c *Config) applyDefaults() {
	for _, d := range []struct {
		dst *string
		val string
	}{
		{&c.Server.Listen, ":8080"},
		{&c.Server.HealthListen, ":8081"},
		{&c.Database.Name, "stepca"},
		{&c.Database.User, "stepocsp"},
		{&c.Database.SSLMode, "require"},
		{&c.Logging.Output, "stdout"},
		{&c.Logging.Format, "json"},
		{&c.Logging.Level, "info"},
	} {
		if *d.dst == "" {
			*d.dst = d.val
		}
	}
	if c.Database.Port == 0 {
		c.Database.Port = 5432
	}
	if c.Database.QueryTimeout == 0 {
		c.Database.QueryTimeout = 2 * time.Second
	}
	if c.Database.MaxConns == 0 {
		c.Database.MaxConns = DefaultMaxConns
	}
	if c.Response.Validity == 0 {
		c.Response.Validity = 15 * time.Minute
	}
}

// Validate checks the required settings and the bounds of the others.
func (c *Config) Validate() error {
	for _, r := range []struct{ key, val string }{
		{"database.host", c.Database.Host},
		{"signer.kms", c.Signer.KMS},
		{"signer.key", c.Signer.Key},
		{"certificates.responder", c.Certs.Responder},
		{"certificates.issuer", c.Certs.Issuer},
	} {
		if strings.TrimSpace(r.val) == "" {
			return fmt.Errorf("config: %s is required", r.key)
		}
	}
	if c.Database.Password != "" && c.Database.PasswordFile != "" {
		return errors.New("config: database.password and database.password_file are both set; use one")
	}
	if n := c.Database.MaxConns; n < 1 || n > MaxMaxConns {
		return fmt.Errorf("config: database.max_conns %d must be between 1 and %d", n, MaxMaxConns)
	}
	if d := c.Server.ShutdownDelay; d < 0 || d > MaxShutdownDelay {
		return fmt.Errorf("config: server.shutdown_delay %s must be between 0s and %s", d, MaxShutdownDelay)
	}
	if v := c.Response.Validity; v < MinValidity || v > MaxValidity {
		return fmt.Errorf("config: response.validity %s must be between %s and %s", v, MinValidity, MaxValidity)
	}
	return nil
}

// DSN builds the postgres:// connection URL, reading the password file when
// one is set. Errors never carry the password.
func (d Database) DSN() (string, error) {
	password := d.Password
	if d.PasswordFile != "" {
		b, err := os.ReadFile(d.PasswordFile)
		if err != nil {
			return "", fmt.Errorf("config: database password file: %w", err)
		}
		password = strings.TrimRight(string(b), "\r\n")
	}
	q := url.Values{"sslmode": {d.SSLMode}, "pool_max_conns": {strconv.Itoa(d.MaxConns)}}
	if d.SSLRootCert != "" {
		q.Set("sslrootcert", d.SSLRootCert)
	}
	u := url.URL{
		Scheme:   "postgres",
		Host:     d.Host + ":" + strconv.Itoa(d.Port),
		Path:     "/" + d.Name,
		RawQuery: q.Encode(),
	}
	if password != "" {
		u.User = url.UserPassword(d.User, password)
	} else {
		u.User = url.User(d.User)
	}
	return u.String(), nil
}

// Logger builds an *slog.Logger from the logging config. When Output is a file
// path, the file is opened for append (created if absent) and returned so the
// caller controls its lifetime; for stdout and stderr the closer is nil.
func (c *Config) Logger() (*slog.Logger, io.Closer, error) {
	var level slog.Level
	switch strings.ToLower(c.Logging.Level) {
	case "debug":
		level = slog.LevelDebug
	case "info", "":
		level = slog.LevelInfo
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		return nil, nil, fmt.Errorf("config: invalid logging.level %q", c.Logging.Level)
	}
	opts := &slog.HandlerOptions{Level: level}

	var newHandler func(io.Writer, *slog.HandlerOptions) slog.Handler
	switch strings.ToLower(c.Logging.Format) {
	case "json", "":
		newHandler = func(w io.Writer, o *slog.HandlerOptions) slog.Handler { return slog.NewJSONHandler(w, o) }
	case "text":
		newHandler = func(w io.Writer, o *slog.HandlerOptions) slog.Handler { return slog.NewTextHandler(w, o) }
	default:
		return nil, nil, fmt.Errorf("config: invalid logging.format %q", c.Logging.Format)
	}

	// Open the file last, once the options are known to be valid, so an error
	// never leaves it open.
	var w io.Writer
	var closer io.Closer
	switch c.Logging.Output {
	case "stdout", "":
		w = os.Stdout
	case "stderr":
		w = os.Stderr
	default:
		f, err := os.OpenFile(c.Logging.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640) //nolint:gosec // G302: group-readable for log shippers
		if err != nil {
			return nil, nil, fmt.Errorf("config: open log file %q: %w", c.Logging.Output, err)
		}
		w, closer = f, f
	}
	return slog.New(newHandler(w, opts)), closer, nil
}
