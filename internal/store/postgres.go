package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Postgres reads the tables step-ca keeps in PostgreSQL through smallstep/nosql:
// the key is the serial number in decimal text, as BYTEA.
type Postgres struct {
	pool         *pgxpool.Pool
	queryTimeout time.Duration
}

// NewPostgres prepares a connection pool. It does not connect, so an
// unreachable database does not stop the responder from starting; lookups fail
// until it is back.
func NewPostgres(ctx context.Context, dsn string, queryTimeout time.Duration) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return &Postgres{pool: pool, queryTimeout: queryTimeout}, nil
}

// Close releases the pool.
func (p *Postgres) Close() { p.pool.Close() }

// Ping implements Store.
func (p *Postgres) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.queryTimeout)
	defer cancel()
	return p.pool.Ping(ctx)
}

// Lookup implements Store.
func (p *Postgres) Lookup(ctx context.Context, serial *big.Int) (Status, error) {
	key := []byte(serial.String())

	value, found, err := p.get(ctx, "SELECT nvalue FROM revoked_x509_certs WHERE nkey = $1", key)
	if err != nil {
		return Status{}, fmt.Errorf("revoked_x509_certs: %w", err)
	}
	if found {
		// step-ca's db.RevokedCertificateInfo has no JSON tags.
		var info struct {
			RevokedAt  time.Time
			ReasonCode int
		}
		if err := json.Unmarshal(value, &info); err != nil {
			return Status{}, fmt.Errorf("revoked_x509_certs: decode revocation of %s: %w", serial, err)
		}
		return Status{State: Revoked, RevokedAt: info.RevokedAt, Reason: info.ReasonCode}, nil
	}

	_, found, err = p.get(ctx, "SELECT nvalue FROM x509_certs WHERE nkey = $1", key)
	if err != nil {
		return Status{}, fmt.Errorf("x509_certs: %w", err)
	}
	if found {
		return Status{State: Good}, nil
	}
	return Status{State: Unknown}, nil
}

func (p *Postgres) get(ctx context.Context, query string, key []byte) (value []byte, found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, p.queryTimeout)
	defer cancel()
	err = p.pool.QueryRow(ctx, query, key).Scan(&value)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return value, true, nil
}
