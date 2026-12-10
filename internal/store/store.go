// Package store reads step-ca's certificate database, read-only.
package store

import (
	"context"
	"math/big"
	"time"
)

// State is the revocation state of a serial number.
type State int

const (
	// Unknown means step-ca has no record of the serial number. It is the zero
	// value, so a zero Status can never read as Good.
	Unknown State = iota
	// Good means step-ca issued the certificate and did not revoke it.
	Good
	// Revoked means step-ca revoked the certificate.
	Revoked
)

// Status is the result of a lookup.
type Status struct {
	State     State
	RevokedAt time.Time // set when State is Revoked
	Reason    int       // RFC 5280 reason code, set when State is Revoked
}

// Store looks certificates up by serial number.
type Store interface {
	// Lookup returns Revoked if the serial is revoked, else Good if it was
	// issued, else Unknown. A failure is an error, never Unknown or Good.
	Lookup(ctx context.Context, serial *big.Int) (Status, error)
	// Ping checks that the database answers.
	Ping(ctx context.Context) error
}

// Fake is an in-memory Store for tests, keyed by decimal serial. Not safe for
// concurrent mutation.
type Fake struct {
	Revoked map[string]Status
	Issued  map[string]bool
	Err     error
}

// Lookup implements Store.
func (f *Fake) Lookup(_ context.Context, serial *big.Int) (Status, error) {
	if f.Err != nil {
		return Status{}, f.Err
	}
	key := serial.String()
	if st, ok := f.Revoked[key]; ok {
		st.State = Revoked
		return st, nil
	}
	if f.Issued[key] {
		return Status{State: Good}, nil
	}
	return Status{State: Unknown}, nil
}

// Ping implements Store.
func (f *Fake) Ping(context.Context) error { return f.Err }
