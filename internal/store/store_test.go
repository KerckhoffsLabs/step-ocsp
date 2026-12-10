package store

import (
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestFake_Lookup_Order(t *testing.T) {
	at := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	f := &Fake{
		Revoked: map[string]Status{"1": {RevokedAt: at, Reason: 1}},
		Issued:  map[string]bool{"1": true, "2": true},
	}
	cases := []struct {
		serial int64
		want   State
	}{{1, Revoked}, {2, Good}, {3, Unknown}}
	for _, c := range cases {
		st, err := f.Lookup(t.Context(), big.NewInt(c.serial))
		if err != nil || st.State != c.want {
			t.Errorf("serial %d: got %v, %v; want %v", c.serial, st.State, err, c.want)
		}
	}
	st, _ := f.Lookup(t.Context(), big.NewInt(1))
	if !st.RevokedAt.Equal(at) || st.Reason != 1 {
		t.Errorf("revoked fields lost: %+v", st)
	}
}

func TestFake_ErrorPropagates(t *testing.T) {
	boom := errors.New("boom")
	f := &Fake{Err: boom, Issued: map[string]bool{"1": true}}
	if _, err := f.Lookup(t.Context(), big.NewInt(1)); !errors.Is(err, boom) {
		t.Errorf("Lookup err = %v", err)
	}
	if err := f.Ping(t.Context()); !errors.Is(err, boom) {
		t.Errorf("Ping err = %v", err)
	}
	f.Err = nil
	if st, err := f.Lookup(t.Context(), big.NewInt(1)); err != nil || st.State != Good {
		t.Errorf("after recovery: %v, %v", st, err)
	}
}

func TestState_ZeroIsUnknown(t *testing.T) {
	var st Status
	if st.State != Unknown {
		t.Fatalf("zero Status has state %v, want Unknown", st.State)
	}
}
