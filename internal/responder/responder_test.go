package responder

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/KerckhoffsLabs/step-ocsp/internal/store"
)

func newResponder(p *testPKI, st store.Store) *Responder {
	return &Responder{
		Issuer:   p.Issuer,
		Cert:     p.Responder,
		Signer:   p.ResponderKey,
		Store:    st,
		Validity: 15 * time.Minute,
		Now:      func() time.Time { return testNow },
		Log:      slog.New(slog.DiscardHandler),
	}
}

func mustRequest(t *testing.T, leaf, issuer *x509.Certificate, h crypto.Hash) []byte {
	t.Helper()
	der, err := ocsp.CreateRequest(leaf, issuer, &ocsp.RequestOptions{Hash: h})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func issued(certs ...*x509.Certificate) *store.Fake {
	f := &store.Fake{Issued: map[string]bool{}, Revoked: map[string]store.Status{}}
	for _, c := range certs {
		f.Issued[c.SerialNumber.String()] = true
	}
	return f
}

// forEachAlg runs f as a subtest with an RSA and with an ECDSA hierarchy.
func forEachAlg(t *testing.T, f func(t *testing.T, p *testPKI)) {
	t.Helper()
	for _, alg := range keyAlgs {
		t.Run(alg, func(t *testing.T) {
			f(t, newTestPKI(t, alg))
		})
	}
}

func mustParse(t *testing.T, reply []byte, p *testPKI) *ocsp.Response {
	t.Helper()
	resp, err := ocsp.ParseResponseForCert(reply, p.Leaf, p.Issuer)
	if err != nil {
		t.Fatalf("ParseResponseForCert: %v (reply % x)", err, reply)
	}
	return resp
}

func TestRespond_Good(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		r := newResponder(p, issued(p.Leaf))
		resp := mustParse(t, r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)), p)

		if resp.Status != ocsp.Good {
			t.Errorf("Status = %d, want Good", resp.Status)
		}
		if resp.SerialNumber.Cmp(p.Leaf.SerialNumber) != 0 {
			t.Errorf("SerialNumber = %v, want %v", resp.SerialNumber, p.Leaf.SerialNumber)
		}
		if want := testNow.Add(-time.Minute); !resp.ThisUpdate.Equal(want) {
			t.Errorf("ThisUpdate = %v, want %v", resp.ThisUpdate, want)
		}
		if want := testNow.Add(14 * time.Minute); !resp.NextUpdate.Equal(want) {
			t.Errorf("NextUpdate = %v, want %v", resp.NextUpdate, want)
		}
		if resp.Certificate == nil || !resp.Certificate.Equal(p.Responder) {
			t.Error("the responder certificate is not embedded")
		}
		if resp.IssuerHash != crypto.SHA1 {
			t.Errorf("IssuerHash = %v, want SHA-1", resp.IssuerHash)
		}
	})
}

func TestRespond_Revoked(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		revokedAt := testNow.Add(-3 * time.Hour)
		f := issued(p.Leaf)
		f.Revoked[p.Leaf.SerialNumber.String()] = store.Status{RevokedAt: revokedAt, Reason: ocsp.KeyCompromise}
		r := newResponder(p, f)
		resp := mustParse(t, r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)), p)

		if resp.Status != ocsp.Revoked {
			t.Fatalf("Status = %d, want Revoked", resp.Status)
		}
		if !resp.RevokedAt.Equal(revokedAt) {
			t.Errorf("RevokedAt = %v, want %v", resp.RevokedAt, revokedAt)
		}
		if resp.RevocationReason != ocsp.KeyCompromise {
			t.Errorf("RevocationReason = %d, want %d", resp.RevocationReason, ocsp.KeyCompromise)
		}
	})
}

func TestRespond_RevokedReasonZero(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		f := issued()
		f.Revoked[p.Leaf.SerialNumber.String()] = store.Status{RevokedAt: testNow.Add(-time.Hour), Reason: ocsp.Unspecified}
		r := newResponder(p, f)
		resp := mustParse(t, r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)), p)

		if resp.Status != ocsp.Revoked {
			t.Fatalf("Status = %d, want Revoked", resp.Status)
		}
		if resp.RevocationReason != ocsp.Unspecified {
			t.Errorf("RevocationReason = %d, want 0", resp.RevocationReason)
		}
	})
}

func TestRespond_RevokedWithoutTimeIsTryLater(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		f := issued()
		f.Revoked[p.Leaf.SerialNumber.String()] = store.Status{Reason: ocsp.KeyCompromise}
		r := newResponder(p, f)
		if got := r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)); !bytes.Equal(got, TryLater) {
			t.Errorf("reply = % x, want TryLater", got)
		}
	})
}

func TestRespond_UnknownSerialIsUnauthorized(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		r := newResponder(p, issued())
		if got := r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)); !bytes.Equal(got, ocsp.UnauthorizedErrorResponse) {
			t.Errorf("reply = % x, want unauthorized", got)
		}
	})
}

func TestRespond_OtherIssuerIsUnauthorized(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		_, otherIssuer, otherKey := p.newCA(t, p.Alg, "Other")
		otherLeaf := p.newLeaf(t, p.Alg, otherIssuer, otherKey)
		// Even a serial the store knows is refused when the CertID names
		// another CA.
		r := newResponder(p, issued(otherLeaf))
		if got := r.Respond(context.Background(), mustRequest(t, otherLeaf, otherIssuer, crypto.SHA1)); !bytes.Equal(got, ocsp.UnauthorizedErrorResponse) {
			t.Errorf("reply = % x, want unauthorized", got)
		}
	})
}

func TestRespond_SHA256CertID(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		r := newResponder(p, issued(p.Leaf))
		resp := mustParse(t, r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA256)), p)
		if resp.Status != ocsp.Good {
			t.Errorf("Status = %d, want Good", resp.Status)
		}
		if resp.IssuerHash != crypto.SHA256 {
			t.Errorf("IssuerHash = %v, want SHA-256", resp.IssuerHash)
		}
	})
}

func TestRespond_SHA384CertIDIsUnauthorized(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		r := newResponder(p, issued(p.Leaf))
		if got := r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA384)); !bytes.Equal(got, ocsp.UnauthorizedErrorResponse) {
			t.Errorf("reply = % x, want unauthorized", got)
		}
	})
}

func TestRespond_Malformed(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		r := newResponder(p, issued(p.Leaf))
		for name, der := range map[string][]byte{
			"garbage":  []byte("not an OCSP request"),
			"empty":    nil,
			"trailing": append(mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1), 0),
		} {
			if got := r.Respond(context.Background(), der); !bytes.Equal(got, ocsp.MalformedRequestErrorResponse) {
				t.Errorf("%s: reply = % x, want malformedRequest", name, got)
			}
		}
	})
}

func TestRespond_StoreErrorIsTryLater(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		f := issued(p.Leaf)
		f.Err = errors.New("connection refused")
		r := newResponder(p, f)
		if got := r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)); !bytes.Equal(got, TryLater) {
			t.Errorf("reply = % x, want TryLater", got)
		}
	})
}

func TestRespond_ExpiredResponderIsTryLater(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		r := newResponder(p, issued(p.Leaf))
		r.Now = func() time.Time { return p.Responder.NotAfter.Add(time.Second) }
		if got := r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)); !bytes.Equal(got, TryLater) {
			t.Errorf("reply = % x, want TryLater", got)
		}
	})
}

// failingSigner is a crypto.Signer whose Sign always fails.
type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("HSM unavailable")
}

func TestRespond_SignErrorIsInternalError(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		r := newResponder(p, issued(p.Leaf))
		r.Signer = failingSigner{p.ResponderKey}
		if got := r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)); !bytes.Equal(got, ocsp.InternalErrorErrorResponse) {
			t.Errorf("reply = % x, want internalError", got)
		}
	})
}

// nonceRequest is an OCSPRequest (RFC 6960, 4.1.1) with requestExtensions.
// x/crypto/ocsp cannot build one, so the test does.
type nonceRequest struct {
	TBSRequest struct {
		RequestList []struct {
			ReqCert struct {
				HashAlgorithm  pkix.AlgorithmIdentifier
				IssuerNameHash []byte
				IssuerKeyHash  []byte
				SerialNumber   *big.Int
			}
		}
		RequestExtensions []pkix.Extension `asn1:"explicit,tag:2,optional"`
	}
}

func withNonce(t *testing.T, der []byte) []byte {
	t.Helper()
	var req nonceRequest
	if rest, err := asn1.Unmarshal(der, &req); err != nil || len(rest) > 0 {
		t.Fatalf("unmarshal request: %v", err)
	}
	nonce, err := asn1.Marshal([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	req.TBSRequest.RequestExtensions = []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}, // id-pkix-ocsp-nonce
		Value: nonce,
	}}
	out, err := asn1.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRespond_NonceIgnored(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		der := withNonce(t, mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1))
		r := newResponder(p, issued(p.Leaf))
		resp := mustParse(t, r.Respond(context.Background(), der), p)
		if resp.Status != ocsp.Good {
			t.Errorf("Status = %d, want Good", resp.Status)
		}
		for _, ext := range resp.Extensions {
			if ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}) {
				t.Error("the reply echoes the nonce")
			}
		}
	})
}

func TestRespond_LogsOneLine(t *testing.T) {
	p := newTestPKI(t, "ECDSA")
	var buf bytes.Buffer
	r := newResponder(p, issued(p.Leaf))
	r.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1))

	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	if len(lines) != 1 {
		t.Fatalf("got %d log lines, want 1:\n%s", len(lines), buf.String())
	}
	var rec map[string]any
	if err := json.Unmarshal(lines[0], &rec); err != nil {
		t.Fatal(err)
	}
	if rec["level"] != "INFO" || rec["serial"] != p.Leaf.SerialNumber.String() || rec["status"] != "good" {
		t.Errorf("log line = %s", lines[0])
	}
	if _, ok := rec["duration"]; !ok {
		t.Errorf("log line has no duration: %s", lines[0])
	}
}

func TestRespond_OversizedSerialIsUnauthorizedAndNotLogged(t *testing.T) {
	p := newTestPKI(t, "ECDSA")
	// 21 octets, one more than RFC 5280 allows; Fake would otherwise answer Unknown.
	big21 := new(big.Int).Lsh(big.NewInt(1), 8*20)
	fake := &x509.Certificate{SerialNumber: big21}
	der, err := ocsp.CreateRequest(fake, p.Issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
	if err != nil {
		t.Fatal(err)
	}
	st := &store.Fake{Err: errors.New("the lookup must not happen")}
	var logs bytes.Buffer
	r := newResponder(p, st)
	r.Log = slog.New(slog.NewTextHandler(&logs, nil))
	if got := r.Respond(context.Background(), der); !bytes.Equal(got, ocsp.UnauthorizedErrorResponse) {
		t.Errorf("reply = % x, want unauthorized", got)
	}
	if strings.Contains(logs.String(), big21.String()) || !strings.Contains(logs.String(), "status=unauthorized") {
		t.Errorf("log = %s", logs.String())
	}
	// 20 octets is still fine.
	max20 := new(big.Int).Lsh(big.NewInt(1), 8*20-1)
	der, _ = ocsp.CreateRequest(&x509.Certificate{SerialNumber: max20}, p.Issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
	if got := r.Respond(context.Background(), der); bytes.Equal(got, ocsp.UnauthorizedErrorResponse) {
		t.Error("a 20-octet serial must reach the lookup")
	}
}

func TestRespond_NextUpdateCappedAtResponderNotAfter(t *testing.T) {
	forEachAlg(t, func(t *testing.T, p *testPKI) {
		r := newResponder(p, issued(p.Leaf))
		r.Now = func() time.Time { return p.Responder.NotAfter.Add(-5 * time.Minute) }
		resp := mustParse(t, r.Respond(context.Background(), mustRequest(t, p.Leaf, p.Issuer, crypto.SHA1)), p)
		if !resp.NextUpdate.Equal(p.Responder.NotAfter) {
			t.Errorf("NextUpdate = %v, want the responder's NotAfter %v", resp.NextUpdate, p.Responder.NotAfter)
		}
	})
}
