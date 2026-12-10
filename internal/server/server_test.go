package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/KerckhoffsLabs/step-ocsp/internal/responder"
	"github.com/KerckhoffsLabs/step-ocsp/internal/store"
)

type env struct {
	issuer *x509.Certificate
	resp   *responder.Responder
	store  *store.Fake
}

func mustCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newEnv(t *testing.T) *env {
	t.Helper()
	now := time.Now()
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	issuer := mustCert(t, issuerTmpl, issuerTmpl, ik.Public(), ik)
	cert := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Responder"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
	}, issuer, rk.Public(), ik)
	st := &store.Fake{Issued: map[string]bool{}}
	return &env{issuer: issuer, store: st, resp: &responder.Responder{
		Issuer: issuer, Cert: cert, Signer: rk, Store: st, Validity: 15 * time.Minute,
		Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}
}

func (e *env) request(t *testing.T, serial int64) []byte {
	t.Helper()
	// CreateRequest wants the subject certificate only for its serial.
	der, err := ocsp.CreateRequest(&x509.Certificate{SerialNumber: big.NewInt(serial)}, e.issuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (e *env) verify(t *testing.T, body []byte, serial int64, want int) *ocsp.Response {
	t.Helper()
	r, err := ocsp.ParseResponseForCert(body, &x509.Certificate{SerialNumber: big.NewInt(serial)}, e.issuer)
	if err != nil {
		t.Fatalf("reply does not verify: %v", err)
	}
	if r.Status != want {
		t.Fatalf("status %d, want %d", r.Status, want)
	}
	return r
}

func do(h http.Handler, method, target, ctype string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, target, bytes.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHandler_Post(t *testing.T) {
	e := newEnv(t)
	e.store.Issued["42"] = true
	rec := do(Handler(e.resp), "POST", "/ocsp", "application/ocsp-request", e.request(t, 42))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/ocsp-response" {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	e.verify(t, rec.Body.Bytes(), 42, ocsp.Good)
}

func TestHandler_PostOtherContentTypeAccepted(t *testing.T) {
	e := newEnv(t)
	e.store.Issued["42"] = true
	rec := do(Handler(e.resp), "POST", "/ocsp", "", e.request(t, 42))
	if rec.Code != 200 {
		t.Fatalf("got %d", rec.Code)
	}
	e.verify(t, rec.Body.Bytes(), 42, ocsp.Good)
}

func TestHandler_PostTooLarge(t *testing.T) {
	e := newEnv(t)
	h := Handler(e.resp)
	if rec := do(h, "POST", "/ocsp", "application/ocsp-request", make([]byte, MaxRequestBytes+1)); rec.Code != 413 {
		t.Fatalf("10 KiB + 1: got %d, want 413", rec.Code)
	}
	if rec := do(h, "POST", "/ocsp", "application/ocsp-request", make([]byte, MaxRequestBytes)); rec.Code != 200 {
		t.Fatalf("10 KiB: got %d, want 200 (a malformedRequest reply)", rec.Code)
	}
}

func TestHandler_Malformed(t *testing.T) {
	e := newEnv(t)
	rec := do(Handler(e.resp), "POST", "/ocsp", "application/ocsp-request", []byte("junk"))
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), ocsp.MalformedRequestErrorResponse) {
		t.Fatalf("got %d %x", rec.Code, rec.Body.Bytes())
	}
	if rec := do(Handler(e.resp), "GET", "/ocsp/!!notbase64", "", nil); rec.Code != 400 {
		t.Fatalf("bad base64: got %d, want 400", rec.Code)
	}
}

// findRequest returns a serial whose request, base64-encoded, satisfies ok.
func (e *env) findRequest(t *testing.T, ok func(string) bool) (int64, string) {
	t.Helper()
	for s := int64(1); s < 20000; s++ {
		b := base64.StdEncoding.EncodeToString(e.request(t, s))
		if ok(b) {
			return s, b
		}
	}
	t.Fatal("no request with the wanted base64 characters")
	return 0, ""
}

func TestHandler_GetEscapedAndUnescaped(t *testing.T) {
	e := newEnv(t)
	h := Handler(e.resp)
	for name, ok := range map[string]func(string) bool{
		"slash and plus": func(b string) bool { return strings.Contains(b, "/") && strings.Contains(b, "+") },
		"double slash":   func(b string) bool { return strings.Contains(b, "//") },
	} {
		t.Run(name, func(t *testing.T) {
			serial, b := e.findRequest(t, ok)
			e.store.Issued[fmt.Sprint(serial)] = true
			for _, target := range []string{"/ocsp/" + b, "/ocsp/" + url.PathEscape(b)} {
				rec := do(h, "GET", target, "", nil)
				if rec.Code != 200 {
					t.Fatalf("%s: got %d", target, rec.Code)
				}
				e.verify(t, rec.Body.Bytes(), serial, ocsp.Good)
			}
		})
	}
}

func TestHandler_WrongMethodAndPath(t *testing.T) {
	h := Handler(newEnv(t).resp)
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"PUT", "/ocsp", 405},
		{"DELETE", "/ocsp/abc", 405},
		{"GET", "/ocsp", 405},
		{"POST", "/ocsp/abc", 405},
		{"GET", "/other", 404},
		{"POST", "/", 404},
		{"GET", "/ocspx", 404},
	} {
		if rec := do(h, c.method, c.path, "", nil); rec.Code != c.want {
			t.Errorf("%s %s: got %d, want %d", c.method, c.path, rec.Code, c.want)
		}
	}
}

func TestHandler_StoreErrorIsTryLater(t *testing.T) {
	e := newEnv(t)
	e.store.Err = errors.New("db down")
	rec := do(Handler(e.resp), "POST", "/ocsp", "application/ocsp-request", e.request(t, 42))
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), responder.TryLater) {
		t.Fatalf("got %d %x", rec.Code, rec.Body.Bytes())
	}
}

func TestHandler_CacheHeaders(t *testing.T) {
	e := newEnv(t)
	e.store.Issued["42"] = true
	h := Handler(e.resp)

	rec := do(h, "POST", "/ocsp", "application/ocsp-request", e.request(t, 42))
	r := e.verify(t, rec.Body.Bytes(), 42, ocsp.Good)
	if got := rec.Header().Get("Last-Modified"); got != r.ThisUpdate.UTC().Format(http.TimeFormat) {
		t.Errorf("Last-Modified %q, want %q", got, r.ThisUpdate.UTC().Format(http.TimeFormat))
	}
	var maxAge int
	cc := rec.Header().Get("Cache-Control")
	if _, err := fmt.Sscanf(cc, "max-age=%d, public, no-transform, must-revalidate", &maxAge); err != nil ||
		!strings.HasSuffix(cc, ", public, no-transform, must-revalidate") {
		t.Fatalf("Cache-Control %q", cc)
	}
	// thisUpdate is now - 1 min and nextUpdate is 15 min later: 14 min left.
	if want := int(time.Until(r.NextUpdate).Seconds()); maxAge < want-2 || maxAge > want+1 {
		t.Errorf("max-age %d, want about %d", maxAge, want)
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"unauthorized": do(h, "POST", "/ocsp", "application/ocsp-request", e.request(t, 7)),
		"malformed":    do(h, "POST", "/ocsp", "application/ocsp-request", []byte("junk")),
	} {
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control %q, want no-store", name, cc)
		}
		if rec.Header().Get("Last-Modified") != "" {
			t.Errorf("%s: unexpected Last-Modified", name)
		}
	}
	e.store.Err = errors.New("db down")
	if cc := do(h, "POST", "/ocsp", "", e.request(t, 42)).Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("tryLater: Cache-Control %q, want no-store", cc)
	}
}

func TestHealthz_Always200(t *testing.T) {
	st := &store.Fake{Err: errors.New("down")}
	h := HealthHandler(st, func() error { return errors.New("expired") })
	if rec := do(h, "GET", "/healthz", "", nil); rec.Code != 200 {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestReadyz_FollowsStore(t *testing.T) {
	st := &store.Fake{Err: errors.New("down")}
	h := HealthHandler(st, func() error { return nil })
	if rec := do(h, "GET", "/readyz", "", nil); rec.Code != 503 {
		t.Fatalf("store down: got %d, want 503", rec.Code)
	}
	st.Err = nil
	if rec := do(h, "GET", "/readyz", "", nil); rec.Code != 200 {
		t.Fatalf("store up: got %d, want 200", rec.Code)
	}
}

func TestReadyz_FollowsReady(t *testing.T) {
	var err error
	h := HealthHandler(&store.Fake{}, func() error { return err })
	if rec := do(h, "GET", "/readyz", "", nil); rec.Code != 200 {
		t.Fatalf("got %d, want 200", rec.Code)
	}
	err = errors.New("responder certificate expired")
	if rec := do(h, "GET", "/readyz", "", nil); rec.Code != 503 {
		t.Fatalf("got %d, want 503", rec.Code)
	}
}
