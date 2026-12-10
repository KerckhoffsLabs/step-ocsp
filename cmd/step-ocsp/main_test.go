package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KerckhoffsLabs/step-ocsp/internal/server"
	"github.com/KerckhoffsLabs/step-ocsp/internal/store"
)

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeFixture writes an issuer, a responder certificate with the given
// extended key usages, the responder's key and a config naming them. It
// returns the config's path.
func writeFixture(t *testing.T, eku []x509.ExtKeyUsage, logging string) string {
	t.Helper()
	dir := t.TempDir()
	ikey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	itmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	idER, err := x509.CreateCertificate(rand.Reader, itmpl, itmpl, &ikey.PublicKey, ikey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := x509.ParseCertificate(idER)
	rtmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "responder"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku,
	}
	rDER, err := x509.CreateCertificate(rand.Reader, rtmpl, issuer, &rkey.PublicKey, ikey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(rkey)
	writePEM(t, filepath.Join(dir, "issuer.crt"), "CERTIFICATE", idER)
	writePEM(t, filepath.Join(dir, "responder.crt"), "CERTIFICATE", rDER)
	writePEM(t, filepath.Join(dir, "responder.key"), "EC PRIVATE KEY", keyDER)
	cfg := filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf(`database: {host: 127.0.0.1, port: 1}
signer: {kms: "softkms:", key: "softkms:path=%[1]s/responder.key"}
certificates: {responder: %[1]s/responder.crt, issuer: %[1]s/issuer.crt}
server: {listen: "127.0.0.1:0", health_listen: "127.0.0.1:0"}
%[2]s
`, dir, logging)
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestServe_RefusesBadResponderCert(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "log")
	cfg := writeFixture(t, nil, "logging: {output: "+logFile+", format: text}")
	var out bytes.Buffer
	if code := serve(context.Background(), cfg, &out); code != 1 {
		t.Fatalf("exit = %d, want 1; log %s", code, out.String())
	}
	log, err := os.ReadFile(logFile) //nolint:gosec // G304: a path the test made
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "responder certificate check") || !strings.Contains(string(log), "OCSPSigning") {
		t.Errorf("log does not name the check: %s", log)
	}
}

func TestServe_RejectsBadLogging(t *testing.T) {
	for _, logging := range []string{"logging: {level: loud}", "logging: {format: xml}"} {
		cfg := writeFixture(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, logging)
		var out bytes.Buffer
		if code := serve(context.Background(), cfg, &out); code != 1 {
			t.Errorf("%s: exit = %d, want 1; log %s", logging, code, out.String())
		}
		if !strings.Contains(out.String(), "logging") {
			t.Errorf("%s: log does not name logging: %s", logging, out.String())
		}
	}
}

func TestKMSType(t *testing.T) {
	for in, want := range map[string]string{"awskms:region=eu-west-1": "awskms", "softkms:": "softkms", "": ""} {
		if got := kmsType(in); got != want {
			t.Errorf("kmsType(%q) = %q, want %q", in, got, want)
		}
	}
}

// startServer serves h on a loopback listener and returns its URL's host:port.
func startServer(t *testing.T, h http.Handler) (*http.Server, string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	return srv, ln.Addr().String()
}

func httpStatus(addr, path string) (int, error) {
	resp, err := http.Get("http://" + addr + path) //nolint:noctx // test against a loopback server
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func TestDrain_ReadyzFailsBeforeListenersClose(t *testing.T) {
	var draining atomic.Bool
	ready := func() error {
		if draining.Load() {
			return errors.New("shutting down")
		}
		return nil
	}
	public, pubAddr := startServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	health, healthAddr := startServer(t, server.HealthHandler(&store.Fake{}, ready))
	if code, err := httpStatus(healthAddr, "/readyz"); err != nil || code != 200 {
		t.Fatalf("before the signal: %d %v", code, err)
	}

	const delay = 400 * time.Millisecond
	done := make(chan int)
	start := time.Now()
	go func() {
		done <- drain(context.Background(), slog.New(slog.DiscardHandler), delay, &draining, public, health)
	}()

	// During the delay: readyz is 503, and both listeners still accept.
	deadline := time.Now().Add(delay / 2)
	for {
		code, err := httpStatus(healthAddr, "/readyz")
		if err != nil {
			t.Fatalf("health listener closed during the delay: %v", err)
		}
		if code == http.StatusServiceUnavailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz = %d during the delay, want 503", code)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c, err := httpStatus(pubAddr, "/"); err != nil || c != 200 {
		t.Fatalf("public listener during the delay: %d %v", c, err)
	}

	if code := <-done; code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
	if time.Since(start) < delay {
		t.Errorf("listeners closed after %v, before the %v delay", time.Since(start), delay)
	}
	for _, a := range []string{pubAddr, healthAddr} {
		if _, err := httpStatus(a, "/readyz"); err == nil {
			t.Errorf("%s still accepts after the drain", a)
		}
	}
}

func TestServe_SignalDrainsAndExitsZero(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "log")
	cfg := writeFixture(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		"logging: {output: "+logFile+", format: text}")
	// A short delay, so the test is quick.
	b, _ := os.ReadFile(cfg) //nolint:gosec // a path the test made
	b = bytes.Replace(b, []byte("health_listen: \"127.0.0.1:0\"}"), []byte("health_listen: \"127.0.0.1:0\", shutdown_delay: 100ms}"), 1)
	if err := os.WriteFile(cfg, b, 0o600); err != nil { //nolint:gosec // G703: a path the test made
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() { done <- serve(ctx, cfg, io.Discard) }()
	for range 100 {
		if l, _ := os.ReadFile(logFile); strings.Contains(string(l), "starting") { //nolint:gosec // test path
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit = %d, want 0", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not return")
	}
	l, _ := os.ReadFile(logFile) //nolint:gosec // test path
	if !strings.Contains(string(l), "kms=softkms") {
		t.Errorf("log does not name the KMS type: %s", l)
	}
}
