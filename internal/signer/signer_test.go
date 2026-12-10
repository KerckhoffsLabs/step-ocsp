package signer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KerckhoffsLabs/step-ocsp/internal/config"
)

func TestNew_SoftKMS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := New(t.Context(), config.Signer{KMS: "softkms:", Key: "softkms:path=" + path})
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := s.Public().(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		t.Fatalf("signer public key differs from the file's key")
	}
}

func TestNew_Errors(t *testing.T) {
	if _, err := New(t.Context(), config.Signer{KMS: "nosuchkms:", Key: "x"}); err == nil {
		t.Fatal("expected an error for an unknown KMS")
	}
}

func TestLoadCerts_Errors(t *testing.T) {
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "notpem.crt")
	if err := os.WriteFile(notPEM, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.crt")

	for _, tc := range []struct{ name, path string }{{"missing", missing}, {"not PEM", notPEM}} {
		for _, c := range []config.Certs{
			{Responder: tc.path, Issuer: tc.path},
			{Responder: tc.path, Issuer: notPEM},
		} {
			_, _, err := LoadCerts(c)
			if err == nil {
				t.Fatalf("%s: expected an error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.path) {
				t.Errorf("%s: error %q does not name %s", tc.name, err, tc.path)
			}
		}
	}
}

func TestLoadCerts(t *testing.T) {
	dir := t.TempDir()
	write := func(name, cn string) *x509.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	r := write("r.crt", "responder")
	i := write("i.crt", "issuer")

	gotR, gotI, err := LoadCerts(config.Certs{Responder: filepath.Join(dir, "r.crt"), Issuer: filepath.Join(dir, "i.crt")})
	if err != nil {
		t.Fatal(err)
	}
	if !gotR.Equal(r) || !gotI.Equal(i) {
		t.Fatal("loaded certificates differ from the files")
	}
}
