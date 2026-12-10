package responder

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// oidOCSPNoCheck is id-pkix-ocsp-nocheck (RFC 6960, 4.2.2.2.1).
var oidOCSPNoCheck = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}

// testNow is the fixed clock of the tests, at second precision as OCSP times are.
var testNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// testPKI is root → intermediate (the issuer) → responder and leaf.
type testPKI struct {
	Alg           string // "RSA" or "ECDSA"
	Root          *x509.Certificate
	Issuer        *x509.Certificate
	IssuerKey     crypto.Signer
	Responder     *x509.Certificate
	ResponderKey  crypto.Signer
	Leaf          *x509.Certificate
	nextSerialNum int64
}

// keyAlgs are the key types every responder test runs with.
var keyAlgs = []string{"RSA", "ECDSA"}

func newKey(t *testing.T, alg string) crypto.Signer {
	t.Helper()
	var (
		k   crypto.Signer
		err error
	)
	switch alg {
	case "RSA":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ECDSA":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		t.Fatalf("unknown key algorithm %q", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (p *testPKI) serial() *big.Int {
	p.nextSerialNum++
	// Large, like step-ca's serials, to exercise big.Int handling.
	s := new(big.Int).Lsh(big.NewInt(1), 120)
	return s.Add(s, big.NewInt(p.nextSerialNum))
}

func mustCert(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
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

// newCA returns a self-signed root and an intermediate under it.
func (p *testPKI) newCA(t *testing.T, alg, name string) (root, inter *x509.Certificate, interKey crypto.Signer) {
	t.Helper()
	rootKey := newKey(t, alg)
	rootTmpl := &x509.Certificate{
		SerialNumber:          p.serial(),
		Subject:               pkix.Name{CommonName: name + " Root CA"},
		NotBefore:             testNow.Add(-24 * time.Hour),
		NotAfter:              testNow.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	root = mustCert(t, rootTmpl, rootTmpl, rootKey.Public(), rootKey)

	interKey = newKey(t, alg)
	interTmpl := &x509.Certificate{
		SerialNumber:          p.serial(),
		Subject:               pkix.Name{CommonName: name + " Intermediate CA"},
		NotBefore:             testNow.Add(-24 * time.Hour),
		NotAfter:              testNow.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	inter = mustCert(t, interTmpl, root, interKey.Public(), rootKey)
	return root, inter, interKey
}

// responderTemplate is a delegated OCSP responder certificate template.
func (p *testPKI) responderTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: p.serial(),
		Subject:      pkix.Name{CommonName: "Test OCSP Responder"},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		ExtraExtensions: []pkix.Extension{
			{Id: oidOCSPNoCheck, Value: asn1.NullBytes},
		},
	}
}

// newLeaf issues a TLS client certificate from issuer.
func (p *testPKI) newLeaf(t *testing.T, alg string, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	k := newKey(t, alg)
	tmpl := &x509.Certificate{
		SerialNumber: p.serial(),
		Subject:      pkix.Name{CommonName: "leaf.example"},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return mustCert(t, tmpl, issuer, k.Public(), issuerKey)
}

// newTestPKI builds the whole hierarchy with keys of type alg.
func newTestPKI(t *testing.T, alg string) *testPKI {
	t.Helper()
	p := &testPKI{Alg: alg}
	p.Root, p.Issuer, p.IssuerKey = p.newCA(t, alg, "Test")
	p.ResponderKey = newKey(t, alg)
	p.Responder = mustCert(t, p.responderTemplate(), p.Issuer, p.ResponderKey.Public(), p.IssuerKey)
	p.Leaf = p.newLeaf(t, alg, p.Issuer, p.IssuerKey)
	return p
}
