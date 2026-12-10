// Package signer opens the KMS-held key that signs OCSP responses and loads
// the responder and issuer certificates.
package signer

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"go.step.sm/crypto/kms"
	"go.step.sm/crypto/kms/apiv1"

	// Register the KMS backends that can be named in the configuration.
	_ "go.step.sm/crypto/kms/awskms"
	_ "go.step.sm/crypto/kms/softkms"

	"github.com/KerckhoffsLabs/step-ocsp/internal/config"
)

// New opens the KMS named by cfg.KMS and returns a crypto.Signer for cfg.Key.
func New(ctx context.Context, cfg config.Signer) (crypto.Signer, error) {
	km, err := kms.New(ctx, apiv1.Options{URI: cfg.KMS})
	if err != nil {
		return nil, fmt.Errorf("opening KMS %q: %w", cfg.KMS, err)
	}
	s, err := km.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: cfg.Key})
	if err != nil {
		return nil, fmt.Errorf("creating signer for key %q: %w", cfg.Key, err)
	}
	return s, nil
}

// LoadCerts reads the PEM responder and issuer certificates (first
// certificate of each file).
func LoadCerts(c config.Certs) (responderCert, issuer *x509.Certificate, err error) {
	if responderCert, err = loadCert(c.Responder); err != nil {
		return nil, nil, err
	}
	if issuer, err = loadCert(c.Issuer); err != nil {
		return nil, nil, err
	}
	return responderCert, issuer, nil
}

func loadCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path is operator configuration
	if err != nil {
		return nil, fmt.Errorf("reading certificate %s: %w", path, err)
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("certificate %s: no PEM certificate found", path)
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate %s: %w", path, err)
		}
		return cert, nil
	}
}
