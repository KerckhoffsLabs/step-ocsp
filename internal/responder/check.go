package responder

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
)

// CheckResponderCert checks that cert can sign OCSP replies for issuer's
// certificates at now: issuer signed it, it has the OCSPSigning extended key
// usage, now is within its validity, and its public key is pub, the signer's.
func CheckResponderCert(cert, issuer *x509.Certificate, pub crypto.PublicKey, now time.Time) error {
	if err := cert.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("responder certificate is not signed by the issuer: %w", err)
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
		return errors.New("responder certificate lacks the OCSPSigning extended key usage")
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf("responder certificate is valid from %s to %s, not at %s",
			cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	k, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !k.Equal(pub) {
		return errors.New("responder certificate's public key is not the signer's")
	}
	return nil
}
