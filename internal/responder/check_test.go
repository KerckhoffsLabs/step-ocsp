package responder

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestCheckResponderCert(t *testing.T) {
	for _, alg := range keyAlgs {
		t.Run(alg, func(t *testing.T) {
			p := newTestPKI(t, alg)
			_, otherIssuer, otherKey := p.newCA(t, alg, "Other")

			noEKU := p.responderTemplate()
			noEKU.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			noEKUCert := mustCert(t, noEKU, p.Issuer, p.ResponderKey.Public(), p.IssuerKey)

			fromOther := mustCert(t, p.responderTemplate(), otherIssuer, p.ResponderKey.Public(), otherKey)

			cases := []struct {
				name    string
				cert    *x509.Certificate
				now     time.Time
				pub     any
				wantErr bool
			}{
				{"valid", p.Responder, testNow, p.ResponderKey.Public(), false},
				{"wrong issuer", fromOther, testNow, p.ResponderKey.Public(), true},
				{"no OCSPSigning EKU", noEKUCert, testNow, p.ResponderKey.Public(), true},
				{"expired", p.Responder, p.Responder.NotAfter.Add(time.Second), p.ResponderKey.Public(), true},
				{"not yet valid", p.Responder, p.Responder.NotBefore.Add(-time.Second), p.ResponderKey.Public(), true},
				{"key mismatch", p.Responder, testNow, newKey(t, alg).Public(), true},
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					err := CheckResponderCert(c.cert, p.Issuer, c.pub, c.now)
					if (err != nil) != c.wantErr {
						t.Errorf("CheckResponderCert() error = %v, wantErr %v", err, c.wantErr)
					}
				})
			}
		})
	}
}
