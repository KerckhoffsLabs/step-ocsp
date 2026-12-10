// Package responder answers OCSP requests from step-ca's database.
package responder

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"log/slog"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/KerckhoffsLabs/step-ocsp/internal/store"
)

// TryLater is the unsigned tryLater reply (RFC 6960, 4.2.1).
var TryLater = []byte{0x30, 0x03, 0x0a, 0x01, 0x03}

// maxSerialOctets is the longest certificate serial number (RFC 5280).
const maxSerialOctets = 20

// Responder signs OCSP replies for the certificates of one issuer.
type Responder struct {
	Issuer   *x509.Certificate
	Cert     *x509.Certificate // responder certificate
	Signer   crypto.Signer
	Store    store.Store
	Validity time.Duration
	Now      func() time.Time // time.Now in production
	Log      *slog.Logger
}

// Respond never returns an error: every outcome is an OCSP reply, signed or not.
func (r *Responder) Respond(ctx context.Context, der []byte) []byte {
	start := time.Now()
	reply, serial, status, err := r.respond(ctx, der)
	attrs := make([]slog.Attr, 0, 4)
	if serial != nil {
		attrs = append(attrs, slog.String("serial", serial.String()))
	}
	attrs = append(attrs, slog.String("status", status), slog.Duration("duration", time.Since(start)))
	level := slog.LevelInfo
	if err != nil {
		level = slog.LevelError
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	r.Log.LogAttrs(ctx, level, "ocsp request", attrs...)
	return reply
}

// respond returns the reply, and for the log the requested serial (nil if the
// request is malformed), the reply's status and the internal error behind a
// tryLater or internalError reply.
func (r *Responder) respond(ctx context.Context, der []byte) (reply []byte, serial *big.Int, status string, err error) {
	req, err := ocsp.ParseRequest(der)
	if err != nil {
		return ocsp.MalformedRequestErrorResponse, nil, "malformed", nil
	}
	// RFC 5280, 4.1.2.2: serials are at most 20 octets. A longer one cannot be
	// ours: refuse it before the lookup, and keep it out of the log.
	if len(req.SerialNumber.Bytes()) > maxSerialOctets {
		return ocsp.UnauthorizedErrorResponse, nil, "unauthorized", nil
	}
	serial = req.SerialNumber

	if ok, err := r.forIssuer(req); err != nil {
		return ocsp.InternalErrorErrorResponse, serial, "internalError", err
	} else if !ok {
		return ocsp.UnauthorizedErrorResponse, serial, "unauthorized", nil
	}

	now := r.Now()
	if now.Before(r.Cert.NotBefore) || now.After(r.Cert.NotAfter) {
		return TryLater, serial, "tryLater", errors.New("the responder certificate is not valid now")
	}

	st, err := r.Store.Lookup(ctx, req.SerialNumber)
	if err != nil {
		return TryLater, serial, "tryLater", err
	}

	tmpl := ocsp.Response{
		SerialNumber: req.SerialNumber,
		ThisUpdate:   now.Truncate(time.Second).Add(-time.Minute),
		Certificate:  r.Cert,
		IssuerHash:   req.HashAlgorithm,
	}
	// A reply must not outlive the certificate that signs it.
	tmpl.NextUpdate = tmpl.ThisUpdate.Add(r.Validity)
	if tmpl.NextUpdate.After(r.Cert.NotAfter) {
		tmpl.NextUpdate = r.Cert.NotAfter
	}
	switch st.State {
	case store.Good:
		tmpl.Status, status = ocsp.Good, "good"
	case store.Revoked:
		if st.RevokedAt.IsZero() {
			return TryLater, serial, "tryLater", errors.New("the store has a revoked certificate without a revocation time")
		}
		tmpl.Status, status = ocsp.Revoked, "revoked"
		tmpl.RevokedAt = st.RevokedAt
		tmpl.RevocationReason = st.Reason
	default:
		return ocsp.UnauthorizedErrorResponse, serial, "unauthorized", nil
	}

	reply, err = ocsp.CreateResponse(r.Issuer, r.Cert, tmpl, r.Signer)
	if err != nil {
		return ocsp.InternalErrorErrorResponse, serial, "internalError", err
	}
	return reply, serial, status, nil
}

// forIssuer reports whether the request's CertID names r.Issuer, with a SHA-1
// or SHA-256 hash.
func (r *Responder) forIssuer(req *ocsp.Request) (bool, error) {
	if req.HashAlgorithm != crypto.SHA1 && req.HashAlgorithm != crypto.SHA256 {
		return false, nil
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(r.Issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		return false, err
	}
	h := req.HashAlgorithm.New()
	h.Write(r.Issuer.RawSubject)
	nameHash := h.Sum(nil)
	h.Reset()
	h.Write(spki.PublicKey.RightAlign())
	keyHash := h.Sum(nil)
	return bytes.Equal(nameHash, req.IssuerNameHash) && bytes.Equal(keyHash, req.IssuerKeyHash), nil
}
