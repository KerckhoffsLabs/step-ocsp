// Package server serves OCSP over HTTP (RFC 6960, Appendix A; RFC 5019) and
// the health endpoints.
package server

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/KerckhoffsLabs/step-ocsp/internal/responder"
	"github.com/KerckhoffsLabs/step-ocsp/internal/store"
)

// MaxRequestBytes is the largest request body, and the longest GET request
// once decoded. A real OCSP request is a few hundred bytes.
const MaxRequestBytes = 10 << 10

const (
	getPrefix   = "/ocsp/"
	contentType = "application/ocsp-response"
)

// Handler serves POST /ocsp and GET /ocsp/{base64 request}.
//
// It routes by hand rather than with http.ServeMux, because ServeMux cleans
// the path: a base64 request containing "//" would be redirected to a
// different request. POST ignores the request Content-Type: clients are sloppy
// and the body is parsed as an OCSP request either way.
func Handler(r *responder.Responder) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		path := req.URL.EscapedPath()
		switch {
		case path == "/ocsp":
			if req.Method != http.MethodPost {
				methodNotAllowed(w, http.MethodPost)
				return
			}
			if der, ok := readPost(w, req); ok {
				reply(req.Context(), w, r, der)
			}
		case strings.HasPrefix(path, getPrefix):
			if req.Method != http.MethodGet {
				methodNotAllowed(w, http.MethodGet)
				return
			}
			if der, ok := decodeGet(w, path); ok {
				reply(req.Context(), w, r, der)
			}
		default:
			http.NotFound(w, req)
		}
	})
}

// readPost reads the POST body, writing the error reply itself when it fails.
func readPost(w http.ResponseWriter, req *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, MaxRequestBytes))
	if err == nil {
		return body, true
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
	} else {
		http.Error(w, "cannot read the request", http.StatusBadRequest)
	}
	return nil, false
}

// decodeGet decodes the base64 request in a GET path, writing the error reply
// itself when it is malformed.
func decodeGet(w http.ResponseWriter, path string) ([]byte, bool) {
	raw, err := url.PathUnescape(path[len(getPrefix):])
	if err == nil {
		var der []byte
		if der, err = base64.StdEncoding.DecodeString(raw); err == nil && len(der) <= MaxRequestBytes {
			return der, true
		}
	}
	http.Error(w, "bad request encoding", http.StatusBadRequest)
	return nil, false
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// reply answers with HTTP 200 whatever the OCSP outcome: errors are OCSP
// responses. Signed replies are cacheable (RFC 5019, 6.2); error replies,
// which do not parse as a signed response, are not.
func reply(ctx context.Context, w http.ResponseWriter, r *responder.Responder, der []byte) {
	out := r.Respond(ctx, der)
	h := w.Header()
	h.Set("Content-Type", contentType)
	if resp, err := ocsp.ParseResponse(out, nil); err == nil {
		age := max(int(resp.NextUpdate.Sub(r.Now()).Seconds()), 0)
		h.Set("Cache-Control", "max-age="+strconv.Itoa(age)+", public, no-transform, must-revalidate")
		h.Set("Last-Modified", resp.ThisUpdate.UTC().Format(http.TimeFormat))
	} else {
		h.Set("Cache-Control", "no-store")
	}
	_, _ = w.Write(out) //nolint:gosec // G705: out is a binary DER reply, not HTML; a write error means the client went away
}

// HealthHandler serves /healthz (the process is up) and /readyz (the database
// answers and ready returns nil). ready may be nil.
func HealthHandler(s store.Store, ready func() error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, req *http.Request) {
		ctx, cancel := context.WithTimeout(req.Context(), 3*time.Second)
		defer cancel()
		err := s.Ping(ctx)
		if err == nil && ready != nil {
			err = ready()
		}
		if err != nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}
