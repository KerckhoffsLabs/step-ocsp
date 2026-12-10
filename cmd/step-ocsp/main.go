// Command step-ocsp is an OCSP responder for step-ca. It answers from step-ca's
// PostgreSQL database and signs with a key held in a KMS.
package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/KerckhoffsLabs/step-ocsp/internal/config"
	"github.com/KerckhoffsLabs/step-ocsp/internal/responder"
	"github.com/KerckhoffsLabs/step-ocsp/internal/server"
	"github.com/KerckhoffsLabs/step-ocsp/internal/signer"
	"github.com/KerckhoffsLabs/step-ocsp/internal/store"
)

func main() {
	// run returns instead of calling os.Exit, so deferred cleanup always happens.
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// Limits of both listeners. GET requests carry the base64 OCSP request in the
// path: 16 KiB is ample for the base64 form of a 10 KiB request.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 10 * time.Second
	maxHeaderBytes    = 16 << 10
	shutdownGrace     = 10 * time.Second
)

// serve loads the config at cfgPath, checks the responder certificate, and
// serves OCSP and health requests until it fails or SIGTERM (or the
// cancellation of parent) drains it. It returns the process's exit status.
// stdout receives the bootstrap log, until the configured logger is built.
func serve(parent context.Context, cfgPath string, stdout io.Writer) int {
	log := slog.New(slog.NewJSONHandler(stdout, nil))
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Error("config", "err", err)
		return 1
	}
	logger, logCloser, err := cfg.Logger()
	if err != nil {
		log.Error("logging setup", "err", err)
		return 1
	}
	if logCloser != nil {
		defer func() { _ = logCloser.Close() }()
	}
	log = logger

	sg, err := signer.New(parent, cfg.Signer)
	if err != nil {
		log.Error("signer", "err", err)
		return 1
	}
	respCert, issuer, err := signer.LoadCerts(cfg.Certs)
	if err != nil {
		log.Error("certificates", "err", err)
		return 1
	}
	if err := responder.CheckResponderCert(respCert, issuer, sg.Public(), time.Now()); err != nil {
		log.Error("responder certificate check", "err", err)
		return 1
	}
	if time.Until(respCert.NotAfter) < 2*cfg.Response.Validity {
		log.Warn("responder certificate expires soon: renew it more than response.validity before it expires",
			"not_after", respCert.NotAfter, "validity", cfg.Response.Validity)
	}

	dsn, err := cfg.Database.DSN()
	if err != nil {
		log.Error("database", "err", err)
		return 1
	}
	log.Info("signer", "kms", kmsType(cfg.Signer.KMS))
	db, err := store.NewPostgres(parent, dsn, cfg.Database.QueryTimeout)
	if err != nil {
		log.Error("database", "err", err)
		return 1
	}
	defer db.Close()

	resp := &responder.Responder{
		Issuer: issuer, Cert: respCert, Signer: sg, Store: db,
		Validity: cfg.Response.Validity, Now: time.Now, Log: log,
	}
	var draining atomic.Bool
	ready := func() error {
		if draining.Load() {
			return errors.New("shutting down")
		}
		if time.Now().After(respCert.NotAfter) {
			return errors.New("responder certificate has expired")
		}
		return nil
	}
	newServer := func(h http.Handler) *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: readHeaderTimeout,
			ReadTimeout:       readTimeout,
			WriteTimeout:      writeTimeout,
			MaxHeaderBytes:    maxHeaderBytes,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
	}
	public := newServer(server.Handler(resp))
	health := newServer(server.HealthHandler(db, ready))

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Bind before serving, so a busy port fails here and the log names the
	// address actually bound.
	var lc net.ListenConfig
	pubLn, err := lc.Listen(ctx, "tcp", cfg.Server.Listen)
	if err != nil {
		log.Error("listen", "addr", cfg.Server.Listen, "err", err)
		return 1
	}
	healthLn, err := lc.Listen(ctx, "tcp", cfg.Server.HealthListen)
	if err != nil {
		_ = pubLn.Close()
		log.Error("listen", "addr", cfg.Server.HealthListen, "err", err)
		return 1
	}
	log.Info("starting", "listen", pubLn.Addr().String(), "health_listen", healthLn.Addr().String(),
		"responder_not_after", respCert.NotAfter)

	serveErr := make(chan error, 2)
	go func() { serveErr <- public.Serve(pubLn) }()
	go func() { serveErr <- health.Serve(healthLn) }()

	select {
	case err := <-serveErr:
		log.Error("server failed", "err", err)
		return 1
	case <-ctx.Done():
	}
	stop() // a second signal force-quits
	return drain(parent, log, cfg.Server.ShutdownDelay, &draining, public, health)
}

// kmsType is the scheme of a KMS URI: "awskms" for "awskms:region=...".
func kmsType(uri string) string {
	scheme, _, _ := strings.Cut(uri, ":")
	return scheme
}

// drain runs the shutdown sequence after a termination signal. It sets
// draining, which makes /readyz fail, and waits delay with the listeners open,
// so a load balancer stops routing here before they close. It then shuts the
// servers down concurrently, within shutdownGrace. It returns the exit status.
func drain(parent context.Context, log *slog.Logger, delay time.Duration, draining *atomic.Bool, servers ...*http.Server) int {
	draining.Store(true)
	log.Info("shutdown signal received, failing /readyz before closing the listeners", "delay", delay)
	// The delay and the grace period must outlive parent, which may be what just ended.
	time.Sleep(delay)
	log.Info("draining in-flight requests")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), shutdownGrace)
	defer cancel()
	var (
		wg   sync.WaitGroup
		code atomic.Int32
	)
	for _, srv := range servers {
		wg.Go(func() {
			if err := srv.Shutdown(shutdownCtx); err != nil {
				log.Error("graceful shutdown failed", "err", err)
				code.Store(1)
			}
		})
	}
	wg.Wait()
	return int(code.Load())
}
