// Package api hosts the HTTP routing layer: a chi router that exposes
// /api/v1/scan (POST + GET by id) and /api/v1/checks, wired with
// request-ID, slog request logger, panic recovery and per-IP rate limiting.
// All inbound JSON shapes and error codes follow
package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/JoshuaMart/websec0/internal/config"
	"github.com/JoshuaMart/websec0/internal/frontend"
	"github.com/JoshuaMart/websec0/internal/history"
	"github.com/JoshuaMart/websec0/internal/safehttp"
	"github.com/JoshuaMart/websec0/internal/scan"
	"github.com/JoshuaMart/websec0/internal/scanner"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// ScanService is the subset of scanner.Scanner the API depends on.
// scanner.Scanner satisfies this interface; tests inject a fake to bypass
// the real DNS + probe pipeline.
type ScanService interface {
	Run(ctx context.Context, req scanner.Request) (*scan.Result, error)
	Get(id string) (*scan.Result, bool)
	History(limit int) []history.Entry
}

// Deps groups the runtime dependencies used to build a router.
type Deps struct {
	Scanner ScanService
	Config  *config.Config
	Logger  *slog.Logger
}

// NewRouter returns a chi.Mux mounting the API and its middleware stack.
// The caller embeds it in their http.Server.
func NewRouter(d Deps) *chi.Mux {
	logger := d.Logger
	if logger == nil {
		logger = slog.Default()
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(slogRequestLogger(logger))
	r.Use(securityHeaders)
	r.Use(apiNoIndex)

	ipLimiter := safehttp.NewLimiter(d.Config.History.RateLimit.PerIP.Count, d.Config.History.RateLimit.PerIP.Period)
	hostLimiter := safehttp.NewLimiter(d.Config.History.RateLimit.PerHost.Count, d.Config.History.RateLimit.PerHost.Period)

	inputPolicy := safehttp.InputPolicy{
		AllowedSchemes:   d.Config.Security.AllowedSchemes,
		AllowCustomPorts: d.Config.Security.AllowCustomPorts,
		DefaultPort:      443,
	}

	r.Route("/api/v1", func(r chi.Router) {
		r.With(perIPRateLimit(ipLimiter)).Post("/scan", scanPostHandler(d.Scanner, inputPolicy, hostLimiter))
		r.Get("/scan/{id}", scanGetHandler(d.Scanner))
		r.Get("/checks", checksHandler())
		r.Get("/history", historyHandler(d.Scanner))
	})

	// Catch unmatched /api/* paths with a typed JSON 404 so a typo never
	// silently falls through to the frontend SPA.
	r.HandleFunc("/api/*", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such API route")
	})

	// Mount the embedded frontend at /*. A missing build is non-fatal —
	// the binary still serves the API while logging a warning.
	mountFrontend(r, &d.Config.Frontend, logger)
	return r
}

func mountFrontend(r *chi.Mux, cfg *config.Frontend, logger *slog.Logger) {
	if !cfg.Enabled {
		r.NotFound(noFrontendNotFound)
		return
	}
	h, err := frontend.Handler(cfg.HeadInject, cfg.StaticOverlayDir, cfg.CSPExtraSources)
	if err != nil {
		logger.Warn("frontend disabled", slog.String("reason", err.Error()))
		r.NotFound(noFrontendNotFound)
		return
	}
	r.Handle("/*", h)
}

func noFrontendNotFound(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "route does not exist")
}
