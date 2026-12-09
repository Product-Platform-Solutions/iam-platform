// Package server is the identity-core HTTP server: health and readiness now,
// the OpenID provider endpoints from P1 on.
package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// Check reports whether one dependency is ready. It must return quickly.
type Check func(ctx context.Context) error

// Server holds the routes and readiness state.
type Server struct {
	mux     *http.ServeMux
	log     *slog.Logger
	version string
	checks  map[string]Check
	ready   atomic.Bool
}

// New builds a Server. checks are run by /readyz.
func New(log *slog.Logger, version string, checks map[string]Check) *Server {
	s := &Server{mux: http.NewServeMux(), log: log, version: version, checks: checks}
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("GET /readyz", s.readyz)
	return s
}

// Handle registers a route (used by later features).
func (s *Server) Handle(pattern string, h http.Handler) { s.mux.Handle(pattern, h) }

// SetReady marks the server ready (after start-up) or not (while draining).
func (s *Server) SetReady(v bool) { s.ready.Store(v) }

// ServeHTTP adds security headers and access logging to every response.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	rw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	s.mux.ServeHTTP(rw, r)
	if r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
		s.log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rw.status, "ms", time.Since(start).Milliseconds())
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// healthz is liveness: the process is up and serving.
func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": s.version})
}

// readyz is readiness: start-up finished and every check passes.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if !s.ready.Load() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "starting"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	results := map[string]string{}
	status := http.StatusOK
	for name, check := range s.checks {
		if err := check(ctx); err != nil {
			results[name] = "fail"
			s.log.Warn("readiness check failed", "check", name, "err", err)
			status = http.StatusServiceUnavailable
		} else {
			results[name] = "ok"
		}
	}
	state := "ready"
	if status != http.StatusOK {
		state = "not ready"
	}
	writeJSON(w, status, map[string]any{"status": state, "checks": results})
}
