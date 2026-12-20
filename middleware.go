package scimgateway

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"sync/atomic"
	"time"
)

// responseWriter wraps http.ResponseWriter to capture status code
type responseWriter struct {
	http.ResponseWriter
	statusCode int
	written    bool
}

func (rw *responseWriter) WriteHeader(code int) {
	if !rw.written {
		rw.statusCode = code
		rw.written = true
		rw.ResponseWriter.WriteHeader(code)
	}
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	if !rw.written {
		rw.WriteHeader(http.StatusOK)
	}
	return rw.ResponseWriter.Write(b)
}

// LoggingMiddleware logs HTTP requests with method, path, status, duration, and client IP
func LoggingMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			// Wrap response writer to capture status code
			wrapped := &responseWriter{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
				written:        false,
			}

			// Call next handler
			next.ServeHTTP(wrapped, r)

			// Calculate duration
			duration := time.Since(start)

			// Log the request
			level := slog.LevelInfo
			if wrapped.statusCode >= 500 {
				level = slog.LevelError
			} else if wrapped.statusCode >= 400 {
				level = slog.LevelWarn
			}

			attrs := []any{
				"method", r.Method,
				"path", r.URL.Path,
				"status", wrapped.statusCode,
				"duration_ms", duration.Milliseconds(),
				"remote_addr", r.RemoteAddr,
				"user_agent", r.Header.Get("User-Agent"),
			}
			// The query can hold personal data in filter values, such as
			// userName eq "alice@example.com": only at DEBUG
			if r.URL.RawQuery != "" && logger.Enabled(r.Context(), slog.LevelDebug) {
				attrs = append(attrs, "query", r.URL.RawQuery)
			}
			logger.Log(r.Context(), level, "HTTP request", attrs...)
		})
	}
}

// forwardingHandler is a slog.Handler that writes through the logger a
// gateway currently has, so that a logger captured at Initialize follows
// later calls to SetLogger. Attributes and groups added with WithAttrs and
// WithGroup are applied to that logger's handler on each record.
type forwardingHandler struct {
	current *atomic.Pointer[slog.Logger]
	derive  []func(slog.Handler) slog.Handler
}

func (h *forwardingHandler) target() slog.Handler {
	target := h.current.Load().Handler()
	for _, derive := range h.derive {
		target = derive(target)
	}
	return target
}

func (h *forwardingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.target().Enabled(ctx, level)
}

func (h *forwardingHandler) Handle(ctx context.Context, record slog.Record) error {
	return h.target().Handle(ctx, record)
}

func (h *forwardingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return h.with(func(target slog.Handler) slog.Handler { return target.WithAttrs(attrs) })
}

func (h *forwardingHandler) WithGroup(name string) slog.Handler {
	return h.with(func(target slog.Handler) slog.Handler { return target.WithGroup(name) })
}

func (h *forwardingHandler) with(derive func(slog.Handler) slog.Handler) slog.Handler {
	return &forwardingHandler{current: h.current, derive: append(slices.Clone(h.derive), derive)}
}
