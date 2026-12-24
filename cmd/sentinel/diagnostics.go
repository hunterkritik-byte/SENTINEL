package main

import (
	"context"
	"net/http"
	"runtime"
	"time"
)

var processStartedAt = time.Now().UTC()

type systemDiagnostics struct {
	Status       string    `json:"status"`
	Service      string    `json:"service"`
	GoVersion    string    `json:"go_version"`
	UptimeSecs   int64     `json:"uptime_seconds"`
	CheckedAt    time.Time `json:"checked_at"`
	Database     string    `json:"database"`
	PoolTotal    int32     `json:"pool_total_connections"`
	PoolIdle     int32     `json:"pool_idle_connections"`
	PoolAcquired int32     `json:"pool_acquired_connections"`
}

// systemDiagnosticsHandler exposes operational health without returning
// connection strings, credentials, hostnames, or database error details.
func systemDiagnosticsHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		stats := s.db.Stat()
		out := systemDiagnostics{
			Status:       "ok",
			Service:      "sentinel-api",
			GoVersion:    runtime.Version(),
			UptimeSecs:   int64(time.Since(processStartedAt).Seconds()),
			CheckedAt:    time.Now().UTC(),
			Database:     "connected",
			PoolTotal:    stats.TotalConns(),
			PoolIdle:     stats.IdleConns(),
			PoolAcquired: stats.AcquiredConns(),
		}
		if err := s.db.Ping(ctx); err != nil {
			out.Status = "degraded"
			out.Database = "unavailable"
			write(w, http.StatusServiceUnavailable, out)
			return
		}
		write(w, http.StatusOK, out)
	}
}
