package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"foresight/src/metrics"
)

// alertNote is the part of Alertmanager's webhook payload worth keeping.
type alertNote struct {
	Status      string            `json:"status"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	StartsAt    time.Time         `json:"startsAt"`
	Received    time.Time         `json:"received"`
}

// runAlertLog is the receiver Alertmanager notifies when no pager, chat or email is configured: it logs
// every alert, keeps the latest 200 for GET /alerts, and records when the always-firing Watchdog last
// arrived, so Prometheus can alert if notifications stop (AlertPipelineSilent). Swapping it for a real
// receiver is a change to alertmanager.yml only.
func runAlertLog(ctx context.Context) error {
	var mu sync.Mutex
	var last []alertNote
	m := http.NewServeMux()
	m.HandleFunc("POST /alerts", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Alerts []alertNote `json:"alerts"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		mu.Lock()
		for _, a := range in.Alerts {
			a.Received = now
			name := a.Labels["alertname"]
			metrics.AlertNotes.WithLabelValues(name, a.Status).Inc()
			if name == "Watchdog" {
				metrics.WatchdogSeen.Set(float64(now.Unix()))
				continue // proof the pipeline works, not news
			}
			slog.Warn("alert", "name", name, "status", a.Status, "severity", a.Labels["severity"], "summary", a.Annotations["summary"], "runbook", a.Annotations["runbook"])
			last = append(last, a)
		}
		if len(last) > 200 {
			last = last[len(last)-200:]
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	m.HandleFunc("GET /alerts", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(last)
	})
	m.Handle("GET /metrics", metrics.Handler())
	m.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return listen(ctx, env("ADDR", "127.0.0.1:9095"), m)
}
