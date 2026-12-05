// Package metrics holds the counters the policy service and the executor expose for Prometheus.
// Counts only: no argument values, account numbers or agent text are ever labels.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	Reg = prometheus.NewRegistry()

	Rulings     = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "foresight_rulings_total", Help: "Policy rulings by verdict."}, []string{"verdict"})
	RuleSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "foresight_rule_seconds", Help: "Time to rule on one action.", Buckets: prometheus.ExponentialBuckets(.001, 2, 14)})

	Sends       = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "foresight_bank_sends_total", Help: "Orders sent to a provider, by outcome: ok, rejected, retry, unclear."}, []string{"outcome"})
	SendSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "foresight_bank_send_seconds", Help: "Time for one provider call.", Buckets: prometheus.ExponentialBuckets(.002, 2, 14)})
	Settled     = prometheus.NewCounter(prometheus.CounterOpts{Name: "foresight_settled_total", Help: "Actions settled by the executor."})
	Released    = prometheus.NewCounter(prometheus.CounterOpts{Name: "foresight_released_total", Help: "Actions whose held money was released without an effect."})
	Incidents   = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "foresight_incidents_total", Help: "Incidents recorded, by kind."}, []string{"kind"})
	Admin       = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "foresight_admin_changes_total", Help: "Administrator-signed changes, by kind and result."}, []string{"kind", "result"})

	Relayed     = prometheus.NewCounter(prometheus.CounterOpts{Name: "foresight_outbox_relayed_total", Help: "Money events published from the outbox."})
	LedgerLag   = prometheus.NewGauge(prometheus.GaugeOpts{Name: "foresight_ledger_lag", Help: "Events in the outbox not yet in the ledger."})
	LedgerWrong = prometheus.NewGauge(prometheus.GaugeOpts{Name: "foresight_ledger_mismatch", Help: "1 while the ledger and the executor disagree on a balance."})
)

func init() {
	Reg.MustRegister(Rulings, RuleSeconds, Sends, SendSeconds, Settled, Released, Incidents, Admin, Relayed, LedgerLag, LedgerWrong)
}

// Handler serves every counter above in the Prometheus text format.
func Handler() http.Handler { return promhttp.HandlerFor(Reg, promhttp.HandlerOpts{}) }
