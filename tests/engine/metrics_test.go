package engine_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"foresight/src/engine"
	"foresight/src/metrics"
	"foresight/src/policy"
	"foresight/tests/rig"
)

// value reads one series from the metrics endpoint, as Prometheus would.
func value(t *testing.T, series string) float64 {
	w := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, l := range strings.Split(w.Body.String(), "\n") {
		if rest, ok := strings.CutPrefix(l, series+" "); ok {
			f, err := strconv.ParseFloat(rest, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	return 0
}

// The counters move with real work, and nothing an agent or a source wrote ever becomes a label.
func TestMetricsCountWithoutValues(t *testing.T) {
	r := rig.New(t)
	settled, sends := value(t, "foresight_settled_total"), value(t, `foresight_bank_sends_total{outcome="ok"}`)
	in := r.Invoice("mx1")
	a := r.Propose(in, engine.Ready)
	r.Funds(100000, 0)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Settled)
	if value(t, "foresight_settled_total") != settled+1 || value(t, `foresight_bank_sends_total{outcome="ok"}`) != sends+1 {
		t.Fatal("a settled payment was not counted")
	}
	h := r.Pol.Handler("tok")
	denied := value(t, `foresight_rulings_total{verdict="deny"}`)
	bad := rig.With(rig.With(in, "account", "GB99EVIL"), "amount", "999999") // over the mandate: denied
	body, _ := json.Marshal(policy.Ask{ActionID: "x", Agent: "bot", Action: bad, AgentSig: r.Sign("bot", bad)})
	q := httptest.NewRequest("POST", "/", bytes.NewReader(body))
	q.Header.Set("Authorization", "Bearer tok")
	h.ServeHTTP(httptest.NewRecorder(), q)
	if value(t, `foresight_rulings_total{verdict="deny"}`) <= denied {
		t.Fatal("a denial was not counted")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil)) // no token needed for counts
	out, _ := io.ReadAll(w.Result().Body)
	if w.Code != http.StatusOK || !strings.Contains(string(out), "foresight_rulings_total") {
		t.Fatalf("metrics not served: %d", w.Code)
	}
	for _, v := range []string{"GB99EVIL", "GB12ACME", "acme", "mx1", "bot"} {
		if strings.Contains(string(out), v) {
			t.Fatalf("metrics leak a value: %s", v)
		}
	}
}
