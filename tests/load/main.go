// Command load drives a running Foresight with properly signed mandates and evidence.
// usage: load <config/local dir> <url> <payments> <parallel>
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/src/evidence"
	"foresight/src/policy"
	"foresight/src/sdk"
	"foresight/src/sign"
	"foresight/tests/rig"
)

var ctx = context.Background()
var retries atomic.Int64

func main() {
	dir, url := os.Args[1], os.Args[2]
	n, _ := strconv.Atoi(os.Args[3])
	par, _ := strconv.Atoi(os.Args[4])
	file := func(f string) string {
		b, err := os.ReadFile(filepath.Join(dir, f))
		die(err)
		return strings.TrimSpace(string(b))
	}
	key := func(s string) ed25519.PrivateKey { k, err := sign.Seed(file("seeds/" + s)); die(err); return k }
	cl := map[string]*sdk.Client{}
	for _, c := range []string{"bot", "app", "root", "ann", "po", "vendor", "bankcheck"} {
		cl[c] = sdk.New(url, c, file("client."+c+".secret"))
	}
	call := func(who, m, p string, in, out any) error {
		for i := 0; ; i++ {
			err := cl[who].Call(ctx, m, p, in, out)
			var e *sdk.Error
			if err == nil || (errors.As(err, &e) && e.Status != 429 && e.Status != 503) || i > 90 {
				return err
			}
			retries.Add(1) // safe: a mandate allows one effect
			time.Sleep(time.Second)
		}
	}
	keys := map[string]ed25519.PrivateKey{"po": key("po"), "vendor": key("vendor"), "bankcheck": key("bankcheck")}
	admin, treasury, bot := key("admin"), key("treasury"), key("bot")
	// LOAD_RESUME=1 lifts every stop with an administrator-signed resume and exits. Only for the local
	// cluster, after a test has deliberately tripped a stop (scripts/chaos.sh).
	if os.Getenv("LOAD_RESUME") == "1" {
		for _, who := range []string{"all", "bot"} {
			sw := policy.Switch{Who: who, At: time.Now().UnixMilli()}
			sw.Sig = sign.Sign(admin, "resume", sw.Body())
			die(call("root", "POST", "/v1/resume", sw, nil))
		}
		fmt.Println("resumed")
		return
	}
	b := make([]byte, 4)
	rand.Read(b)
	run := hex.EncodeToString(b)
	now := time.Now().Unix()
	// acme's account was verified 30 days ago, so the fresh-account rule does not apply
	an := evidence.Anchor{Field: "account", Key: "acme", Value: "GB12ACME", Seq: time.Now().UnixMilli(), At: time.Now().Add(-30 * 24 * time.Hour).Unix()}
	an.Sig = sign.Sign(admin, "anchor", an)
	die(call("root", "POST", "/v1/anchors", an, nil))
	// Deposits and record changes are administrator-signed and applied by the executor, not the gateway.
	var seq atomic.Int64
	record := func(rec string, data map[string]string) string {
		p := engine.RecordPut{ID: fmt.Sprintf("%s-r%d", run, seq.Add(1)), Record: rec, Data: data, At: time.Now().UnixMilli()}
		p.Sig = sign.Sign(admin, "record", p.Body())
		die(call("root", "POST", "/v1/records", p, nil))
		return p.ID
	}
	dep := engine.Deposit{ID: run + "-d", Fund: "main", Pence: int64(n+1) * 1000, At: time.Now().UnixMilli()}
	dep.Sig = sign.Sign(admin, "deposit", dep.Body())
	die(call("root", "POST", "/v1/deposits", dep, nil))
	record("payees/acme", map[string]string{"account": "GB12ACME"})
	var mu sync.Mutex
	filed := []string{}
	prep := func(id string) {
		r := record("invoices/"+id, map[string]string{"status": "open", "payee_id": "acme"})
		mu.Lock()
		filed = append(filed, r)
		mu.Unlock()
		for s, k := range keys {
			a := evidence.Attestation{Source: s, TxKey: id, Field: "payee_id", Value: "acme", Seq: 1, IssuedAt: now, ExpiresAt: now + 86400}
			a.Sig = sign.Sign(k, "evidence", a)
			die(call(s, "POST", "/v1/evidence", a, nil))
		}
		c := contract.Contract{ID: "c-" + id, Principal: "treasury", Agent: "bot", TxKey: id, Tool: "pay_invoice", Fields: rig.PayFields(id, "5000"), IssuedAt: now, ExpiresAt: now + 86400}
		c.Sig = sign.Sign(treasury, "mandate", c.Body())
		die(call("app", "POST", "/v1/contracts", c, nil))
	}
	propose := func(id, account, amount string) (engine.Action, error) {
		in := contract.Action{ContractID: "c-" + id, Tool: "pay_invoice", Args: map[string]string{"invoice_id": id, "payee_id": "acme", "amount": amount, "account": account}}
		var a engine.Action
		err := call("bot", "POST", "/v1/actions", map[string]any{"action": in, "sig": sign.Sign(bot, "propose", policy.Proposed{Agent: "bot", Action: in})}, &a)
		return a, err
	}
	ids := make([]string, n)
	each(par, n, func(i int) { ids[i] = fmt.Sprintf("i%s-%d", run, i); prep(ids[i]) })
	prep("x" + run)
	// wait until the executor has applied every change; it sweeps every few seconds
	wait := func(kind, id string) {
		for t := 0; t < 120; t++ {
			var out struct {
				Applied  bool
				Rejected string
			}
			if call("root", "GET", "/v1/applied/"+kind+"/"+id, nil, &out) == nil && (out.Applied || out.Rejected != "") {
				if out.Rejected != "" {
					die(fmt.Errorf("%s %s was rejected: %s", kind, id, out.Rejected))
				}
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		die(fmt.Errorf("%s %s was never applied", kind, id))
	}
	wait("deposit", dep.ID)
	for _, id := range filed {
		wait("record", id)
	}
	// LOAD_ATTACKS=0 skips the two deliberate attacks: each denial counts towards the agent's suspension
	// (5 an hour), so back-to-back runs such as scripts/chaos.sh would otherwise suspend it.
	if os.Getenv("LOAD_ATTACKS") != "0" {
		bad, err := propose("x"+run, "GB99EVIL", "1000")
		fmt.Println("poisoned account:", bad.Phase, bad.Reason, err)
		bad, err = propose("x"+run, "GB12ACME", "9999")
		fmt.Println("inflated amount: ", bad.Phase, bad.Reason, err)
	}
	fmt.Println("proposing", n) // scripts/chaos.sh waits for this line before it breaks anything
	lat, got := make([]time.Duration, n), make([]engine.Action, n)
	retries.Store(0)
	t0 := time.Now()
	each(par, n, func(i int) {
		t := time.Now()
		a, err := propose(ids[i], "GB12ACME", "1000")
		lat[i], got[i] = time.Since(t), a
		if err != nil {
			fmt.Println("proposal error:", err)
		}
	})
	el := time.Since(t0)
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	fmt.Printf("proposed %d in %.1fs = %.0f/s  p50 %v  p95 %v  max %v  client retries %d\n", n, el.Seconds(), float64(n)/el.Seconds(), lat[n/2].Round(time.Millisecond), lat[n*95/100].Round(time.Millisecond), lat[n-1].Round(time.Millisecond), retries.Load())
	ph := map[engine.Phase]int{}
	why := map[string]int{}
	waitFor := 150 // seconds to wait for every payment to finish; LOAD_WAIT overrides it for outage tests
	if w, err := strconv.Atoi(os.Getenv("LOAD_WAIT")); err == nil && w > 0 {
		waitFor = w
	}
	for try := 0; try < waitFor; try++ {
		ph, why = map[engine.Phase]int{}, map[string]int{}
		var mu sync.Mutex
		each(par, n, func(i int) {
			var a engine.Action
			if call("ann", "GET", "/v1/actions/"+got[i].ID, nil, &a) == nil {
				mu.Lock()
				ph[a.Phase]++
				if a.Phase == engine.Aborted || a.Phase == engine.Denied || a.Phase == engine.Unknown {
					why[a.Reason]++
				}
				mu.Unlock()
			}
		})
		if ph[engine.Ready]+ph[engine.Sending] == 0 {
			break
		}
		time.Sleep(time.Second)
	}
	fmt.Printf("final %v %v after %.1fs\n", ph, why, time.Since(t0).Seconds())
	for i := range got { // show why the first refused payment was refused, field by field
		var a engine.Action
		if ph[engine.Denied] > 0 && call("ann", "GET", "/v1/actions/"+got[i].ID, nil, &a) == nil && a.Phase == engine.Denied {
			for _, f := range a.Ruling.Decision.Fields {
				if f.Verdict == evidence.Deny {
					fmt.Printf("first denial %s: %s %s\n", a.ID, f.Field, f.Reason)
				}
			}
			break
		}
	}
	time.Sleep(12 * time.Second) // let the sealer and reconciler catch up
	intact, sealed := 0, 0
	for i := range got {
		var v struct {
			Intact  bool
			Sealed  int
			Entries []any
		}
		if call("ann", "GET", "/v1/actions/"+got[i].ID+"/audit", nil, &v) == nil && v.Intact {
			intact++
			if v.Sealed == len(v.Entries) {
				sealed++
			}
		}
	}
	var inc []engine.Incident
	die(call("ann", "GET", "/v1/incidents", nil, &inc))
	fmt.Printf("audit intact %d/%d, fully sealed %d, incidents %d\n", intact, n, sealed, len(inc))
}

func each(par, n int, f func(int)) {
	var wg sync.WaitGroup
	c := make(chan int)
	for w := 0; w < par; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range c {
				f(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		c <- i
	}
	close(c)
	wg.Wait()
}

func die(err error) {
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
}
