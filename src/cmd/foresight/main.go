// Command foresight runs one of the separate services, or talks to the gateway.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"foresight/src/sign"
	"foresight/src/telemetry"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"foresight/src/auth"
	"foresight/src/sdk"
	"foresight/src/state"
	"foresight/src/trace"
)

const usage = `foresight <command>
services (each has its own credentials):
  gateway    accepts proposals and approvals; cannot send money
  policy     decides; cannot change records or send money
  executor   the only service the bank obeys
  sealer     signs audit heads
  relay      publishes the outbox of money events to Kafka
  ledger     writes Kafka's money events into PostgreSQL and reconciles them
  review <agent> <dir>  write the review-board pack for one agent
  mcp        serve the agent's Foresight tools over MCP (stdio), signing each proposal
  ledger-init  create the ledger schema and its insert-only service role (run once per deploy)
  bank       simulated provider
  alertlog   receives Alertmanager's notifications and logs them (when no pager is configured)
  rehearse   run one rehearsal from $REHEARSAL (strict sandbox)
  init-db    create indexes (owner account)
offline:
  keys <dir>                       create every key and the registry
  sign <kind> <seed-file> <json>   sign a mandate, evidence, anchor, passkey, deposit or record
  pin-guest <admin-seed> <registry> sign this build's sandbox tool into the registry
  sign-registry <admin-seed> <registry>  sign the registry after an edit (services refuse it unsigned)
  pub <seed-file>                   print the public key of a seed (to pin the administrator)
  hash <secret>                    print a client secret's hash
client (FORESIGHT_URL, FORESIGHT_CLIENT, FORESIGHT_SECRET):
  call <METHOD> <path> [json]      call the API
  replay <action-id>               explain which documents triggered an action
  audit <action-id>                print and verify the audit trail`

func main() {
	if len(os.Args) < 2 {
		fmt.Println(usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func show(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
	return err
}

func run(ctx context.Context, cmd string, args []string) error {
	c := sdk.New(env("FORESIGHT_URL", "http://127.0.0.1:8090"), os.Getenv("FORESIGHT_CLIENT"), os.Getenv("FORESIGHT_SECRET"))
	want := map[string]int{"keys": 1, "sign": 3, "pin-guest": 2, "sign-registry": 2, "pub": 1, "review": 2, "hash": 1, "call": 2, "replay": 1, "audit": 1}
	if len(args) < want[cmd] {
		return errors.New("missing argument\n" + usage)
	}
	switch cmd {
	case "gateway", "policy", "executor", "sealer", "bank", "relay", "ledger":
		stop, err := telemetry.Init(ctx, cmd) // exports only when OTEL_EXPORTER_OTLP_ENDPOINT is set
		if err != nil {
			return err
		}
		defer stop(context.WithoutCancel(ctx))
	}
	switch cmd {
	case "gateway":
		return runGateway(ctx)
	case "policy":
		return runPolicy(ctx)
	case "executor":
		return runExecutor(ctx)
	case "review":
		return review(args[0], args[1])
	case "mcp":
		return runMCP(ctx)
	case "ledger-init":
		return ledgerInit(ctx)
	case "relay":
		return runRelay(ctx)
	case "ledger":
		return runLedger(ctx)
	case "sealer":
		return runSealer(ctx)
	case "bank":
		return runBank(ctx)
	case "alertlog":
		return runAlertLog(ctx)
	case "init-db":
		st, err := store(ctx)
		if err != nil {
			return err
		}
		if err := st.Indexes(ctx); err != nil {
			return err
		}
		return st.MovePasskeys(ctx)
	case "rehearse":
		b, err := base64.StdEncoding.DecodeString(os.Getenv("REHEARSAL"))
		if err != nil {
			return err
		}
		var r state.Rehearsal
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(r.Run())
	case "keys":
		return makeKeys(args[0])
	case "sign":
		return signFile(args[0], args[1], []byte(args[2]))
	case "pin-guest":
		return pinGuest(args[0], args[1])
	case "sign-registry":
		return signRegistry(args[0], args[1])
	case "pub":
		b, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		k, err := sign.Seed(strings.TrimSpace(string(b)))
		if err != nil {
			return err
		}
		t, _ := sign.Public(k).MarshalText()
		fmt.Println(string(t))
		return nil
	case "hash":
		fmt.Println(auth.Hash(args[0]))
		return nil
	case "call":
		var in, out any
		if len(args) > 2 {
			in = json.RawMessage(args[2])
		}
		if err := c.Call(ctx, args[0], args[1], in, &out); err != nil {
			return err
		}
		return show(out)
	case "replay":
		var out trace.Result
		if err := c.Call(ctx, "POST", "/v1/actions/"+args[0]+"/trace", nil, &out); err != nil {
			return err
		}
		return show(out)
	case "audit":
		var out any
		if err := c.Call(ctx, "GET", "/v1/actions/"+args[0]+"/audit", nil, &out); err != nil {
			return err
		}
		return show(out)
	}
	return errors.New("unknown command\n" + usage)
}
