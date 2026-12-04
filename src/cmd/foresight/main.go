// Command foresight runs one of the separate services, or talks to the gateway.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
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
  bank       simulated provider
  rehearse   run one rehearsal from $REHEARSAL (strict sandbox)
  init-db    create indexes (owner account)
offline:
  keys <dir>                       create every key and the registry
  sign <kind> <seed-file> <json>   sign a mandate, evidence, anchor, passkey, deposit or record
  pin-guest <admin-seed> <registry> sign this build's sandbox tool into the registry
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
	want := map[string]int{"keys": 1, "sign": 3, "pin-guest": 2, "hash": 1, "call": 2, "replay": 1, "audit": 1}
	if len(args) < want[cmd] {
		return errors.New("missing argument\n" + usage)
	}
	switch cmd {
	case "gateway":
		return runGateway(ctx)
	case "policy":
		return runPolicy(ctx)
	case "executor":
		return runExecutor(ctx)
	case "sealer":
		return runSealer(ctx)
	case "bank":
		return runBank(ctx)
	case "init-db":
		st, err := store(ctx)
		if err != nil {
			return err
		}
		return st.Indexes(ctx)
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
