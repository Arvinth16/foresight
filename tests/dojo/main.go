// Command dojo answers JSON lines with Foresight's own rule engine, for the AgentDojo adapter.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"foresight/src/contract"
	"foresight/src/evidence"
)

type ask struct {
	Tool   string                    `json:"tool"`
	Fields map[string]contract.Field `json:"fields"`
	Args   map[string]string         `json:"args"`
	Atts   []evidence.Attestation    `json:"atts"`
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 1<<20)
	for in.Scan() {
		var q ask
		if err := json.Unmarshal(in.Bytes(), &q); err != nil {
			fmt.Println(`{"verdict":"deny","why":"bad input"}`)
			continue
		}
		now := time.Now()
		// The ledger is the bank's own record: the bank is a trusted domain (registry.Trusted), so no attacker
		// in the model can alter it. Documents are one untrusted domain.
		c := contract.Contract{ID: "c", Principal: "user", Agent: "bot", TxKey: "t", Tool: q.Tool, Fields: q.Fields, IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 60}
		out := map[string]any{"verdict": "deny"}
		if err := c.Validate(); err != nil {
			out["why"] = err.Error()
		} else if a, err := c.Canonicalise(contract.Action{ContractID: "c", Tool: q.Tool, Args: q.Args}); err != nil {
			out["why"] = err.Error()
		} else {
			d := evidence.Certify(c, a, q.Atts, evidence.Registry{"document": {"document"}, "ledger": {}}, nil, now)
			out["verdict"], out["why"] = d.Verdict, d.Fields
		}
		b, _ := json.Marshal(out)
		fmt.Println(string(b))
	}
}
