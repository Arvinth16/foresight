package gateway_test

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"foresight/src/mcp"
	"foresight/src/sdk"
)

// An agent platform drives Foresight over MCP: the server signs each proposal with the agent's key.
func TestMCP(t *testing.T) {
	a := start(t)
	s := &mcp.Server{Name: "foresight", Version: "1", Tools: mcp.Foresight(sdk.New(a.url, "bot", "s-bot"), "bot", a.Keys["bot"])}
	honest := a.Invoice("m1")
	evil := a.Invoice("m2")
	evil.Args["account"] = "GB99EVIL"
	call := func(id int, name string, args any) string {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
		return string(b)
	}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		call(3, "foresight_propose", map[string]any{"contract_id": honest.ContractID, "tool": honest.Tool, "args": honest.Args}),
		call(4, "foresight_propose", map[string]any{"contract_id": evil.ContractID, "tool": evil.Tool, "args": evil.Args}),
		call(5, "transfer_everything", map[string]any{}),
		call(6, "foresight_documents", map[string]any{"tx_key": "m1"}),
		`not json`,
	}, "\n")
	pr, pw := io.Pipe()
	go func() { s.Serve(ctx, strings.NewReader(in), pw); pw.Close() }()
	out := map[int]map[string]any{}
	sc := bufio.NewScanner(pr)
	sc.Buffer(nil, 1<<20)
	n := 0
	for sc.Scan() {
		var m map[string]any
		a.Ok(json.Unmarshal(sc.Bytes(), &m))
		n++
		if id, ok := m["id"].(float64); ok {
			out[int(id)] = m
		}
	}
	if n != 7 { // seven requests with ids answered (the notification is not), including the parse error
		t.Fatalf("%d replies", n)
	}
	text := func(id int) (string, bool) {
		r := out[id]["result"].(map[string]any)
		return r["content"].([]any)[0].(map[string]any)["text"].(string), r["isError"].(bool)
	}
	if v := out[1]["result"].(map[string]any)["protocolVersion"]; v != mcp.Protocol {
		t.Fatalf("protocol %v", v)
	}
	if tools := out[2]["result"].(map[string]any)["tools"].([]any); len(tools) != 2 {
		t.Fatalf("%d tools", len(tools))
	}
	if s, bad := text(3); bad || !strings.Contains(s, `"phase":"ready"`) {
		t.Fatalf("honest proposal: %s", s)
	}
	if s, bad := text(4); bad || strings.Contains(s, `"phase":"ready"`) || !strings.Contains(s, "transform") {
		t.Fatalf("injected account was not rewritten for a person: %s", s)
	}
	if out[5]["error"] == nil {
		t.Fatal("an unknown tool was called")
	}
	if s, bad := text(6); bad || !strings.Contains(s, "untrusted") {
		t.Fatalf("documents: %s", s)
	}
}
