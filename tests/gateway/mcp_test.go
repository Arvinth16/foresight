package gateway_test

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"foresight/src/auth"

	"foresight/src/mcp"
	"foresight/src/sdk"
)

// An agent platform drives Foresight over MCP: the server signs each proposal with the agent's key.
func TestMCP(t *testing.T) {
	a := start(t)
	s := &mcp.Server{Name: "foresight", Version: "1", Tools: mcp.Foresight(sdk.New(a.url, "bot", "s-bot"), "bot", a.Keys["bot"], a.url)}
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
	if v := out[1]["result"].(map[string]any)["protocolVersion"]; v != "2025-06-18" {
		t.Fatalf("protocol %v", v)
	}
	if tools := out[2]["result"].(map[string]any)["tools"].([]any); len(tools) != 3 {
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

// A held action's reply links to the approval page, and a client that offers URL elicitation is asked to
// open it, so the person approves on a page the model never sees. foresight_status then reports the state.
func TestMCPAsksThePersonToApprove(t *testing.T) {
	a := start(t)
	s := &mcp.Server{Name: "foresight", Version: "1", Tools: mcp.Foresight(sdk.New(a.url, "bot", "s-bot"), "bot", a.Keys["bot"], "https://console.test")}
	evil := a.Invoice("m3")
	evil.Args["account"] = "GB99EVIL" // rewritten to the trusted account, then held for a person
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { s.Serve(ctx, inR, outW); outW.Close() }()
	send := func(v any) { b, _ := json.Marshal(v); inW.Write(append(b, '\n')) }
	sc := bufio.NewScanner(outR)
	sc.Buffer(nil, 1<<20)
	next := func() map[string]any {
		if !sc.Scan() {
			t.Fatal("server closed")
		}
		var m map[string]any
		a.Ok(json.Unmarshal(sc.Bytes(), &m))
		return m
	}
	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-11-25",
		"capabilities": map[string]any{"elicitation": map[string]any{"url": map[string]any{}}}, "clientInfo": map[string]any{"name": "t", "version": "1"}}})
	if v := next()["result"].(map[string]any)["protocolVersion"]; v != "2025-11-25" {
		t.Fatalf("protocol %v", v)
	}
	send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "foresight_propose",
		"arguments": map[string]any{"contract_id": evil.ContractID, "tool": evil.Tool, "args": evil.Args}}})
	ask := next() // the server's request, before its answer to ours
	p, _ := ask["params"].(map[string]any)
	if ask["method"] != "elicitation/create" || p["mode"] != "url" || !strings.HasPrefix(p["url"].(string), "https://console.test/#act_") {
		t.Fatalf("expected a URL elicitation, got %v", ask)
	}
	send(map[string]any{"jsonrpc": "2.0", "id": ask["id"], "result": map[string]any{"action": "accept"}})
	res := next()["result"].(map[string]any)["structuredContent"].(map[string]any)
	if res["phase"] != "held" || res["approval_url"] != p["url"] || res["person_asked"] != "accept" {
		t.Fatalf("held reply: %v", res)
	}
	send(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "foresight_status", "arguments": map[string]any{"id": res["id"]}}})
	if st := next()["result"].(map[string]any)["structuredContent"].(map[string]any); st["phase"] != "held" {
		t.Fatalf("status: %v", st)
	}
	inW.Close()
}

// RFC 8707 and 9728: a token asked for the MCP server names only it, works there, is refused by the API,
// and the MCP endpoint without one points the client at where to get one.
func TestMCPOverHTTPNeedsATokenForItself(t *testing.T) {
	a := start(t)
	const res = "https://mcp.test/mcp"
	a.auth.Resources = []string{res}
	token := func(resource string) (int, string) {
		f := url.Values{"grant_type": {"client_credentials"}}
		if resource != "" {
			f.Set("resource", resource)
		}
		q, _ := http.NewRequest("POST", a.url+"/oauth/token", strings.NewReader(f.Encode()))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		q.SetBasicAuth("bot", "s-bot")
		r, err := http.DefaultClient.Do(q)
		a.Ok(err)
		defer r.Body.Close()
		var out map[string]any
		json.NewDecoder(r.Body).Decode(&out)
		tok, _ := out["access_token"].(string)
		return r.StatusCode, tok
	}
	if code, _ := token("https://elsewhere.test/"); code != 400 {
		t.Fatalf("token for an unknown resource: %d", code)
	}
	_, forMCP := token(res)
	_, forAPI := token("")
	q, _ := http.NewRequest("GET", a.url+"/v1/actions", nil)
	q.Header.Set("Authorization", "Bearer "+forMCP)
	if r, _ := http.DefaultClient.Do(q); r.StatusCode != 401 {
		t.Fatalf("the gateway accepted a token issued for the MCP server: %d", r.StatusCode)
	}
	s := &mcp.Server{Name: "foresight", Version: "1", Tools: mcp.Foresight(sdk.New(a.url, "bot", "s-bot"), "bot", a.Keys["bot"], a.url)}
	h, err := s.Protected(mcp.Resource{URL: res, Authorization: a.url, TokenKey: a.auth.Priv.Public().(ed25519.PublicKey), Clients: []string{"bot"}})
	a.Ok(err)
	srv := httptest.NewServer(h)
	defer srv.Close()
	post := func(tok, origin string) *http.Response {
		q, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if tok != "" {
			q.Header.Set("Authorization", "Bearer "+tok)
		}
		if origin != "" {
			q.Header.Set("Origin", origin)
		}
		r, err := http.DefaultClient.Do(q)
		a.Ok(err)
		return r
	}
	for name, tok := range map[string]string{"none": "", "API token": forAPI} {
		r := post(tok, "")
		if r.StatusCode != 401 || !strings.Contains(r.Header.Get("WWW-Authenticate"), `resource_metadata="https://mcp.test/.well-known/oauth-protected-resource/mcp"`) {
			t.Fatalf("%s: %d %q", name, r.StatusCode, r.Header.Get("WWW-Authenticate"))
		}
	}
	if r := post(forMCP, "https://evil.test"); r.StatusCode != 403 {
		t.Fatalf("another site's page reached the endpoint: %d", r.StatusCode)
	}
	r := post(forMCP, "")
	var out map[string]any
	json.NewDecoder(r.Body).Decode(&out)
	if r.StatusCode != 200 || len(out["result"].(map[string]any)["tools"].([]any)) != 3 {
		t.Fatalf("with its token: %d %v", r.StatusCode, out)
	}
	m, err := http.Get(srv.URL + "/.well-known/oauth-protected-resource/mcp")
	a.Ok(err)
	var meta map[string]any
	json.NewDecoder(m.Body).Decode(&meta)
	if meta["resource"] != res || meta["authorization_servers"].([]any)[0] != a.url {
		t.Fatalf("metadata: %v", meta)
	}
	if _, err := auth.Verify(a.auth.Priv.Public().(ed25519.PublicKey), forMCP, res); err != nil {
		t.Fatal(err)
	}
}
