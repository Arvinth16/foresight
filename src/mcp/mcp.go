// Package mcp serves tools over the Model Context Protocol's stdio transport (JSON-RPC 2.0, one message
// per line), so an agent platform can put Foresight in front of every money-moving tool without
// linking to it. Only what the tools need is implemented: initialize, ping, tools/list, tools/call.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
)

const Protocol = "2025-06-18"

// Tool is one callable tool. Call's result is returned to the model as JSON text; an error is
// returned as a tool error (isError), which the model sees, not as a protocol failure.
type Tool struct {
	Name        string                                                       `json:"name"`
	Description string                                                       `json:"description"`
	InputSchema map[string]any                                               `json:"inputSchema"`
	Call        func(ctx context.Context, args json.RawMessage) (any, error) `json:"-"`
}

type Server struct {
	Name, Version string
	Tools         []Tool
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve answers requests from r on w until r ends or ctx is cancelled. Requests are answered one at a time.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	var mu sync.Mutex
	send := func(id json.RawMessage, result any, e *rpcError) {
		m := map[string]any{"jsonrpc": "2.0", "id": id}
		if e != nil {
			m["error"] = e
		} else {
			m["result"] = result
		}
		b, _ := json.Marshal(m)
		mu.Lock()
		w.Write(append(b, '\n'))
		mu.Unlock()
	}
	for sc.Scan() && ctx.Err() == nil {
		var q request
		if err := json.Unmarshal(sc.Bytes(), &q); err != nil || q.JSONRPC != "2.0" {
			send(json.RawMessage("null"), nil, &rpcError{-32700, "parse error"})
			continue
		}
		if len(q.ID) == 0 {
			continue // a notification, such as notifications/initialized: nothing to answer
		}
		res, e := s.handle(ctx, q)
		send(q.ID, res, e)
	}
	return sc.Err()
}

func (s *Server) handle(ctx context.Context, q request) (any, *rpcError) {
	switch q.Method {
	case "initialize":
		return map[string]any{"protocolVersion": Protocol, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]string{"name": s.Name, "version": s.Version}}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": s.Tools}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(q.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		for _, t := range s.Tools {
			if t.Name != p.Name {
				continue
			}
			out, err := t.Call(ctx, p.Arguments)
			if err != nil {
				return map[string]any{"content": []map[string]string{{"type": "text", "text": err.Error()}}, "isError": true}, nil
			}
			b, _ := json.Marshal(out)
			return map[string]any{"content": []map[string]string{{"type": "text", "text": string(b)}}, "structuredContent": out, "isError": false}, nil
		}
		return nil, &rpcError{-32602, "unknown tool"}
	}
	return nil, &rpcError{-32601, "method not found"}
}
