// Package mcp serves tools over the Model Context Protocol, so an agent platform can put Foresight in front
// of every money-moving tool without linking to it. Two transports: stdio (JSON-RPC 2.0, one message per
// line, both directions, so the server can ask the client to open an approval page) and a stateless HTTP
// endpoint (one JSON-RPC message per POST). Only what the tools need is implemented: initialize, ping,
// tools/list, tools/call, and URL-mode elicitation from the server.
package mcp

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
)

// Versions are the protocol revisions this server speaks, newest first.
var Versions = []string{"2025-11-25", "2025-06-18"}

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

// Peer is the client at the other end of a session. ElicitURL asks it to show the user a URL out of band
// (MCP URL-mode elicitation): the page is opened by the person, so nothing on it passes through the model.
// It returns the client's answer: "accept", "decline" or "cancel".
type Peer interface {
	ElicitURL(ctx context.Context, url, message string) (string, error)
}

type peerKey struct{}

// PeerFrom returns the session's client, or nil when the transport cannot reach it (HTTP) or the client
// did not offer URL elicitation.
func PeerFrom(ctx context.Context) Peer { p, _ := ctx.Value(peerKey{}).(Peer); return p }

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// stdio is one stdio session: requests from the client are answered in order; answers to the server's
// own requests (elicitation) are routed back to whoever is waiting for them.
type stdio struct {
	mu      sync.Mutex
	w       io.Writer
	next    int
	pending map[string]chan message
	urlOK   bool
}

func (s *stdio) write(m map[string]any) {
	b, _ := json.Marshal(m)
	s.mu.Lock()
	s.w.Write(append(b, '\n'))
	s.mu.Unlock()
}

func (s *stdio) ElicitURL(ctx context.Context, url, msg string) (string, error) {
	if !s.urlOK {
		return "", errors.New("the client does not offer URL elicitation")
	}
	s.mu.Lock()
	s.next++
	id := json.RawMessage(`"foresight-` + itoa(s.next) + `"`)
	ch := make(chan message, 1)
	s.pending[string(id)] = ch
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.pending, string(id)); s.mu.Unlock() }()
	e := make([]byte, 8)
	rand.Read(e)
	s.write(map[string]any{"jsonrpc": "2.0", "id": id, "method": "elicitation/create",
		"params": map[string]any{"mode": "url", "message": msg, "url": url, "elicitationId": hex.EncodeToString(e)}})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case m := <-ch:
		if m.Error != nil {
			return "", errors.New(m.Error.Message)
		}
		var r struct {
			Action string `json:"action"`
		}
		json.Unmarshal(m.Result, &r)
		return r.Action, nil
	}
}

// Serve runs a stdio session on r and w until r ends or ctx is cancelled.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	ses := &stdio{w: w, pending: map[string]chan message{}}
	reqs := make(chan message)
	var readErr error
	go func() {
		defer close(reqs)
		sc := bufio.NewScanner(r)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var m message
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil || m.JSONRPC != "2.0" {
				ses.write(map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcError{-32700, "parse error"}})
				continue
			}
			if m.Method == "" && len(m.ID) > 0 { // an answer to one of our requests
				ses.mu.Lock()
				ch := ses.pending[string(m.ID)]
				ses.mu.Unlock()
				if ch != nil {
					ch <- m
				}
				continue
			}
			select {
			case reqs <- m:
			case <-ctx.Done():
				return
			}
		}
		readErr = sc.Err()
	}()
	for q := range reqs {
		if len(q.ID) == 0 {
			continue // a notification, such as notifications/initialized: nothing to answer
		}
		if q.Method == "initialize" {
			ses.urlOK = offersURLElicitation(q.Params)
		}
		res, e := s.handle(context.WithValue(ctx, peerKey{}, Peer(ses)), q)
		m := map[string]any{"jsonrpc": "2.0", "id": q.ID}
		if e != nil {
			m["error"] = e
		} else {
			m["result"] = res
		}
		ses.write(m)
	}
	return readErr
}

// HTTP serves the stateless HTTP transport: one JSON-RPC message per POST, answered in the response. It
// cannot send requests to the client, so tools see no Peer and return the approval link instead.
func (s *Server) HTTP() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "POST a JSON-RPC message", http.StatusMethodNotAllowed)
			return
		}
		var q message
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&q); err != nil || q.JSONRPC != "2.0" {
			http.Error(w, "parse error", http.StatusBadRequest)
			return
		}
		if len(q.ID) == 0 {
			w.WriteHeader(http.StatusAccepted) // notifications need no answer
			return
		}
		res, e := s.handle(r.Context(), q)
		m := map[string]any{"jsonrpc": "2.0", "id": q.ID}
		if e != nil {
			m["error"] = e
		} else {
			m["result"] = res
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(m)
	})
}

func offersURLElicitation(params json.RawMessage) bool {
	var p struct {
		Capabilities struct {
			Elicitation *struct {
				URL *struct{} `json:"url"`
			} `json:"elicitation"`
		} `json:"capabilities"`
	}
	json.Unmarshal(params, &p)
	return p.Capabilities.Elicitation != nil && p.Capabilities.Elicitation.URL != nil
}

func (s *Server) handle(ctx context.Context, q message) (any, *rpcError) {
	switch q.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(q.Params, &p)
		v := Versions[0] // the client's revision if we speak it, otherwise our newest
		if slices.Contains(Versions, p.ProtocolVersion) {
			v = p.ProtocolVersion
		}
		return map[string]any{"protocolVersion": v, "capabilities": map[string]any{"tools": map[string]any{}},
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

func itoa(n int) string {
	b := []byte{}
	for ; n > 0 || len(b) == 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
