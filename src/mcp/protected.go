package mcp

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"foresight/src/auth"
)

// Resource describes this MCP server as an OAuth protected resource (RFC 9728).
type Resource struct {
	URL           string            // canonical URL of the MCP endpoint, the audience tokens must name (RFC 8707)
	Authorization string            // the authorization server that issues those tokens (the gateway)
	TokenKey      ed25519.PublicKey // the authorization server's token-signing key
	Clients       []string          // clients allowed to use this server
	Origins       []string          // browser origins allowed; none by default (DNS rebinding)
}

// Protected serves the HTTP transport behind bearer tokens issued for exactly r.URL, and publishes the
// metadata that tells a client where to get one:
//   - GET /.well-known/oauth-protected-resource[<path>] (RFC 9728);
//   - any request to <path> without such a token gets 401 with WWW-Authenticate naming that metadata.
//
// The token is checked here and never passed on: tools call the gateway with the server's own credentials,
// and the gateway refuses a token issued for this resource (its audience is wrong there).
func (s *Server) Protected(r Resource) (http.Handler, error) {
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme == "" || u.Host == "" || len(r.TokenKey) != ed25519.PublicKeySize {
		return nil, errors.New("a protected MCP endpoint needs an absolute URL and the token key")
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	meta := u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + strings.TrimSuffix(u.Path, "/")
	m := http.NewServeMux()
	describe := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"resource": r.URL, "authorization_servers": []string{r.Authorization},
			"bearer_methods_supported": []string{"header"}, "resource_name": "Foresight"})
	}
	m.HandleFunc("GET /.well-known/oauth-protected-resource", describe)
	if p := strings.TrimSuffix(u.Path, "/"); p != "" {
		m.HandleFunc("GET /.well-known/oauth-protected-resource"+p, describe)
	}
	rpc := s.HTTP()
	m.HandleFunc(path, func(w http.ResponseWriter, q *http.Request) {
		if o := q.Header.Get("Origin"); o != "" && !slices.Contains(r.Origins, o) {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if v := q.Header.Get("MCP-Protocol-Version"); v != "" && !slices.Contains(Versions, v) {
			http.Error(w, "unsupported MCP-Protocol-Version", http.StatusBadRequest)
			return
		}
		tok, ok := strings.CutPrefix(q.Header.Get("Authorization"), "Bearer ")
		c, err := auth.Verify(r.TokenKey, tok, r.URL)
		if !ok || err != nil || !slices.Contains(r.Clients, c.Subject) {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+meta+`", error="invalid_token"`)
			http.Error(w, "a token issued for this resource is required", http.StatusUnauthorized)
			return
		}
		rpc.ServeHTTP(w, q)
	})
	return m, nil
}
