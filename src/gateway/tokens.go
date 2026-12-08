package gateway

import (
	"errors"
	"foresight/src/auth"
	"net"
	"net/http"
)

func (g *Gateway) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	id, sec, basic := r.BasicAuth()
	grant := r.FormValue("grant_type")
	if !basic || (grant != "client_credentials" && grant != exchangeGrant) {
		reply(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if len(id) > 64 {
		id = id[:64]
	}
	for _, k := range []string{"token-id:" + id, "token-ip:" + host} {
		if err := g.allow(r.Context(), k, g.TokenLimit); err != nil {
			fail(w, err)
			return
		}
	}
	if grant == exchangeGrant {
		g.exchange(w, r, id, sec)
		return
	}
	t, err := g.Auth.IssueFor(id, sec, r.FormValue("resource"))
	if errors.Is(err, auth.ErrResource) {
		reply(w, 400, map[string]string{"error": "invalid_target"}) // RFC 8707: not a resource this server issues for
		return
	}
	if err != nil {
		reply(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	reply(w, 200, map[string]any{"access_token": t, "token_type": "Bearer", "expires_in": int(g.Auth.TTL.Seconds())})
}
