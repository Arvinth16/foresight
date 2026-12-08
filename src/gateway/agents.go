package gateway

import (
	"foresight/src/ap2"
	"foresight/src/engine"
	"net/http"
)

// putAP2 files a person-signed AP2 open Payment Mandate as the Foresight mandate it derives to (src/ap2).
func (g *Gateway) putAP2(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
	var in struct {
		Mandate   string `json:"mandate"`
		Principal string `json:"principal"`
		Agent     string `json:"agent"`
		TxKey     string `json:"tx_key"`
	}
	if err := read(r, &in); err != nil {
		return nil, err
	}
	c, err := ap2.Derive(in.Mandate, g.Engine.Reg, in.Principal, in.Agent, in.TxKey)
	if err != nil {
		return nil, bad{err}
	}
	if err := g.Engine.PutContract(r.Context(), c); err != nil {
		return nil, input(err)
	}
	return map[string]string{"contract_id": c.ID}, nil
}

// proposal tells an agent where its own proposal stands: phase and reason, not the evidence, documents
// or approvers behind it. Another agent's action looks the same as none.
func (g *Gateway) proposal(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
	a, err := g.Engine.Action(r.Context(), r.PathValue("id"))
	if err != nil || a.Agent != sub {
		return nil, engine.ErrNotFound // another agent's action looks the same as none
	}
	return map[string]any{"id": a.ID, "phase": a.Phase, "reason": a.Reason}, nil
}
