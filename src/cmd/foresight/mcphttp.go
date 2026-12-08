package main

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"strings"

	"foresight/src/mcp"
)

// serveMCPHTTP serves the Foresight tools over MCP's HTTP transport as an OAuth protected resource
// (mcp.Server.Protected). MCP_RESOURCE is this endpoint's canonical URL; TOKEN_PUBLIC the gateway's
// token-signing public key (base64, "foresight pub" on the token seed); MCP_CLIENTS the clients allowed
// (default: the agent's own client); MCP_ORIGINS the browser origins allowed (none by default). The
// gateway must list MCP_RESOURCE in its TOKEN_RESOURCES so clients can get a token for it.
func serveMCPHTTP(ctx context.Context, s *mcp.Server, addr, gateway string) error {
	pub, err := base64.StdEncoding.DecodeString(os.Getenv("TOKEN_PUBLIC"))
	if err != nil {
		return errors.New("TOKEN_PUBLIC must be the gateway's token key in base64")
	}
	list := func(v string) []string { return strings.Fields(strings.ReplaceAll(v, ",", " ")) }
	h, err := s.Protected(mcp.Resource{URL: os.Getenv("MCP_RESOURCE"), Authorization: gateway, TokenKey: pub,
		Clients: list(env("MCP_CLIENTS", env("FORESIGHT_CLIENT", env("AGENT", "bot")))), Origins: list(os.Getenv("MCP_ORIGINS"))})
	if err != nil {
		return err
	}
	return listen(ctx, addr, h)
}
