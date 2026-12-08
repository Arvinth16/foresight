package main

import (
	"context"
	"errors"
	"os"
	"strings"

	"foresight/src/mcp"
	"foresight/src/sdk"
	"foresight/src/sign"
)

// runMCP puts Foresight in front of an agent's money-moving tools over MCP (stdio). It runs beside the
// agent, holds the agent's signing seed and client secret, and signs every proposal itself, so the
// model never sees a key. FORESIGHT_URL, FORESIGHT_CLIENT, FORESIGHT_SECRET or FORESIGHT_SECRET_FILE, AGENT, AGENT_SEED_FILE.
func runMCP(ctx context.Context) error {
	b, err := os.ReadFile(os.Getenv("AGENT_SEED_FILE"))
	if err != nil {
		return errors.New("AGENT_SEED_FILE is required")
	}
	key, err := sign.Seed(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	agent := env("AGENT", "bot")
	secret := os.Getenv("FORESIGHT_SECRET")
	if f := os.Getenv("FORESIGHT_SECRET_FILE"); f != "" { // keeps the secret out of the agent's environment
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		secret = strings.TrimSpace(string(b))
	}
	c := sdk.New(env("FORESIGHT_URL", "http://localhost:8090"), env("FORESIGHT_CLIENT", agent), secret)
	url := env("FORESIGHT_URL", "http://localhost:8090")
	s := &mcp.Server{Name: "foresight", Version: "1", Tools: mcp.Foresight(c, agent, key, env("CONSOLE_URL", url))}
	if addr := os.Getenv("MCP_HTTP"); addr != "" {
		return serveMCPHTTP(ctx, s, addr, url)
	}
	return s.Serve(ctx, os.Stdin, os.Stdout)
}
