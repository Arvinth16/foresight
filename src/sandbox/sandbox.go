// Package sandbox runs tools as WebAssembly: no files, no network, no clock, capped memory and time.
package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"foresight/src/registry"
	"foresight/src/state"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

//go:embed tool.wasm
var guest []byte

type WASM struct {
	rt    wazero.Runtime
	mod   wazero.CompiledModule
	slots chan struct{}
}

// Digest is the SHA-256 of the embedded tool, for the administrator to sign.
func Digest() string { h := sha256.Sum256(guest); return hex.EncodeToString(h[:]) }

// New refuses to start unless the administrator signed this exact tool.
func New(ctx context.Context, parallel int, reg *registry.Registry) (*WASM, error) {
	if err := reg.CheckGuest(guest); err != nil {
		return nil, err
	}
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithMemoryLimitPages(512).WithCloseOnContextDone(true))
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		return nil, err
	}
	m, err := rt.CompileModule(ctx, guest)
	if err != nil {
		return nil, err
	}
	return &WASM{rt, m, make(chan struct{}, parallel)}, nil
}

// capped refuses output beyond a limit.
type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > 256<<10 {
		return 0, errors.New("output too large")
	}
	return c.Buffer.Write(p)
}

func (w *WASM) Run(ctx context.Context, _ string, r state.Rehearsal) (o state.Outcome, err error) {
	ctx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	select {
	case w.slots <- struct{}{}:
		defer func() { <-w.slots }()
	case <-ctx.Done():
		return o, errors.New("sandbox is busy")
	}
	in, _ := json.Marshal(r)
	var out capped
	m, err := w.rt.InstantiateModule(ctx, w.mod, wazero.NewModuleConfig().WithName("").WithStdin(bytes.NewReader(in)).WithStdout(&out))
	if m != nil {
		m.Close(ctx)
	}
	if err != nil {
		return o, fmt.Errorf("sandbox: %w", err)
	}
	d := json.NewDecoder(&out)
	d.DisallowUnknownFields()
	return o, d.Decode(&o)
}
