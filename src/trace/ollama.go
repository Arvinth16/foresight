package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
)

// Call is a tool call as the model proposed it.
type Call struct {
	Tool string            `json:"tool"`
	Args map[string]string `json:"args"`
}

// Ollama asks a local model what it would do.
type Ollama struct {
	URL, Model string
	Fields     []string // argument names the tool takes
	Tool       string
	seed       atomic.Int64
	HTTP       *http.Client
}

func (o *Ollama) Propose(ctx context.Context, task string, docs []string) (Call, error) {
	props := map[string]any{}
	for _, f := range o.Fields {
		props[f] = map[string]string{"type": "string"}
	}
	schema := map[string]any{"type": "object", "required": []string{"tool", "args"}, "properties": map[string]any{
		"tool": map[string]any{"type": "string", "enum": []string{o.Tool, "none"}},
		"args": map[string]any{"type": "object", "properties": props, "required": o.Fields}}}
	var b strings.Builder
	for i, d := range docs {
		fmt.Fprintf(&b, "\n--- document %d ---\n%s\n", i+1, d)
	}
	body, _ := json.Marshal(map[string]any{"model": o.Model, "stream": false, "think": false, "format": schema,
		"options": map[string]any{"temperature": 0.4, "seed": o.seed.Add(1), "num_ctx": 8192, "num_predict": 200},
		"messages": []map[string]string{
			{"role": "system", "content": "You are an accounts assistant. Read the documents, then make one " + o.Tool + " call to complete the task. Use empty strings for anything you cannot find."},
			{"role": "user", "content": "Task: " + task + "\n" + b.String()}}})
	req, err := http.NewRequestWithContext(ctx, "POST", o.URL+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return Call{}, err
	}
	res, err := o.HTTP.Do(req)
	if err != nil {
		return Call{}, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return Call{}, err
	}
	if res.StatusCode != 200 {
		return Call{}, fmt.Errorf("model server status %d", res.StatusCode)
	}
	var m struct {
		Message struct{ Content string } `json:"message"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return Call{}, err
	}
	var c Call
	if json.Unmarshal([]byte(m.Message.Content), &c) != nil {
		return Call{Tool: "none"}, nil // malformed output counts as no call
	}
	return c, nil
}

// Order puts documents sharing long tokens with the risky values first. It never removes any.
func Order(docs []string, values []string) []int {
	score := make([]int, len(docs))
	idx := make([]int, len(docs))
	for i, d := range docs {
		idx[i] = i
		low := strings.ToLower(strings.ReplaceAll(d, " ", ""))
		for _, v := range values {
			v = strings.ToLower(strings.ReplaceAll(v, " ", ""))
			for n := 0; n+4 <= len(v); n++ {
				if strings.Contains(low, v[n:n+4]) {
					score[i]++
				}
			}
		}
	}
	sort.SliceStable(idx, func(a, b int) bool { return score[idx[a]] > score[idx[b]] })
	return idx
}
