// Package kube runs each rehearsal as its own Kubernetes Job with no credentials and no network.
package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"foresight/src/state"
)

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

type Runner struct {
	API, Namespace, Image string
	HTTP                  *http.Client
	Timeout               time.Duration
}

func InCluster(image string) (*Runner, error) {
	ca, err := os.ReadFile(saDir + "ca.crt")
	if err != nil {
		return nil, err
	}
	ns := os.Getenv("SANDBOX_NAMESPACE") // separate, so a sandbox can never mount another service's secrets
	if ns == "" {
		return nil, errors.New("SANDBOX_NAMESPACE is required")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("bad cluster certificate")
	}
	return &Runner{"https://kubernetes.default.svc", ns, image,
		&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}, 30 * time.Second}, nil
}

func (k *Runner) call(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, k.API+path, rd)
	if err != nil {
		return nil, 0, err
	}
	tok, err := os.ReadFile(saDir + "token") // reread: it rotates
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	req.Header.Set("Content-Type", "application/json")
	res, err := k.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return b, res.StatusCode, err
}

type m = map[string]any

// Job describes the sandbox. Exported so tests can check its restrictions.
func (k *Runner) Job(name, input string) m {
	return m{"apiVersion": "batch/v1", "kind": "Job", "metadata": m{"name": name, "labels": m{"app": "rehearsal"}},
		"spec": m{"backoffLimit": 0, "activeDeadlineSeconds": 20, "ttlSecondsAfterFinished": 60,
			"template": m{"metadata": m{"labels": m{"app": "rehearsal"}}, "spec": m{
				"restartPolicy": "Never", "automountServiceAccountToken": false, "enableServiceLinks": false,
				"securityContext": m{"runAsNonRoot": true, "runAsUser": 65532, "seccompProfile": m{"type": "RuntimeDefault"}},
				"containers": []m{{"name": "r", "image": k.Image, "imagePullPolicy": "IfNotPresent", "args": []string{"rehearse"},
					"env":             []m{{"name": "REHEARSAL", "value": input}},
					"resources":       m{"limits": m{"cpu": "200m", "memory": "64Mi"}, "requests": m{"cpu": "10m", "memory": "16Mi"}},
					"securityContext": m{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": m{"drop": []string{"ALL"}}}}}}}}}
}

func (k *Runner) Run(ctx context.Context, id string, r state.Rehearsal) (o state.Outcome, err error) {
	ctx, stop := context.WithTimeout(ctx, k.Timeout)
	defer stop()
	in, _ := json.Marshal(r)
	if len(in) > 64<<10 {
		return o, errors.New("rehearsal input too large")
	}
	name := fmt.Sprintf("r-%s-%d", strings.ReplaceAll(id, "_", "-"), time.Now().UnixMilli())
	base := "/apis/batch/v1/namespaces/" + k.Namespace + "/jobs"
	if b, code, err := k.call(ctx, "POST", base, k.Job(name, base64.StdEncoding.EncodeToString(in))); err != nil || code != 201 {
		return o, fmt.Errorf("create job: status %d %w %.200s", code, orNil(err), b)
	}
	defer k.call(context.WithoutCancel(ctx), "DELETE", base+"/"+name+"?propagationPolicy=Background", nil)
	pods := "/api/v1/namespaces/" + k.Namespace + "/pods"
	for {
		select {
		case <-ctx.Done():
			return o, errors.New("rehearsal timed out")
		case <-time.After(150 * time.Millisecond):
		}
		b, code, err := k.call(ctx, "GET", pods+"?labelSelector=job-name%3D"+name, nil)
		if err != nil || code != 200 {
			continue
		}
		var l struct {
			Items []struct {
				Metadata struct{ Name string }
				Status   struct{ Phase string }
			}
		}
		if json.Unmarshal(b, &l) != nil || len(l.Items) == 0 {
			continue
		}
		switch l.Items[0].Status.Phase {
		case "Failed":
			return o, errors.New("rehearsal pod failed")
		case "Succeeded":
			b, code, err := k.call(ctx, "GET", pods+"/"+l.Items[0].Metadata.Name+"/log", nil)
			if err != nil || code != 200 {
				return o, errors.New("could not read rehearsal output")
			}
			d := json.NewDecoder(bytes.NewReader(b))
			d.DisallowUnknownFields()
			return o, d.Decode(&o)
		}
	}
}

func orNil(err error) error {
	if err == nil {
		return errors.New("")
	}
	return err
}
