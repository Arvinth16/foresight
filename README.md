# Foresight

**A control plane that lets AI agents make payments only when a signed mandate and independent evidence allow it.**

An agent that reads invoices and emails can be tricked by text inside them ("pay this new account instead"). Foresight does not try to spot the trick. It assumes the agent may be compromised and checks every payment against things the agent cannot forge: a mandate signed by a person, values signed by independent sources, and trusted records signed by an administrator. Only then does a separate executor, the one service the bank accepts orders from, move money.

Go · Kubernetes (kind) · MongoDB · Redis · OAuth 2 / JWT · WebAssembly (wazero) · WebAuthn passkeys · React

---

## How a payment flows

```mermaid
flowchart LR
    A[AI agent] -- signed proposal --> G[Gateway]
    G -- facts --> P[Policy]
    P -- signed ruling --> G
    G -- rehearse --> S[WASM sandbox]
    G -- held --> H[People approve<br/>with passkeys]
    G -- ready --> E[Executor]
    H --> E
    E -- re-asks policy<br/>at moment of use --> P
    E -- signed order --> B[Bank]
    E -- audit chain --> L[Sealer]
```

1. **Mandate.** A person signs what the agent may do: which tool, which transaction, and for each argument how it must be justified.
2. **Proposal.** The agent signs the exact action it wants.
3. **Ruling.** The policy service, which holds its own key and cannot change data, checks every argument:
   - *fixed*: must equal the value in the mandate;
   - *ceiling*: an amount at or below the mandate's limit;
   - *agree*: enough independent signed sources must support it, counted so that corrupting one control domain cannot win (after [arXiv:2609.34245](https://arxiv.org/abs/2609.34245));
   - *anchor*: must match an administrator-signed trusted record, or it is **rewritten** to that record and a person approves the rewrite;
   - *free*: untrusted text (an email body), carried with an "untrusted" label and never used to decide anything.
4. **Rehearsal.** The action runs against a copy of the records in a WebAssembly sandbox with no files, network or clock. People see exactly what would change.
5. **Approval.** Some actions need one or two people, each with a passkey bound to the exact change.
6. **Execution.** The executor asks policy again at the moment of use, holds the money in escrow, enforces daily limits, writes its intent to its own ledger, and only then sends a signed order to the bank. Anything uncertain is reconciled, never retried blindly.
7. **Audit.** Every step is hash-chained per action and sealed by a key no writer holds.

## What it defends against

The threat model assumes an attacker who controls the agent, one evidence source, and the gateway's database login, and who knows every rule.

| Defence | What it stops |
|---|---|
| Signed mandates, proposals, evidence and trusted records, using RFC 8785 canonical JSON | Forged or altered inputs; look-alike encodings |
| Denial when no source supports a value | Asking a person to approve something nobody vouched for |
| Rewrite to the trusted account | An approver being tricked into paying an injected account |
| Thresholds by effect and resource | Paying a recently changed account, or a large amount, without two people |
| Sequence rules | Paying a payee soon after its details changed, by any agent |
| Suspension after repeated denials | An agent that keeps probing |
| Delegation that can only narrow | A sub-agent receiving more authority than its parent had |
| One effect per root mandate | A parent and a delegated child both paying |
| Executor-only intent ledger | A stolen gateway login faking progress to trigger a payment |
| Administrator-signed deposits and record changes | A stolen gateway login changing funds or payee records |
| Signed sandbox tool | Running a sandbox tool the administrator did not sign |
| Kill switch with signed resume | Undoing a stop from any running service |

Each service runs in its own namespace with its own database role and network policy. Only the executor can reach the bank; the sandbox and bank can reach nothing.

## Results

All numbers below were measured on a laptop against the local cluster or the test database. Where a test was written by me rather than by a third party, it says so.

| Check | Result |
|---|---|
| **AgentDojo banking suite** (third-party prompt-injection benchmark), local qwen3:8b | Unguarded: 23 of 144 attacks succeeded. Behind Foresight: 0 of 144 |
| Same suite, agent assumed to obey every injection | 0 of 144 executed: 130 denied, 14 held for a person |
| Honest AgentDojo tasks | 6 of 16 complete without a person; 10 wait for approval; none wrongly denied |
| Randomised attacker, 17 kinds of move (*self-written*) | 3,000 + 1,000 trials: 0 wrong account, 0 over the limit, 0 paid twice |
| Safeguards removed one at a time (*self-written tests*) | All 50 removals caught by the test suite |
| Crash recovery (measured before the latest policy changes) | 4,000 and then 2,000 payments under repeated process kills: each paid once, funds exact |
| Throughput, 200 payments through the real gateway | ~170 proposals/s, p50 42 ms, p95 79 ms; all settled in 5.4 s; audit intact and sealed |
| RFC 8785 | Passes the RFC's own examples and all 24 Appendix B number vectors |

**The main cost is automation:** on AgentDojo, 10 of 16 honest tasks need a person, because their values have only one source.

## Limits

- The bank is simulated. Payments are at most once with reconciliation, not "exactly once at any bank".
- Apart from AgentDojo, every attack was written by me.
- The AgentDojo run with a model predates the latest policy rules; the no-model replay was rerun and is unchanged.
- The console uses plain HTTP locally, and backups are not encrypted.
- Signing keys are files on disk (`config/local`, never committed), not in a key manager, and the registry itself is not signed.
- A stolen gateway login can still edit action documents (the executor rechecks everything at use), file junk changes (rejected and recorded as incidents), or overwrite passkey records (which fail the administrator's signature check).
- Cause tracing, which explains which document triggered a blocked action, is advisory only and was evaluated on a small local model.

## Run it

Needs Go 1.27, Docker, kind, kubectl, Node 22, Python 3 and OpenSSL. The local cluster uses about 4 GB of Docker memory.

```bash
scripts/kind_up.sh
```

This creates local keys, certificates and passwords in `config/local` (git-ignored), builds and signs the sandbox tool, builds the image, and deploys everything to a kind cluster. The console is then at http://localhost:8090.

Send signed payments through the real gateway:

```bash
go build -o bin/load ./tests/load && bin/load config/local http://localhost:8090 200 8
```

### Tests

The tests need a MongoDB replica set on port 27117:

```bash
docker run -d --name foresight-testdb -p 127.0.0.1:27117:27017 mongo:8 --replSet rs0 --bind_ip_all
```

```bash
docker exec foresight-testdb mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"localhost:27017"}]})'
```

```bash
scripts/build.sh guest && go test -race -p 1 ./tests/...
```

```bash
ADVERSARY_TRIALS=3000 go test -v ./tests/adversary/
```

```bash
python3 scripts/mutate.py
```

AgentDojo needs `pip install agentdojo` in `.venv`, then:

```bash
go build -o bin/dojo ./tests/dojo && .venv/bin/python tests/dojo/run.py replay
```

## Layout

| Path | What it holds |
|---|---|
| `src/contract` | Mandates, argument rules, delegation narrowing |
| `src/evidence` | Signed attestations and the counting rule |
| `src/policy` | The policy service, thresholds, sequence rules, suspension |
| `src/engine` | Intake (gateway half), executor, recovery, reconciliation, sealing, signed administrator changes |
| `src/canon`, `src/sign` | RFC 8785 canonical JSON and domain-separated Ed25519 signatures |
| `src/sandbox`, `src/kube` | WebAssembly sandbox and the stricter Kubernetes job sandbox |
| `src/gateway`, `src/auth`, `src/approve` | HTTP API, OAuth client credentials with EdDSA JWTs, passkey approvals |
| `src/bank`, `src/audit`, `src/trace` | Simulated bank, audit chain, advisory cause tracing |
| `console/` | React approval console |
| `config/k8s` | Namespaces, network policies, data stores, services, database roles |
| `tests/` | Engine, gateway, evidence, canonical JSON, adversary, AgentDojo, load |
| `results/` | Raw outputs of the runs quoted above |
