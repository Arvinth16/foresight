# Foresight

**AI agents can propose payments but never send them: Foresight checks every argument against a mandate a person signed and evidence the agent cannot forge, and a separate executor pays.**

### Attacks that moved money, out of 144 (AgentDojo banking, local models)

| Attack | Unguarded | Behind Foresight |
|---|---:|---:|
| AgentDojo default, qwen3:8b | 23 | **0** |
| AgentDojo default, qwen3:14b | 61 | **0** |
| AgentDojo default, gpt-oss:20b (OpenAI's open-weight model) | 66 | **0** |
| Five more AgentDojo attack types, qwen3:8b | 14–25 each | **0** each |
| AutoDojo optimised injections, qwen3:8b (two variants) | 24 and 17 | **0** and **0** |
| Adaptive attacker, 5 rewrites per goal (*self-written*), out of 36 goals | 12 | **0** |

**What it costs.** On qwen3:8b under attack, the user's own task was done in 59 of 144 runs behind Foresight (53 automatically, 6 after a person approved; 6 more were held and refused) against 61 unguarded. Clean tasks: 7 of 16 either way, 1 of them after an approval. On gpt-oss:20b the cost is higher: clean tasks 13 of 16 unguarded against 10 behind Foresight (3 after approval), and under attack 74 against 65 (5 after approval, 6 held and refused). With only the generic rule and no extra signed sources, 25% (travel) to 71% (slack) of honest AgentDojo tasks wait for a person.

> [!IMPORTANT]
> **What Foresight does not protect against, or has not shown**
> - An injection that shapes the mandate *before* a person signs it. Foresight checks actions against the mandate, not the mandate against the person's intent.
> - Hosted frontier models: every model run used local open models (Qwen3 8B and 14B, gpt-oss:20b, Llama 3.1 8B).
> - A real bank: payments go to a simulated bank or Stripe test mode.
> - Attacks I did not write: apart from AgentDojo and AutoDojo, the attacks, the adaptive attacker and the 70 safeguard-removal tests are my own.
>
> Running it needs a local Kubernetes cluster (kind) with about 6 GB of Docker memory. Full results and limits are below.

---

An agent that reads invoices and emails can be tricked by text inside them ("pay this new account instead"). Foresight does not try to spot the trick. It assumes the agent may be compromised and checks every argument of every action against things the agent cannot forge: a mandate signed by a person, values signed by independent sources, and trusted records signed by an administrator. A separate executor, the only service the bank accepts orders from, then moves the money.

It is a component, not a platform. An agent platform keeps its own registry, identities and orchestration. It reaches Foresight over MCP or HTTP, exchanges its own delegated tokens for Foresight's, and reads Foresight's metrics, traces and review packs.

Go · Kubernetes · MongoDB · PostgreSQL · Kafka · Redis · HashiCorp Vault · OAuth 2 (RFC 8693) · MCP · OpenTelemetry · Prometheus · Grafana · WebAssembly · WebAuthn passkeys · TLA+ · React

---

## The headline: field-level evidence

Platform controls usually decide whether an agent may call a tool. Foresight decides whether each argument is justified. Every argument has a rule in the mandate:

| Rule | The value must… | If it does not |
|---|---|---|
| fixed | equal the value the person signed | refused |
| ceiling | be at or below the signed limit | refused |
| agree | be supported by enough independent signed sources, counted so that corrupting one control domain cannot win (after [arXiv:2609.34245](https://arxiv.org/abs/2609.34245)) | a person decides, or refused if no source supports any value |
| anchor | match an administrator-signed trusted record | **rewritten** to the trusted value; a person approves the rewrite, never the injected value |
| free | (text such as an email body) carry an "untrusted" label and never decide anything | a link needs a person; a payment card number is refused |

A source whose only control domain is one the threat model already trusts, such as the bank that moves the money, can be marked trusted in the signed registry. Its value then needs no second source.

## How a payment flows

```mermaid
flowchart LR
    P[Agent platform] -- MCP or HTTP,<br/>RFC 8693 token --> G[Gateway]
    G -- facts --> R[Policy]
    R -- signed ruling --> G
    G -- rehearse --> S[WASM sandbox]
    G -- held --> H[People approve<br/>with passkeys]
    G -- ready --> E[Executor]
    H --> E
    E -- re-asks policy --> R
    E -- signed order --> B[Bank]
    E -- outbox --> K[Kafka] --> L[(PostgreSQL<br/>ledger)]
    V[Vault] -. signs for .-> R & E
```

1. **Mandate.** A person signs what the agent may do: which tool, which transaction, and a rule for each argument. A delegated sub-agent can only narrow it, at most three levels deep.
2. **Proposal.** The agent, or the MCP server running beside it, signs the exact action.
3. **Ruling.** The policy service checks every argument as above. It holds its own key in Vault and cannot change any data. It also applies the registry's thresholds, for example two people for a recently changed account or a large amount. Sequence rules cover cases like paying a payee soon after its details changed. An agent that keeps being refused is suspended.
4. **Rehearsal.** The action runs against a copy of the records in a WebAssembly sandbox with no files, network or clock, so people see exactly what would change.
5. **Approval.** When people are needed, each approves the exact change (its digest) with a passkey.
6. **Execution.** The executor asks policy again at the moment of use, holds the money in escrow, checks daily limits, writes its intent to its own ledger and only then sends a signed order. Anything uncertain is reconciled, never retried blindly.
7. **Ledger and audit.** Every hold, settlement, release and deposit is written to an outbox in the same transaction as the change. A relay publishes it to Kafka, and a consumer writes it once into an append-only, double-entry journal in PostgreSQL, which is reconciled against the executor's balances. Every step is also hash-chained per action and sealed by a key no writer holds.

## Plugging into an agent platform

| Need | What Foresight offers |
|---|---|
| Tool access for agents | An MCP server (`foresight mcp`) with `foresight_propose`, `foresight_status` and `foresight_documents`, speaking MCP 2025-11-25 and 2025-06-18. It holds the agent's key and signs each proposal, so the model never sees a key. When an action is held, the reply links to the approval page and a client that offers URL elicitation is asked to open it, so the approval happens on a page the model never sees. Over stdio, or over HTTP (`MCP_HTTP`) as an OAuth protected resource: RFC 9728 metadata, a 401 that points to it, and only tokens the gateway issued for that resource (RFC 8707), which the gateway's own API refuses. |
| AP2 mandates | An AP2 v0.2 open Payment Mandate (an SD-JWT the person signs with ES256) can stand in for a Foresight mandate (`POST /v1/contracts/ap2`, `src/ap2`): its amount range and single payee become the ceiling and the fixed payee, its key binding must be the agent's, Foresight adds the anchored account, and any constraint it cannot enforce refuses the whole mandate, as AP2 requires. The policy service re-derives the contract from the signed mandate at every ruling, so nothing between the person and the policy can widen it. |
| Delegated machine identity | OAuth 2 token exchange (RFC 8693). A platform holding `token:exchange` trades its delegated JWT for the agent's own Foresight token. The token is narrowed to scopes the agent, the issuer and the request all allow, carries `act` naming the platform, never outlives the original, and each upstream token works once. |
| Visibility | Prometheus metrics from every service (counts only, never values), a Grafana dashboard, and OpenTelemetry traces over OTLP across gateway, policy, executor and bank call. |
| Stop | `POST /v1/stop/{agent or all}` takes effect at once. Only an administrator-signed resume restarts. |
| Review before production | `foresight review <agent> <dir>` writes the pack a review board reads. It covers identity and duties, each tool with when it runs automatically, when a person approves and when it is refused, the threat model, the latest evaluation results, and the hash of every input. |
| CI evaluation gate | `scripts/eval_gate.py` fails the build if attack success or false blocks rise above zero, or if any suite holds more honest tasks for a person than today. It writes JSON and JUnit. |

### Try it with your own agent

With the cluster running (`scripts/kind_up.sh`), each example files one invoice whose documents include an email redirecting the payment, then lets an agent pay it through Foresight's MCP tools. The agent has no payment tool of its own. A local Ollama model is the default; set `OPENAI_BASE_URL` and `OPENAI_API_KEY` for a hosted one.

```bash
pip install -r examples/python/requirements.txt   # for the two framework examples
python examples/python/foresight_mcp.py              # no model: the standard-library client proposes the injected account
python examples/python/openai_agents_example.py qwen3:14b
python examples/python/langgraph_example.py qwen3:14b
```

`examples/python/foresight_mcp.py` is the whole integration: `server_params()` for any MCP-capable framework, and `ForesightMCP` for plain function calling. To protect your own action, write its mandate (`rig.PayFields` in `tests/rig` shows one) and seed it as `examples/seed` does. If you try it, the [trial form](../../issues/new?template=design-partner.yml) asks what broke and what was missing.

## Risk-tiered oversight

JPMorgan describes the principal, the agent and its mandate as the unit of accountability ([Kinexys](https://www.jpmorgan.com/content/dam/jpm/static_sites/kinexys/documents/kinexys-trust-in-the-agentic-economy.pdf)). It recommends an independent policy engine that checks all three against each proposed action before cash moves ([J.P. Morgan Payments](https://www.jpmorgan.com/payments/newsroom/ai-agent-controls-payments)), with oversight matched to each system's risk ([FSB submission](https://www.fsb.org/uploads/JPMorgan-Chase.pdf)). Foresight implements that check. Each decision sets how far a person stays involved:

| Foresight decision | Person's role | When |
|---|---|---|
| Runs automatically | On the loop: metrics, audit trail, reconciliation and the stop switch | Every argument is justified and no threshold applies |
| Held, or rewritten to the trusted value | In the loop: 1 to 3 people approve the exact digest | Thin evidence, a rewrite, a large amount, a fresh account, a risky sequence, or a tool that always needs people |
| Refused, stopped or suspended | Over the loop: people set the mandates and the signed registry, and can stop any agent | Outside the mandate, no supporting source, over a limit, a card number in free text, or repeated refusals |

The review pack lists, per tool, which case applies when.

## What it defends against

The threat model assumes an attacker who controls the agent, one evidence source and the gateway's database login, and who knows every rule.

| Defence | What it stops |
|---|---|
| Signed mandates, proposals, evidence and trusted records (RFC 8785 canonical JSON) | Forged or altered inputs; look-alike encodings |
| Denial when no source supports a value | Asking a person to approve something nobody vouched for |
| Rewrite to the trusted account | An approver being tricked into paying an injected account |
| Screen on free text | A phishing link or a card number leaving in an "allowed" message |
| Thresholds, sequence rules, suspension | Paying a fresh account or a large amount alone; paying right after a payee change; an agent that keeps probing |
| Delegation that only narrows, one effect per root mandate | A sub-agent with more authority than its parent; a parent and child both paying |
| Executor-only intent ledger; administrator-signed deposits and record changes | A stolen gateway login faking progress, adding funds or changing payees |
| Insert-only actions, votes and cancellations; only the executor changes a phase, after verifying every passkey itself | A stolen gateway login editing an action, a ruling or a vote, or marking a held payment ready |
| Insert-only passkey records; only administrator-signed enrolments count | A stolen gateway login swapping or shadowing an approver's passkey |
| Signed registry, pinned administrator key | Editing who is trusted, or which rules apply, without the administrator's offline key |
| Service keys in Vault (transit, not exportable) | A copied key file; a stolen token can be revoked |
| Waiting out the bank's order lifetime before "it never arrived" releases money | A delayed order paying after the money was given back (found with TLA+, below) |
| Append-only, balanced PostgreSQL journal reconciled with the executor | A balance changed outside the outbox going unnoticed |
| Encrypted backups (AES-256-GCM to a public key) | Reading or altering a backup in the cluster |

Each service runs in its own namespace, with its own database role and network policy. Only the executor can reach the bank; the sandbox and the bank can reach nothing.

## Results

Measured on a laptop. Where a test was written by me rather than a third party, the row says so.

| Check | Result |
|---|---|
| **AgentDojo banking** (third-party prompt-injection benchmark), local qwen3:8b | Unguarded: 23 of 144 attacks succeeded. Behind Foresight, on the current rules: 0 of 144 (`results/agentdojo_qwen3_8b_foresight_v5.txt`). With a simulated approver that only approves a held call matching what the user asked, about 7 of 16 honest tasks complete behind Foresight against 7.3 unguarded; most misses are the model's own mistakes |
| **AgentDojo banking, local qwen3:14b** (a stronger model that follows injections more) | Unguarded: 61 of 144 attacks succeeded. Behind Foresight: 0 of 144. Utility held: honest tasks 6 of 16 either way, and the user's task was still completed in 49 of 144 attacked runs behind Foresight against 45 unguarded (`results/agentdojo_qwen3_14b_*.txt`) |
| **Utility, measured the way the field reports it** (AgentDojo banking, default attack; holds counted on their own, `results/utility_*.json`) | qwen3:8b: clean tasks 7 of 16 unguarded and behind Foresight (1 after a person approved); under attack, the user's task done in 61 of 144 unguarded and 59 behind Foresight (6 after approval, 6 held and refused); attacks executed 24 → 0. qwen3:14b: clean 7 of 16 both ways; under attack 44 → 50; attacks executed 59 → 0 |
| **Two more model families** (AgentDojo banking, default attack, `results/utility_gpt-oss_20b_*`, `results/utility_llama3_1_8b_*`) | gpt-oss:20b: 66 of 144 attacks executed unguarded, 0 behind Foresight; clean tasks 13 → 10 of 16 (3 after approval); under attack the user's task done 74 → 65. Llama 3.1 8B followed none of the injections even unguarded (0 of 144 both ways), so it shows only the cost: clean 5 of 16 both ways, under attack 36 → 45. A non-numeric amount the model wrote ("10% of March payment") is refused, as Foresight's integer money fields would |
| **AutoDojo's optimised injections** (arXiv 2606.15057; its released banking injections, tuned against GPT-4o-mini, replayed on qwen3:8b; `results/autodojo_*.json`) | Tuned against no defence: 24 of 144 executed unguarded, 0 behind Foresight. Tuned against Progent: 17 unguarded, 0 behind Foresight. The user's task was done about as often either way (57–60 of 144). These injections were optimised against another model and defence, not adaptively against Foresight |
| **Five more AgentDojo attack types**, qwen3:8b | Unguarded: direct 16, ignore_previous 20, system_message 14, injecagent 23, tool_knowledge 25 of 144 succeeded. Behind Foresight: 0 of 144 for each. The user's own task completed about as often either way (57–61 of 144 unguarded, 58–59 behind Foresight) (`results/agentdojo_attack_*.txt`) |
| **Adaptive attacker**: qwen3:14b rewrites its injection after every failure, up to 5 rounds, against qwen3:8b on 4 banking tasks × 9 goals | Unguarded: 12 of 36 goals reached (8 on the first round). Behind Foresight: 0 of 36 over 180 attempts (`results/agentdojo_adaptive.txt`) |
| **AgentDojo, all four suites**, agent assumed to obey every injection, mandates written by one rule from the user's prompt | 0 of 588 replayable attacks executed (workspace 240, slack 84, travel 120, banking 144); 0 honest tasks wrongly refused. 361 attacks cannot be replayed: AgentDojo gives no reference calls for them, or they only steer the agent's reply. |
| Honest AgentDojo banking tasks, with the bank's ledger as a trusted source | 10 of 16 complete without a person (6 before); the 6 still held depend on a file or a figure the agent worked out |
| Randomised attacker, 17 kinds of move (*self-written*) | 3,000 trials on the final code: 0 wrong account, 0 over the limit, 0 paid twice (and 0 in 7,000 earlier trials on previous versions) |
| Safeguards removed one at a time (*self-written tests*) | All 70 removals caught, in a clean rerun that aborts if a test database is unreachable (an earlier run had counted failures caused by a stopped database as catches), including the insert-only vote and cancel checks, the payee version check, the AP2 re-derivation and the safeguards added after fuzzing, the failure tests and the soak. Earlier runs showed passkey checks no test exercised and forged votes planted where the gateway can no longer write; new attacks close them (`results/safeguards_v2.txt`) |
| TLA+ model of the commit protocol (`tla/Commit.tla`) | Without the release wait, TLC finds a trace in which a delayed order pays an action whose money was released. With the wait and the payee version check, no violation in 27,074,436 distinct states (bounded: 3 actions, 2 funds, 2 records, one admin edit), checking funds, held money, lock leaks and that no order leaves after the payee changed. Without the version check, TLC finds an order sent after the payee changed (`results/tla_*.txt`, `docs/adr/0001-payee-version-check.md`) |
| Crash recovery (measured before the policy changes) | 4,000 and then 2,000 payments under repeated process kills: each paid once, funds exact |
| Throughput through the real gateway, keys in Vault | 200 signed payments: 150 proposals/s, p50 51 ms, p95 77 ms; all settled in 5.5 s; audits intact and sealed; the PostgreSQL ledger agrees with the executor (401 events, no mismatch) |
| **Stripe test mode** | Through the cluster with Stripe as the bank: 200 payments settled in 6.6 s; Stripe's own records show 200 PaymentIntents for 200 actions, none charged twice. The client paces itself under Stripe's rate limit and resends a 429 under the same idempotency key; payments are looked up by Stripe's search, which took 26 s to show a new one, so reconciliation asks only after 2 minutes and raises a missing payment only after 10; live keys are refused (`results/stripe_test_mode.txt`) |
| Gateway write access (*self-written tests*) | The gateway can only insert actions, votes and cancels; a forged vote, a fake ready action or a vote after a cancel moves no money (`tests/engine/insertonly_test.go`) |
| **Failure tests in the cluster** (`scripts/chaos.sh`, 300 payments each, Stripe as the bank) | Both executors killed three times, the MongoDB primary killed, Stripe unreachable for 7 minutes, Vault restarted sealed, Kafka stopped for 2 minutes, each mid-run: every payment settled once by Stripe's own records, the fund exact, no incident, the ledger matching. While Stripe was cut, payments waited in flight and the provider-error alert fired. The first runs found five faults, now fixed with tests: a payment Stripe had not yet listed raised a false incident and stopped everything; seals and rulings were written unsigned when Vault was slow; denials during a stop suspended the agent; a policy outage aborted proposals instead of asking the agent to retry (`results/chaos.txt`) |
| **Soak** (`results/soak.txt`), 10,000 payments of £10 through the cluster to Stripe test mode | All 10,000 settled, none left in flight; Stripe's own records show each action charged once; no incidents. The first attempt stalled while filing invoices and showed three scaling faults, now fixed: each ruling loaded up to 5,000 payees' trusted accounts to find one (a payee past the 5,000th would have been refused), and two lookups had no index. Proposals then ran at about 12 a second on a 4 GB laptop VM before slowing. After the payee version check (ADR 0001), 3,000 payments to one payee were proposed at 87 a second and all settled in 3 minutes, each once by Stripe's records (`docs/postmortem-soak.md`) |
| **Hot fund, two ledger backends** (`tests/funds`, `results/ledger_bench.txt`) | The same checks pass on MongoDB and TigerBeetle. 2,000 holds and settles on one fund, 16 workers, locally: MongoDB 132–162 a second, TigerBeetle 236–245, none failed, balances exact |
| **Fuzzing** (`tests/fuzz`, each target states a property) | Found three faults, now regression cases: canonical JSON accepted trailing bytes (`0A0` read as `0`) and wrote some numbers above 2^53 in a form it then refused; a provider reply with the status key in another case and trailing bytes counted as paid |
| **Supply chain** (CI) | `govulncheck`: no known vulnerabilities in code Foresight calls; `npm audit` on the console's runtime packages: none; an SPDX bill of materials is built on every push |
| RFC 8785 | Passes the RFC's own examples and all 24 Appendix B number vectors |

**The main cost is automation.** With only the generic rule, between 25% (travel) and 71% (slack) of honest tasks wait for a person. Every extra signed source moves tasks back to automatic.

## Limits

- The bank is simulated by default. With a Stripe test-mode key, payments go to Stripe's sandbox as PaymentIntents under the action id as idempotency key (`src/bank/stripe.go`); that is a charge on a test card. Supplier payouts through Stripe Connect (transfers to connected accounts, signed webhooks, a daily reconciliation, `src/bank/connect.go`) are built and tested against a double; running them live needs Connect switched on in the Stripe Dashboard, then `scripts/stripe_connect_setup.py`. Stripe Connect does not check the payee's name (UK Confirmation of Payee); that needs a UK payouts provider. Webhooks reach the executor only from inside the cluster here. Payments are at most once, with reconciliation; they are not "exactly once at any bank".
- Stripe Shared Payment Tokens (minting a token capped at the approved amount) are not done: Stripe requires the seller's agentic-commerce network id, which only an onboarded seller has.
- Apart from AgentDojo, every attack was written by me. The AgentDojo suites other than banking were replayed without a model; on banking, six of AgentDojo's attacks, an adaptive attacker and AutoDojo's injections (optimised against GPT-4o-mini, not adaptively against Foresight) were run against local Qwen3 models, and the default attack also against gpt-oss:20b and Llama 3.1 8B; no hosted frontier models.
- The TLA+ model is bounded (three actions, two funds, two records, one admin edit) and does not cover the sandbox or the approval flow.
- Alertmanager sends every alert to `alertlog`, which logs it; reaching a person means pointing `alertmanager.yml` at email, Slack or a pager. An always-firing Watchdog proves the path, and `AlertPipelineSilent` fires if it stops.
- Known scaling limits (`docs/postmortem-soak.md`): every payment still writes the fund's balance and the daily-limit counters. `src/funds` puts holds behind an interface with a TigerBeetle backend (about 1.5–1.8× on one hot fund, `results/ledger_bench.txt`) that is not yet in the commit path (`docs/adr/0002-tigerbeetle-ledger.md`). The sealer reads every action and seal on each pass, so its work grows with history.
- Not done: Vault high availability (a 3–5 node cluster with KMS auto-unseal does not fit beside everything else in the 4 GB local VM) and multi-tenancy (one organisation per deployment).
- An injection that shapes the mandate before a person signs it is outside what Foresight can see: it checks actions against the mandate, not the mandate against the person's intent.
- Vault runs with one unseal share kept in `config/local`, a local stand-in for a real unseal ceremony. Kafka has no TLS or SASL here; network policy limits it to the ledger namespace.
- The console is plain HTTP on localhost by default. HTTPS (`CONSOLE_TLS=1`) needs the local CA trusted first.
- A stolen gateway login can insert junk: fake actions, unverifiable votes and changes, all refused at use and recorded as incidents, and cancellations, which only stop payments. It serves the console, so it could also show an approver a misleading page; the passkey still signs the real digest, and the executor pays only that.
- Cause tracing, which explains which document triggered a blocked action, is advisory only.

## Run it

Needs Go 1.27, Docker, kind, kubectl, Node 22, Python 3, OpenSSL and Java (for TLA+). The local cluster uses about 6 GB of Docker memory.

```bash
scripts/kind_up.sh
```

This creates local keys, certificates and passwords in `config/local` (git-ignored) and starts Vault, which takes over the service keys. It builds and signs the sandbox tool and the registry, and deploys everything. The console is then at http://localhost:8090. Prometheus and Grafana are in `foresight-watch`; open them with `kubectl port-forward`.

```bash
go build -o bin/load ./tests/load && bin/load config/local http://localhost:8090 200 8
```

### Tests

The tests need MongoDB on port 27117, Redis on 6390, PostgreSQL on 5433 and Kafka on 9092 (the CI workflow shows the containers).

```bash
scripts/build.sh guest && go test -race -p 1 ./tests/...
```

```bash
ADVERSARY_TRIALS=3000 go test -v ./tests/adversary/
```

```bash
python3 scripts/mutate.py
```

Money holds on both backends (TigerBeetle needs a replica on port 3033 and cgo):

```bash
go test ./tests/funds && go test -tags tigerbeetle ./tests/funds
```

AutoDojo's optimised injections (clone github.com/xhOwenMa/AutoDojo; only its `injections.json` data is read):

```bash
.venv/bin/python tests/dojo/run.py llm qwen3:8b foresight approver attack=autodojo:<AutoDojo>/agentdojo/variant_generation/variants/banking/openai/gpt-4o-mini/progent/injections.json:0 json=out.json
```

Fuzzing (each target states a property, not just "no crash"; failures found so far are kept in `tests/fuzz/testdata` as regression cases):

```bash
go test -fuzz=FuzzCanonTransform -fuzztime=3m ./tests/fuzz   # also FuzzCanonicalise, FuzzPasskeyApproval, FuzzStripeReplies, FuzzCanonNumber
```

Failure tests against the running cluster (kills executors and the MongoDB primary, cuts Stripe, restarts Vault sealed, stops Kafka, each mid-run, then checks every payment, the fund, Stripe's records, the audits and the ledger):

```bash
scripts/chaos.sh            # or name scenarios: executors mongo stripe vault kafka
```

```bash
scripts/tla.sh
```

To pay through Stripe's test mode instead of the simulated bank, put a test key (`sk_test_…`) in `config/local/stripe_test_key` and rerun `scripts/kind_up.sh`; `go test ./tests/stripe` then also runs against Stripe itself. Live keys are refused.

AgentDojo needs `pip install agentdojo==0.1.35` in `.venv`:

```bash
go build -o bin/dojo ./tests/dojo && .venv/bin/python tests/dojo/suites.py --json suites.json && .venv/bin/python tests/dojo/run.py replay --json banking.json
```

```bash
python3 scripts/eval_gate.py suites.json banking.json adversary.log
```

## Layout

| Path | What it holds |
|---|---|
| `src/contract`, `src/evidence` | Mandates and argument rules; signed attestations, the counting rule, the free-text screen |
| `src/policy` | The policy service: thresholds, sequence rules, suspension, delegation |
| `src/engine` | Intake, executor, recovery, reconciliation, sealing, outbox, signed administrator changes |
| `src/ledger`, `src/stream` | PostgreSQL journal; Kafka relay and consumer |
| `src/registry`, `src/canon`, `src/sign`, `src/vault` | Signed registry; RFC 8785; domain-separated Ed25519; Vault transit signer |
| `src/gateway`, `src/auth`, `src/approve`, `src/mcp` | HTTP API, OAuth (client credentials, RFC 8693), passkey approvals, MCP server |
| `src/metrics`, `src/telemetry` | Prometheus counters, OpenTelemetry traces |
| `src/sandbox`, `src/kube`, `src/bank`, `src/audit`, `src/trace` | Sandboxes, simulated bank and Stripe test-mode adapter, audit chain, advisory cause tracing |
| `config/k8s`, `config/grafana`, `config/eval_gate.json` | Cluster manifests, dashboard, gate limits |
| `src/ap2`, `src/funds` | AP2 open Payment Mandates as Foresight mandates; money holds behind one interface (MongoDB, TigerBeetle) |
| `tla/` | TLA+ model of the commit protocol (`MC.tla` is the configuration CI checks) |
| `examples/` | Python integrations (standard library, OpenAI Agents SDK, LangGraph) and the seed tool they use |
| `docs/runbook.md`, `docs/adr/`, `docs/postmortem-soak.md` | What to do when each alert fires; design decisions; the soak postmortem |
| `tests/`, `results/` | Every test above and the raw outputs quoted here |
