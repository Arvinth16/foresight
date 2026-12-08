# Runbook

One section per alert in `config/k8s/30-watch.yaml`. Prometheus is at http://localhost:30097 on the kind
cluster (Alerts page), Grafana at its NodePort. Commands assume the kind cluster from `scripts/kind_up.sh`.

The rule behind every section: Foresight never sends a payment twice. When it cannot tell whether a payment
happened, it stops and waits for a person rather than guessing. Most alerts below are that stop, made visible.

## Payment stuck in flight

A payment has been `open` (sent, or about to be) for over 5 minutes. It holds its money and record locks
and will be retried under the same idempotency key, so it cannot pay twice, but the supplier is not paid.

1. Find why sends fail: `kubectl -n foresight-executor logs deploy/executor | grep -E "send will be retried|parked"`.
2. Common causes, from what happened in testing:
   - The executor cannot reach the provider (network policy, DNS, TLS roots). With Stripe, check
     `kubectl -n foresight-executor get networkpolicy stripe-egress` and that `SSL_CERT_FILE` is set.
   - The provider is rate-limiting (`stripe status 429`). The client paces and resends; persistent 429s
     mean another client shares the key.
   - Vault is sealed, so the executor cannot sign orders: `kubectl -n foresight-keys exec vault-0 -- vault status`.
3. Fix the cause. Do not edit the payment by hand: the sweep resends under the same key and settles it.
   Confirm with `foresight_oldest_open_intent_seconds` returning to 0.

## Payment outcome unknown

A payment is `parked`: the provider gave no clear answer, retries are used up, and Foresight will not guess.

1. Look the payment up at the provider by the action id (Stripe: the `foresight_action` metadata, or the
   Idempotency-Key in the dashboard's request log).
2. In the console, record what happened with a passkey: "happened" if the provider shows it paid,
   "not happened" if it does not. Two different people must agree before Foresight settles or releases it.
3. Never resend it manually outside Foresight; that is the one way to pay twice.

## Provider errors

Over 20% of calls to the payment provider failed for 5 minutes. Payments are safe (each is retried under
its own key) but slow. Check the provider's status page, the executor logs and egress as in
[Payment stuck in flight](#payment-stuck-in-flight).

## Incident recorded

Foresight recorded something that should never happen in normal use: a forged or unverifiable change, a vote
that fails verification, or reconciliation finding the provider and the executor disagree.

1. List them: `GET /v1/incidents` through the gateway (read scope), or
   `scripts/query.sh 'print("@@"+JSON.stringify(db.incidents.find().sort({at:-1}).limit(20).toArray()))'`.
2. A forged change or vote means a credential with database or gateway access is being misused. Rotate the
   gateway's database password and the OAuth client secrets, then redeploy. There is no rotation script
   yet; on the local cluster, move `config/local` aside and rerun `scripts/setup_local.sh` and
   `scripts/kind_up.sh` (this also replaces every signing key and the registry).
3. "The bank paid something else" or "we recorded a payment the bank does not have": stop the executor
   (`kubectl -n foresight-executor scale deploy/executor --replicas=0`) and compare with the provider before
   restarting.

## Ledger mismatch

The PostgreSQL ledger and the executor's funds disagree. The executor is the source of truth for what may be
spent; the ledger is the accounting copy. Check the relay (`kubectl -n foresight-ledger logs deploy/relay`)
and Kafka. The ledger is append-only, so a mismatch is fixed by replaying missing events, never by editing.

## Ledger behind

Money events are waiting in the outbox. Usually Kafka or the relay is down; payments continue, the
accounting copy catches up once the relay runs. Check `kubectl -n foresight-data get pods` and the relay logs.

## Service down

Prometheus cannot scrape a service. `kubectl get pods -A | grep -v Running` and the pod's events
(`kubectl -n <namespace> describe pod <pod>`). Readiness probes take a replica out of service when it cannot
reach MongoDB; the disruption budgets keep one gateway, policy and executor replica during drains.

## Slow rulings

Policy rulings are slowing down. Each ruling reads the mandate, evidence, the payee's trusted account,
recent actions and stops in one MongoDB transaction; past the executor's 5 s timeout, proposals are
refused with "the policy service is unavailable". In the soak this came from queries that grew with the
data (`docs/postmortem-soak.md`). Look at MongoDB's slow-query log:
`kubectl -n foresight-data logs mongo-0 | grep '"Slow query"'` and check each query has an index.

## Alert pipeline silent

The always-firing Watchdog alert has not reached the receiver for 10 minutes, so other alerts may not be
reaching anyone either. Check `kubectl -n foresight-watch get pods` (alertmanager, alertlog) and
`kubectl -n foresight-watch logs deploy/alertmanager`. Prometheus's own Alerts page still shows alerts.

## Approvals waiting

An action has waited over an hour for a person. It expires on its own; nothing is paid without approval.
Ask the approvers to open the console.
