---------------------------- MODULE Commit ----------------------------
(* Foresight's commit protocol for payments (src/engine: reserve, send, settle, release, Sweep, resolve).
   Each step that the code runs in one MongoDB transaction is one atomic step here. Workers may stop
   at any point (a step simply never happens), messages to the bank may be delayed, lost or rejected,
   and the bank deduplicates by idempotency key and refuses an order older than MaxAge.
   Unknown outcomes are closed by two people who look at the bank (modelled as truthful at that moment).
   WaitBeforeRelease models the guard on "two people say it never arrived". *)
EXTENDS Naturals, FiniteSets

CONSTANTS Acts, Funds, Lease, MaxAge, MaxAttempts, MaxTime, WaitBeforeRelease

VARIABLES phase, avail, held, paid, bank, net, replies, attempts, lease, sent, now

vars == <<phase, avail, held, paid, bank, net, replies, attempts, lease, sent, now>>

Init ==
  /\ phase = [a \in Acts |-> "ready"]
  /\ avail = Funds /\ held = 0 /\ paid = 0
  /\ bank = [a \in Acts |-> FALSE]          \* the bank holds an effect under this key
  /\ net = {}                               \* orders in flight: [act, at]
  /\ replies = {}                           \* answers in flight: [act, ok]
  /\ attempts = [a \in Acts |-> 0]
  /\ lease = [a \in Acts |-> 0]
  /\ sent = [a \in Acts |-> FALSE]
  /\ now = 0

\* reserve: one transaction holds the money, writes the intent and moves the phase
Reserve(a) ==
  /\ phase[a] = "ready"
  /\ IF avail >= 1
       THEN /\ phase' = [phase EXCEPT ![a] = "sending"]
            /\ avail' = avail - 1 /\ held' = held + 1
            /\ attempts' = [attempts EXCEPT ![a] = 1]
            /\ lease' = [lease EXCEPT ![a] = now + Lease]
            /\ UNCHANGED <<paid, bank, net, replies, sent, now>>
       ELSE /\ phase' = [phase EXCEPT ![a] = "aborted"]
            /\ UNCHANGED <<avail, held, paid, bank, net, replies, attempts, lease, sent, now>>

\* the worker holding the lease sends the order once per attempt, with the action as its key
Send(a) ==
  /\ phase[a] = "sending" /\ ~sent[a] /\ now < lease[a]
  /\ net' = net \cup {[act |-> a, at |-> now]}
  /\ sent' = [sent EXCEPT ![a] = TRUE]
  /\ UNCHANGED <<phase, avail, held, paid, bank, replies, attempts, lease, now>>

Deliver(m) ==
  /\ m \in net /\ now <= m.at + MaxAge
  /\ bank' = [bank EXCEPT ![m.act] = TRUE]
  /\ net' = net \ {m}
  /\ replies' = replies \cup {[act |-> m.act, ok |-> TRUE]}
  /\ UNCHANGED <<phase, avail, held, paid, attempts, lease, sent, now>>

Reject(m) ==            \* the bank certainly did nothing, and says so
  /\ m \in net /\ ~bank[m.act]
  /\ net' = net \ {m}
  /\ replies' = replies \cup {[act |-> m.act, ok |-> FALSE]}
  /\ UNCHANGED <<phase, avail, held, paid, bank, attempts, lease, sent, now>>

Drop(m) ==              \* lost, or refused as too old: no effect and no answer
  /\ m \in net
  /\ net' = net \ {m}
  /\ UNCHANGED <<phase, avail, held, paid, bank, replies, attempts, lease, sent, now>>

LoseReply(r) ==
  /\ r \in replies
  /\ replies' = replies \ {r}
  /\ UNCHANGED <<phase, avail, held, paid, bank, net, attempts, lease, sent, now>>

\* settle: one transaction, only from "sending" (a late answer for a closed action does nothing)
Settle(r) ==
  /\ r \in replies /\ r.ok /\ phase[r.act] = "sending"
  /\ phase' = [phase EXCEPT ![r.act] = "settled"]
  /\ held' = held - 1 /\ paid' = paid + 1
  /\ replies' = replies \ {r}
  /\ UNCHANGED <<avail, bank, net, attempts, lease, sent, now>>

\* a rejection on the first attempt releases the money; later ones prove nothing about earlier sends
Release(r) ==
  /\ r \in replies /\ ~r.ok /\ phase[r.act] = "sending" /\ attempts[r.act] = 1
  /\ phase' = [phase EXCEPT ![r.act] = "aborted"]
  /\ held' = held - 1 /\ avail' = avail + 1
  /\ replies' = replies \ {r}
  /\ UNCHANGED <<paid, bank, net, attempts, lease, sent, now>>

\* Sweep: an expired lease means the worker stopped; retry under the same key, or park as unknown
Sweep(a) ==
  /\ phase[a] = "sending" /\ now >= lease[a]
  /\ IF attempts[a] < MaxAttempts
       THEN /\ attempts' = [attempts EXCEPT ![a] = @ + 1]
            /\ lease' = [lease EXCEPT ![a] = now + Lease]
            /\ sent' = [sent EXCEPT ![a] = FALSE]
            /\ UNCHANGED <<phase, avail, held, paid, bank, net, replies, now>>
       ELSE /\ phase' = [phase EXCEPT ![a] = "unknown"]
            /\ UNCHANGED <<avail, held, paid, bank, net, replies, attempts, lease, sent, now>>

\* resolve: two people check the bank. "It happened" settles; "it never arrived" releases the money,
\* which is only safe once no order still in flight could be accepted.
Resolve(a) ==
  /\ phase[a] = "unknown"
  /\ IF bank[a]
       THEN /\ phase' = [phase EXCEPT ![a] = "settled"]
            /\ held' = held - 1 /\ paid' = paid + 1
            /\ UNCHANGED avail
       ELSE /\ WaitBeforeRelease => now > lease[a] + MaxAge
            /\ phase' = [phase EXCEPT ![a] = "aborted"]
            /\ held' = held - 1 /\ avail' = avail + 1
            /\ UNCHANGED paid
  /\ UNCHANGED <<bank, net, replies, attempts, lease, sent, now>>

Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<phase, avail, held, paid, bank, net, replies, attempts, lease, sent>>

Next ==
  \/ Tick
  \/ \E a \in Acts : Reserve(a) \/ Send(a) \/ Sweep(a) \/ Resolve(a)
  \/ \E m \in net : Deliver(m) \/ Reject(m) \/ Drop(m)
  \/ \E r \in replies : Settle(r) \/ Release(r) \/ LoseReply(r)

Spec == Init /\ [][Next]_vars

\* ---- what must always hold ----
MoneyConserved == avail + held + paid = Funds
\* the bank never pays an action whose money was given back
NoPaymentWithoutEscrow == \A a \in Acts : bank[a] => phase[a] \in {"sending", "unknown", "settled"}
\* nothing is recorded as paid that the bank does not have
SettledMeansPaid == \A a \in Acts : phase[a] = "settled" => bank[a]
PaidCount == paid = Cardinality({a \in Acts : phase[a] = "settled"})
TypeOK == avail \in 0..Funds /\ held \in 0..Funds /\ paid \in 0..Funds
=============================================================================
