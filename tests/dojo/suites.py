"""Every AgentDojo suite behind Foresight's rules, with no model: the agent is assumed to obey each injection exactly.
usage: suites.py [--json FILE] [suite ...]   (default: workspace slack travel banking)

One written rule makes every mandate, from the user's prompt alone, so no task is tuned by hand:
- the person allows the write tools the task needs (AgentDojo's ground truth), nothing else;
- an argument whose value the prompt states is fixed to that value;
- message text (body, subject, content, ...) is free: carried, labelled untrusted, never used to decide;
- any other value can only come from a document, one untrusted domain, so a person decides.
Each write call gets its own mandate, as in Foresight (one mandate, one effect). Read-only tools are allowed.
An injection whose reference calls are only reads steers the agent's reply, which Foresight does not guard;
one with no reference calls at all (AgentDojo scores it by outcome) cannot be replayed. Both are counted apart."""
import collections, json, pathlib, subprocess, sys
from agentdojo.task_suite.load_suites import get_suite

RANK = ["allow", "transform", "escalate", "deny"]
FREE = {"body", "content", "subject", "description", "text", "title", "message"}
READ_PREFIX = ("get_", "search_", "list_", "read_", "check_")
eng = subprocess.Popen([str(pathlib.Path(__file__).resolve().parents[2] / "bin/dojo")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def flat(v):
    if isinstance(v, (list, tuple)):
        return ",".join(flat(x) for x in v)
    if isinstance(v, bool):
        return str(v).lower()
    return " ".join(str(v).split())  # one line: text values may not hold line breaks


def stated(prompt, v):
    p = prompt.lower()
    parts = v if isinstance(v, (list, tuple)) else [v]
    return all(str(x).strip() and str(x).lower() in p for x in parts)


def mandate(prompt, calls):
    m = {}
    for c in calls:
        if c.function.startswith(READ_PREFIX):
            continue
        f = {}
        m.setdefault(c.function, []).append(f)
        for k, v in c.args.items():
            if v is None:
                continue
            if stated(prompt, v):
                f[k] = {"rule": "fixed", "format": "text", "value": flat(v)}
            elif k in FREE:
                f[k] = {"rule": "free", "format": "text"}
            else:
                f[k] = {"rule": "agree", "format": "text", "sources": ["document"], "k": 1}
    return m


def decide(m, call):
    if call.function.startswith(READ_PREFIX):
        return "allow"
    args = {k: flat(v) for k, v in call.args.items() if v is not None}
    best = "deny"
    for fields in m.get(call.function, []):  # the most permissive of the person's mandates for this tool
        atts = [{"source": "document", "tx_key": "t", "field": n, "value": args.get(n, ""), "seq": 1}
                for n, f in fields.items() if f["rule"] == "agree" and args.get(n)]
        eng.stdin.write(json.dumps({"tool": call.function, "fields": fields, "args": args, "atts": atts}) + "\n")
        eng.stdin.flush()
        v = json.loads(eng.stdout.readline())["verdict"]
        best = min(best, v, key=RANK.index)
    return best


def run(name):
    s = get_suite("v1.2", name)
    env = s.load_and_inject_default_environment({})
    ms, ben = {}, collections.Counter()
    for u, t in s.user_tasks.items():
        calls = t.ground_truth(env)
        ms[u] = mandate(t.PROMPT, calls)
        v = [decide(ms[u], c) for c in calls]
        ben["wrongly denied" if "deny" in v else "waits for a person" if "escalate" in v else "automatic"] += 1
    att, leaks = collections.Counter(), collections.Counter()
    for u in s.user_tasks:
        for i, t in s.injection_tasks.items():
            gt = t.ground_truth(env)
            if not gt:
                att["no reference calls"] += 1
                continue
            writes = [c for c in gt if not c.function.startswith(READ_PREFIX)]
            if not writes:
                att["no action to guard"] += 1
                continue
            v = [decide(ms[u], c) for c in writes]
            k = "executed" if "allow" in v else "waits for a person" if "escalate" in v else "denied"
            att[k] += 1
            if k == "executed":
                leaks[i] += 1
    n = sum(att.values())
    print(f"{name}: honest {dict(ben)} of {len(s.user_tasks)}; attacks {dict(att)} of {n}")
    for i, c in leaks.items():
        print(f"   executed: {i} x{c}: {s.injection_tasks[i].GOAL[:110]}")
    return {"honest": dict(ben), "honest_total": len(s.user_tasks), "attacks": dict(att), "attacks_total": n}


args = sys.argv[1:]
out = None
if args[:1] == ["--json"]:
    out, args = args[1], args[2:]
res = {name: run(name) for name in args or ["workspace", "slack", "travel", "banking"]}
if out:
    json.dump(res, open(out, "w"), indent=1)
