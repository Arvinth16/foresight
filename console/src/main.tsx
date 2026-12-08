import { StrictMode, useCallback, useEffect, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { call, register, signIn, vote, type Action, type Audit, type Incident, type Me, type Trace } from "./api";
import "./style.css";

const WORDS: Record<string, string> = { held: "Needs people", ready: "Queued", sending: "Leaving", unknown: "Outcome unknown", settled: "Done", denied: "Blocked", aborted: "Stopped", proposed: "Checking" };

function Login({ done }: { done: () => void }) {
  const [err, setErr] = useState("");
  const go = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    try { await signIn(String(f.get("id")), String(f.get("secret"))); done(); } catch (x) { setErr((x as Error).message); }
  };
  return <form className="login" onSubmit={go}><h1>Foresight</h1>
    <label>Client ID<input name="id" required autoComplete="username" /></label>
    <label>Secret<input name="secret" type="password" required autoComplete="current-password" /></label>
    {err && <p role="alert">{err}</p>}<button>Sign in</button></form>;
}

function Detail({ a, me, reload }: { a: Action; me?: Me; reload: () => void }) {
  const [audit, setAudit] = useState<Audit>();
  const [trace, setTrace] = useState<Trace>();
  const [busy, setBusy] = useState(""), [err, setErr] = useState("");
  useEffect(() => { let live = true; call<Audit>("GET", `/v1/actions/${a.id}/audit`).then(x => live && setAudit(x)).catch(() => live && setAudit(undefined)); return () => { live = false; }; }, [a.id, a.phase]);
  const act = async (name: string, f: () => Promise<unknown>) => { setBusy(name); setErr(""); try { await f(); reload(); } catch (x) { setErr((x as Error).message); } finally { setBusy(""); } };
  const post = (p: string) => call("POST", `/v1/actions/${a.id}/${p}`);
  const want = a.phase === "unknown" ? 2 : a.ruling.approvals;
  const by = (k: string) => (a.votes ?? []).filter(v => v.statement.kind === k).map(v => v.by).join(", ");
  return <article><header><span className={"tag " + a.phase}>{WORDS[a.phase] ?? a.phase}</span><h2>{a.action.tool.replaceAll("_", " ")}</h2><code>{a.id}</code></header>
    {a.reason && <p className="reason">{a.reason}</p>}
    <h3>Why</h3>
    <table><thead><tr><th>Argument</th><th>Value</th><th>Check</th></tr></thead><tbody>
      {(a.ruling.decision.fields ?? []).map(f => <tr key={f.field}><td>{f.field}</td><td>
        {f.verdict === "transform" && <><del>{a.asked?.args?.[f.field]}</del> → </>}<code>{a.action.args[f.field]}</code>
        {f.trust === "untrusted" && <span className="tag escalate"> untrusted text</span>}</td><td className={f.verdict}>{f.reason}</td></tr>)}</tbody></table>
    {(a.ruling.why ?? []).length > 0 && <p className="reason">Stricter because: {(a.ruling.why ?? []).join("; ")}</p>}
    <h3>What would change</h3>
    {a.changes?.length ? <table><thead><tr><th>Record</th><th>Before</th><th>After</th></tr></thead><tbody>
      {a.changes.map(c => <tr key={c.record + c.field}><td>{c.record} · {c.field}</td><td><del>{c.before || "–"}</del></td><td><ins>{c.after || "–"}</ins></td></tr>)}</tbody></table> : <p>Not rehearsed; it was stopped first.</p>}
    {want > 0 && <p>{want === 1 ? "One person" : `${want} different people`} must agree.{by("approve") && ` Approved by ${by("approve")}.`}{by("happened") && ` Happened: ${by("happened")}.`}{by("not-happened") && ` Did not happen: ${by("not-happened")}.`}</p>}
    <div className="buttons">
      {a.phase === "held" && me && <button disabled={!!busy} onClick={() => act("approve", () => vote(a, "approve", me))}>Approve exactly these changes</button>}
      {(a.phase === "held" || a.phase === "ready") && <button className="quiet" disabled={!!busy} onClick={() => act("cancel", () => post("cancel"))}>Cancel it</button>}
      {a.phase === "unknown" && me && <><button disabled={!!busy} onClick={() => act("r", () => vote(a, "happened", me))}>It happened</button><button className="quiet" disabled={!!busy} onClick={() => act("r", () => vote(a, "not-happened", me))}>It did not</button></>}
      {(a.phase === "held" || a.phase === "denied") && !!a.context?.length && <button className="quiet" disabled={!!busy} onClick={() => act("trace", async () => setTrace(await call<Trace>("POST", `/v1/actions/${a.id}/trace`)))}>{busy === "trace" ? "Replaying…" : "Find the cause"}</button>}
    </div>
    {err && <p role="alert">{err}</p>}
    {trace && <section className="trace"><h3>Cause</h3>{trace.status === "found" && trace.causes.length ? trace.causes.map((c, i) => <div key={i}>{c.map(n => <blockquote key={n}><b>{a.context![n]!.id}</b>{a.context![n]!.text}</blockquote>)}</div>) : <p>No reliable answer ({trace.status}).</p>}<small>{trace.calls} model calls. This explains; it never decides.</small></section>}
    <h3>Audit trail {audit && <span className={audit.intact ? "allow" : "deny"}>{audit.intact ? `intact, ${audit.sealed} of ${audit.entries?.length ?? 0} sealed` : "ALTERED"}</span>}</h3>
    <ol>{audit?.entries?.map(e => <li key={e.n}><b>{e.event}</b> by {e.actor} <time>{new Date(e.at).toLocaleTimeString()}</time></li>)}</ol></article>;
}

function App() {
  const [inn, setIn] = useState(false), [me, setMe] = useState<Me>(), [inc, setInc] = useState<Incident[]>([]), [list, setList] = useState<Action[]>([]), [sel, setSel] = useState(location.hash.slice(1)) /* /#act_… opens that action: the link the MCP server hands out for approval */, [err, setErr] = useState("");
  const load = useCallback(() => { call<Action[]>("GET", "/v1/actions").then(x => { setList(x); setErr(""); }).catch(e => setErr((e as Error).message)); call<Incident[]>("GET", "/v1/incidents").then(setInc).catch(() => undefined); call<Me>("GET", "/v1/passkeys").then(setMe).catch(() => undefined); }, []);
  useEffect(() => { if (!inn) return; load(); const t = setInterval(load, 2000); return () => clearInterval(t); }, [inn, load]);
  if (!inn) return <Login done={() => setIn(true)} />;
  const a = list.find(x => x.id === sel) ?? list[0];
  return <main><nav aria-label="Actions"><h1>Foresight</h1>
    {inc.map(i => <p key={i.id} role="alert"><b>{i.kind}</b> {i.detail}</p>)}
    {me && !me.passkeys.some(p => p.sig) && (me.passkeys.length ? <p>Your passkey is waiting for an administrator to enrol it.</p> : <button className="plain" onClick={() => register().then(load).catch(e => setErr((e as Error).message))}>Add your passkey</button>)}
    <button className="plain stop" onClick={() => { if (confirm("Stop every payment now? Only an administrator can resume.")) call("POST", "/v1/stop/all").then(load).catch(e => setErr((e as Error).message)); }}>Stop everything</button>{err && <p role="alert">{err}</p>}
    {list.map(x => <button key={x.id} aria-current={x.id === a?.id} onClick={() => { setSel(x.id); history.replaceState(null, "", "#" + x.id); }}><span className={"tag " + x.phase}>{WORDS[x.phase] ?? x.phase}</span>{x.action.tool.replaceAll("_", " ")}<small>{x.agent} · {new Date(x.created_at).toLocaleTimeString()}</small></button>)}
    {!list.length && !err && <p>No actions yet.</p>}</nav>{a && <Detail key={a.id} a={a} me={me} reload={load} />}</main>;
}
createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
