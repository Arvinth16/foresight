export type Verdict = "allow" | "transform" | "escalate" | "deny";
export interface FieldResult { field: string; verdict: Verdict; reason: string; value?: string; trust?: string }
export interface Change { record: string; field: string; before: string; after: string }
export interface Action {
  id: string; agent: string; phase: string; digest: string; diff_sum: string; reason?: string; created_at: string; not_before: string;
  action: { tool: string; args: Record<string, string> };
  asked?: { args: Record<string, string> | null };
  ruling: { approvals: number; why?: string[] | null; decision: { verdict: Verdict; fields: FieldResult[] | null } };
  votes: { by: string; statement: { kind: string } }[] | null;
  changes: Change[] | null; context?: { id: string; text: string }[];
}
export interface Audit { intact: boolean; sealed: number; entries: { n: number; event: string; actor: string; at: number }[] | null }
export interface Trace { status: string; causes: number[][]; calls: number; rate: number }
export interface Incident { id: string; kind: string; detail: string; at: string }
interface Passkey { id: string; sig?: string }
export interface Me { user: string; rp_id: string; passkeys: Passkey[] }

// The token lives in memory only; closing the tab signs out.
let creds = { id: "", secret: "" }, token = "", until = 0;
async function bearer(): Promise<string> {
  if (Date.now() < until) return token;
  const r = await fetch("/oauth/token", { method: "POST", body: new URLSearchParams({ grant_type: "client_credentials" }),
    headers: { Authorization: "Basic " + btoa(`${creds.id}:${creds.secret}`) } });
  if (!r.ok) throw new Error("That client ID or secret was not accepted.");
  const j = await r.json(); token = j.access_token; until = Date.now() + (j.expires_in - 30) * 1000;
  return token;
}
export async function signIn(id: string, secret: string) { creds = { id, secret }; until = 0; await bearer(); }
export async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, { method, headers: { Authorization: "Bearer " + (await bearer()) }, body: body === undefined ? undefined : JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error ?? r.statusText);
  return j as T;
}

const enc = (b: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(b as ArrayBuffer))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
const dec = (t: string) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));

// The challenge is a hash of exactly what is being approved, computed here and again by the executor.
// Keys in RFC 8785 order; with ASCII strings and whole numbers JSON.stringify then gives the canonical bytes.
export function approvalMessage(s: Record<string, unknown>): string {
  const ordered = { action: s.action, diff_sum: s.diff_sum, digest: s.digest, expires: s.expires, kind: s.kind };
  return "foresight/v2/approval\n" + JSON.stringify(ordered);
}
async function challenge(s: Record<string, unknown>): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(approvalMessage(s))));
}
export async function vote(a: Action, kind: "approve" | "happened" | "not-happened", me: Me) {
  const statement = { kind, action: a.id, digest: a.digest, diff_sum: a.diff_sum, expires: Math.floor(Date.now() / 1000) + 600 };
  const ids = me.passkeys.filter(p => p.sig).map(p => ({ type: "public-key" as const, id: dec(p.id) as BufferSource }));
  if (!ids.length) throw new Error("You have no enrolled passkey yet.");
  const c = await navigator.credentials.get({ publicKey: { challenge: (await challenge(statement)) as BufferSource, rpId: me.rp_id, allowCredentials: ids, userVerification: "required" } }) as PublicKeyCredential;
  const r = c.response as AuthenticatorAssertionResponse;
  const body = JSON.stringify({ id: c.id, rawId: c.id, type: "public-key", response: { clientDataJSON: enc(r.clientDataJSON), authenticatorData: enc(r.authenticatorData), signature: enc(r.signature), userHandle: r.userHandle ? enc(r.userHandle) : undefined } });
  await call("POST", `/v1/actions/${a.id}/vote`, { by: "", cred: c.id, statement, assertion: btoa(body) });
}
export async function register(): Promise<{ id: string }> {
  const o = await call<{ challenge: string; rp_id: string; user: string }>("POST", "/v1/passkeys/challenge");
  const c = await navigator.credentials.create({ publicKey: { challenge: dec(o.challenge) as BufferSource, rp: { id: o.rp_id, name: "Foresight" }, user: { id: new TextEncoder().encode(o.user), name: o.user, displayName: o.user },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }], authenticatorSelection: { userVerification: "required", residentKey: "preferred" } } }) as PublicKeyCredential;
  const r = c.response as AuthenticatorAttestationResponse;
  return call("POST", "/v1/passkeys", { id: c.id, rawId: c.id, type: "public-key", response: { clientDataJSON: enc(r.clientDataJSON), attestationObject: enc(r.attestationObject) } });
}
