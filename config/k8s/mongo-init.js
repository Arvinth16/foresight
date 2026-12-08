// Run once by the root account. Each service gets only the verbs it needs, per collection.
const d = db.getSiblingDB("foresight"), a = db.getSiblingDB("admin");
const R = ["find"], I = ["find", "insert"], U = ["find", "insert", "update"], W = ["find", "update"];
const roles = {
  gateway: { actions: I, votes: I, cancels: I, audit: I, contracts: I, revoked: I, stops: I, epochs: U, evidence: I, anchors: I, passkeys: I, enrolments: I, records: R, funds: R, deposits: I, record_puts: I, applied: R, documents: I, served: U, uses: R, incidents: R },
  executor: { actions: W, votes: R, cancels: R, audit: I, contracts: R, records: U, funds: U, deposits: R, record_puts: R, applied: I, outbox: I, spend: U, uses: I, cooling: I, intents: U, enrolments: R, epochs: U, stops: I, incidents: U, provider_events: I },
  policy: { contracts: R, epochs: R, revoked: R, stops: R, evidence: R, anchors: R, actions: R },
  sealer: { actions: R, audit: R, incidents: U },
  relay: { outbox: W },
  ledger: { funds: R, outbox: R },
};
for (const [n, cols] of Object.entries(roles)) {
  const p = Object.entries(cols).map(([collection, actions]) => ({ resource: { db: "foresight", collection }, actions }));
  if (n === "gateway") p.push({ resource: { db: "foresight_seals", collection: "seals" }, actions: R });
  if (n === "sealer") p.push({ resource: { db: "foresight_seals", collection: "seals" }, actions: U });
  if (!a.getRole("fs_" + n)) a.createRole({ role: "fs_" + n, privileges: p, roles: [] }); else a.updateRole("fs_" + n, { privileges: p, roles: [] });
}
const fs = require("fs");
const pw = (u) => fs.readFileSync("/tmp/pw/mongo." + u + ".pw", "utf8").trim();
const grant = { gateway: ["fs_gateway"], executor: ["fs_executor"], policy: ["fs_policy"], sealer: ["fs_sealer"], relay: ["fs_relay"], ledger: ["fs_ledger"], backup: ["backup"],
  owner: ["foresight", "foresight_seals"].flatMap((x) => [{ role: "readWrite", db: x }, { role: "dbAdmin", db: x }]) };
for (const [u, roles] of Object.entries(grant)) if (!a.getUser(u)) a.createUser({ user: u, pwd: pw(u), roles });
