"""Remove one safeguard at a time in a copy; the tests must notice. Prints survivors."""
import pathlib, shutil, subprocess, sys, tempfile, time
root = pathlib.Path(__file__).resolve().parent.parent
M = [
 ("src/policy/guard.go", "if err := ap2.Matches(reg, cur); err != nil {", "if err := ap2.Matches(reg, cur); err != nil && false {", "AP2 mandate re-derived at ruling"),
 ("src/engine/propose.go", 'bson.M{"field": field, "key": bson.M{"$in": keys}}, options.Find().SetSort(bson.M{"seq": -1}).SetLimit(100))', 'bson.M{"field": field}, options.Find().SetSort(bson.M{"seq": -1}).SetLimit(5000)); _ = keys', "anchor for the named payee"),
 ("src/engine/watch.go", 'case it.State == "settled" && !known && time.Since(it.At) < ProviderMissing:', "case false:", "missing only after a while"),
 ("src/engine/propose.go", "if wait > 2*time.Second || ctx.Err() != nil {", "if true {", "policy outage retried"),
 ("src/engine/watch.go", '		if sl.Sig == "" {', '		if false {', "no unsigned seal"),
 ("src/policy/policy.go", 'r.Sig == "" {', 'r.Sig == "" && false {', "no unsigned ruling"),
 ("src/engine/propose.go", "bson.A{policy.Suspended, policy.Halted}", "bson.A{policy.Suspended}", "stop denials do not suspend"),
 ("src/engine/watch.go", "if time.Since(it.At) < ProviderLag {", "if false {", "provider lag grace"),
 ("src/canon/canon.go", "err != io.EOF {", "err != io.EOF && false {", "canon trailing data"),
 ("src/canon/canon.go", "a > 1<<53 && a < 1e21 {", "a > 1<<53 && a < 1e21 && false {", "canon ambiguous numbers"),
 ("src/engine/execute.go", "	if len(people) < need {", "	if false {", "approval count"),
 ("src/engine/execute.go", "approve.Verify(e.Reg, v, p) == nil {\n			people[v.By] = true\n		}\n	}\n	if len(people) < need", "(approve.Verify(e.Reg, v, p) == nil || p.ID != \"-\") {\n			people[v.By] = true\n		}\n	}\n	if len(people) < need", "executor passkey check"),
 ("src/engine/execute.go", "		if got != want {", "		if got != want && false {", "epoch check"),
 ("src/engine/execute.go", 'if r.Decision.Verdict == evidence.Deny {\n		return no("policy', 'if false {\n		return no("policy', "policy deny at commit"),
 ("src/engine/execute.go", '"pence": bson.M{"$lte": x.cap - amt}, ', '', "daily limit"),
 ("src/engine/execute.go", '"available": bson.M{"$gte": amt}', '"available": bson.M{"$gte": int64(-1 << 60)}', "funds check"),
 ("src/engine/execute.go", "	if sum != a.DiffSum {\n		if r.Approvals > 0 {", "	if sum != a.DiffSum {\n		if false {", "approved diff binding"),
 ("src/engine/send.go", "func (e *Executor) readsChanged(ctx context.Context, it Intent) (bool, error) {\n", "func (e *Executor) readsChanged(ctx context.Context, it Intent) (bool, error) {\n\treturn false, nil\n", "payee version checked before sending"),
 ("src/engine/send.go", "case eff.Idempotent && it.Attempts < maxAttempts:", "case it.Attempts < maxAttempts:", "no blind email retry"),
 ("src/engine/execute.go", 'if err := e.voted(ctx, a, r.Approvals); err != nil {\n			return err\n		}\n		if _, err := e.c("cooling")', 'if _, err := e.c("cooling")', "votes before cooling"),
 ("src/engine/execute.go", "return !time.Now().Before(c.Until), nil", "return !c.Until.IsZero(), nil", "cooling-off"),
 ("src/engine/recover.go", "		if len(people) < 2 {", "		if len(people) < 1 {", "two people resolve"),
 ("src/policy/policy.go", 'case !sign.Verify(s.Reg.Agents[q.Agent], "propose", Proposed{q.Agent, q.Action}, q.AgentSig):', "case false:", "agent signature"),
 ("src/policy/guard.go", 'if !sign.Verify(reg.Principals[cur.Principal], "mandate", cur.Body(), cur.Sig) {', "if false {", "mandate signature"),
 ("src/policy/policy.go", "case state.CheckFloor(c) != nil:", "case false:", "contract floor"),
 ("src/policy/policy.go", "	case f.Revoked:", "	case false:", "revocation"),
 ("src/policy/policy.go", '	case Stopped(s.Reg, f.Switches) != "":', "	case false:", "kill switch"),
 ("src/policy/policy.go", 'sign.Verify(reg.Admin, "resume", s.Body(), s.Sig)', 'len(s.Body().Who) > 0', "resume signature"),
 ("src/policy/policy.go", 'known && sign.Verify(src.Key, "evidence", a.Body(), a.Sig)', "known && len(src.Key) > 0", "evidence signature"),
 ("src/approve/approve.go", 'case !sign.Verify(reg.Admin, "passkey", p.Body(), p.Sig):', "case false:", "passkey enrolment"),
 ("src/engine/watch.go", 'return e.Stop(ctx, "all", "reconciliation mismatch on "+id)', "return nil", "stop on mismatch"),
 ("src/engine/watch.go", 'if a.Phase != want || a.Action.Digest() != it.Digest {', "if false && a.Phase != want {", "ledger comparison"),
 ("src/audit/audit.go", "es[seal.N-1].Hash != seal.Head", "false", "seal prefix"),
 # deterministic policy additions
 ("src/evidence/evidence.go", "case errors.Is(err, errNone):\n\t\t\t\tadd(n, Deny, err.Error())", "case false:", "deny with no evidence"),
 ("src/evidence/evidence.go", 'add(n, Deny, "no trusted record")', 'add(n, Escalate, "no trusted record")', "deny with no trusted record"),
 ("src/evidence/evidence.go", 'Trust: "untrusted"})', '})', "free text label"),
 ("src/contract/contract.go", "max = MaxFree", "max = 1 << 20", "free text length"),
 ("src/policy/policy.go", "r.Action = r.Decision.Rewrite(can)", "r.Action = can", "transform rewrite"),
 ("src/policy/policy.go", "r.Approvals = max(r.Approvals, 1)\n", "", "people approve a transform"),
 ("src/policy/policy.go", "case sus.Denials > 0 && f.Denials >= sus.Denials:", "case false:", "suspension"),
 ("src/policy/guard.go", "raise(t.Approvals, t.CoolSecs,", "raise(0, 0,", "thresholds"),
 ("src/policy/guard.go", "(t.FreshSecs > 0 && (fresh < 0 || fresh >= t.FreshSecs))", "false", "fresh account match"),
 ("src/policy/guard.go", "x.Args[q.Same] != v ||", "", "sequence same-thing match"),
 ("src/policy/guard.go", "r.Decision.Verdict = evidence.Deny\n", "", "sequence deny"),
 ("src/engine/recover.go", "if time.Now().Before(it.Lease.Add(2 * bank.MaxOrderAge)) {", "if false && time.Now().Before(it.Lease.Add(2 * bank.MaxOrderAge)) {", "wait out the order life (tla)"),
 ("src/evidence/freetext.go", "		if luhn(m) {", "		if false && luhn(m) {", "card number in free text"),
 ("src/evidence/freetext.go", "	if linkRE.MatchString(s) {", "	if false {", "link in free text"),
 ("src/registry/registry.go", "	if !sign.Verify(admin, \"registry\", r.Body(), r.Sig) {", "	if false {", "registry signature"),
 ("src/engine/store.go", "	if !sign.Verify(s.Reg.Admin, \"passkey\", p.Body(), p.Sig) {\n		return errors.New(\"passkey signature is invalid\")", "	if false {\n		return errors.New(\"passkey signature is invalid\")", "enrolment signature at filing"),
 ("src/policy/policy.go", "			if !trusted[d] {", "			if false {", "only trusted domains removed"),
 ("src/registry/registry.go", "!domainRE.MatchString(d) || tseen[d]", "false", "trusted domain validation"),
 ("src/policy/guard.go", "if err := cur.Within(p); err != nil {", "if err := cur.Within(p); err != nil && false {", "delegation narrowing at ruling"),
 ("src/policy/guard.go", 'if !sign.Verify(reg.Agents[p.Agent], "delegate", cur.Body(), cur.Sig) {', "if false {", "delegation signature at ruling"),
 ("src/engine/store.go", "if err := c.Within(chain[0]); err != nil {", "if false {", "delegation narrowing at intake"),
 ("src/engine/store.go", 'if !sign.Verify(s.Reg.Agents[chain[0].Agent], "delegate", c.Body(), c.Sig) {', "if false {", "delegation signature at intake"),
 ("src/engine/propose.go", "for _, p := range f.Chain { // revoking", "for _, p := range f.Chain[:0] { // revoking", "parent revocation"),
 ("src/engine/execute.go", '"_id": r.Root, "action": id', '"_id": r.ContractID, "action": id', "one effect per root mandate"),
 ("src/engine/execute.go", "Action: a.signed(), AgentSig", "Action: a.Action, AgentSig", "commit rules on the signed action"),
 ("src/registry/registry.go", "if got != r.Guest.SHA256 || !sign.Verify(", "if false && !sign.Verify(", "sandbox tool pin"),
 # administrator-signed deposits and record changes
 ("src/engine/admin.go", 'if !sign.Verify(s.Reg.Admin, "deposit", d.Body(), d.Sig) {', "if false {", "deposit signature"),
 ("src/engine/admin.go", 'if !sign.Verify(s.Reg.Admin, "record", p.Body(), p.Sig) {', "if false {", "record change signature"),
 ("src/engine/admin.go", 'if ok, err := e.applied(ctx, "deposit/"+d.ID); !ok {\n\t\t\treturn err\n\t\t}', "", "deposit applied once"),
 ("src/engine/admin.go", "if exists && cur.PutAt >= p.At {", "if false {", "older record change ignored"),
 ("src/engine/admin.go", 'if exists && cur.Lock != "" {', "if false {", "record in use waits"),
 ("src/engine/recover.go", "admin := e.ApplyAdmin(ctx) //", "var admin error\n\tif err := e.ApplyAdmin(ctx); err != nil {\n\t\treturn err\n\t} //", "bad filing cannot stall sweep"),
 ("src/engine/admin.go", 'return e.reject(ctx, "deposit/"+d.ID, err)', "return err", "bad filing rejected once"),
 ("src/bank/bank.go", '|| !sign.Verify(s.Executor, "order", o, r.Header.Get("X-Signature"))', "", "bank signature"),
 # insert-only actions: only the executor moves a phase, after verifying the votes itself
 ("src/engine/votes.go", "if a.Phase != Held || e.voted(ctx, a, a.Ruling.Approvals) != nil {", "if a.Phase != Held {", "admit needs verified votes"),
 ("src/engine/votes.go", "\tif a.Phase != from {\n\t\treturn ErrConflict\n\t}\n", "\tif false && a.Phase != from {\n\t\treturn ErrConflict\n\t}\n", "vote only while it is open"),
 ("src/engine/votes.go", 'return e.move(ctx, a.ID, []Phase{Held, Ready}, bson.M{"phase": Aborted, "reason": "cancelled by " + c.By}, "cancelled", c.By, "")', "_ = c\n\t\t\treturn nil", "cancel applied"),
]
only = sys.argv[1:]
alive = []
for f, a, b, name in M:
    if only and name not in only: continue
    d = pathlib.Path(tempfile.mkdtemp()); 
    for x in ("src", "tests", "go.mod", "go.sum"):
        (shutil.copytree if (root / x).is_dir() else shutil.copy)(root / x, d / x)
    # start each mutation from a clean test database: a test that dies mid-way leaves its database behind
    subprocess.run(["docker", "exec", "foresight-testdb", "mongosh", "--quiet", "--eval",
        'db.adminCommand({listDatabases:1,nameOnly:true}).databases.forEach(x=>{if(/^(fs_t_|funds_)/.test(x.name))db.getSiblingDB(x.name).dropDatabase()})'], capture_output=True)
    p = d / f; s = p.read_text()
    if s.count(a) < 1: print("NOT FOUND", name); alive.append(name); continue
    p.write_text(s.replace(a, b, 1))
    if f == "src/engine/execute.go": subprocess.run(["sh", "-c", "command -v goimports >/dev/null && goimports -w " + str(p)])
    r = subprocess.run(["go", "test", "-vet=off", "-failfast", "-p", "1", "./tests/engine/", "./tests/gateway/", "./tests/evidence/", "./tests/registry/", "./tests/canon/", "./tests/fuzz/", "-run", "^Test[^CH]|^Fuzz|TestContract|TestCompromised|TestChanges|TestHigh|TestCooling|TestRace|TestCancel"], cwd=d, capture_output=True, text=True)
    out = r.stdout + r.stderr
    # a test that failed because a database was down caught nothing: stop rather than count it
    if any(x in out for x in ("server selection error", "connection refused", "failed to connect")):
        print("ABORT: a test database is unreachable; results so far are void.", flush=True); sys.exit(2)
    state = "SURVIVED" if r.returncode == 0 else ("does not compile" if "build failed" in out else "caught")
    if state != "caught": alive.append(name)
    mem = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", "foresight-testdb"], capture_output=True, text=True).stdout.split("/")[0].strip()
    if mem.endswith("GiB") and float(mem[:-3]) > 1.5:
        # the test MongoDB's memory grows with every database the tests create and drop, until the 4 GB
        # Docker VM kills it; restart it before that and wait until it is primary again
        subprocess.run(["docker", "stop", "-t", "60", "foresight-testdb"], capture_output=True)  # room for its final checkpoint
        subprocess.run(["docker", "start", "foresight-testdb"], capture_output=True)
        for _ in range(60):
            ok = subprocess.run(["docker", "exec", "foresight-testdb", "mongosh", "--quiet", "--eval", "db.hello().isWritablePrimary"], capture_output=True, text=True).stdout
            if "true" in ok: break
            time.sleep(2)
    print(f"{state:16} {name}" + f"  [test MongoDB {mem}]" + ("" if state == "caught" else " :: " + out[-200:].replace("\n", " ")), flush=True); shutil.rmtree(d)
print("not caught:", alive or "none")
