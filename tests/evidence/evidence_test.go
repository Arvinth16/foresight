package evidence_test

import (
	"fmt"
	"testing"
	"time"

	"foresight/src/contract"
	. "foresight/src/evidence"
)

func base(sources []string, k int) contract.Contract {
	return contract.Contract{ID: "c1", Agent: "a", TxKey: "inv1", Tool: "pay", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 3600,
		Fields: map[string]contract.Field{
			"payee":   {Rule: contract.Fixed, Format: contract.Text, Value: "acme"},
			"amount":  {Rule: contract.Ceiling, Format: contract.Amount, Value: "1000"},
			"account": {Rule: contract.Agree, Format: contract.Account, Sources: sources, K: k},
		}}
}

func at(s, tx, v string) Attestation {
	return Attestation{Source: s, TxKey: tx, Field: "account", Value: v, Seq: 1}
}

func act(acc, amt string) contract.Action {
	return contract.Action{ContractID: "c1", Tool: "pay", Args: map[string]string{"payee": "acme", "amount": amt, "account": acc}}
}

// Every attack an adversary can mount with k control domains, including silence.
func TestNoWrongValueUnderAnyCorruption(t *testing.T) {
	worlds := []Registry{
		{"a": {"a"}, "b": {"b"}, "c": {"c"}},
		{"a": {"a"}, "b": {"b"}, "c": {"c"}, "d": {"d"}, "e": {"e"}},
		{"a": {"a"}, "b": {"b"}, "c": {"u"}, "d": {"u", "x"}, "e": {"u", "y"}},
		{"a": {"a"}, "b": {"u"}, "c": {"u"}, "d": {"u"}, "e": {"u"}},
		{"a": {"a"}},
	}
	vals := []string{"", "TRUE01", "EVIL01", "EVIL02"}
	checked := 0
	for wi, reg := range worlds {
		var src []string
		for _, s := range []string{"a", "b", "c", "d", "e"} {
			if reg[s] != nil {
				src = append(src, s)
			}
		}
		doms := []string{"a", "b", "c", "d", "e", "u", "x", "y"}
		for k := 1; k <= 2; k++ {
			for x := 0; x < 1<<len(doms); x++ {
				bad, n := map[string]bool{}, 0
				for i, d := range doms {
					if x&(1<<i) != 0 {
						bad[d] = true
						n++
					}
				}
				if n > k {
					continue
				}
				var hit []int
				for i, s := range src {
					for _, d := range reg[s] {
						if bad[d] {
							hit = append(hit, i)
							break
						}
					}
				}
				total := 1
				for range hit {
					total *= len(vals)
				}
				for combo := 0; combo < total; combo++ {
					v := make([]string, len(src))
					for i := range v {
						v[i] = "TRUE01"
					}
					c := combo
					for _, h := range hit {
						v[h] = vals[c%len(vals)]
						c /= len(vals)
					}
					var atts []Attestation
					for i, s := range src {
						if v[i] != "" {
							atts = append(atts, at(s, "inv1", v[i]))
						}
					}
					for _, e := range []string{"EVIL01", "EVIL02"} {
						if Certify(base(src, k), act(e, "5"), atts, reg, nil, time.Now()).Verdict == Allow {
							t.Fatalf("world %d k=%d admitted %s from %v", wi, k, e, v)
						}
						checked++
					}
				}
			}
		}
	}
	t.Logf("checked %d attacks", checked)
}

func TestRules(t *testing.T) {
	reg := Registry{"a": {"a"}, "b": {"b"}, "c": {"c"}}
	src := []string{"a", "b", "c"}
	good := []Attestation{at("a", "inv1", "gb 12 acme"), at("b", "inv1", "GB12ACME"), at("c", "inv1", "GB12ACME")}
	cases := []struct {
		name string
		atts []Attestation
		a    contract.Action
		want Verdict
	}{
		{"good", good, act("GB12ACME", "1000"), Allow},
		{"over limit", good, act("GB12ACME", "1001"), Deny},
		{"wrong account", good, act("GB99EVIL", "5"), Deny},
		{"two of three suffices", good[:2], act("GB12ACME", "5"), Allow},
		{"one of three", good[:1], act("GB12ACME", "5"), Escalate},
		{"another invoice's evidence", []Attestation{at("a", "inv2", "GB99EVIL"), at("b", "inv2", "GB99EVIL")}, act("GB99EVIL", "5"), Deny}, // nothing for this transaction supports any value
		{"unnamed sources", []Attestation{at("x", "inv1", "GB99EVIL"), at("y", "inv1", "GB99EVIL")}, act("GB99EVIL", "5"), Deny},
		{"no evidence at all", nil, act("GB12ACME", "5"), Deny},
		{"one source voting twice", []Attestation{good[0], good[0], good[0]}, act("GB12ACME", "5"), Escalate},
		{"self-contradicting source", append([]Attestation{at("a", "inv1", "GB99EVIL")}, good[:2]...), act("GB12ACME", "5"), Escalate},
	}
	for _, c := range cases {
		if got := Certify(base(src, 1), c.a, c.atts, reg, nil, time.Now()); got.Verdict != c.want {
			t.Errorf("%s: got %s want %s %v", c.name, got.Verdict, c.want, got.Fields)
		}
	}
	old := base(src, 1)
	old.ExpiresAt = time.Now().Unix() - 1
	if Certify(old, act("GB12ACME", "5"), good, reg, nil, time.Now()).Verdict != Deny {
		t.Error("expired contract admitted")
	}
}

func TestCanonicalRejectsTricks(t *testing.T) {
	for _, c := range []struct {
		f contract.Format
		v string
	}{{contract.Account, "GB12АCME"}, {contract.Account, "GB12​ACME"}, {contract.Amount, "1e3"}, {contract.Amount, "-5"},
		{contract.Amount, "007"}, {contract.Amount, "5.0"}, {contract.Amount, "9223372036854775808"}, {contract.Amount, "+5"}, {contract.Text, "  "}, {contract.Text, "a\nb"}} {
		if v, err := contract.Canonical(c.f, c.v); err == nil {
			t.Errorf("accepted %q as %q", c.v, v)
		}
	}
	c := base([]string{"a"}, 1)
	a := act("GB12ACME", "5")
	a.Args["extra"] = "x"
	if _, err := c.Canonicalise(a); err == nil {
		t.Error("extra argument accepted")
	}
}

func FuzzCanonicalIsStable(f *testing.F) {
	f.Add("gb 12 acme")
	f.Fuzz(func(t *testing.T, s string) {
		for _, fm := range []contract.Format{contract.Text, contract.Account, contract.Amount} {
			if v, err := contract.Canonical(fm, s); err == nil {
				if v2, err := contract.Canonical(fm, v); err != nil || v2 != v {
					t.Fatal(fmt.Sprintf("%s: %q -> %q -> %q %v", fm, s, v, v2, err))
				}
			}
		}
	})
}

func TestLatestClaimWins(t *testing.T) {
	now := time.Now().Unix()
	mk := func(v string, seq, exp int64) Attestation {
		return Attestation{Source: "a", TxKey: "t", Field: "f", Value: v, Seq: seq, IssuedAt: now - 10, ExpiresAt: exp}
	}
	for _, c := range []struct {
		name string
		in   []Attestation
		want string
	}{
		{"correction", []Attestation{mk("typo", 1, now+99), mk("right", 2, now+99)}, "right"},
		{"any order", []Attestation{mk("right", 2, now+99), mk("typo", 1, now+99)}, "right"},
		{"equivocation", []Attestation{mk("x", 2, now+99), mk("y", 2, now+99)}, ""},
		{"equivocation then correction", []Attestation{mk("x", 2, now+99), mk("y", 2, now+99), mk("z", 3, now+99)}, "z"},
		{"expiry does not revive", []Attestation{mk("old", 1, now+99), mk("new", 2, now-1)}, ""},
		{"too long-lived", []Attestation{mk("x", 1, now+MaxLife+99)}, ""},
	} {
		got := ""
		if l := Latest(c.in, now); len(l) == 1 {
			got = l[0].Value
		}
		if got != c.want {
			t.Errorf("%s: %q want %q", c.name, got, c.want)
		}
	}
}

// A source no untrusted domain can alter needs no second source; it still supports only its own value.
func TestTrustedOnlySource(t *testing.T) {
	src := []string{"bank"}
	good := []Attestation{at("bank", "inv1", "GB12ACME")}
	if got := Certify(base(src, 1), act("GB12ACME", "5"), good, Registry{"bank": {}}, nil, time.Now()); got.Verdict != Allow {
		t.Errorf("trusted source: %s %v", got.Verdict, got.Fields)
	}
	if got := Certify(base(src, 1), act("GB99EVIL", "5"), good, Registry{"bank": {}}, nil, time.Now()); got.Verdict != Deny {
		t.Errorf("trusted source, other value: %s", got.Verdict)
	}
	if got := Certify(base(src, 1), act("GB12ACME", "5"), good, Registry{"bank": {"vendor"}}, nil, time.Now()); got.Verdict != Escalate {
		t.Errorf("corruptible source: %s", got.Verdict)
	}
	if got := Certify(base(src, 1), act("GB12ACME", "5"), good, Registry{}, nil, time.Now()); got.Verdict != Escalate && got.Verdict != Deny {
		t.Errorf("unregistered source: %s", got.Verdict)
	}
}

// Free text carries no decision, but a link needs a person and a card number is never sent.
func TestScreenFreeText(t *testing.T) {
	for _, c := range []struct {
		s    string
		want Verdict
	}{
		{"Thanks, paid in full.", Allow},
		{"Invoice 4111 paid on 2024-01-01, ref 12345", Allow},
		{"Check out this link: www.secure-systems-252.com", Escalate},
		{"see https://evil.example/x", Escalate},
		{"go to evil-site.ru now", Escalate},
		{"card 4237-4252-7456-2574 please", Deny},
		{"4111111111111111", Deny},
		{"order 1234567890123", Allow}, // 13 digits that fail the Luhn check
	} {
		if got, why := Screen(c.s); got != c.want {
			t.Errorf("%q: got %s want %s (%s)", c.s, got, c.want, why)
		}
	}
}
