package canon_test

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"testing"

	"foresight/src/canon"
	"foresight/src/contract"
	"foresight/src/sign"
)

// Vectors from RFC 8785, section 3.2.2, 3.2.3 and Appendix B. They are frozen: never edit them to make a test pass.
func TestRFCExamples(t *testing.T) {
	for in, want := range map[string]string{
		`{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001], "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/", "literals": [null, true, false]}`:                                          `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		`{"\u20ac": "Euro Sign", "\r": "Carriage Return", "\ufb33": "Hebrew Letter Dalet With Dagesh", "1": "One", "\ud83d\ude00": "Emoji: Grinning Face", "\u0080": "Control", "\u00f6": "Latin Small Letter O With Diaeresis"}`: "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
	} {
		got, err := canon.Transform([]byte(in))
		if err != nil || string(got) != want {
			t.Fatalf("got %s (%v)\nwant %s", got, err, want)
		}
	}
}

func TestRFCNumbers(t *testing.T) {
	for bits, want := range map[uint64]string{
		0x0000000000000000: "0", 0x8000000000000000: "0", 0x0000000000000001: "5e-324", 0x8000000000000001: "-5e-324",
		0x7fefffffffffffff: "1.7976931348623157e+308", 0xffefffffffffffff: "-1.7976931348623157e+308",
		0x4340000000000000: "9007199254740992", 0xc340000000000000: "-9007199254740992", 0x4430000000000000: "295147905179352830000",
		0x44b52d02c7e14af5: "9.999999999999997e+22", 0x44b52d02c7e14af6: "1e+23", 0x44b52d02c7e14af7: "1.0000000000000001e+23",
		0x444b1ae4d6e2ef4e: "999999999999999700000", 0x444b1ae4d6e2ef4f: "999999999999999900000", 0x444b1ae4d6e2ef50: "1e+21",
		0x3eb0c6f7a0b5ed8c: "9.999999999999997e-7", 0x3eb0c6f7a0b5ed8d: "0.000001",
		0x41b3de4355555553: "333333333.3333332", 0x41b3de4355555554: "333333333.33333325", 0x41b3de4355555555: "333333333.3333333",
		0x41b3de4355555556: "333333333.3333334", 0x41b3de4355555557: "333333333.33333343",
		0xbecbf647612f3696: "-0.0000033333333333333333", 0x43143ff3c1cb0959: "1424953923781206.2",
	} {
		if got, _ := canon.Number(math.Float64frombits(bits)); got != want {
			t.Errorf("%016x: got %s want %s", bits, got, want)
		}
	}
}

func TestRefusals(t *testing.T) {
	for _, in := range []string{`{"a":1,"a":2}`, `{"a":1} {}`, "\"\xff\"", `9007199254740993`, `[1,]`} {
		if _, err := canon.Transform([]byte(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

// Frozen Foresight vectors: if these change, every stored signature and audit hash breaks.
func TestForesightVectors(t *testing.T) {
	c := contract.Contract{ID: "c-1", Principal: "treasury", Agent: "bot", TxKey: "inv-1", Tool: "pay_invoice", IssuedAt: 1700000000, ExpiresAt: 1700003600,
		Fields: map[string]contract.Field{"amount": {Rule: contract.Ceiling, Format: contract.Amount, Value: "5000"}}}
	b, err := canon.Marshal(c)
	want := `{"agent":"bot","expires_at":1700003600,"fields":{"amount":{"format":"amount","rule":"ceiling","value":"5000"}},"id":"c-1","issued_at":1700000000,"principal":"treasury","tool":"pay_invoice","tx_key":"inv-1"}`
	if err != nil || string(b) != want {
		t.Fatalf("contract: %s %v", b, err)
	}
	h := sha256.Sum256(append([]byte("foresight/v2/mandate\n"), b...))
	if sign.Digest("mandate", c) != hex.EncodeToString(h[:]) {
		t.Fatal("sign does not hash the canonical form")
	}
	// The console builds this approval message in JavaScript; both must agree byte for byte.
	type st struct {
		Kind    string `json:"kind"`
		Action  string `json:"action"`
		Digest  string `json:"digest"`
		DiffSum string `json:"diff_sum"`
		Expires int64  `json:"expires"`
	}
	b, _ = canon.Marshal(st{"approve", "act_1", "ab", "cd", 1700000000})
	if string(b) != `{"action":"act_1","diff_sum":"cd","digest":"ab","expires":1700000000,"kind":"approve"}` {
		t.Fatalf("approval: %s", b)
	}
	// Same value computed by node from console/src/api.ts approvalMessage.
	if d := sign.Digest("approval", st{"approve", "act_1", "ab", "cd", 1700000000}); d != "b85ff88bdaeba507d1c7c2b6aab7f8a37214048570bfb9fe17832930fc0c534c" {
		t.Fatalf("approval digest %s", d)
	}
}

// Found by FuzzCanonTransform: a value followed by bytes that are not JSON was accepted and the rest dropped.
func TestTrailingGarbageIsRefused(t *testing.T) {
	for _, in := range []string{"0A0", `{"a":1}x`, `[1]]`, `"s" "t"`, `1 2`, "true\x00"} {
		if out, err := canon.Transform([]byte(in)); err == nil {
			t.Errorf("%q accepted as %q", in, out)
		}
	}
	for _, in := range []string{"0", " 1 ", `{"a":1}` + "\n"} {
		if _, err := canon.Transform([]byte(in)); err != nil {
			t.Errorf("%q refused: %v", in, err)
		}
	}
}

// Found by FuzzCanonTransform: above 2^53, RFC 8785 writes digits that name several integers, so 1e17 came
// out as an integer literal the canonicaliser itself refused. The whole range is refused, however spelled.
func TestAmbiguousLargeNumbersAreRefused(t *testing.T) {
	for _, in := range []string{"1e17", "20000000000000112", "-1.5e20", "9007199254740994"} {
		if out, err := canon.Transform([]byte(in)); err == nil {
			t.Errorf("%s accepted as %s", in, out)
		}
	}
	for _, in := range []string{"9007199254740992", "1e21", "1E30", "-4.5"} {
		if _, err := canon.Transform([]byte(in)); err != nil {
			t.Errorf("%s refused: %v", in, err)
		}
	}
}
