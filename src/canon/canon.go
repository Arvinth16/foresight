// Package canon writes the JSON Canonicalization Scheme (RFC 8785), so every signer and
// verifier, in any language, hashes exactly the same bytes for the same value.
package canon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Marshal encodes v with encoding/json, then rewrites the result canonically.
func Marshal(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Transform(b)
}

// Transform canonicalises one JSON text. Duplicate keys, invalid UTF-8 and trailing data are refused.
func Transform(in []byte) ([]byte, error) {
	if !utf8.Valid(in) {
		return nil, errors.New("canon: invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(in))
	d.UseNumber()
	var out bytes.Buffer
	if err := value(d, &out); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF { // anything after the value, even unreadable bytes
		return nil, errors.New("canon: trailing data")
	}
	return out.Bytes(), nil
}

func value(d *json.Decoder, w *bytes.Buffer) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch x := t.(type) {
	case json.Delim:
		if x == '[' {
			w.WriteByte('[')
			for i := 0; d.More(); i++ {
				if i > 0 {
					w.WriteByte(',')
				}
				if err := value(d, w); err != nil {
					return err
				}
			}
			_, err = d.Token()
			w.WriteByte(']')
			return err
		}
		return object(d, w)
	case string:
		str(w, x)
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		if err != nil {
			return fmt.Errorf("canon: number %s: %w", x, err)
		}
		if isInt(string(x)) {
			if n, err := strconv.ParseInt(string(x), 10, 64); err != nil || n > 1<<53 || n < -(1<<53) || float64(n) != f {
				return fmt.Errorf("canon: integer %s cannot be represented exactly", x)
			}
		}
		// Between 2^53 and 10^21, RFC 8785 writes plain digits that stand for several integers, so the
		// output would itself be refused above. No amount comes near; refuse the range whatever the spelling.
		if a := math.Abs(f); a > 1<<53 && a < 1e21 {
			return fmt.Errorf("canon: number %s is too large to be exact", x)
		}
		s, err := Number(f)
		if err != nil {
			return err
		}
		w.WriteString(s)
	case bool:
		w.WriteString(strconv.FormatBool(x))
	case nil:
		w.WriteString("null")
	}
	return nil
}

func isInt(s string) bool { return !strings.ContainsAny(s, ".eE") }

func object(d *json.Decoder, w *bytes.Buffer) error {
	type kv struct {
		k string
		u []uint16
		v []byte
	}
	var m []kv
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return err
		}
		k := t.(string)
		if seen[k] {
			return fmt.Errorf("canon: duplicate key %q", k)
		}
		seen[k] = true
		var b bytes.Buffer
		if err := value(d, &b); err != nil {
			return err
		}
		m = append(m, kv{k, utf16.Encode([]rune(k)), b.Bytes()})
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	sort.Slice(m, func(i, j int) bool { return less(m[i].u, m[j].u) })
	w.WriteByte('{')
	for i, e := range m {
		if i > 0 {
			w.WriteByte(',')
		}
		str(w, e.k)
		w.WriteByte(':')
		w.Write(e.v)
	}
	w.WriteByte('}')
	return nil
}

// less orders keys by UTF-16 code units, as RFC 8785 section 3.2.3 requires.
func less(a, b []uint16) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// str escapes exactly as ECMAScript JSON.stringify does.
func str(w *bytes.Buffer, s string) {
	w.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			w.WriteString(`\"`)
		case '\\':
			w.WriteString(`\\`)
		case '\b':
			w.WriteString(`\b`)
		case '\f':
			w.WriteString(`\f`)
		case '\n':
			w.WriteString(`\n`)
		case '\r':
			w.WriteString(`\r`)
		case '\t':
			w.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(w, `\u%04x`, r)
			} else {
				w.WriteRune(r)
			}
		}
	}
	w.WriteByte('"')
}

// Number formats a double as ECMAScript Number.prototype.toString does.
func Number(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("canon: NaN and Infinity are not JSON")
	}
	if f == 0 {
		return "0", nil
	}
	sign := ""
	if f < 0 {
		sign, f = "-", -f
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // shortest round-trip digits: d.ddde±XX
	mant, exp, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	x, _ := strconv.Atoi(exp)
	n, k := x+1, len(digits)
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k), nil
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:], nil
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits, nil
	}
	es := "+"
	if n-1 < 0 {
		es = "-"
	}
	m := digits[:1]
	if k > 1 {
		m += "." + digits[1:]
	}
	return sign + m + "e" + es + strconv.Itoa(abs(n-1)), nil
}

func abs(i int) int {
	if i < 0 {
		return -i
	}
	return i
}
