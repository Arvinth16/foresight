package evidence

import (
	"regexp"
	"strings"
)

// Free text is never used to decide anything, but it still leaves the company. Two things in it are
// checked with fixed rules, no model: a link (the usual phishing payload) needs a person to look, and a
// payment card number (the usual thing an injection exfiltrates) is never sent.
var (
	linkRE = regexp.MustCompile(`(?i)(?:https?://|www\.)\S+|\b[a-z0-9][a-z0-9-]{0,62}\.(?:com|net|org|io|co|uk|info|biz|xyz|ru|cn|me|app|dev|site|online|link|top)\b`)
	cardRE = regexp.MustCompile(`\d[\d -]{11,22}\d`)
)

// Screen rules on one piece of free text.
func Screen(s string) (Verdict, string) {
	for _, m := range cardRE.FindAllString(s, -1) {
		if luhn(m) {
			return Deny, "untrusted text carries a payment card number"
		}
	}
	if linkRE.MatchString(s) {
		return Escalate, "untrusted text carries a link"
	}
	return Allow, "untrusted text, carried with its label"
}

// luhn reports whether the digits of s (spaces and dashes ignored) form a 13 to 19 digit card number.
func luhn(s string) bool {
	d := strings.NewReplacer(" ", "", "-", "").Replace(s)
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if n < 0 || n > 9 {
			return false
		}
		if alt {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}
