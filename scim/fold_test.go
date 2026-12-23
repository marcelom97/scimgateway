package scim_test

import (
	"strings"
	"testing"
	"unicode"

	"github.com/marcelom97/scimgateway/v2/scim"
)

// Two strings have one folded form exactly when they are equal without
// case, for every character there is
func TestFoldIsEqualFold(t *testing.T) {
	class := map[string]rune{} // the smallest character with this folded form
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // no characters
		}
		folded := scim.Fold(string(r))
		first, seen := class[folded]
		if !seen {
			class[folded] = r
		} else if !strings.EqualFold(string(first), string(r)) {
			t.Fatalf("%U and %U fold to %q and are not equal without case", first, r, folded)
		}
		if next := unicode.SimpleFold(r); scim.Fold(string(next)) != folded {
			t.Fatalf("%U and %U are equal without case and fold to %q and %q", r, next, folded, scim.Fold(string(next)))
		}
	}
	for in, want := range map[string]string{
		"": "", "bjensen": "bjensen", "BJensen@Example.COM": "bjensen@example.com", "JÖRG": "jörg", "ΣΊΣΥΦΟΣ": "σίσυφοσ",
		"\u212Aelvin": "kelvin", "\u0130": "\u0130", "a\xff": "a\uFFFD",
	} {
		if got := scim.Fold(in); got != want {
			t.Errorf("Fold(%q) = %q, want %q", in, got, want)
		}
	}
}
