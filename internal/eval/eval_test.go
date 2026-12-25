package eval

import (
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// The text of a filter is read once, however many resources it is asked
// about: a client chooses how long it is.
func TestAFilterIsFoldedOnce(t *testing.T) {
	d := doc.Doc{"userName": "ann", "displayName": "Ann"}
	for _, op := range []string{"eq", "ne", "co", "sw", "ew", "gt", "le"} {
		allocs := func(value string) float64 {
			f, err := scim.ParseFilter(`userName `+op+` "`+value+`"`, scim.ParseOptions{Type: scim.UserType()})
			if err != nil {
				t.Fatal(err)
			}
			m := Compile(f)
			return testing.AllocsPerRun(100, func() { m.Match(d) })
		}
		// To fold a capital writes a new text, and a small one does not
		if small, capital := allocs(strings.Repeat("é", 100)), allocs(strings.Repeat("É", 100)); capital != small {
			t.Errorf("%s: %v allocations for a resource when the filter has to be folded, %v when not", op, capital, small)
		}
	}
}

func TestComparingWithoutCase(t *testing.T) {
	long := strings.Repeat("Straße É ", 20)
	for _, c := range []struct {
		stored, op, value string
		want              bool
	}{
		{"É", "eq", "é", true}, {"é", "ne", "É", false}, {"Ann", "eq", "aNN", true}, {"Ann", "eq", "anna", false},
		{long, "eq", strings.ToUpper(strings.ReplaceAll(long, "ß", "ẞ")), true}, {long, "eq", long + "x", false}, {long, "ne", long + "x", true},
		{"\u212aelvin", "eq", "kelvin", true}, {strings.Repeat("\u212a", 100), "eq", strings.Repeat("k", 100), true}, // the Kelvin sign
		{"JÖRG Müller", "co", "g mÜ", true}, {"JÖRG", "sw", "jö", true}, {"JÖRG", "ew", "ÖRG", true}, {"b", "gt", "A", true}, {"B", "le", "b", true},
	} {
		f, err := scim.ParseFilter(`displayName `+c.op+` "`+c.value+`"`, scim.ParseOptions{Type: scim.UserType()})
		if err != nil {
			t.Fatal(err)
		}
		if got := Compile(f).Match(doc.Doc{"displayName": c.stored}); got != c.want {
			t.Errorf("%.20q %s %.20q: %v", c.stored, c.op, c.value, got)
		}
	}
}

// An empty text is no value, wherever it comes from
func TestAnEmptyTextIsNoValue(t *testing.T) {
	d := doc.Doc{"title": "", "emails": []any{map[string]any{"value": ""}}}
	for filter, want := range map[string]bool{
		`title eq ""`: false, `title sw ""`: false, `title le "x"`: false, `title ne ""`: true, `title pr`: false, `title eq null`: true,
		`emails.value eq ""`: false, `emails[value co ""]`: false, `emails[value ne "x"]`: true,
	} {
		f, err := scim.ParseFilter(filter, scim.ParseOptions{Type: scim.UserType()})
		if err != nil {
			t.Fatal(err)
		}
		if got := Compile(f).Match(d); got != want {
			t.Errorf("%s: %v, want %v", filter, got, want)
		}
	}
}
