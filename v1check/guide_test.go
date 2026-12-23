package v1check

import (
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Section 8 of the migration guide names, in italics, every difference there
// is and no other: those of differences.go, and each rule of the tests that
// compare many requests.
func TestTheGuideNamesEveryDifference(t *testing.T) {
	text, err := os.ReadFile("../docs/migration/v1-to-v2.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(text), "\n## 8. ")
	section, _, found := strings.Cut(section, "\n## 9. ")
	if !found {
		t.Fatal("the guide has no section 8 before a section 9")
	}
	const star = "\x00" // one that is part of a name
	section = strings.NewReplacer(`\*`, star, "**", "").Replace(section)
	named := map[string]bool{}
	for _, m := range regexp.MustCompile(`\*([^*|\n]+)\*`).FindAllStringSubmatch(section, -1) {
		named[strings.ReplaceAll(m[1], star, "*")] = true
	}
	delete(named, "italics")
	for _, name := range slices.Concat(
		slices.Collect(maps.Keys(differences)), slices.Collect(maps.Keys(patchRules)), slices.Collect(maps.Keys(bodyRules)),
		slices.Collect(maps.Keys(filterRules)), slices.Collect(maps.Keys(listRules)), slices.Collect(maps.Keys(bulkRules))) {
		if _, seen := named[name]; !seen {
			t.Errorf("not in the guide: %s", name)
		}
		named[name] = false // a rule can have its name in two tests
	}
	for name, unknown := range named {
		if unknown {
			t.Errorf("the guide names a difference that is none: %s", name)
		}
	}
}
