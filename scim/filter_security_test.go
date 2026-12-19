package scim

import (
	"strings"
	"testing"
	"time"
)

func filterSecurityUser() *User {
	return &User{
		ID:       "1",
		UserName: "alice",
		Emails:   []Email{{Value: "alice@example.com", Type: "work"}},
	}
}

// These filters used to make getAttributeValue and getComplexAttributeValue call
// each other until the stack overflowed, which ends the whole process.
func TestFilterMalformedValuePathIsRejected(t *testing.T) {
	filters := []string{
		`emails[] pr`,
		`[a] pr`,
		"x[y\teq 1",
		`emails[ ].value eq "x"`,
		`emails[type eq "work"`,
		`emails]type eq "work"[ pr`,
		`emails[type eq "work"][value pr] pr`,
	}
	for _, filter := range filters {
		t.Run(filter, func(t *testing.T) {
			if _, err := ApplyResourceFilter([]*User{filterSecurityUser()}, filter); err == nil {
				t.Errorf("filter %q: want invalidFilter error, got nil", filter)
			}
		})
	}
}

// A hand-built expression never goes through the parser, so evaluation must not
// recurse on a path it cannot parse either.
func TestFilterMatchesUnparseablePathWithoutRecursing(t *testing.T) {
	expr := &AttributeExpression{AttributePath: "x[y", Operator: "pr"}
	if expr.Matches(filterSecurityUser()) {
		t.Error("unparseable path matched")
	}

	expr = &AttributeExpression{AttributePath: "emails[ ].value", Operator: "eq", Value: "x"}
	if expr.Matches(filterSecurityUser()) {
		t.Error("value path with empty filter matched")
	}
}

func TestFilterValuePathStillWorks(t *testing.T) {
	got, err := ApplyResourceFilter([]*User{filterSecurityUser()}, `emails[type eq "work"] pr`)
	if err != nil {
		t.Fatalf("valid value path rejected: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("valid value path matched %d users, want 1", len(got))
	}
}

func TestFilterNestingIsLimited(t *testing.T) {
	deep := strings.Repeat("(", 1000) + `userName eq "alice"` + strings.Repeat(")", 1000)
	if _, err := NewFilterParser(deep).Parse(); err == nil {
		t.Error("filter nested 1000 levels deep: want error, got nil")
	}

	shallow := strings.Repeat("(", 10) + `userName eq "alice"` + strings.Repeat(")", 10)
	if _, err := NewFilterParser(shallow).Parse(); err != nil {
		t.Errorf("filter nested 10 levels deep rejected: %v", err)
	}
}

func TestFilterLengthIsLimited(t *testing.T) {
	long := `userName eq "` + strings.Repeat("a", maxFilterLength) + `"`
	if _, err := NewFilterParser(long).Parse(); err == nil {
		t.Errorf("filter of %d bytes: want error, got nil", len(long))
	}
}

// parseAttributePath rescanned the path so far for every space inside brackets,
// so its running time grew with the square of the input length.
func TestFilterAttributePathParsingIsLinear(t *testing.T) {
	p := &FilterParser{input: "a[" + strings.Repeat(" ", 200_000) + "x"}

	start := time.Now()
	p.parseAttributePath()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("parsing a 200 KB attribute path took %v", elapsed)
	}
}
