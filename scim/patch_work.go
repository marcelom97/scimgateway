package scim

import (
	"net/http"
	"strings"
	"sync/atomic"
)

const (
	// maxPatchWork bounds what the operations of one PATCH, or all operations
	// of a bulk request, may cost: one for each time a stored value is looked
	// at and, in a bulk request, one for every 2 bytes of the resource that
	// an operation reads. 1,000 removals from a group of 20,000 members are
	// 20 million. Operations, comparisons, values and their length multiply,
	// so a bound on each does not bound the work.
	maxPatchWork = 50_000_000

	// maxPatchCopies bounds, in bytes, what the operations write into more
	// places than the request names, such as one text into every member
	maxPatchCopies = 1 << 20
)

// patchWork counts what operations cost. It stops them by a panic with a
// patchTooLarge, which ApplyPatch recovers: the counting is deep inside loops
// that have no other error to return.
type patchWork struct {
	looks, copied atomic.Int64
}

type patchTooLarge struct{ err *SCIMError }

// add counts work, and returns an error when it is too much
func (w *patchWork) add(n int) *SCIMError {
	if w.looks.Add(int64(n)) > maxPatchWork {
		return NewSCIMError(http.StatusRequestEntityTooLarge,
			"the operations look at too many stored values; send fewer operations or comparisons in one request", "")
	}
	return nil
}

// look is add for the operations of a PATCH, and stops them
func (w *patchWork) look(n int) {
	if err := w.add(n); err != nil {
		panic(patchTooLarge{err})
	}
}

// duplicate counts a value that is written into one more place, under a name
// that the client chose
func (w *patchWork) duplicate(name string, value any) {
	if w.copied.Add(int64(len(name)+jsonSize(value))) > maxPatchCopies {
		panic(patchTooLarge{NewSCIMError(http.StatusRequestEntityTooLarge,
			"the PATCH operations write a long value into too many places; select fewer", "")})
	}
}

// findKey is findKey, and counts the names it looks at
func (w *patchWork) findKey(obj map[string]any, name, fallback string) string {
	if _, ok := obj[name]; ok {
		return name
	}
	w.look(len(obj))
	return findKey(obj, name, fallback)
}

// jsonSize is about how many bytes a value has as JSON, and at least 8
func jsonSize(v any) int {
	n := 0
	switch x := v.(type) {
	case string:
		n = len(x)
	case map[string]any:
		for name, inside := range x {
			n += len(name) + jsonSize(inside)
		}
	case []any:
		for _, inside := range x {
			n += jsonSize(inside)
		}
	}
	return max(n, 8)
}

// looks is what looking at one stored value counts: one, and one more for
// every 8 bytes that it is larger than a member of a group is
func looks(elem any) int { return 1 + max(jsonSize(elem)-96, 0)/8 }

// What a comparison costs that is not one of referenceMatcher's, and what it
// costs to decode a value into its Go type, in looks
const (
	slowComparison = 5
	typedValue     = 40
)

// filterCost returns what a value filter costs for one stored value: a part
// that grows with the size of that value, and one that does not
func filterCost(filter Filter, reference bool) (each, fixed int) {
	switch f := filter.(type) {
	case *AttributeExpression:
		each = slowComparison
		if _, _, fast := referenceComparison(f); fast && reference {
			each = 1
		}
		text, _ := f.Value.(string)
		if f.Operator == "co" {
			each += len(text) >> 12 // the search can cost the product of both lengths
		}
		fixed = (max(len(text)-96, 0) + max(len(f.AttributePath)-96, 0)) / 8
		if strings.Contains(f.AttributePath, "[") {
			fixed += len(f.AttributePath) // is parsed again for every value
		}
	case *LogicalExpression:
		each, fixed = filterCost(f.Left, reference)
		if f.Right != nil {
			e, x := filterCost(f.Right, reference)
			each, fixed = each+e, fixed+x
		}
	case *GroupExpression:
		return filterCost(f.Filter, reference)
	}
	return each, fixed
}

// referenceComparison reports whether an expression compares a sub-attribute
// of a member or group reference with a text in a way that referenceMatcher
// does by itself, and returns both
func referenceComparison(e *AttributeExpression) (key, want string, ok bool) {
	key = strings.ToLower(strings.TrimSpace(e.AttributePath))
	switch key {
	case "value", "$ref", "type", "display":
	default:
		return "", "", false
	}
	switch e.Operator {
	case "eq", "ne", "co", "sw", "ew":
	default:
		return "", "", false
	}
	want, ok = e.Value.(string)
	return key, want, ok
}

// referenceMatcher is matchesReference for the JSON form of a reference. The
// comparisons that clients send are read from it directly, because a group can
// have tens of thousands of members and a request a thousand operations.
// typed turns the JSON form into the Go type for all others.
func referenceMatcher(filter Filter, typed func(any) any) func(map[string]any) bool {
	switch f := filter.(type) {
	case *AttributeExpression:
		key, want, ok := referenceComparison(f)
		if !ok {
			break
		}
		exact := key == "value" || key == "$ref"
		folded := strings.ToLower(want)
		text := func(m map[string]any, test func(s, part string) bool) bool {
			if exact {
				return test(jsonString(m, key), want)
			}
			return test(strings.ToLower(jsonString(m, key)), folded)
		}
		equal := func(m map[string]any) bool {
			if exact {
				return jsonString(m, key) == want
			}
			return strings.EqualFold(jsonString(m, key), want)
		}
		switch f.Operator {
		case "eq":
			return equal
		case "ne":
			return func(m map[string]any) bool { return !equal(m) }
		case "co":
			return func(m map[string]any) bool { return text(m, strings.Contains) }
		case "sw":
			return func(m map[string]any) bool { return text(m, strings.HasPrefix) }
		case "ew":
			return func(m map[string]any) bool { return text(m, strings.HasSuffix) }
		}
	case *GroupExpression:
		return referenceMatcher(f.Filter, typed)
	case *LogicalExpression:
		left := referenceMatcher(f.Left, typed)
		switch f.Operator {
		case "and":
			right := referenceMatcher(f.Right, typed)
			return func(m map[string]any) bool { return left(m) && right(m) }
		case "or":
			right := referenceMatcher(f.Right, typed)
			return func(m map[string]any) bool { return left(m) || right(m) }
		case "not":
			return func(m map[string]any) bool { return !left(m) }
		}
	}
	return func(m map[string]any) bool { return matchesReference(filter, typed(m)) }
}
