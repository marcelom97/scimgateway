package scim

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	// maxPatchWork bounds what the operations of one PATCH, or all operations
	// of a bulk request, may cost: one for each time a stored value is looked
	// at and, in a bulk request, what readCost says for the resource that an
	// operation reads. 1,000 removals from a group of 20,000 members are
	// 20 million. Operations, comparisons, values and their length multiply,
	// so a bound on each does not bound the work.
	// More of it is allowed when Limits.MaxBulkOperations is raised.
	maxPatchWork = 55_000_000

	// smallValue is the size, in bytes, up to which a value counts once: a
	// member with all its sub-attributes is smaller
	smallValue = 256

	// maxPatchCopies bounds, in bytes, what the operations write into more
	// places than the request names, such as one text into every member
	maxPatchCopies = 4 << 20
)

// patchWork counts what operations cost. It stops them by a panic with a
// patchTooLarge, which ApplyPatch recovers: the counting is deep inside loops
// that have no other error to return.
type patchWork struct {
	looks, copied atomic.Int64
	limit         int64 // of looks
}

// workFor returns the work that a number of operations may do. A server takes
// more than 1,000 only when MaxBulkOperations is raised, and who raises it
// wants them to be done.
func workFor(operations int) *patchWork {
	return &patchWork{limit: maxPatchWork / 1000 * int64(min(max(operations, 1000), 1_000_000))}
}

// running holds the work of the bulk requests whose PATCH a plugin applies
// now, by the first operation of that PATCH. ApplyPatch has no other way to
// learn of it: it gets no context, and a new field in PatchOp would break code
// that converts it to a type of its own.
var running sync.Map // *PatchOperation to *patchWork

// during calls modify, and makes ApplyPatch count the operations of patch as
// part of w meanwhile
func (w *patchWork) during(patch *PatchOp, modify func() error) error {
	if len(patch.Operations) > 0 {
		key := &patch.Operations[0]
		running.Store(key, w)
		defer running.Delete(key)
	}
	return modify()
}

// workOf returns what ApplyPatch counts with. Outside of a bulk request each
// call counts by itself, as a plugin may have to try again.
func workOf(patch *PatchOp) *patchWork {
	if len(patch.Operations) > 0 {
		if w, ok := running.Load(&patch.Operations[0]); ok {
			return w.(*patchWork)
		}
	}
	return workFor(len(patch.Operations))
}

type patchTooLarge struct{ err *SCIMError }

// add counts work, and returns an error when it is too much
func (w *patchWork) add(n int) *SCIMError {
	if w.looks.Add(int64(n)) > w.limit {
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
	w.look(len(obj) * (1 + len(name)/foldedBytes))
	return findKey(obj, name, fallback)
}

// readCost is what an operation of a bulk request counts for the resource it
// reads, given as JSON: whatever it changes, all of it is read and written.
// 1,000 of them can each add a member to a group of 2,000.
func readCost(data []byte) int { return len(data)/12 + 4*countJSONValues(data) }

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
// every 8 bytes that it is larger than a small one
func looks(elem any) int { return 1 + max(jsonSize(elem)-smallValue, 0)/8 }

// What costs more than one look: a search without case, a comparison that is
// not one of referenceMatcher's, and to decode a value into its Go type
const (
	foldedSearch   = 3 // co, sw and ew without case
	slowComparison = 10
	typedValue     = 40

	// foldedBytes is how much text without case counts as one look. Letters
	// that are not ASCII take about 7 ns each, and a look about 50.
	foldedBytes = 16
)

// matchCost is what a value filter costs for one stored value
type matchCost struct {
	each   int // for each look at the value
	folded int // how often the texts of the value are read without case
	fixed  int // whatever the size of the value
}

func (c matchCost) of(elem any) int {
	size := jsonSize(elem)
	return c.each*(1+max(size-smallValue, 0)/8) + c.folded*size/foldedBytes + c.fixed
}

func filterCost(filter Filter, reference bool) (c matchCost) {
	switch f := filter.(type) {
	case *AttributeExpression:
		text, _ := f.Value.(string)
		key, _, fast := referenceComparison(f)
		fast = fast && reference
		switch {
		case fast && (key == "value" || key == "$ref"): // with case, as clients name members
			c = matchCost{each: 1, fixed: max(len(text)-smallValue, 0) / 8}
		case fast && (f.Operator == "eq" || f.Operator == "ne"): // stops where the texts differ
			c = matchCost{each: 1, fixed: len(text) / foldedBytes}
		default:
			c = matchCost{each: slowComparison, folded: 1, fixed: (len(text) + len(f.AttributePath)) / foldedBytes}
			if fast {
				c.each = foldedSearch
			}
		}
		if f.Operator == "co" {
			c.each += len(text) >> 12 // the search can cost the product of both lengths
		}
		if strings.Contains(f.AttributePath, "[") {
			c.fixed += len(f.AttributePath) // is parsed again for every value
		}
	case *LogicalExpression:
		c = filterCost(f.Left, reference)
		if f.Right != nil {
			r := filterCost(f.Right, reference)
			c = matchCost{c.each + r.each, c.folded + r.folded, c.fixed + r.fixed}
		}
	case *GroupExpression:
		return filterCost(f.Filter, reference)
	}
	return c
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
