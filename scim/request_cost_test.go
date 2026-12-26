package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// patchOf reads the operations as a request would carry them
func patchOf(t *testing.T, operations any) *PatchOp {
	t.Helper()
	body, err := json.Marshal(map[string]any{"schemas": []string{SchemaPatchOp}, "Operations": operations})
	if err != nil {
		t.Fatal(err)
	}
	var patch PatchOp
	if err := json.Unmarshal(body, &patch); err != nil {
		t.Fatal(err)
	}
	return &patch
}

func repeated(n int, op map[string]any) []map[string]any {
	ops := make([]map[string]any, n)
	for i := range ops {
		ops[i] = op
	}
	return ops
}

// anyOf is a value filter of n comparisons
func anyOf(attr string, n int, comparison string) string {
	return attr + "[" + strings.TrimSuffix(strings.Repeat(comparison+" or ", n), " or ") + "]"
}

func wantTooLarge(t *testing.T, what string, err error) {
	t.Helper()
	var scimErr *SCIMError
	if !errors.As(err, &scimErr) || scimErr.Status != http.StatusRequestEntityTooLarge {
		t.Errorf("%s: %v, want a 413", what, err)
	}
}

// Each name of an extension is looked for among all others, so the work grows
// with the square of their number
func TestNamesOfAnExtensionAreBounded(t *testing.T) {
	names := func(prefix string, n int) map[string]any {
		m := make(map[string]any, n)
		for i := range n {
			m[fmt.Sprintf("%sn%07d", prefix, i)] = i
		}
		return m
	}
	for name, operation := range map[string]func(n int) map[string]any{
		"as an object": func(n int) map[string]any {
			return map[string]any{"op": "add", "value": map[string]any{schemaEnterpriseUser: names("", n)}}
		},
		"with a path": func(n int) map[string]any {
			return map[string]any{"op": "add", "path": schemaEnterpriseUser, "value": names("", n)}
		},
		"with qualified names": func(n int) map[string]any {
			return map[string]any{"op": "add", "value": names(schemaEnterpriseUser+":", n)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			wantTooLarge(t, "24000 names", NewPatchProcessor().ApplyPatch(&User{ID: "1", UserName: "a"}, patchOf(t, []map[string]any{operation(24000)})))
			user := &User{ID: "1", UserName: "a"}
			if err := NewPatchProcessor().ApplyPatch(user, patchOf(t, []map[string]any{operation(5000)})); err != nil || !strings.Contains(mustJSON(t, user), `"n0004999":4999`) {
				t.Errorf("5000 names: %v", err)
			}
		})
	}
}

// Operations, comparisons and values multiply, and only the first was bounded
func TestComparisonsOfAPatchAreBounded(t *testing.T) {
	group := largeGroup(10000)
	err := NewPatchProcessor().ApplyPatch(group, patchOf(t, repeated(60, map[string]any{"op": "remove", "path": anyOf("members", 100, `value eq "nobody"`)})))
	wantTooLarge(t, "60 operations of 100 comparisons on 10000 members", err)
	if len(group.Members) != 10000 {
		t.Errorf("%d members are left of 10000", len(group.Members))
	}

	// What clients send: Okta removes members with one operation for each
	ops := make([]map[string]any, 1000)
	for i := range ops {
		ops[i] = map[string]any{"op": "remove", "path": fmt.Sprintf(`members[value eq "%s"]`, largeGroup(20000).Members[i].Value)}
		if i > 0 {
			ops[i]["path"] = fmt.Sprintf(`members[value eq "missing-%d"]`, i)
		}
	}
	group = largeGroup(20000)
	if err := NewPatchProcessor().ApplyPatch(group, patchOf(t, ops)); err != nil || len(group.Members) != 19999 {
		t.Errorf("1000 removals from 20000 members leave %d: %v", len(group.Members), err)
	}
}

// A long value costs as much as many short ones
func TestLongValuesCountInAPatch(t *testing.T) {
	user := &User{ID: "1", UserName: "a", Emails: []Email{{Value: strings.Repeat("Ä", 128<<10)}}}
	err := NewPatchProcessor().ApplyPatch(user, patchOf(t, repeated(20, map[string]any{"op": "remove", "path": anyOf("emails", 100, `value co "zz"`)})))
	wantTooLarge(t, "2000 comparisons with a text of 256 KiB", err)
}

// The operations of a bulk request share one bound
func TestComparisonsOfABulkRequestAreBounded(t *testing.T) {
	mock := newMockPlugin()
	mock.groups["g"] = largeGroup(10000)
	mock.groups["g"].ID = "g"
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	op := map[string]any{"method": "PATCH", "path": "/Groups/g", "data": map[string]any{
		"schemas": []string{SchemaPatchOp}, "Operations": repeated(1, map[string]any{"op": "remove", "path": anyOf("members", 100, `value eq "nobody"`)}),
	}}
	body, _ := json.Marshal(map[string]any{"schemas": []string{SchemaBulkRequest}, "Operations": repeated(60, op)})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Bulk", strings.NewReader(string(body))))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"413"`) {
		t.Errorf("60 PATCH operations of 100 comparisons on 10000 members: %d %.300s", w.Code, w.Body.String())
	}
}

// Ten megabytes of empty objects take hundreds in memory
func TestValuesOfABodyAreBounded(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	post := func(values int) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Users", strings.NewReader(
			`{"schemas":["`+SchemaUser+`"],"userName":"a","unknown":[`+strings.TrimSuffix(strings.Repeat("{},", values), ",")+`]}`)))
		return w
	}
	if w := post(600_000); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("600000 values: %d %.200s", w.Code, w.Body.String())
	}
	if w := post(400_000); w.Code != http.StatusCreated {
		t.Errorf("400000 values: %d %.200s", w.Code, w.Body.String())
	}
}

// One text in every member makes a long response of a short request
func TestCopiesOfALongValueAreBounded(t *testing.T) {
	long := strings.Repeat("x", 200<<10)
	for _, path := range []string{"members." + long, `members[value ne "nobody"].` + long} {
		wantTooLarge(t, "a name of 200 KiB in 200 members", NewPatchProcessor().ApplyPatch(largeGroup(200), patchOf(t, repeated(1, map[string]any{"op": "replace", "path": path, "value": "x"}))))
	}
	for _, path := range []string{"members.display", `members[value ne "nobody"].display`} {
		wantTooLarge(t, "200 KiB in 200 members, "+path, NewPatchProcessor().ApplyPatch(largeGroup(200), patchOf(t, repeated(1, map[string]any{"op": "replace", "path": path, "value": long}))))
		if err := NewPatchProcessor().ApplyPatch(largeGroup(20000), patchOf(t, repeated(1, map[string]any{"op": "replace", "path": path, "value": "x"}))); err != nil {
			t.Errorf("one letter in 20000 members, %s: %v", path, err)
		}
	}
}

// referenceMatcher reads the usual comparisons itself, and must decide as
// matchesReference does, which every other filter goes to
func TestReferenceMatcherAgrees(t *testing.T) {
	texts := []string{"", "a", "A", "ab", "Äb", "äB", "ſ", "s", "K", "2024-01-02T03:04:05Z", "2024-01-02T04:04:05+01:00", "true"}
	var elems []map[string]any
	for _, s := range texts {
		elems = append(elems, map[string]any{"value": s, "display": s, "type": s, "$ref": s}, map[string]any{"VALUE": s, "Display": s})
	}
	elems = append(elems, map[string]any{}, map[string]any{"value": nil, "display": 1.0}, map[string]any{"value": true, "type": map[string]any{}})
	checked := 0
	for _, attr := range []string{"value", "Value", "$ref", "type", "display", "DISPLAY", "other"} {
		for _, op := range []string{"eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le", "pr"} {
			for _, s := range append(texts, "null", "1") {
				value := " " + mustJSON(t, s)
				switch {
				case op == "pr":
					value = ""
				case s == "null" || s == "1":
					value = " " + s
				}
				for _, text := range []string{attr + " " + op + value, "not (" + attr + " " + op + value + ")", attr + " " + op + value + ` and value ne "a"`, `(type eq "a" or ` + attr + " " + op + value + ")"} {
					filter, err := NewFilterParser(text).Parse()
					if err != nil {
						continue
					}
					match := referenceMatcher(filter, asMemberRef)
					for _, elem := range elems {
						checked++
						if got, want := match(elem), matchesReference(filter, asMemberRef(elem)); got != want {
							t.Fatalf("%s on %v: %v, want %v", text, elem, got, want)
						}
					}
				}
			}
		}
	}
	if checked < 50000 {
		t.Errorf("only %d were compared", checked)
	}
}

// A long text in the filter costs as much as one that is stored
func TestLongTextsOfAFilterCount(t *testing.T) {
	user := &User{ID: "1", UserName: "a"}
	for i := range 400 {
		user.Emails = append(user.Emails, Email{Value: fmt.Sprintf("%d@example.com", i)})
	}
	op := map[string]any{"op": "remove", "path": `emails[value co "` + strings.Repeat("Ab", 30<<10) + `"]`}
	wantTooLarge(t, "50 filters with a text of 60 KiB on 400 values", NewPatchProcessor().ApplyPatch(user, patchOf(t, repeated(50, op))))
}

// Values that have more than a "value" are the same only when all of it is
func TestValuesAreAddedAndRemovedOnce(t *testing.T) {
	work, home := map[string]any{"value": "a@example.com", "type": "work"}, map[string]any{"value": "a@example.com", "type": "home"}
	user := &User{ID: "1", UserName: "a"}
	mustApply(t, user, patchOf(t, []map[string]any{{"op": "add", "path": "emails", "value": []any{work, work, home}}, {"op": "add", "path": "emails", "value": []any{home}}}).Operations...)
	if len(user.Emails) != 2 {
		t.Errorf("%d emails, want 2: %s", len(user.Emails), mustJSON(t, user.Emails))
	}
	mustApply(t, user, patchOf(t, []map[string]any{{"op": "remove", "path": "emails", "value": []any{work}}}).Operations...)
	if len(user.Emails) != 1 || user.Emails[0].Type != "home" {
		t.Errorf("after the removal of one: %s", mustJSON(t, user.Emails))
	}
}

// busyGroups counts how often a group is read, and can refuse every change
type busyGroups struct {
	*mockPlugin
	reads  int
	refuse error
}

func (b *busyGroups) GetGroup(ctx context.Context, id string, attributes []string) (*Group, error) {
	b.reads++
	return b.mockPlugin.GetGroup(ctx, id, attributes)
}

func (b *busyGroups) ModifyGroup(ctx context.Context, id string, patch *PatchOp) error {
	if b.refuse != nil {
		return b.refuse
	}
	return b.mockPlugin.ModifyGroup(ctx, id, patch)
}

// Every operation reads and writes the whole resource, whatever it changes
func TestOperationsOnALargeResourceCount(t *testing.T) {
	rename := map[string]any{"schemas": []string{SchemaPatchOp}, "Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "x"}}}
	for name, c := range map[string]struct {
		op     map[string]any
		refuse error
	}{
		"PATCH":                 {op: map[string]any{"method": "PATCH", "path": "/Groups/g", "data": rename}},
		"DELETE, other version": {op: map[string]any{"method": "DELETE", "path": "/Groups/g", "version": `W/"no"`}},
		"PUT that is refused":   {op: map[string]any{"method": "PUT", "path": "/Groups/g", "data": map[string]any{"schemas": []string{SchemaGroup}, "displayName": "x"}}, refuse: ErrUniqueness("taken")},
	} {
		send := func(n int) (string, int) {
			plugin := &busyGroups{mockPlugin: newMockPlugin(), refuse: c.refuse}
			plugin.groups["g"] = largeGroup(2000)
			plugin.groups["g"].ID = "g"
			srv := NewServer("http://localhost", &mockPluginManager{plugin: plugin})
			srv.maxPatchWork = 1_000_000
			body, _ := json.Marshal(map[string]any{"schemas": []string{SchemaBulkRequest}, "Operations": repeated(n, c.op)})
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Bulk", strings.NewReader(string(body))))
			return w.Body.String(), plugin.reads
		}
		// Those that are refused must not read the group first
		if got, reads := send(300); !strings.Contains(got, `"413"`) || reads > 100 {
			t.Errorf("%s: 300 operations read the group %d times: %.300s", name, reads, got)
		}
		if got, _ := send(20); strings.Contains(got, `"413"`) {
			t.Errorf("%s: 20 operations: %.300s", name, got)
		}
	}
}

// Without case, texts that are not ASCII take much longer to compare
func TestComparisonsWithoutCaseCountTheirLength(t *testing.T) {
	text := strings.Repeat("Ä", 110)
	group := largeGroup(1000)
	for i := range group.Members {
		group.Members[i].Display = text + "x"
	}
	apply := func(comparison string) error {
		patch := patchOf(t, repeated(7, map[string]any{"op": "remove", "path": anyOf("members", 100, comparison)}))
		work := &patchWork{limit: 7_000_000} // for 700,000 comparisons
		return work.during(patch, func() error { return NewPatchProcessor().ApplyPatch(group, patch) })
	}
	for _, op := range []string{"eq", "co", "gt"} {
		wantTooLarge(t, op, apply(`display `+op+` "`+text+`y"`))
	}
	wantTooLarge(t, "a short text", apply(`display co "y"`))
	if err := apply(`value eq "` + text + `"`); err != nil {
		t.Errorf("with case: %v", err)
	}
}

// A name is split and folded again for every value it is looked for in
func TestLongNamesAreRefused(t *testing.T) {
	long := "a" + strings.Repeat(".a", 20000)
	for _, path := range []string{"members[" + long + ` eq "x"]`, "members[type[" + long + ` eq "x"].a eq "x"]`} {
		err := NewPatchProcessor().ApplyPatch(largeGroup(10), patchOf(t, repeated(1, map[string]any{"op": "remove", "path": path})))
		var scimErr *SCIMError
		if !errors.As(err, &scimErr) || scimErr.Status != http.StatusBadRequest {
			t.Errorf("%.30s…: %v, want a 400", path, err)
		}
	}

	if _, err := NewFilterParser(long + " pr").Parse(); err == nil {
		t.Error("a long name in a list filter is accepted")
	}

	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	search := func(member string, value any) int {
		body, _ := json.Marshal(map[string]any{"schemas": []string{SchemaSearchRequest}, member: value})
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Users/.search", strings.NewReader(string(body))))
		return w.Code
	}
	list := func(query string) int {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", "/test/Users?"+query, nil))
		return w.Code
	}
	names := func(n int) []string {
		return strings.Split(strings.TrimSuffix(strings.Repeat("name.givenName,", n), ","), ",")
	}
	for what, code := range map[string]int{
		"a long sortBy in a search":     search("sortBy", long),
		"a long sortBy":                 list("sortBy=" + long),
		"a long attribute":              list("attributes=" + long),
		"a long attribute in a search":  search("attributes", []string{long}),
		"201 attributes":                list("attributes=" + strings.Join(names(201), ",")),
		"201 excluded attributes":       list("excludedAttributes=" + strings.Join(names(201), ",")),
		"201 attributes in a search":    search("attributes", names(201)),
		"201 excluded ones in a search": search("excludedAttributes", names(201)),
		"20 KiB of names":               list("attributes=" + strings.TrimSuffix(strings.Repeat(strings.Repeat("a", 1000)+",", 20), ",")),
	} {
		if code != http.StatusBadRequest {
			t.Errorf("%s: %d", what, code)
		}
	}
	if a, b := list("attributes="+strings.Join(names(200), ",")), search("attributes", names(200)); a != http.StatusOK || b != http.StatusOK {
		t.Errorf("200 attributes: %d, in a search %d", a, b)
	}
}

// Looking for one long text in another can cost the product of their lengths
func TestLongTextsInLongTextsCount(t *testing.T) {
	group := largeGroup(8)
	for i := range group.Members {
		group.Members[i].Display = strings.Repeat("a", 1<<20)
	}
	op := map[string]any{"op": "remove", "path": `members[display co "` + strings.Repeat("a", 60<<10) + `b"]`}
	wantTooLarge(t, "40 times 60 KiB in 8 MiB", NewPatchProcessor().ApplyPatch(group, patchOf(t, repeated(40, op))))
}

// To add a member, the operation looks for it among all others
func TestAddsToALongListCount(t *testing.T) {
	ops := make([]map[string]any, 1000)
	for i := range ops {
		ops[i] = map[string]any{"op": "add", "path": "members", "value": []any{map[string]any{"value": fmt.Sprint("new-", i)}}}
	}
	wantTooLarge(t, "1000 adds to 60000 members", NewPatchProcessor().ApplyPatch(largeGroup(60000), patchOf(t, ops)))
}

// Names that differ only at their end are read to that end
func TestLongNamesOfAnExtensionCountTheirLength(t *testing.T) {
	names := map[string]any{}
	for i := range 300 {
		names[fmt.Sprintf("%s%03d", strings.Repeat("n", 997), i)] = 1
	}
	patch := patchOf(t, []map[string]any{{"op": "add", "path": schemaEnterpriseUser, "value": names}})
	work := &patchWork{limit: 1_000_000}
	err := work.during(patch, func() error { return NewPatchProcessor().ApplyPatch(&User{ID: "1", UserName: "a"}, patch) })
	wantTooLarge(t, "300 names of 1000 bytes", err)
}

// To read a resource costs time for each of its values, not only for its size
func TestSmallValuesOfALargeResourceCount(t *testing.T) {
	size := func(s string) int { return readCost([]byte(s)) }
	small, large := strings.Repeat(`{"a":1},`, 1000), `"`+strings.Repeat("x", 7998)+`"`
	if len(small) != len(large) || size(small) < 5*size(large) {
		t.Errorf("1000 objects count %d, one text of their size %d", size(small), size(large))
	}
}
