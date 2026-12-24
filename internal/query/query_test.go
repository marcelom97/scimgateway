package query_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/query"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// The default order is the time of creation, not its text: Go writes
// 20.690000 seconds as 20.69, and "20.69Z" is after "20.691Z" as text. A
// store may also write another offset, or no time at all.
func TestTheDefaultOrderIsByTime(t *testing.T) {
	row := func(id, created string) doc.Doc {
		meta := map[string]any{}
		if created != "" {
			meta["created"] = created
		}
		return doc.Doc{"id": id, "meta": meta}
	}
	all := []doc.Doc{
		row("none-b", ""),
		row("fifth", "2026-01-01T12:00:21Z"),
		row("fourth", "2026-01-01T14:00:20.7+02:00"),
		row("third", "2026-01-01T12:00:20.691Z"),
		row("second", "2026-01-01T12:00:20.69Z"),
		row("first", "2026-01-01T12:00:20Z"),
		row("none-a", ""),
		row("odd", "yesterday"),
	}
	page, total := query.List(all, scim.Query{StartIndex: 1, Count: 10})
	var got []string
	for _, i := range page {
		got = append(got, all[i].ID())
	}
	// what has no readable time comes last, by id
	want := []string{"first", "second", "third", "fourth", "fifth", "none-a", "none-b", "odd"}
	if total != len(all) || !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}

// Sorting by each type a value can have. What has no value is last, and
// first when the order is descending (RFC 7644 section 3.4.2.3).
func TestSortByEveryType(t *testing.T) {
	const hr = "urn:example:hr:User"
	typ := scim.UserType()
	typ.Extensions = append(typ.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: hr, Name: "HR", Attributes: []*scim.Attribute{
		{Name: "level", Type: scim.Integer}, {Name: "score", Type: scim.Decimal}, {Name: "vip", Type: scim.Boolean},
		{Name: "hired", Type: scim.DateTime}, {Name: "badge", Type: scim.String, CaseExact: true}, {Name: "nick", Type: scim.String},
		{Name: "tags", Type: scim.String, MultiValued: true},
		{Name: "desks", Type: scim.Complex, MultiValued: true, SubAttributes: []*scim.Attribute{
			{Name: "value", Type: scim.String}, {Name: "floor", Type: scim.Integer}, {Name: "primary", Type: scim.Boolean}}},
	}}})
	desk := func(value string, floor int64, primary bool) any {
		return map[string]any{"value": value, "floor": floor, "primary": primary}
	}
	number := func(s string) any { return json.Number(s) }
	for _, c := range []struct {
		name, by string
		values   []any // in ascending order
	}{
		{"numbers, as every Go type that holds one", "level", []any{int64(-7), number("0"), 2.0, int64(10), number("1e2")}},
		{"integers that are one number as floats", "level", []any{int64(9007199254740992), int64(9007199254740993), number("9007199254740994")}},
		{"decimals", "score", []any{number("-1.5"), 0.25, number("0.5"), int64(3), 20.5}},
		{"booleans", "vip", []any{false, true}},
		{"times with offsets and without digits", "hired", []any{"2024-01-01T01:00:00+02:00", "2024-01-01T00:00:00Z", "2024-01-01T00:00:00.5Z", "2023-12-31T23:00:01-01:00"}},
		{"texts with case", "badge", []any{"B", "a", "b"}},
		{"texts without case", "nick", []any{"alpha", "BETA", "gamma", "\u00c9mile", "\u00e9mir"}},
		{"numbers and booleans a store holds for a text", "nick", []any{int64(10), "11", number("9"), "a", true, "u"}},
		{"times and texts that are none", "hired", []any{"2024-01-01T09:00:00+09:00", "2024-01-01T01:00:00Z", "2024-01-01T02:00:00", "2024-01-01T10:00"}},
		{"the first of a list of texts", "tags", []any{[]any{"a", "z"}, []any{"b"}, []any{"c", "a"}}},
		{"the primary value of a list, or else the first", "desks", []any{[]any{desk("a", 9, false)}, []any{desk("z", 1, false), desk("b", 5, true)}, []any{desk("c", 2, false), desk("a", 3, false)}}},
		{"a part of the primary value", "desks.floor", []any{[]any{desk("x", 9, false), desk("y", 1, true)}, []any{desk("a", 2, false)}, []any{desk("a", 10, true)}}},
	} {
		path, err := scim.ParsePath(hr+":"+c.by, scim.ParseOptions{Type: typ})
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		var all []doc.Doc
		for i, v := range c.values {
			id := fmt.Sprintf("%d", 9-i) // the order by id is the other way round
			want = append(want, id)
			all = append(all, doc.Doc{"id": id, hr: map[string]any{c.by[:len(path.Name)]: v}})
		}
		all = append(all, doc.Doc{"id": "none"}) // by id, this is after the digits
		want = append(want, "none")
		for _, descending := range []bool{false, true} {
			if descending {
				slices.Reverse(want)
			}
			// Whatever the order the store holds them in
			for turn := range len(all) {
				rows := append(slices.Clone(all[turn:]), all[:turn]...)
				page, _ := query.List(rows, scim.Query{Sort: &scim.Sort{By: path.AttrPath, Descending: descending}, StartIndex: 1, Count: 100})
				var got []string
				for _, i := range page {
					got = append(got, rows[i].ID())
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s, descending %t, from %d: %v, want %v", c.name, descending, turn, got, want)
					break
				}
			}
		}
	}
}

// Data of an extension nobody registered has no type to sort by. The order
// is still one order, whatever stands next to what.
func TestALargeIntegerIsFoundAlone(t *testing.T) {
	const hr = "urn:example:hr:User"
	typ := scim.UserType()
	typ.Extensions = append(typ.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: hr, Name: "HR", Attributes: []*scim.Attribute{{Name: "badge", Type: scim.Integer}}}})
	var all []doc.Doc
	for _, id := range []string{"2", "3", "4"} {
		badge, err := json.Number("900719925474099" + id).Int64()
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, doc.Doc{"id": id, hr: map[string]any{"badge": badge}})
	}
	for condition, want := range map[string]string{
		"eq 9007199254740993": "3", "eq 9007199254740993.0": "3", "ne 9007199254740993": "24", "gt 9007199254740993": "4", "ge 9007199254740993": "34", "lt 9007199254740993": "2", "le 9007199254740993": "23",
	} {
		f, err := scim.ParseFilter(hr+":badge "+condition, scim.ParseOptions{Type: typ})
		if err != nil {
			t.Fatal(err)
		}
		page, _ := query.List(all, scim.Query{Filter: f, StartIndex: 1, Count: 10})
		got := ""
		for _, i := range page {
			got += all[i].ID()
		}
		if got != want {
			t.Errorf("badge %s: %s, want %s", condition, got, want)
		}
	}
}

func TestSortWithoutAType(t *testing.T) {
	path, err := scim.ParsePath("urn:example:x:n", scim.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	values := []any{false, true, int64(2), json.Number("10"), "1", "a", "B"} // booleans, numbers, texts
	for turn := range values {
		var rows []doc.Doc
		for i := range values {
			at := (i*3 + turn) % len(values)
			rows = append(rows, doc.Doc{"id": fmt.Sprintf("%d", 9-at), "urn:example:x": map[string]any{"n": values[at]}})
		}
		page, _ := query.List(rows, scim.Query{Sort: &scim.Sort{By: path.AttrPath}, StartIndex: 1, Count: 100})
		var got []string
		for _, i := range page {
			got = append(got, rows[i].ID())
		}
		if want := []string{"9", "8", "7", "6", "5", "4", "3"}; !slices.Equal(got, want) {
			t.Errorf("from %d: %v, want %v", turn, got, want)
		}
	}
}
