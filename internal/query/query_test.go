package query_test

import (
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
