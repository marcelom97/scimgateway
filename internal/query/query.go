// Package query answers a list query from documents held in memory: filter,
// one sort, one page. It is the engine behind inmem.List. The default order
// is meta.created, then id, as in v1.

package query

import (
	"cmp"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/eval"
	"github.com/marcelom97/scimgateway/v2/internal/number"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// List returns the indexes into all of the resources on the page q asks
// for, and the number of all matches.
func List(all []doc.Doc, q scim.Query) (page []int, total int) {
	type entry struct {
		index   int
		key     any
		created time.Time // zero when the resource has none that can be read
		id      string
	}
	exact, isTime := false, false
	if q.Sort != nil {
		if leaf := q.Sort.By.Leaf(); leaf.Known {
			exact, isTime = leaf.CaseExact, leaf.Type == scim.DateTime
		}
	}
	var matched []entry
	filter := eval.Compile(q.Filter)
	for i, d := range all {
		if !filter.Match(d) {
			continue
		}
		e := entry{index: i, id: d.ID()}
		if meta, ok := d["meta"].(map[string]any); ok {
			text, _ := meta["created"].(string)
			e.created, _ = time.Parse(time.RFC3339Nano, text)
		}
		if q.Sort != nil {
			if e.key = sortKey(d, q.Sort.By); q.Sort.By.Leaf().Known && q.Sort.By.Leaf().Type == scim.String {
				e.key = eval.Text(e.key)
			}
			if text, isText := e.key.(string); isText && !exact && !isTime {
				e.key = scim.Fold(text) // once, and not in every comparison
			}
		}
		matched = append(matched, e)
	}
	// One sort. The key comes first; meta.created and id break ties, so the
	// order is total and the same on every page (RFC 7644 section 3.4.2.3:
	// a resource without a value sorts last ascending and first descending).
	sort.SliceStable(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if q.Sort != nil {
			if c := compareKeys(a.key, b.key, exact || !isTime, isTime); c != 0 {
				return (c < 0) != q.Sort.Descending
			}
		}
		if !a.created.Equal(b.created) {
			return !a.created.IsZero() && (b.created.IsZero() || a.created.Before(b.created))
		}
		return a.id < b.id
	})

	total = len(matched)
	offset := min(max(q.StartIndex-1, 0), total)
	end := min(offset+max(q.Count, 0), total)
	for _, e := range matched[offset:end] {
		page = append(page, e.index)
	}
	return page, total
}

// sortKey reads the one value a resource sorts by: for a multi-valued
// attribute the primary value, or else the first.
func sortKey(d doc.Doc, by scim.AttrPath) any {
	whole := eval.Values(scim.AttrPath{Schema: by.Schema, Name: by.Name, Attr: by.Attr, Untyped: by.Untyped}, d, nil, true)
	if len(whole) == 0 {
		return nil
	}
	pick := func(e any) any {
		m, ok := e.(map[string]any)
		if !ok {
			return e
		}
		sub := by.Sub
		if sub == "" {
			sub = "value"
		}
		v, _ := doc.Lookup(m, sub)
		return v
	}
	list, isList := whole[0].([]any)
	if !isList {
		return pick(whole[0])
	}
	var firstValue any
	for i, e := range list {
		if m, ok := e.(map[string]any); ok && m["primary"] == true {
			return pick(e)
		}
		if i == 0 {
			firstValue = pick(e)
		}
	}
	return firstValue
}

// compareKeys orders two sort keys ascending. No value, or an empty string,
// is greater than any value. It is one order for all values a store may
// hold, also those that are not of the attribute's type: otherwise the
// order would depend on where the store has them, and a page could repeat
// what another page had.
func compareKeys(a, b any, exact, isTime bool) int {
	missing := func(v any) bool { return v == nil || v == "" }
	switch {
	case missing(a) && missing(b):
		return 0
	case missing(a):
		return 1
	case missing(b):
		return -1
	}
	if c := cmp.Compare(rank(a), rank(b)); c != 0 {
		return c
	}
	switch x := a.(type) {
	case string:
		y, _ := b.(string)
		if isTime { // what is no time is after every time
			tx, errX := time.Parse(time.RFC3339Nano, x)
			ty, errY := time.Parse(time.RFC3339Nano, y)
			switch {
			case errX == nil && errY == nil:
				return tx.Compare(ty)
			case errX == nil:
				return -1
			case errY == nil:
				return 1
			}
		}
		if !exact {
			x, y = scim.Fold(x), scim.Fold(y)
		}
		return strings.Compare(x, y)
	case bool:
		y, _ := b.(bool)
		switch {
		case x == y:
			return 0
		case y:
			return -1
		}
		return 1
	}
	c, _ := number.Compare(a, b)
	return c
}

// rank puts booleans before numbers and numbers before texts
func rank(v any) int {
	switch v.(type) {
	case bool:
		return 0
	case int64, float64, json.Number:
		return 1
	case string:
		return 2
	}
	return 3
}
