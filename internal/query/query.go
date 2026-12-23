// Package query answers a list query from documents held in memory: filter,
// one sort, one page. It is the engine behind inmem.List. The default order
// is meta.created, then id, as in v1.

package query

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/eval"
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
	var matched []entry
	for i, d := range all {
		if !eval.Match(q.Filter, d) {
			continue
		}
		e := entry{index: i, id: d.ID()}
		if meta, ok := d["meta"].(map[string]any); ok {
			text, _ := meta["created"].(string)
			e.created, _ = time.Parse(time.RFC3339Nano, text)
		}
		if q.Sort != nil {
			e.key = sortKey(d, q.Sort.By)
		}
		matched = append(matched, e)
	}
	// One sort. The key comes first; meta.created and id break ties, so the
	// order is total and the same on every page (RFC 7644 section 3.4.2.3:
	// a resource without a value sorts last ascending and first descending).
	exact, isTime := false, false
	if q.Sort != nil {
		if leaf := q.Sort.By.Leaf(); leaf.Known {
			exact, isTime = leaf.CaseExact, leaf.Type == scim.DateTime
		}
	}
	sort.SliceStable(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if q.Sort != nil {
			if c := compareKeys(a.key, b.key, exact, isTime); c != 0 {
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
// is greater than any value.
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
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		if !ok {
			return 0
		}
		if isTime {
			tx, errX := time.Parse(time.RFC3339Nano, x)
			ty, errY := time.Parse(time.RFC3339Nano, y)
			if errX == nil && errY == nil {
				return tx.Compare(ty)
			}
		}
		if !exact {
			x, y = strings.ToLower(x), strings.ToLower(y)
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
	x, y := num(a), num(b)
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

func num(v any) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case float64:
		return x
	case json.Number:
		f, _ := x.Float64()
		return f
	}
	return 0
}
