package scimtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/eval"
	"github.com/marcelom97/scimgateway/v2/internal/query"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
)

// checkFilters asks a store every operator on every attribute of its type,
// and the combinations that translations get wrong: not and ne on a missing
// value, two conditions on one value of a list, characters a query language
// gives a meaning, and a page of a filtered list. The expected answer is
// the gateway's own engine over all resources. A store may refuse a filter;
// it may not answer another one.
//
// Case is asked with letters that have two forms, É and é. The few with more,
// such as the long s, which is an s to scim.Fold and to no database, are not.
func checkFilters[T inmem.Resource](c *config, s subject[T]) []Finding {
	ctx := context.Background()
	if c.noFilters {
		return nil
	}
	check := s.name + "/every filter is answered exactly or refused"
	first, second := s.linked(ctx, s.full(1), 11), s.linked(ctx, s.full(2), 12)
	bare := func(n int) doc.Doc { d, _ := s.codec.From(s.make(n)); return d }
	accented := bare(7)
	if s.unique == "userName" {
		accented["userName"] = "KIT.JOSÉ7@EXAMPLE.COM"
	}
	// A store may have rules of its own, and refuse what stands before the
	// last in a row
	for _, choices := range [][]doc.Doc{
		{twoValues(s.typ, first, s.full(4)), first},
		{withoutTypes(s.typ, otherCase(s.typ, second)), otherCase(s.typ, second), withoutTypes(s.typ, second), second},
		{bare(3)},
		{emptyLists(s.typ, bare(5)), bare(5)},
		{emptyExtensions(s.typ, bare(6)), bare(6)},
		{accented, bare(7)},
	} {
		var err error
		for _, d := range choices {
			var r *T
			if r, err = s.codec.To(d); err == nil {
				_, err = s.store.Create(ctx, r, scim.CreateOptions{})
			}
			if !errors.Is(err, scim.ErrInvalidValue) {
				break
			}
		}
		if err != nil {
			return []Finding{{check, "the kit could not create what it wants to look for: " + err.Error()}}
		}
	}
	c.settle()
	all, _, err := s.read(ctx)
	if err != nil {
		return nil // checkStore has reported it
	}
	docs := make([]doc.Doc, len(all))
	for i, r := range all {
		docs[i], _ = s.codec.From(r)
	}

	var wrong []string
	for _, text := range filterMatrix(s.typ, docs) {
		f, err := scim.ParseFilter(text, scim.ParseOptions{Type: s.typ})
		if err != nil {
			continue // the gateway refuses it before a store sees it
		}
		q := scim.Query{Filter: f, StartIndex: 1, Count: s.size(100)}
		at, total := query.List(docs, scim.Query{Filter: f, StartIndex: 1, Count: len(docs)})
		matches := make([]*T, len(at))
		for i, n := range at {
			matches[i] = all[n]
		}
		got, err := s.store.List(ctx, q)
		if errors.Is(err, scim.ErrInvalidFilter) {
			continue
		}
		// Which of them are on the page is the store's: it has its own order
		want, order := s.ids(matches), s.ids(got.Resources)
		stray := slices.DeleteFunc(slices.Clone(order), func(id string) bool { return slices.Contains(want, id) })
		distinct := slices.Compact(slices.Sorted(slices.Values(order)))
		if err != nil || got.Total != total || len(order) != min(total, q.Count) || len(stray) > 0 || len(distinct) != len(order) {
			wrong = append(wrong, fmt.Sprintf("%s: %d resources, %d of them wrong, total %d, want %d (%v)", text, len(order), len(stray), got.Total, total, err))
			continue
		}
		if len(order) < 2 {
			continue
		}
		q.StartIndex, q.Count = 2, 1
		page, err := s.store.List(ctx, q)
		if err != nil || page.Total != total || !slices.Equal(s.ids(page.Resources), order[1:2]) {
			wrong = append(wrong, fmt.Sprintf("%s: the second of its %d resources, asked for alone, is %v with total %d, and in the whole list %v (%v)", text, total, s.ids(page.Resources), page.Total, order[1:2], err))
		}
	}
	if len(wrong) == 0 {
		return nil
	}
	detail := strings.Join(wrong[:min(len(wrong), 5)], "; ")
	if more := len(wrong) - 5; more > 0 {
		detail += fmt.Sprintf("; and %d more", more)
	}
	return []Finding{{check, detail}}
}

// twoValues gives the lists of a resource a second value, of another type
// than the first, which is primary
func twoValues(t *scim.ResourceType, d, more doc.Doc) doc.Doc {
	out := d.Clone()
	for _, a := range t.Schema.Attributes {
		list, _ := out[a.Name].([]any)
		others, _ := more[a.Name].([]any)
		if !a.MultiValued || len(list) != 1 || len(others) != 1 {
			continue
		}
		other := doc.Copy(others[0])
		if obj, ok := other.(map[string]any); ok {
			delete(obj, "primary")
			if kind := a.Sub("type"); kind != nil && len(kind.CanonicalValues) > 1 {
				obj["type"] = kind.CanonicalValues[1]
			}
		}
		out[a.Name] = []any{list[0], other}
	}
	return out
}

// otherCase turns the case of the texts that compare without it around,
// where any text will do
func otherCase(t *scim.ResourceType, d doc.Doc) doc.Doc {
	out := d.Clone()
	var turn func(prefix string, rows []*scim.Attribute, in map[string]any)
	turn = func(prefix string, rows []*scim.Attribute, in map[string]any) {
		for _, a := range rows {
			path := prefix + a.Name
			list, many := in[a.Name].([]any)
			if !many {
				list = []any{in[a.Name]}
			}
			for i, v := range list {
				switch x := v.(type) {
				case string:
					if a.Type == scim.String && !a.CaseExact && len(a.CanonicalValues) == 0 && samples[path] == "" && path != "manager.value" {
						list[i] = swapCase(x + " é") // lower in SQLite, and in some locales, knows ASCII alone
					}
				case map[string]any:
					turn(path+".", a.SubAttributes, x)
				}
			}
			if !many && list[0] != nil {
				in[a.Name] = list[0]
			}
		}
	}
	turn("", t.Schema.Attributes, out)
	for _, e := range t.Extensions {
		if inside, ok := out[e.Schema.ID].(map[string]any); ok {
			turn("", e.Schema.Attributes, inside)
		}
	}
	return out
}

// withoutTypes takes the type from the values of lists, where it may be
// missing
func withoutTypes(t *scim.ResourceType, d doc.Doc) doc.Doc {
	out := d.Clone()
	remove := func(rows []*scim.Attribute, in map[string]any) {
		for _, a := range rows {
			list, _ := in[a.Name].([]any)
			for _, v := range list {
				if one, ok := v.(map[string]any); ok && a.Sub("type") != nil && !a.Sub("type").Required {
					delete(one, "type")
				}
			}
		}
	}
	remove(t.Schema.Attributes, out)
	for _, e := range t.Extensions {
		if inside, ok := out[e.Schema.ID].(map[string]any); ok {
			remove(e.Schema.Attributes, inside)
		}
	}
	return out
}

// emptyLists gives each list one value whose text is empty, which is no
// value to a filter
func emptyLists(t *scim.ResourceType, d doc.Doc) doc.Doc {
	for _, a := range t.Schema.Attributes {
		value, kind := a.Sub("value"), a.Sub("type")
		if !a.MultiValued || a.Mutability != scim.ReadWrite || value == nil || value.Mutability != scim.ReadWrite || value.Required {
			continue
		}
		one := map[string]any{"value": ""}
		if kind != nil && len(kind.CanonicalValues) > 0 {
			one["type"] = kind.CanonicalValues[0]
		}
		d[a.Name] = []any{one}
	}
	return d
}

// emptyExtensions does the same for the texts of extensions. The codec
// leaves an empty text of the core schema out.
func emptyExtensions(t *scim.ResourceType, d doc.Doc) doc.Doc {
	for _, e := range t.Extensions {
		inside := map[string]any{}
		for _, a := range e.Schema.Attributes {
			if a.Type == scim.String && !a.MultiValued && !a.Required && a.Mutability == scim.ReadWrite {
				inside[a.Name] = ""
			}
		}
		if d[e.Schema.ID] == nil && len(inside) > 0 {
			d[e.Schema.ID] = inside
		}
	}
	return d
}

func swapCase(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsUpper(r) {
			return unicode.ToLower(r)
		}
		return unicode.ToUpper(r)
	}, s)
}

// filterMatrix returns the filters for a type, with values from docs: every
// operator for one attribute of each kind (its type, its case, and where it
// stands), and for the others what shows that the store reads the right one
func filterMatrix(t *scim.ResourceType, docs []doc.Doc) (filters []string) {
	add := func(format string, args ...any) { filters = append(filters, fmt.Sprintf(format, args...)) }
	quote := func(s string) string { data, _ := json.Marshal(s); return string(data) }
	both := func(term string) { add("%s", term); add("not (%s)", term) }

	asked := map[string]bool{}
	leaf := func(path, place string, a *scim.Attribute) {
		kind := fmt.Sprint(place, a.Type, a.CaseExact)
		thorough := !asked[kind]
		asked[kind] = true
		both(path + " pr")
		add("%s eq null", path)
		add("%s ne null", path)
		parsed, err := scim.ParsePath(path, scim.ParseOptions{Type: t})
		if err != nil {
			return
		}
		var values []string
		for _, d := range docs {
			for _, v := range eval.Values(parsed.AttrPath, d, nil, false) {
				if text, ok := v.(string); ok && text != "" && !slices.Contains(values, text) {
					values = append(values, text)
				}
			}
		}
		switch a.Type {
		case scim.Boolean:
			for _, op := range []string{"eq", "ne"} {
				both(path + " " + op + " true")
				both(path + " " + op + " false")
			}
			return
		case scim.Integer, scim.Decimal:
			for _, op := range []string{"eq", "ne", "gt", "ge", "lt", "le"} {
				both(path + " " + op + " 2")
			}
			return
		}
		if len(values) == 0 {
			values = []string{"kit"}
		}
		some := func(n int) []string { // the first, and one with a letter that is not ASCII
			out := slices.Clone(values[:min(len(values), n)])
			for _, v := range values[len(out):] {
				if strings.ContainsFunc(v, func(r rune) bool { return r > unicode.MaxASCII }) {
					return append(out, v)
				}
			}
			return out
		}
		if !thorough && a.Type != scim.DateTime {
			for _, v := range some(1) {
				both(path + " eq " + quote(v))
				add("%s eq %s", path, quote(swapCase(v)))
				add("%s ne %s", path, quote(swapCase(v)))
				add("%s co %s", path, quote(v))
			}
			return
		}
		for _, v := range some(2) {
			for _, op := range []string{"eq", "ne", "gt", "ge", "lt", "le"} {
				both(path + " " + op + " " + quote(v))
			}
			if a.Type == scim.DateTime {
				continue
			}
			runes := []rune(v)
			third := len(runes) / 3
			add("%s eq %s", path, quote(swapCase(v)))
			add("%s ne %s", path, quote(swapCase(v)))
			both(path + " co " + quote(string(runes[third:len(runes)-third])))
			add("%s sw %s", path, quote(swapCase(string(runes[:len(runes)-third]))))
			add("%s sw %s", path, quote(string(runes[third:])))
			both(path + " ew " + quote(string(runes[third:])))
			add("%s ew %s", path, quote(string(runes[:len(runes)-third])))
		}
		for _, v := range []string{"%", "_", `\`, `'`, "", "é", "k%t", "\x00"} {
			both(path + " co " + quote(v))
			add("%s eq %s", path, quote(v))
		}
		add("%s ne %s", path, quote(""))
		add("%s eq 5", path)
		add("%s ne true", path)
	}
	walk := func(prefix, place string, rows []*scim.Attribute) {
		for _, a := range rows {
			path := prefix + a.Name
			switch {
			case a.Name == "schemas" || a.Returned == scim.ReturnedNever: // the gateway answers or refuses them
				continue
			case a.Name == "meta" && prefix == "":
				leaf("meta.created", "meta", a.Sub("created"))
				leaf("meta.lastModified", "meta", a.Sub("lastModified"))
				continue
			case a.Type != scim.Complex:
				leaf(path, fmt.Sprint(place, a.MultiValued), a)
				continue
			}
			both(path + " pr")
			inside := fmt.Sprint(place, " in ", a.MultiValued)
			if value := a.Sub("value"); value != nil {
				leaf(path, inside+" by itself", value)
			}
			for _, sub := range a.SubAttributes {
				if sub.Name != "$ref" && sub.Type != scim.Complex && sub.Returned != scim.ReturnedNever {
					leaf(path+"."+sub.Name, inside, sub)
				}
			}
		}
	}
	walk("", "core", append(t.Common(), t.Schema.Attributes...))
	for _, e := range t.Extensions {
		walk(e.Schema.ID+":", "extension", e.Schema.Attributes)
		both(e.Schema.ID + " pr")
	}

	// Conditions on one value of a list, and on two
	lists := 0
	for _, a := range t.Schema.Attributes {
		if !a.MultiValued || a.Type != scim.Complex || a.Sub("value") == nil || a.Mutability == scim.ReadOnly {
			continue
		}
		if lists++; lists > 3 {
			break
		}
		for _, d := range docs {
			list, _ := d[a.Name].([]any)
			for _, one := range list {
				for _, two := range list {
					x, _ := one.(map[string]any)
					y, _ := two.(map[string]any)
					kind, _ := x["type"].(string)
					value, _ := y["value"].(string)
					both(fmt.Sprintf(`%s[type eq %s and value eq %s]`, a.Name, quote(kind), quote(value)))
					both(fmt.Sprintf(`%s[type eq %s].value eq %s`, a.Name, quote(kind), quote(value)))
					both(fmt.Sprintf(`%s[type ne %s and value sw %s]`, a.Name, quote(kind), quote(value)))
					add(`%s[not (type eq %s)]`, a.Name, quote(kind))
					add(`%s[type eq %s or value eq %s]`, a.Name, quote(kind), quote(value))
					add(`%s.type eq %s and %s.value eq %s`, a.Name, quote(kind), a.Name, quote(value))
					if a.Sub("primary") != nil {
						both(fmt.Sprintf(`%s[value eq %s and primary eq false]`, a.Name, quote(value)))
					}
				}
			}
		}
	}

	// Terms joined to each other, with a value that is missing somewhere
	var single []string
	for _, a := range t.Schema.Attributes {
		if a.Type == scim.String && !a.MultiValued && a.Returned != scim.ReturnedNever {
			for _, d := range docs {
				if text, _ := d[a.Name].(string); text != "" {
					single = append(single, a.Name+" eq "+quote(text))
					break
				}
			}
		}
	}
	single = append(single, `id eq "kit-no-such-id"`, "meta.created pr")
	for i, a := range single[:min(len(single), 4)] {
		for _, b := range []string{single[(i+1)%len(single)], "id pr", "not (" + a + ")", `doesNotExist eq "x"`} {
			both(a + " and " + b)
			both(a + " or " + b)
			add("not (%s and not (%s))", a, b)
			add("(%s or id pr) and %s", b, a)
		}
	}
	both(`doesNotExist eq "x"`)
	both(`doesNotExist ne "x"`)
	both(`doesNotExist pr`)
	return filters
}
