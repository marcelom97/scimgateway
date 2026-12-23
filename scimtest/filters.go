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
func checkFilters[T inmem.Resource](c *config, s subject[T]) []Finding {
	ctx := context.Background()
	check := s.name + "/every filter is answered exactly or refused"
	first, second := s.linked(ctx, s.full(1), 11), s.linked(ctx, s.full(2), 12)
	bare, _ := s.codec.From(s.make(3))
	states := []doc.Doc{twoValues(s.typ, first, s.full(4)), otherCase(s.typ, second), bare}
	for _, d := range states {
		r, err := s.codec.To(d)
		if err == nil {
			_, err = s.store.Create(ctx, r)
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
		at, total := query.List(docs, q)
		want := scim.Page[T]{Total: total}
		for _, i := range at {
			want.Resources = append(want.Resources, all[i])
		}
		got, err := s.store.List(ctx, q)
		if errors.Is(err, scim.ErrInvalidFilter) {
			continue
		}
		a, b := s.ids(want.Resources), s.ids(got.Resources)
		order := slices.Clone(b)
		slices.Sort(a)
		slices.Sort(b)
		if err != nil || got.Total != want.Total || !slices.Equal(a, b) {
			wrong = append(wrong, fmt.Sprintf("%s: %d resources, total %d, want %d (%v)", text, len(got.Resources), got.Total, want.Total, err))
			continue
		}
		if len(order) < 2 {
			continue
		}
		q.StartIndex, q.Count = 2, 1
		page, err := s.store.List(ctx, q)
		if err != nil || page.Total != want.Total || !slices.Equal(s.ids(page.Resources), order[1:2]) {
			wrong = append(wrong, fmt.Sprintf("%s: the second of its %d resources, asked for alone, is %v with total %d, and in the whole list %v (%v)", text, want.Total, s.ids(page.Resources), page.Total, order[1:2], err))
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

// otherCase turns the case of the text attributes that compare without it
// around, where any text will do
func otherCase(t *scim.ResourceType, d doc.Doc) doc.Doc {
	out := d.Clone()
	for _, a := range t.Schema.Attributes {
		if text, ok := out[a.Name].(string); ok && a.Type == scim.String && !a.CaseExact && len(a.CanonicalValues) == 0 && samples[a.Name] == "" {
			out[a.Name] = swapCase(text + " é") // lower in SQLite, and in some locales, knows ASCII alone
		}
	}
	return out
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
		if v := values[0]; !thorough && a.Type != scim.DateTime {
			both(path + " eq " + quote(v))
			add("%s ne %s", path, quote(swapCase(v)))
			add("%s co %s", path, quote(v))
			return
		}
		for _, v := range values[:min(len(values), 2)] {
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
