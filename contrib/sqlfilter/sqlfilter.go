// Package sqlfilter translates SCIM filters to SQL, for stores that keep
// users and groups in PostgreSQL or SQLite.
//
// A [Translator] knows which column holds which attribute. Everything a
// client sent becomes an argument of the statement; the statement itself is
// made only of the SQL in the [Table] and of words in this package.
//
//	users, err := sqlfilter.New(sqlfilter.Table{
//		Dialect: sqlfilter.PostgreSQL,
//		Type:    scim.UserType(),
//		Columns: map[string]sqlfilter.Column{
//			"id":          {SQL: "u.id"},
//			"userName":    {SQL: "u.user_name", Folded: "u.user_name_folded"},
//			"active":      {SQL: "u.active"},
//			"meta.created": {SQL: "u.created_at", Time: sqlfilter.Microseconds},
//		},
//		Lists: map[string]sqlfilter.List{
//			"emails": {From: "user_emails e", On: "e.user_id = u.id", Columns: map[string]sqlfilter.Column{
//				"value": {SQL: "e.value"}, "type": {SQL: "e.type"},
//			}},
//		},
//	})
//
// # What SQL does not answer
//
// The answer to a filter must be exact: never more resources, never fewer.
// [Translator.Where] translates the terms it can translate exactly, and
// returns the others in Where.Rest. With a rest, SQL has only narrowed the
// resources down: read all that match, without LIMIT, and give them to
// inmem.List with the same query. Without one, SQL can count and page.
//
//	w := users.Where(q.Filter, tenant)
//	if w.Rest != nil {
//		all, err := read(ctx, "SELECT data FROM users u WHERE u.tenant = $1 AND "+w.SQL, w.Args...)
//		...
//		return inmem.List(all, q)
//	}
//
// # Case
//
// Most attributes compare without case, for all letters there are. The
// lower function of a database is not that: in SQLite it knows ASCII alone,
// and in PostgreSQL it follows the locale. Keep scim.Fold of such a value
// in a column of its own and name it in Column.Folded: every comparison is
// then exact and can use an index, and a unique index on it is what makes
// userName unique as the gateway means it. Without a folded column a
// comparison with a value that is ASCII is still exact, but reads every
// row; one with any other value, and a sort, is left to the program.
//
// # Documents
//
// [JSON] makes the table for a store that keeps each resource as one JSON
// document. Add the columns that have an index of their own.
//
// The database must store text as UTF-8.
package sqlfilter

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/marcelom97/scimgateway/v2/scim"
)

// Dialect is the SQL a [Translator] writes.
type Dialect uint8

const (
	// PostgreSQL has $1 placeholders. It needs standard_conforming_strings
	// on, which has been the default since version 9.1.
	PostgreSQL Dialect = iota + 1
	// SQLite has ? placeholders. It needs version 3.30 or later, with the
	// lower function it comes with: the ICU extension replaces it by one that
	// changes more letters than the gateway does.
	SQLite
)

// Table says where the attributes of one resource type are. Its SQL comes
// from the program and is used as it is: nothing in it may come from a
// request.
type Table struct {
	Dialect Dialect
	// Type is the resource type: what Backend has as UserType or GroupType,
	// or scim.UserType() or scim.GroupType().
	Type *scim.ResourceType
	// Columns are the attributes with one value, by path: "userName",
	// "name.givenName", "meta.created", or after the URN of an extension,
	// "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department".
	Columns map[string]Column
	// Lists are the attributes with many values, by name: "emails".
	Lists map[string]List
}

// Column is where one value is. The column holds what the store returns for
// the attribute. NULL and the empty string both mean that there is none.
type Column struct {
	// SQL is an expression: "u.title", or "lower(u.id)". It is text
	// for a string and a boolean for a boolean attribute. A uuid column
	// needs a cast, "u.id::text": PostgreSQL refuses to compare it with a
	// text that is no uuid. So does a citext column, and one whose collation
	// is not deterministic needs COLLATE "C": = and LIKE follow the type and
	// the collation of the column.
	SQL string
	// Folded is an expression for scim.Fold of the value, when the store
	// keeps it. It is not used for an attribute that compares with case.
	Folded string
	// Time gives a time the form it has in the column, for an attribute
	// that is a dateTime. It reports false for a time the column cannot
	// hold exactly. Without it a comparison of the attribute is left to the
	// rest. See [Microseconds] and [UnixNano].
	Time func(time.Time) (arg any, ok bool)
}

// List is an attribute with many values, which are rows of their own.
type List struct {
	// From is what a FROM clause has: "user_emails e", or
	// "jsonb_array_elements(u.data->'emails') e".
	From string
	// On joins the rows to the resource: "e.user_id = u.id". It is empty
	// when From does that already.
	On string
	// Columns are the parts of a value by name: "value", "type", "primary".
	// A list of plain texts has one, "value".
	Columns map[string]Column
}

// Microseconds is Column.Time for timestamptz, which holds no more digits.
func Microseconds(t time.Time) (any, bool) {
	return t.UTC(), t.Equal(t.Truncate(time.Microsecond))
}

// UnixNano is Column.Time for an integer that counts nanoseconds since 1970.
func UnixNano(t time.Time) (any, bool) {
	n := t.UnixNano()
	return n, time.Unix(0, n).Equal(t)
}

// Translator translates filters and sorts for one table. It is safe for
// use from many goroutines.
type Translator struct {
	dialect Dialect
	columns map[string]Column // by path as a parsed filter spells it; the parts of lists as "emails.value"
	lists   map[string]List
}

// New checks the table against its type.
func New(t Table) (*Translator, error) {
	if t.Type == nil {
		return nil, fmt.Errorf("sqlfilter: the table has no Type")
	}
	if t.Dialect != PostgreSQL && t.Dialect != SQLite {
		return nil, fmt.Errorf("sqlfilter: the table's Dialect is neither PostgreSQL nor SQLite")
	}
	out := &Translator{dialect: t.Dialect, columns: map[string]Column{}, lists: map[string]List{}}
	options := scim.ParseOptions{Type: t.Type, Strict: true}
	add := func(name string, c Column, list bool) error {
		p, err := scim.ParsePath(name, options)
		switch {
		case err != nil:
			return fmt.Errorf("sqlfilter: column %q: %w", name, err)
		case p.Where != nil:
			return fmt.Errorf("sqlfilter: column %q: a path without a filter names a column", name)
		case p.Attr.MultiValued != list:
			return fmt.Errorf("sqlfilter: column %q: an attribute with many values belongs in Lists, and no other does", name)
		case p.Leaf().Type == scim.Complex:
			return fmt.Errorf("sqlfilter: column %q: name a part of it, such as %q", name, name+".value")
		case c.SQL == "":
			return fmt.Errorf("sqlfilter: column %q has no SQL", name)
		}
		if _, twice := out.columns[p.String()]; twice {
			return fmt.Errorf("sqlfilter: column %q is there twice, in two spellings", name)
		}
		out.columns[p.String()] = c.enclosed()
		return nil
	}
	for name, c := range t.Columns {
		if err := add(name, c, false); err != nil {
			return nil, err
		}
	}
	for name, l := range t.Lists {
		p, err := scim.ParsePath(name, options)
		if err != nil {
			return nil, fmt.Errorf("sqlfilter: list %q: %w", name, err)
		}
		if !p.Attr.MultiValued || p.Sub != "" || p.Where != nil {
			return nil, fmt.Errorf("sqlfilter: list %q is not the name of an attribute with many values", name)
		}
		if l.From == "" {
			return nil, fmt.Errorf("sqlfilter: list %q has no From", name)
		}
		if _, twice := out.lists[p.String()]; twice {
			return nil, fmt.Errorf("sqlfilter: list %q is there twice, in two spellings", name)
		}
		for sub, c := range l.Columns {
			if p.Attr.Type != scim.Complex {
				if sub != "value" || c.SQL == "" {
					return nil, fmt.Errorf("sqlfilter: list %q holds plain values: it has one column, \"value\"", name)
				}
				out.columns[p.String()+".value"] = c.enclosed()
			} else if err := add(name+"."+sub, c, true); err != nil {
				return nil, err
			}
		}
		out.lists[p.String()] = l
	}
	return out, nil
}

// enclosed puts what is more than a name in parentheses: COLLATE binds
// tighter than any operator, and = tighter than some
func (c Column) enclosed() Column {
	if !isName(c.SQL) {
		c.SQL = "(" + c.SQL + ")"
	}
	if c.Folded != "" && !isName(c.Folded) {
		c.Folded = "(" + c.Folded + ")"
	}
	return c
}

func isName(sql string) bool {
	for _, r := range sql {
		if r != '_' && r != '.' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return true
}

// Where is a translated filter.
type Where struct {
	// SQL is a condition, to stand after WHERE or AND. It is always there:
	// a condition that is always true when nothing was translated.
	SQL string
	// Args are the arguments given to [Translator.Where], and after them
	// those of SQL.
	Args []any
	// Rest is what SQL does not answer, and nil when it answers the whole
	// filter. While there is a rest, the resources that SQL finds are not
	// the answer: give them all to inmem.List, with the query as it came.
	Rest scim.Filter
}

// Where translates a filter, which may be nil. args are the arguments of
// the statement that come before the condition.
func (t *Translator) Where(f scim.Filter, args ...any) Where {
	out := Where{Args: args[:len(args):len(args)]}
	var conditions []string
	for _, term := range scim.Conjuncts(f) {
		w := writer{Translator: t, args: out.Args}
		sql, ok := w.condition(term, nil, false)
		switch {
		case ok:
			conditions, out.Args = append(conditions, sql), w.args
		case out.Rest == nil:
			out.Rest = term
		default:
			out.Rest = scim.And{Left: out.Rest, Right: term}
		}
	}
	if out.SQL = strings.Join(conditions, " AND "); len(conditions) == 0 {
		out.SQL = always
	}
	return out
}

// OrderBy returns what follows ORDER BY for a sort, without a rule for
// ties: add ", u.created_at, u.id" or the like, so that the order is the
// same on every page. It reports false when it has no column for the
// attribute, no folded column for one that compares without case, or the
// attribute has many values: read all resources then and let inmem.List
// sort them.
func (t *Translator) OrderBy(s scim.Sort) (sql string, ok bool) {
	leaf := s.By.Leaf()
	c, ok := t.columns[key(s.By)]
	if !ok || s.By.Attr.MultiValued || !leaf.Known {
		return "", false
	}
	switch {
	case leaf.Type == scim.Boolean, leaf.Type == scim.DateTime && c.Time != nil:
		sql = c.SQL
	case !isText(leaf.Type):
		return "", false
	case leaf.CaseExact:
		sql = t.binary("NULLIF(" + c.SQL + ", '')")
	case c.Folded != "":
		sql = t.binary("NULLIF(" + c.Folded + ", '')")
	default:
		return "", false
	}
	if s.Descending { // a resource without a value is last ascending and first descending
		return sql + " DESC NULLS FIRST", true
	}
	return sql + " ASC NULLS LAST", true
}

const (
	always = "1 = 1"
	never  = "1 = 0"
)

// key is the column a path reads: a complex attribute compares by its value
func key(p scim.AttrPath) string {
	if p.Sub == "" && (p.Attr.Type == scim.Complex || p.Attr.MultiValued) {
		p.Sub = "value"
	}
	return p.String()
}

func isText(t scim.AttrType) bool {
	switch t {
	case scim.String, scim.Reference, scim.Binary, scim.Complex: // a complex attribute stands for its value
		return true
	}
	return false
}

// writer writes one condition. Each method reports false when SQL cannot
// answer exactly, and what it wrote is then thrown away.
type writer struct {
	*Translator
	args []any
}

func (w *writer) arg(v any) string {
	w.args = append(w.args, v)
	if w.dialect == PostgreSQL {
		return fmt.Sprintf("$%d", len(w.args))
	}
	return "?"
}

// condition translates one node. element is the list whose value a path
// inside a value filter speaks of. In SQL a comparison with NULL is neither
// true nor false, and so is its negation. For the resource a WHERE clause
// tests, neither is as good as false; under a not it is wrong, and total
// asks for a condition that is always one or the other.
func (w *writer) condition(f scim.Filter, element *List, total bool) (string, bool) {
	switch x := f.(type) {
	case scim.And:
		return w.join(x.Left, " AND ", x.Right, element, total)
	case scim.Or:
		return w.join(x.Left, " OR ", x.Right, element, total)
	case scim.Not:
		term, ok := w.condition(x.Term, element, true)
		return "NOT (" + term + ")", ok
	case scim.Present:
		return w.present(x.Path, element)
	case scim.Compare:
		return w.compare(x, element, total)
	case scim.ValuePath:
		list, ok := w.lists[x.Path.String()]
		if !ok || element != nil {
			return "", false
		}
		term, ok := w.condition(x.Where, &list, false)
		if ok && x.Then != nil {
			var then string
			then, ok = w.condition(x.Then, &list, false)
			term = "(" + term + ") AND (" + then + ")"
		}
		return list.exists(term), ok
	}
	return "", false
}

func (w *writer) join(left scim.Filter, op string, right scim.Filter, element *List, total bool) (string, bool) {
	a, okA := w.condition(left, element, total)
	b, okB := w.condition(right, element, total)
	return "(" + a + op + b + ")", okA && okB
}

func (l List) exists(term string) string {
	if l.On != "" {
		term = l.On + " AND (" + term + ")"
	}
	return "EXISTS (SELECT 1 FROM " + l.From + " WHERE " + term + ")"
}

// nothing reports whether no resource has a value for a path: the core
// schema has no such attribute, so it is never stored
func nothing(p scim.AttrPath) bool {
	if p.Attr.MultiValued && p.Attr.Type != scim.Complex {
		return false // a list of plain values, which a value filter calls "value"
	}
	return p.Schema == "" && !p.Untyped && (!p.Attr.Known || p.Sub != "" && !p.SubAttr.Known)
}

func (w *writer) present(p scim.AttrPath, element *List) (string, bool) {
	if nothing(p) {
		return never, true
	}
	if p.Attr.MultiValued && element == nil {
		list, ok := w.lists[scim.AttrPath{Schema: p.Schema, Name: p.Name}.String()]
		if !ok {
			return "", false
		}
		if p.Sub == "" {
			return list.exists(always), true
		}
		term, ok := w.present(p, &list)
		return list.exists(term), ok
	}
	if p.Sub == "" && p.Attr.Type == scim.Complex {
		return "", false // any part of it would do, and not all have a column
	}
	c, ok := w.columns[key(p)]
	leaf := p.Leaf()
	switch {
	case !ok || !leaf.Known:
		return "", false
	case flag(p) && p.Schema == "": // User and Group keep no false: it is the same as not there
		return "COALESCE(" + c.SQL + ", FALSE)", true
	case isText(leaf.Type):
		return "COALESCE(" + c.SQL + " <> '', FALSE)", true
	}
	return c.SQL + " IS NOT NULL", true
}

// flag reports whether a path is the primary flag of a value in a list. A
// flag that is not there is equal to false (RFC 7643 section 2.4).
func flag(p scim.AttrPath) bool {
	return p.Attr.MultiValued && p.SubAttr.Known && p.SubAttr.Type == scim.Boolean && strings.EqualFold(p.Sub, "primary")
}

func (w *writer) compare(c scim.Compare, element *List, total bool) (string, bool) {
	p := c.Path
	if c.Value == nil { // eq null: there is no value
		switch present, ok := w.present(p, element); c.Op {
		case scim.OpNe:
			return present, ok
		case scim.OpEq:
			return "NOT (" + present + ")", ok
		}
		return never, true
	}
	if c.Op == scim.OpNe { // no value is equal, also when there is none
		c.Op = scim.OpEq
		equal, ok := w.compare(c, element, true)
		return "NOT (" + equal + ")", ok
	}
	if nothing(p) {
		return never, true
	}
	if p.Attr.MultiValued && element == nil {
		list, ok := w.lists[scim.AttrPath{Schema: p.Schema, Name: p.Name}.String()]
		if !ok {
			return "", false
		}
		term, ok := w.compare(c, &list, false)
		return list.exists(term), ok
	}
	column, ok := w.columns[key(p)]
	if !ok || !p.Leaf().Known {
		return "", false
	}
	sql, ok := w.test(c, column)
	if total && sql != never {
		sql = "COALESCE(" + sql + ", FALSE)"
	}
	return sql, ok
}

// test compares a column with a value that is not null
func (w *writer) test(c scim.Compare, column Column) (string, bool) {
	leaf := c.Path.Leaf()
	switch {
	case leaf.Type == scim.Boolean:
		want, isBool := c.Value.(bool)
		if !isBool || c.Op != scim.OpEq {
			return never, true
		}
		sql := column.SQL
		if flag(c.Path) {
			sql = "COALESCE(" + sql + ", FALSE)"
		}
		return sql + " = " + w.arg(want), true
	case leaf.Type == scim.DateTime:
		text, _ := c.Value.(string)
		at, err := time.Parse(time.RFC3339Nano, text)
		op, ordered := comparisons[c.Op]
		if err != nil || !ordered || column.Time == nil {
			return "", false
		}
		arg, ok := column.Time(at)
		if !ok {
			return "", false
		}
		return column.SQL + " " + op + " " + w.arg(arg), true
	case !isText(leaf.Type):
		return "", false // a number: how the column holds it is not known here
	}
	want, isText := c.Value.(string)
	if !isText {
		return never, true // a text is equal to no number and no boolean
	}
	if !utf8.ValidString(want) || strings.ContainsRune(want, 0) {
		return "", false // a database refuses the argument, or reads it to the first NUL
	}
	if want == "" { // every value has "" in it and is greater; no value is ""
		switch c.Op {
		case scim.OpEq, scim.OpLt, scim.OpLe:
			return never, true
		}
		return column.SQL + " <> ''", true
	}
	sql, ok := w.text(column, leaf.CaseExact, want)
	if !ok {
		return "", false
	}
	if !leaf.CaseExact {
		want = scim.Fold(want)
	}
	if op, ordered := comparisons[c.Op]; ordered {
		left := w.binary(sql)
		if c.Op == scim.OpEq && w.dialect == PostgreSQL {
			left = sql // equal in one collation is equal in all, and this can use any index
		}
		term := left + " " + op + " " + w.arg(want)
		if c.Op == scim.OpLt || c.Op == scim.OpLe {
			term = "(" + sql + " <> '' AND " + term + ")"
		}
		return term, true
	}
	if w.dialect == PostgreSQL {
		pattern := like.Replace(want)
		switch c.Op {
		case scim.OpCo:
			pattern = "%" + pattern + "%"
		case scim.OpSw:
			pattern += "%"
		case scim.OpEw:
			pattern = "%" + pattern
		}
		return sql + " LIKE " + w.arg(pattern) + ` ESCAPE '\'`, true
	}
	// LIKE in SQLite takes A for a, whatever the column says. From the end,
	// substr counts characters only to the first NUL, and bytes to the last.
	switch length := fmt.Sprint(utf8.RuneCountInString(want)); c.Op {
	case scim.OpCo:
		return "instr(" + sql + ", " + w.arg(want) + ") > 0", true
	case scim.OpSw:
		return "substr(" + sql + ", 1, " + length + ") = " + w.arg(want), true
	case scim.OpEw:
		return fmt.Sprintf("substr(CAST(%s AS BLOB), -%d) = CAST(%s AS BLOB)", sql, len(want), w.arg(want)), true
	}
	return "", false
}

var comparisons = map[scim.Op]string{scim.OpEq: "=", scim.OpGt: ">", scim.OpGe: ">=", scim.OpLt: "<", scim.OpLe: "<="}

// like escapes what LIKE gives a meaning
var like = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// text is the expression that compares with a text as the attribute does.
// It reports false when only a folded column could, and there is none.
func (t *Translator) text(c Column, exact bool, want string) (string, bool) {
	switch {
	case exact:
		return c.SQL, true
	case c.Folded != "":
		return c.Folded, true
	}
	for i := range len(want) {
		if want[i] >= utf8.RuneSelf {
			return "", false
		}
	}
	// The value is ASCII, so of what is stored only the letters that are
	// equal to an ASCII letter matter: those of ASCII, and two others. In
	// PostgreSQL lower changes no other letter with this collation; in
	// SQLite it never does.
	sql := c.SQL
	if t.dialect == PostgreSQL {
		sql += ` COLLATE "C"`
	}
	return "replace(replace(lower(" + sql + "), '\u017F', 's'), '\u212A', 'k')", true
}

// binary makes texts compare by their characters, as Go does, and not by
// the rules of a language or a column
func (t *Translator) binary(sql string) string {
	if t.dialect == PostgreSQL {
		return sql + ` COLLATE "C"`
	}
	return sql + " COLLATE BINARY"
}
