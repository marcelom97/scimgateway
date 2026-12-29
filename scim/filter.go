package scim

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/marcelom97/scimgateway/v2/internal/number"
)

// Conjuncts returns the terms of a filter that are joined by "and", in
// order: a and (b or c) and d gives a, (b or c), d. A store that can push
// some conditions down picks them out of this list, narrows in its backend,
// and hands every row that passed to inmem.List with the same query, which
// applies the whole filter again and so is exact whatever was pushed.
func Conjuncts(f Filter) []Filter {
	if and, ok := f.(And); ok {
		return append(Conjuncts(and.Left), Conjuncts(and.Right)...)
	}
	if f == nil {
		return nil
	}
	return []Filter{f}
}

// Filter is a parsed filter (RFC 7644 section 3.4.2.2). A store translates
// it with a type switch over [And], [Or], [Not], [Compare], [Present] and
// [ValuePath]. The interface is sealed: only this package defines nodes. In
// v2 there will be no others, no other operators, and no other Go types in
// Compare.Value. A translator still ends its switch with a default that
// returns [ErrInvalidFilter], for what it does not know.
//
// The filter a store receives in a [Query] is already validated and bound
// to the schema of the resource type: every [AttrPath] carries the
// [AttrInfo] of what it names, so a translator can read its type and whether
// it compares with case.
type Filter interface {
	// String returns the filter as canonical text that parses to the same
	// tree. A decimal with more digits than a float64 holds is rounded first,
	// and a float64 that is a whole number comes back as an int64.
	String() string
	isFilter()
}

// Op is a comparison operator.
type Op uint8

// The comparison operators. "pr" is the node [Present].
const (
	OpEq Op = iota
	OpNe
	OpCo
	OpSw
	OpEw
	OpGt
	OpGe
	OpLt
	OpLe
)

var opNames = [...]string{"eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le"}

func (o Op) String() string { return named(o, opNames[:]...) }

// AttrPath names an attribute: name, name.sub, or either after a schema URN.
type AttrPath struct {
	// Schema is the URN of an extension schema, or "" for the core schema
	Schema string
	// Name and Sub are spelled as the schema spells them when the path is
	// bound, and as the client wrote them otherwise. Name is "" for a path
	// that is a schema URN alone.
	Name, Sub string
	// Untyped is true for a path that was parsed without a resource type:
	// it is then compared against the data as it is.
	Untyped bool
	// Attr and SubAttr are copies of the columns of the schema rows the
	// path names. Attr.Known is false for an attribute no schema describes:
	// a core attribute like that matches nothing, and data under an
	// extension that was not registered is compared untyped, strings
	// without case. A store that cannot translate such a path returns
	// ErrInvalidFilter.
	Attr, SubAttr AttrInfo
}

// Leaf returns the columns of the row the path ends at: SubAttr when the
// path has a sub-attribute, else Attr.
func (p AttrPath) Leaf() AttrInfo {
	if p.Sub != "" {
		return p.SubAttr
	}
	return p.Attr
}

// String returns the path as text: "userName", "name.givenName",
// "urn:...:User:manager.value".
func (p AttrPath) String() string {
	s := p.Name
	if p.Sub != "" {
		s += "." + p.Sub
	}
	if p.Schema != "" {
		if s == "" {
			return p.Schema
		}
		return p.Schema + ":" + s
	}
	return s
}

type (
	// And is left and right.
	And struct{ Left, Right Filter }
	// Or is left or right.
	Or struct{ Left, Right Filter }
	// Not is not (term).
	Not struct{ Term Filter }
	// Compare is path op value. Value is a string, bool, int64, float64 or
	// nil (the JSON null).
	Compare struct {
		Path  AttrPath
		Op    Op
		Value any
	}
	// Present is path pr.
	Present struct{ Path AttrPath }
	// ValuePath is path[where], optionally followed by a condition on a
	// sub-attribute of the same element, as in
	//
	//	emails[type eq "work"].value eq "a@example.com"
	//
	// It matches when one element of the multi-valued attribute satisfies
	// Where and, when Then is not nil, Then. The paths inside Where and
	// Then have Path's Name and their own Sub.
	ValuePath struct {
		Path  AttrPath
		Where Filter
		Then  Filter // nil, a Compare or a Present
	}
)

func (And) isFilter()       {}
func (Or) isFilter()        {}
func (Not) isFilter()       {}
func (Compare) isFilter()   {}
func (Present) isFilter()   {}
func (ValuePath) isFilter() {}

func (f And) String() string       { return format(f, false) }
func (f Or) String() string        { return format(f, false) }
func (f Not) String() string       { return format(f, false) }
func (f Compare) String() string   { return format(f, false) }
func (f Present) String() string   { return format(f, false) }
func (f ValuePath) String() string { return format(f, false) }

// format prints a filter. Inside a value path (inner), a path is printed
// as its sub-attribute alone.
func format(f Filter, inner bool) string {
	path := func(p AttrPath) string {
		if inner {
			return p.Sub
		}
		return p.String()
	}
	// and binds closer than or, and both group to the left
	side := func(g Filter, parentheses bool) string {
		if parentheses {
			return "(" + format(g, inner) + ")"
		}
		return format(g, inner)
	}
	isAnd := func(g Filter) bool { _, ok := g.(And); return ok }
	isOr := func(g Filter) bool { _, ok := g.(Or); return ok }
	switch x := f.(type) {
	case And:
		return side(x.Left, isOr(x.Left)) + " and " + side(x.Right, isOr(x.Right) || isAnd(x.Right))
	case Or:
		return side(x.Left, false) + " or " + side(x.Right, isOr(x.Right))
	case Not:
		return "not (" + format(x.Term, inner) + ")"
	case Compare:
		if f, ok := x.Value.(float64); ok && f == math.Trunc(f) && -1<<63 <= f && f < 1<<63 {
			x.Value = int64(f) // with all its digits: those of a float are cut, and would be read as another integer
		}
		value, _ := json.Marshal(x.Value)
		return path(x.Path) + " " + x.Op.String() + " " + string(value)
	case Present:
		return path(x.Path) + " pr"
	case ValuePath:
		s := x.Path.String() + "[" + format(x.Where, true) + "]"
		if x.Then != nil {
			s += "." + format(x.Then, true)
		}
		return s
	}
	return ""
}

// Path is the target of a PATCH operation, or one entry of attributes,
// excludedAttributes or sortBy: an attribute path with an optional value
// filter, as in members[value eq "42"] or emails[type eq "work"].value.
type Path struct {
	AttrPath
	Where Filter // nil without a value filter
}

func (p Path) String() string {
	if p.Where == nil {
		return p.AttrPath.String()
	}
	head := p.AttrPath
	head.Sub = ""
	s := head.String() + "[" + format(p.Where, true) + "]"
	if p.Sub != "" {
		s += "." + p.Sub
	}
	return s
}

// ParseOptions controls [ParseFilter] and [ParsePath]. The zero value
// parses without a schema and with the default limits.
type ParseOptions struct {
	_ grows

	// Type binds every path to the schema of this resource type
	Type *ResourceType
	// Strict makes an attribute that the schema does not describe an error.
	// Without it such a path is kept unbound: it matches nothing, or, under
	// the URN of an extension that is not registered, what a resource holds
	// there. This is for callers of ParseFilter and ParsePath: a mounted
	// gateway always runs without it, and Options has no switch for it.
	Strict bool
	// Target says that a path is the target of a write, as the path of a
	// PATCH operation is. Only then may it name a write-only attribute such
	// as password. A filter and sortBy read, and an attribute that is never
	// returned cannot be named there: this is the one place that rule lives.
	Target bool
	// StringBooleans lets a filter compare a boolean attribute with the
	// strings "true" and "false", as Entra ID writes them. The value is
	// turned into a boolean here, once; any other string is an error either
	// way.
	StringBooleans bool
	// Limits on the work one expression can cause. Zero means the default:
	// 64 KiB, 64 levels of parentheses, 100 comparisons.
	MaxBytes, MaxDepth, MaxComparisons int
}

func (o ParseOptions) withDefaults() ParseOptions {
	if o.MaxBytes <= 0 {
		o.MaxBytes = 64 << 10
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = 64
	}
	if o.MaxComparisons <= 0 {
		o.MaxComparisons = 100
	}
	return o
}

// ParseFilter parses a filter. An empty or blank string is no filter: it
// returns nil and no error. A syntax error, an expression over the limits
// and a filter on an attribute that is never returned, such as password,
// are ErrInvalidFilter.
func ParseFilter(s string, o ParseOptions) (Filter, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	p := &parser{s: validText(s), o: o.withDefaults(), kind: ErrInvalidFilter}
	if len(s) > p.o.MaxBytes {
		return nil, p.fail("the filter is longer than %d bytes", p.o.MaxBytes)
	}
	f, err := p.or(nil)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(p.s) {
		return nil, p.fail("unexpected input at offset %d", p.pos)
	}
	return f, nil
}

// validText replaces each byte that is not UTF-8 by U+FFFD, as encoding/json
// does in a body: a filter means the same in a URL and in a search request
func validText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return string([]rune(s))
}

// ParsePath parses an attribute path with an optional value filter. Errors
// are ErrInvalidPath, or ErrInvalidFilter for what is inside the brackets.
func ParsePath(s string, o ParseOptions) (Path, error) {
	p := &parser{s: strings.TrimSpace(validText(s)), o: o.withDefaults(), kind: ErrInvalidPath}
	if p.s == "" || len(p.s) > p.o.MaxBytes {
		return Path{}, p.fail("the path is empty or too long")
	}
	p.target = o.Target
	head, err := p.path(nil, true)
	p.target = false // a value filter reads, whatever the path is for
	if err != nil {
		return Path{}, err
	}
	out := Path{AttrPath: head}
	if p.peek() == '[' {
		p.pos++
		p.kind = ErrInvalidFilter // what is wrong inside the brackets is the filter
		if out.Where, err = p.or(&head); err != nil {
			return Path{}, err
		}
		p.kind = ErrInvalidPath
		p.space()
		if p.peek() != ']' {
			return Path{}, p.fail("missing ] at offset %d", p.pos)
		}
		p.pos++
		if p.peek() == '.' {
			p.pos++
			sub, err := p.path(&head, true)
			if err != nil {
				return Path{}, err
			}
			out.Sub, out.SubAttr = sub.Sub, sub.SubAttr
		}
	}
	if p.pos != len(p.s) {
		return Path{}, p.fail("unexpected input at offset %d", p.pos)
	}
	return out, nil
}

type parser struct {
	s           string
	pos         int
	o           ParseOptions
	kind        error
	target      bool
	depth, cmps int
}

func (p *parser) fail(format string, args ...any) error { return Errorf(p.kind, format, args...) }

func (p *parser) space() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func (p *parser) peek() byte {
	if p.pos < len(p.s) {
		return p.s[p.pos]
	}
	return 0
}

// keyword consumes word when it is next, in any case, and ends at a boundary
func (p *parser) keyword(word string) bool {
	end := p.pos + len(word)
	if end > len(p.s) || !strings.EqualFold(p.s[p.pos:end], word) {
		return false
	}
	if end < len(p.s) && isNameChar(p.s[end]) {
		return false
	}
	p.pos = end
	return true
}

func (p *parser) or(parent *AttrPath) (Filter, error) {
	left, err := p.and(parent)
	if err != nil {
		return nil, err
	}
	for {
		p.space()
		if !p.keyword("or") {
			return left, nil
		}
		right, err := p.and(parent)
		if err != nil {
			return nil, err
		}
		left = Or{left, right}
	}
}

func (p *parser) and(parent *AttrPath) (Filter, error) {
	left, err := p.term(parent)
	if err != nil {
		return nil, err
	}
	for {
		p.space()
		if !p.keyword("and") {
			return left, nil
		}
		right, err := p.term(parent)
		if err != nil {
			return nil, err
		}
		left = And{left, right}
	}
}

func (p *parser) term(parent *AttrPath) (Filter, error) {
	p.space()
	save := p.pos
	negated := p.keyword("not")
	if negated {
		p.space()
		if p.peek() != '(' { // an attribute whose name starts with "not"
			negated, p.pos = false, save
		}
	}
	if p.peek() == '(' {
		if p.depth++; p.depth > p.o.MaxDepth {
			return nil, p.fail("more than %d levels of parentheses", p.o.MaxDepth)
		}
		p.pos++
		inner, err := p.or(parent)
		if err != nil {
			return nil, err
		}
		p.space()
		if p.peek() != ')' {
			return nil, p.fail("missing ) at offset %d", p.pos)
		}
		p.pos++
		p.depth--
		if negated {
			return Not{inner}, nil
		}
		return inner, nil
	}
	return p.attrExpr(parent)
}

func (p *parser) attrExpr(parent *AttrPath) (Filter, error) {
	path, err := p.path(parent, true)
	if err != nil {
		return nil, err
	}
	if path.Schema == "" && path.Name == "" {
		return nil, p.fail("the core schema alone is no attribute")
	}
	if p.peek() != '[' {
		return p.comparison(path)
	}
	if path.Name == "" {
		return nil, p.fail("a schema URN cannot take a value filter")
	}
	if parent != nil {
		return nil, p.fail("a value filter cannot hold another at offset %d", p.pos)
	}
	p.pos++
	where, err := p.or(&path)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.peek() != ']' {
		return nil, p.fail("missing ] at offset %d", p.pos)
	}
	p.pos++
	vp := ValuePath{Path: path, Where: where}
	if p.peek() == '.' {
		p.pos++
		sub, err := p.path(&path, false)
		if err != nil {
			return nil, err
		}
		if vp.Then, err = p.comparison(sub); err != nil {
			return nil, err
		}
	}
	return vp, nil
}

// comparison parses "pr" or an operator and a value after a path
func (p *parser) comparison(path AttrPath) (Filter, error) {
	if p.cmps++; p.cmps > p.o.MaxComparisons {
		return nil, p.fail("more than %d comparisons", p.o.MaxComparisons)
	}
	p.space()
	if p.keyword("pr") {
		return Present{path}, nil
	}
	if path.Name == "" { // a schema URN alone: "has this extension" is all one can ask
		return nil, p.fail("a schema URN can only be tested with pr")
	}
	for op, name := range opNames {
		if p.keyword(name) {
			value, err := p.value()
			if err != nil {
				return nil, err
			}
			if text, isString := value.(string); isString && path.Leaf().Known && path.Leaf().Type == Boolean {
				isTrue, isFalse := strings.EqualFold(text, "true"), strings.EqualFold(text, "false")
				if !p.o.StringBooleans || !isTrue && !isFalse {
					return nil, p.fail("%s is a boolean: compare it with true or false", path)
				}
				value = isTrue
			}
			return Compare{Path: path, Op: Op(op), Value: value}, nil
		}
	}
	return nil, p.fail("expected an operator at offset %d", p.pos)
}

// value parses a JSON string, a number, true, false or null
func (p *parser) value() (any, error) {
	p.space()
	switch {
	case p.keyword("true"):
		return true, nil
	case p.keyword("false"):
		return false, nil
	case p.keyword("null"):
		return nil, nil
	case p.peek() == '"':
		end := p.pos + 1
		for end < len(p.s) && p.s[end] != '"' {
			if p.s[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(p.s) {
			return nil, p.fail("unterminated string at offset %d", p.pos)
		}
		s, ok := unquote(p.s[p.pos+1 : end])
		if !ok {
			return nil, p.fail("invalid string at offset %d", p.pos)
		}
		p.pos = end + 1
		return s, nil
	}
	end := p.pos
	for end < len(p.s) && strings.IndexByte("+-.eE0123456789", p.s[end]) >= 0 {
		end++
	}
	text := p.s[p.pos:end]
	if n, ok := number.Parse(text); ok && n != math.Inf(1) && n != math.Inf(-1) {
		p.pos = end
		return n, nil
	}
	return nil, p.fail("expected a value at offset %d", p.pos)
}

// unquote decodes the inside of a filter string. JSON escapes are decoded.
// A backslash that starts no escape is kept as it is, so "DOMAIN\user"
// written without doubling the backslash still means what the client meant
// (v1.3.0 settled this; Entra ID does not escape filter values). A raw
// control character is refused.
func unquote(in string) (string, bool) {
	if !strings.ContainsAny(in, "\\") {
		for i := 0; i < len(in); i++ {
			if in[i] < 0x20 {
				return "", false
			}
		}
		return in, true
	}
	var out strings.Builder
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c < 0x20 {
			return "", false
		}
		if c != '\\' || i+1 >= len(in) {
			out.WriteByte(c)
			continue
		}
		i++
		switch in[i] {
		case '"', '\\', '/':
			out.WriteByte(in[i])
		case 'b':
			out.WriteByte('\b')
		case 'f':
			out.WriteByte('\f')
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 't':
			out.WriteByte('\t')
		case 'u':
			r, ok := escaped(in[i-1:])
			if !ok {
				out.WriteString(`\u`)
				continue
			}
			i += 4
			if low, ok := escaped(in[i+1:]); ok && utf16.DecodeRune(r, low) != utf8.RuneError {
				r = utf16.DecodeRune(r, low) // two escapes for one character
				i += 6
			}
			out.WriteRune(r) // half of a pair becomes U+FFFD
		default: // not an escape: keep the backslash
			out.WriteByte('\\')
			out.WriteByte(in[i])
		}
	}
	return out.String(), true
}

// escaped reads the \uXXXX a text begins with
func escaped(s string) (rune, bool) {
	if len(s) < 6 || s[:2] != `\u` {
		return 0, false
	}
	r, err := strconv.ParseUint(s[2:6], 16, 32)
	return rune(r), err == nil
}

func isNameChar(c byte) bool {
	return c == '_' || c == '-' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isName(s string) bool {
	if s == "$ref" {
		return true
	}
	if s == "" || (s[0] < 'a' || s[0] > 'z') && (s[0] < 'A' || s[0] > 'Z') {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isNameChar(s[i]) || s[i] == '$' {
			return false
		}
	}
	return true
}

// path scans and binds one attribute path. With a parent it is a
// sub-attribute of the parent's attribute, as inside a value filter.
// allowBare lets a schema URN stand alone, as a PATCH path may.
func (p *parser) path(parent *AttrPath, allowBare bool) (AttrPath, error) {
	p.space()
	start := p.pos
	for p.pos < len(p.s) && (isNameChar(p.s[p.pos]) || p.s[p.pos] == '.' || p.s[p.pos] == ':') {
		p.pos++
	}
	text := p.s[start:p.pos]
	if parent != nil {
		if !isName(text) {
			return AttrPath{}, p.fail("invalid sub-attribute %q", text)
		}
		out := *parent
		out.Sub, out.SubAttr = text, AttrInfo{}
		if p.o.Type != nil && parent.Attr.Known {
			if _, sub, ok := p.o.Type.Lookup(parent.Schema, parent.Name, text); ok {
				out.Sub, out.SubAttr = sub.Name, sub.Info()
			}
		}
		return out, p.check(out, parent.Attr.Known && !out.SubAttr.Known)
	}
	var out AttrPath
	rest, known := text, false
	if len(text) > 4 && strings.EqualFold(text[:4], "urn:") {
		out.Schema, rest, known = p.o.Type.splitURN(text)
	}
	if rest == "" && out.Schema != "" && allowBare && !strings.HasSuffix(text, ":") { // a colon announces a name
		return out, p.bind(&out)
	}
	name, sub, hasSub := strings.Cut(rest, ".")
	if !isName(name) || hasSub && !isName(sub) {
		if allowBare && !known && !p.o.Target && rest != text && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			// "urn:acme:hr:1.0" ends in a version: no attribute, so the URN of
			// an extension that is not registered. A PATCH looks at the value
			// and the resource first; see internal/patch.
			out.Schema = text
			return out, p.bind(&out)
		}
		return AttrPath{}, p.fail("invalid attribute path %q", text)
	}
	out.Name, out.Sub = name, sub
	return out, p.bind(&out)
}

// bind resolves a path against the schema and applies the two rules that
// hold for every reader of a path: an unknown attribute is an error only in
// strict mode, and an attribute that is never returned cannot be named.
func (p *parser) bind(out *AttrPath) error {
	t := p.o.Type
	if t == nil {
		out.Untyped = true
		return nil
	}
	if s := t.SchemaFor(out.Schema); s != nil {
		if out.Schema = s.ID; s == t.Schema {
			out.Schema = ""
		}
	}
	if out.Name == "" {
		return p.check(*out, t.SchemaFor(out.Schema) == nil || out.Schema == "")
	}
	attr, subAttr, ok := t.Lookup(out.Schema, out.Name, out.Sub)
	if attr != nil {
		out.Attr, out.Name = attr.Info(), attr.Name
	}
	if subAttr != nil {
		out.SubAttr, out.Sub = subAttr.Info(), subAttr.Name
	}
	return p.check(*out, !ok)
}

func (p *parser) check(path AttrPath, unknown bool) error {
	if unknown && p.o.Strict {
		return p.fail("unknown attribute %q", path.String())
	}
	if p.target {
		return nil
	}
	hidden := path.Attr.Known && path.Attr.Returned == ReturnedNever || path.SubAttr.Known && path.SubAttr.Returned == ReturnedNever
	if path.Sub == "" && p.o.Type != nil { // a complex attribute alone compares and sorts by its value
		_, value, _ := p.o.Type.Lookup(path.Schema, path.Name, "value")
		hidden = hidden || value != nil && value.Returned == ReturnedNever
	}
	if hidden {
		return p.fail("attribute %q cannot be used in a filter or a path", path.Name)
	}
	return nil
}
