// Package doc holds the one representation of a resource that the engine
// works on, and the codecs between it and the typed structs of package
// scim.
//
// A Doc is the JSON data model keyed by the names the schema uses: string,
// bool, int64, json.Number (a number that is not an int64), []any and
// map[string]any. A DateTime is its RFC 3339 text and binary is base64: the
// attribute's type in the schema, never the Go type, decides how two values
// compare. The common attributes (id, externalId, meta, schemas) are
// entries like any other.
//
// Extension data sits under its schema URN, as json.RawMessage until
// something has a reason to look inside. A PATCH of displayName therefore
// hands an untouched extension back to the store byte for byte: no number
// is reformatted and nothing can fail to re-encode.
//
// Filters, PATCH, the PUT merge, projection, sorting, validation and hashing
// all read this one form, so a rule cannot hold in one reader and fail in
// another. The typed structs keep their role in the API, not in the engine:
// a codec converts at the store boundary and nothing here uses reflection.
package doc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Doc is one resource.
type Doc map[string]any

// ID returns the id, or "".
func (d Doc) ID() string { s, _ := d["id"].(string); return s }

// Version returns meta.version, or "".
func (d Doc) Version() string {
	m, _ := d["meta"].(map[string]any)
	s, _ := m["version"].(string)
	return s
}

// Clone returns a deep copy.
func (d Doc) Clone() Doc {
	out := make(Doc, len(d))
	for k, v := range d {
		out[k] = Copy(v)
	}
	return out
}

// Copy returns a deep copy of a value of the data model.
func Copy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = Copy(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = Copy(e)
		}
		return out
	case json.RawMessage:
		return append(json.RawMessage(nil), x...)
	}
	return v
}

// normalise returns v as the data model, copied: an integer becomes int64,
// any other number stays the json.Number it was read as, and nulls and
// empty containers disappear from objects. RFC 7643 section 2.5 makes null,
// an empty array and an absent attribute the same thing, so the engine
// stores only the last.
//
// With empties set, the members of an object that are null or empty stay
// where they are; see [DecodeChange].
func normalise(v any, empties bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			if n := normalise(e, empties); empties || !Empty(n) {
				out[k] = n
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			if n := normalise(e, false); n != nil { // a value of a list is new: there is nothing in it to take away
				out = append(out, n)
			}
		}
		return out
	}
	return number(v)
}

// number gives a number its one form in the data model
func number(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		return x // 1.5, 1E400, 18446744073709551616: kept as written
	case int:
		return int64(x)
	}
	return v
}

// Compact returns a copy of a value without the nulls and empty members that
// DecodeChange left in it.
func Compact(v any) any { return normalise(v, false) }

// Empty reports whether a value counts as no value: nil, an empty array or
// an empty object. An empty string, false and 0 are values.
func Empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	case json.RawMessage:
		t := bytes.TrimSpace(x)
		return len(t) == 0 || string(t) == "null" || string(t) == "{}"
	}
	return false
}

// IsID reports whether text can be the id of a resource: what a client can
// put into a URL and a store may put into one of its own, or into a file
// name. A part between slashes that is "." or ".." would name something
// else there.
func IsID(text string) bool {
	return text != "" && utf8.ValidString(text) && !strings.ContainsFunc(text, unicode.IsControl) &&
		!slices.ContainsFunc(strings.Split(text, "/"), func(part string) bool { return part == "." || part == ".." })
}

// Unchanged reports whether a resource is what it was. It is Equal, but for
// a text that is empty, and an object that holds nothing else: they are no
// value, as they are none in the typed structs a store is given. In an
// extension they are: that is stored as it was sent.
func Unchanged(a, b Doc) bool {
	core := func(d Doc) (map[string]any, map[string]any) {
		attributes, extensions := map[string]any{}, map[string]any{}
		for k, v := range d {
			if len(k) > 4 && strings.EqualFold(k[:4], "urn:") {
				extensions[k] = v
			} else {
				attributes[k] = v
			}
		}
		return attributes, extensions
	}
	aCore, aRest := core(a)
	bCore, bRest := core(b)
	return equal(aCore, bCore, true) && equal(aRest, bRest, false)
}

// blank reports whether a value is none to Unchanged
func blank(v any) bool {
	if obj, ok := v.(map[string]any); ok {
		for _, inside := range obj {
			if !blank(inside) {
				return false
			}
		}
		return true
	}
	return v == nil || v == ""
}

// Equal compares two values of the data model. Raw extension data compares
// by its bytes first and by its content otherwise.
func Equal(a, b any) bool { return equal(a, b, false) }

func equal(a, b any, blanks bool) bool {
	if d, ok := a.(Doc); ok {
		a = map[string]any(d)
	}
	if d, ok := b.(Doc); ok {
		b = map[string]any(d)
	}
	ra, aRaw := a.(json.RawMessage)
	rb, bRaw := b.(json.RawMessage)
	if aRaw || bRaw {
		if aRaw && bRaw && bytes.Equal(ra, rb) {
			return true
		}
		if aRaw {
			a, _ = Decode(ra)
		}
		if bRaw {
			b, _ = Decode(rb)
		}
	}
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || !blanks && len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, has := y[k]
			if has && !equal(v, w, blanks) || !has && (!blanks || !blank(v)) {
				return false
			}
		}
		for k, w := range y {
			if _, has := x[k]; !has && (!blanks || !blank(w)) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !equal(x[i], y[i], blanks) {
				return false
			}
		}
		return true
	case json.Number:
		y, ok := b.(json.Number)
		return ok && x == y
	}
	return a == b
}

// Lookup returns the value of key in m, matching the name without case when
// the exact spelling is not there. Docs built by the codecs and the decoder
// use the schema's spelling, so the first lookup hits.
func Lookup(m map[string]any, key string) (any, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// Extension returns the object stored under an extension URN, decoded. The
// raw form is decoded here, on first use, and the decoded form replaces it
// in m, which must therefore be the caller's own map.
func Extension(m map[string]any, urn string) (map[string]any, bool) {
	for key, v := range m {
		if !strings.EqualFold(key, urn) {
			continue
		}
		if raw, isRaw := v.(json.RawMessage); isRaw {
			decoded, err := Decode(raw)
			if err != nil {
				return nil, false
			}
			v = decoded
			m[key] = v
		}
		ext, ok := v.(map[string]any)
		return ext, ok
	}
	return nil, false
}

// Decode parses exactly one JSON value into the data model. Anything after
// the value is an error, as it was in v1.
func Decode(data []byte) (any, error) { return decode(data, false) }

// DecodeChange is Decode for the value of a PATCH operation. In a resource a
// null member is one that is not there. In a change it is an instruction: it
// takes away the value that is stored (RFC 7643 section 2.5). So here the
// null, [] and {} members of objects stay, for who applies the change.
func DecodeChange(data []byte) (any, error) { return decode(data, true) }

func decode(data []byte, empties bool) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected content after the JSON value")
	}
	return tidy(v, empties), nil
}

// DecodeObject reads the body of a POST or PUT: one JSON object. A member
// that is named without a value, such as null or an empty list, is nil.
// Further inside, such members are not there, except in the object of a core
// schema: its members are those of the resource.
func DecodeObject(data []byte) (map[string]any, error) {
	v, err := DecodeChange(data)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return tidyResource(m), nil
}

func tidyResource(m map[string]any) map[string]any {
	const core = "urn:ietf:params:scim:schemas:core:2.0:"
	for key, v := range m {
		if inside, isObject := v.(map[string]any); isObject && len(key) > len(core) && strings.EqualFold(key[:len(core)], core) {
			m[key] = tidyResource(inside)
		} else {
			m[key] = tidy(v, false)
		}
		if Empty(m[key]) {
			m[key] = nil
		}
	}
	return m
}

// tidy is normalise in place, for a value that was decoded just now and that
// nobody else has: a copy would double what a large body takes.
func tidy(v any, empties bool) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if n := tidy(e, empties); empties || !Empty(n) {
				x[k] = n
			} else {
				delete(x, k)
			}
		}
		return x
	case []any:
		out := x[:0]
		for _, e := range x {
			if n := tidy(e, false); n != nil { // a value of a list is new: there is nothing in it to take away
				out = append(out, n)
			}
		}
		clear(x[len(out):])
		return out
	}
	return number(v)
}

// Values counts the values of a JSON text without decoding it: objects,
// lists and what they hold, but no names. Of a text that is no JSON it says
// something, and the decoder refuses it.
func Values(data []byte) int {
	n, last := 1, byte(0) // the text itself, and the last character outside strings and space
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '"':
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
		case ',', '{', '[': // each has a value behind it
			n++
		case '}', ']':
			if last == '{' || last == '[' { // but for these
				n--
			}
		}
		last = c
	}
	return n
}

// ContentVersion returns a version token computed from the content of a
// resource: one encoding pass, hashed. It leaves out meta.version and
// meta.location, which are not content, so it does not depend on the base
// URL or on gateway defaults, which made v1's ETags change with releases.
// A password is not in a Doc that came from a store at all.
//
// The gateway never calls this for a store: a store that has no version of
// its own calls it through inmem.ContentVersion, on the whole resource.
func ContentVersion(d Doc) string {
	c := make(map[string]any, len(d))
	for k, v := range d {
		c[k] = v
	}
	if meta, ok := c["meta"].(map[string]any); ok {
		m := make(map[string]any, len(meta))
		for k, v := range meta {
			if k != "version" && k != "location" {
				m[k] = v
			}
		}
		c["meta"] = m
	}
	data, _ := json.Marshal(c) // map keys are written in sorted order
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}
