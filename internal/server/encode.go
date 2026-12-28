package server

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// encode writes an answer as json.Marshal does, but for one thing: the $ref
// of an object comes last. Sorted by name it would be the first, and
// Newtonsoft.Json, which .NET clients use, refuses an object that starts with
// $ref and has more in it: to it, that is a pointer to another object.
func encode(v any) ([]byte, error) {
	var out bytes.Buffer
	err := encoder{&out, json.NewEncoder(&out)}.value(v)
	return out.Bytes(), err
}

type encoder struct {
	out  *bytes.Buffer
	json *json.Encoder // writes to out
}

func (e encoder) value(v any) error {
	switch x := v.(type) {
	case map[string]any:
		if x == nil {
			break
		}
		names := make([]string, 0, len(x))
		for name := range x {
			names = append(names, name)
		}
		slices.SortFunc(names, func(a, b string) int {
			switch {
			case a == "$ref":
				return 1
			case b == "$ref":
				return -1
			}
			return strings.Compare(a, b)
		})
		e.out.WriteByte('{')
		for i, name := range names {
			if i > 0 {
				e.out.WriteByte(',')
			}
			if err := e.plain(name); err != nil {
				return err
			}
			e.out.WriteByte(':')
			if err := e.value(x[name]); err != nil {
				return err
			}
		}
		e.out.WriteByte('}')
		return nil
	case []any:
		if x == nil {
			break
		}
		e.out.WriteByte('[')
		for i, one := range x {
			if i > 0 {
				e.out.WriteByte(',')
			}
			if err := e.value(one); err != nil {
				return err
			}
		}
		e.out.WriteByte(']')
		return nil
	case json.RawMessage: // an extension as the store has it: opened for a manager's $ref alone
		if !bytes.Contains(x, []byte(`"$ref"`)) {
			break
		}
		var inner any
		whole := json.NewDecoder(bytes.NewReader(x))
		whole.UseNumber()
		if whole.Decode(&inner) == nil {
			return e.value(inner)
		}
	}
	return e.plain(v)
}

func (e encoder) plain(v any) error {
	if err := e.json.Encode(v); err != nil {
		return err
	}
	e.out.Truncate(e.out.Len() - 1) // the line break Encode adds
	return nil
}
