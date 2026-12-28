package server

import (
	"encoding/json"
	"testing"
)

func decoded(t *testing.T, text string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestEncodeWritesRefLast(t *testing.T) {
	for _, c := range []struct {
		name string
		in   any
		want string
	}{
		{"a member", decoded(t, `{"value":"1","$ref":"r","type":"User"}`), `{"type":"User","value":"1","$ref":"r"}`},
		{"a $ref alone", decoded(t, `{"$ref":"r"}`), `{"$ref":"r"}`},
		{"one in another", decoded(t, `{"$ref":"r","a":{"$ref":"s","b":[1]}}`), `{"a":{"b":[1],"$ref":"s"},"$ref":"r"}`},
		{"deep in lists", decoded(t, `{"a":[1,[{"b":2,"$ref":"r"}]],"c":null}`), `{"a":[1,[{"b":2,"$ref":"r"}]],"c":null}`},
		{"an extension as stored", json.RawMessage(`{"manager":{"$ref":"r","value":"1"},"n":12345678901234567890.10,"e":"","l":[],"z":null}`), `{"e":"","l":[],"manager":{"value":"1","$ref":"r"},"n":12345678901234567890.10,"z":null}`},
	} {
		if got, err := encode(c.in); err != nil || string(got) != c.want {
			t.Errorf("%s: %s (%v), want %s", c.name, got, err, c.want)
		}
	}
}

// Everything else is what json.Marshal writes
func TestEncodeAsMarshal(t *testing.T) {
	for _, v := range []any{
		nil, true, "", "<a & b>\u2028\xff\"\\", int64(9007199254740993), json.Number("1.50"), []string{"b", "a"}, []string(nil),
		map[string]any(nil), map[string]any{}, []any(nil), []any{}, struct {
			B, A int
			C    string `json:"$c,omitempty"`
		}{B: 1},
		decoded(t, `{"b":[1.5,{"z":null,"a":"<"}],"a":{"é":1,"B":2,"$a":3,"<":4},"":5}`),
		map[string]any{"list": []any{[]string{"x"}, json.RawMessage(` { "z" : 1, "a" : "<" } `), nil}},
		json.RawMessage(`{"z":1,"a":[ ]}`), json.RawMessage(nil), json.RawMessage(`null`),
	} {
		want, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := encode(v); err != nil || string(got) != string(want) {
			t.Errorf("%#v: %s (%v), json.Marshal writes %s", v, got, err, want)
		}
	}
	for name, v := range map[string]any{
		"a function":                   func() {},
		"one in an object":             map[string]any{"a": func() {}},
		"one in a list":                []any{func() {}},
		"an extension that is no JSON": map[string]any{"a": json.RawMessage(`{"$ref"`)},
	} {
		if got, err := encode(v); err == nil {
			t.Errorf("%s was encoded: %s", name, got)
		}
	}
}
