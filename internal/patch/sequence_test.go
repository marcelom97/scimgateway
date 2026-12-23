package patch_test

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/patch"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/scim"
)

const hr = "urn:acme:params:scim:schemas:extension:hr:2.0:User"

func hrType() *scim.ResourceType {
	t := scim.UserType()
	t.Extensions = append(t.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: hr, Name: "HR", Attributes: []*scim.Attribute{
		{Name: "tags", Type: scim.String, MultiValued: true},
	}}})
	return t
}

// Operations in one PATCH do what they do in a PATCH each. The engine keeps
// an index of a list between operations, and nothing may change the list
// behind its back.
func TestOneRequestOrMany(t *testing.T) {
	typ := hrType()
	ops := []string{
		`{"op":"add","path":"emails","value":[{"value":"a@x","type":"work"},{"value":"b@x","type":"home"}]}`,
		`{"op":"add","path":"emails","value":[{"value":"A@x","type":"work","display":"A"}]}`,
		`{"op":"add","path":"emails","value":{"value":"b@x","type":"home","primary":true}}`,
		`{"op":"add","value":{"emails":[{"value":"c@x","primary":true}]}}`,
		`{"op":"replace","path":"emails","value":[{"value":"b@x","type":"home"}]}`,
		`{"op":"replace","path":"emails[type eq \"work\"].value","value":"c@x"}`,
		`{"op":"replace","path":"emails[type eq \"home\"].type","value":"work"}`,
		`{"op":"remove","path":"emails[value eq \"a@x\"]"}`,
		`{"op":"remove","path":"emails[value eq \"b@x\" or value eq \"c@x\"]"}`,
		`{"op":"remove","path":"emails","value":[{"value":"b@x"}]}`,
		`{"op":"remove","path":"emails"}`,
		`{"op":"add","path":"addresses","value":[{"type":"work","locality":"L","primary":true}]}`,
		`{"op":"add","path":"addresses","value":[{"type":"work","locality":"L"}]}`,
		`{"op":"add","path":"addresses","value":[{"type":"home","locality":"M","primary":true}]}`,
		`{"op":"add","path":"addresses","value":[{"type":"home","locality":"M","primary":false}]}`,
		`{"op":"add","path":"` + hr + `:tags","value":["a","b"]}`,
		`{"op":"add","path":"` + hr + `:tags","value":["b","c"]}`,
		`{"op":"remove","path":"` + hr + `:tags","value":["a"]}`,
		`{"op":"remove","path":"` + hr + `"}`,
		`{"op":"replace","value":{"` + hr + `":null}}`,
		`{"op":"add","path":"urn:x:y:User:color","value":"red"}`, // no schema: the first spelling stays
		`{"op":"replace","path":"urn:x:y:USER:Color","value":"blue"}`,
		`{"op":"replace","value":{"urn:X:y:User":{"COLOR":"green","size":"1"}}}`,
		`{"op":"remove","path":"urn:x:y:User:Color"}`,
		`{"op":"remove","path":"urn:x:y:user"}`,
	}
	random := rand.New(rand.NewSource(1))
	for range 3000 {
		chosen := make([]string, 2+random.Intn(5))
		many := user()
		for i := range chosen {
			chosen[i] = ops[random.Intn(len(ops))]
			next, err := apply(typ, quirk.Tolerant, many, chosen[i])
			if err != nil {
				t.Fatalf("%s: %v", chosen[i], err)
			}
			many = next
		}
		one, err := applySafely(typ, user(), strings.Join(chosen, ","))
		if err != nil || !reflect.DeepEqual(plainJSON(one), plainJSON(many)) {
			t.Fatalf("%s\nas one request: %v %v\nas %d: %v", strings.Join(chosen, "\n"), plainJSON(one), err, len(chosen), plainJSON(many))
		}
	}
}

// applySafely is apply with a panic as an error
func applySafely(typ *scim.ResourceType, cur doc.Doc, ops string) (d doc.Doc, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return apply(typ, quirk.Tolerant, cur, ops)
}

func plainJSON(d doc.Doc) (v map[string]any) {
	data, _ := json.Marshal(d)
	_ = json.Unmarshal(data, &v)
	return v
}

// The time a request takes grows with what it holds, not with its square.
// The sizes are above the default limits, so that a squared loop takes
// seconds here and the others a fraction of one.
func TestLargeRequests(t *testing.T) {
	const n = 25_000
	object := func(key string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `,"`+key+`":"v"`, i)
		}
		return "{" + b.String()[1:] + "}"
	}
	members := make([]any, n)
	var removes, listed strings.Builder
	for i := range members {
		members[i] = map[string]any{"value": fmt.Sprintf("m%d", i)}
		if i%10 == 0 {
			fmt.Fprintf(&removes, `,{"op":"remove","path":"members[value eq \"m%d\"]"}`, i)
			fmt.Fprintf(&listed, `,{"op":"remove","path":"members","value":[{"value":"m%d"}]}`, i)
		}
	}
	nothing := strings.ReplaceAll(object("X%d"), `"v"`, "null")
	stored := user()
	stored[hr] = json.RawMessage(`{"box":` + object("x%d") + `}`)
	large := doc.Doc{"id": "g", "displayName": "g", "members": members}
	core := scim.SchemaUser
	for _, c := range []struct {
		name string
		typ  *scim.ResourceType
		cur  doc.Doc
		ops  string
	}{
		{"names no schema has", scim.UserType(), user(), `{"op":"replace","value":` + object("x%d") + `}`},
		{"names under the core URN", scim.UserType(), user(), `{"op":"replace","value":` + object(core+":x%d") + `}`},
		{"names in an object of the core URN", scim.UserType(), user(), `{"op":"replace","value":{"` + core + `":` + object("x%d") + `}}`},
		{"names in a registered extension", hrType(), user(), `{"op":"replace","path":"` + hr + `","value":` + object("x%d") + `}`},
		{"names in an extension that is not registered", scim.UserType(), user(), `{"op":"replace","path":"` + hr + `","value":` + object("x%d") + `}`},
		{"extensions", scim.UserType(), user(), `{"op":"replace","value":` + strings.ReplaceAll(object("urn:x%d:User"), `"v"`, `{"a":"b"}`) + `}`},
		{"attributes of many extensions", scim.UserType(), user(), `{"op":"replace","value":` + object("urn:x%d:User:a") + `}`},
		{"parts of a stored object to take away", scim.UserType(), stored, `{"op":"replace","path":"` + hr + `:box","value":` + nothing + `}`},
		{"removes of one member each", scim.GroupType(), large, removes.String()[1:]},
		{"removes of one member each, as a list", scim.GroupType(), large, listed.String()[1:]},
	} {
		o := patch.Options{Type: c.typ, Quirks: quirk.Tolerant, MaxOperations: n, MaxValues: n}
		start := time.Now()
		ops, err := patch.Decode(body(c.ops), o)
		if err == nil {
			_, err = patch.Apply(c.cur, ops, o)
		}
		took := time.Since(start)
		t.Logf("%s: %s", c.name, took.Round(time.Millisecond))
		if err != nil || took > time.Second {
			t.Errorf("%s: %v after %s", c.name, err, took)
		}
	}
}
