package doc_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
)

// random writes a JSON value with space, escapes and empty values in it, and
// returns how many values it wrote
func random(r *rand.Rand, b *strings.Builder, depth int) (n int) {
	space := func() { b.WriteString([]string{"", "", " ", "\n\t"}[r.IntN(4)]) }
	space()
	defer space()
	kind := r.IntN(9)
	if depth == 0 {
		kind = r.IntN(7)
	}
	switch kind {
	case 7, 8:
		open, end := "[", "]"
		if kind == 8 {
			open, end = "{", "}"
		}
		b.WriteString(open)
		space()
		n = 1
		for i := range r.IntN(4) {
			if i > 0 {
				b.WriteByte(',')
			}
			if kind == 8 {
				fmt.Fprintf(b, `"k%d,{\"" :`, i)
			}
			n += random(r, b, depth-1)
		}
		b.WriteString(end)
		return n
	default:
		b.WriteString([]string{"null", "[]", "{ }", `"a,[{\\\"}"`, `""`, "12", "1.5"}[kind])
		return 1
	}
}

func TestValuesAreCountedWithoutDecoding(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 5000 {
		var b strings.Builder
		want := random(r, &b, 5)
		if !json.Valid([]byte(b.String())) {
			t.Fatalf("the test wrote no JSON: %s", b.String())
		}
		if got := doc.Values([]byte(b.String())); got != want {
			t.Fatalf("%d values, want %d: %s", got, want, b.String())
		}
	}
	for _, broken := range []string{"", `"`, `"\`, `"\"`, `}`, `]]]]`, `{`, `,`} { // it must only end
		doc.Values([]byte(broken))
	}
}

// What is decoded is tidied where it stands. It must be what a tidy copy is.
func TestDecodingInPlace(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 5000 {
		var b strings.Builder
		random(r, &b, 5)
		var plain any
		dec := json.NewDecoder(strings.NewReader(b.String()))
		dec.UseNumber()
		if err := dec.Decode(&plain); err != nil {
			t.Fatal(err)
		}
		if got, err := doc.Decode([]byte(b.String())); err != nil || fmt.Sprintf("%#v", got) != fmt.Sprintf("%#v", doc.Compact(plain)) {
			t.Fatalf("%s\n got %#v (%v)\nwant %#v", b.String(), got, err, doc.Compact(plain))
		}
		change, err := doc.DecodeChange([]byte(b.String()))
		if err != nil || fmt.Sprintf("%#v", doc.Compact(change)) != fmt.Sprintf("%#v", doc.Compact(plain)) {
			t.Fatalf("%s: as a change %#v (%v)", b.String(), change, err)
		}
	}
	got, err := doc.DecodeObject([]byte(`{"a":null,"b":[null,{}],"c":{"d":null,"e":[]},"f":{"g":null,"h":1},"i":""}`), "")
	if data, _ := json.Marshal(got); err != nil || string(data) != `{"a":null,"b":[{}],"c":null,"f":{"h":1},"i":""}` {
		t.Errorf("%s (%v)", data, err)
	}
	// The members of the core schema's object are those of the resource. The
	// core schema of another type is an extension like any other
	got, err = doc.DecodeObject([]byte(`{"urn:core:User":{"a":null,"b":{"c":null}},"URN:CORE:USER":{"a":[]},"urn:core:Group":{"a":null,"d":1}}`), "urn:core:User")
	if data, _ := json.Marshal(got); err != nil || string(data) != `{"URN:CORE:USER":{"a":null},"urn:core:Group":{"d":1},"urn:core:User":{"a":null,"b":null}}` {
		t.Errorf("%s (%v)", data, err)
	}
	for _, text := range []string{`[]`, `null`, `1`, `{} {}`, `{`, ``} {
		if got, err := doc.DecodeObject([]byte(text), ""); err == nil {
			t.Errorf("%q is read as %v", text, got)
		}
	}
}

// A body is held once: a second tree beside the first doubled the memory of
// a large request
func TestDecodingMakesNoCopy(t *testing.T) {
	body := []byte(`{"x":[` + strings.TrimSuffix(strings.Repeat(`{"a":"b"},`, 50_000), ",") + `]}`)
	cost := func(f func()) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	plain := cost(func() {
		var v any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		_ = dec.Decode(&v)
	})
	if ours := cost(func() { _, _ = doc.DecodeObject(body, "") }); ours > plain+plain/5 {
		t.Errorf("DecodeObject allocates %d KiB, encoding/json %d KiB", ours>>10, plain>>10)
	}
}
