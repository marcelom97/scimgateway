package patch_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/patch"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// v1.4.0, measured on a group of 20,000 members: one
// filtered remove 36 ms in ApplyPatch alone (101 ms with its JSON round
// trips), the ETag 34 ms. These measure the same steps on the document.
// Run with -benchtime 100ms; they are orders of magnitude, not a gate.

func bigGroup() *scim.Group {
	g := &scim.Group{ID: "g1", DisplayName: "Everyone", Meta: &scim.Meta{Version: "1"}}
	for i := range 20000 {
		g.Members = append(g.Members, scim.MemberRef{Value: fmt.Sprintf("user-%05d", i), Display: fmt.Sprintf("User %d", i)})
	}
	return g
}

func decode(b *testing.B, ops string) ([]patch.Op, patch.Options) {
	o := patch.Options{Type: scim.GroupType(), Quirks: quirk.Tolerant, MaxOperations: 1000, MaxValues: 10000}
	decoded, err := patch.Decode(body(ops), o)
	if err != nil {
		b.Fatal(err)
	}
	return decoded, o
}

func BenchmarkGroup20k_StructToDocument(b *testing.B) {
	g := bigGroup()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := doc.Groups.From(g); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGroup20k_DocumentToStruct(b *testing.B) {
	d, _ := doc.Groups.From(bigGroup())
	b.ReportAllocs()
	for b.Loop() {
		if _, err := doc.Groups.To(d); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGroup20k_ApplyAddOneMember(b *testing.B) {
	d, _ := doc.Groups.From(bigGroup())
	ops, o := decode(b, `{"op":"add","path":"members","value":[{"value":"new"}]}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := patch.Apply(d, ops, o); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGroup20k_ApplyRemoveByFilter(b *testing.B) {
	d, _ := doc.Groups.From(bigGroup())
	ops, o := decode(b, `{"op":"remove","path":"members[value eq \"user-19999\"]"}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := patch.Apply(d, ops, o); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGroup20k_ContentVersion(b *testing.B) {
	d, _ := doc.Groups.From(bigGroup())
	b.ReportAllocs()
	for b.Loop() {
		doc.ContentVersion(d)
	}
}

// With a member store the group is never loaded: the whole cost in the
// gateway is taking the operations apart.
func BenchmarkMemberStore_SplitAddOneMember(b *testing.B) {
	ops, _ := decode(b, `{"op":"add","path":"members","value":[{"value":"new"}]}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := patch.SplitMembers(ops); err != nil {
			b.Fatal(err)
		}
	}
}

// One operation that adds 4,000 values to a group of 20,000: the first
// version compared each new value with every stored one (531 ms, linear in
// the values, so a 10 MiB body was a core-minute).
// The values are now indexed once per operation, and counted against
// Limits.MaxPatchValues before any is applied.
func BenchmarkGroup20k_ApplyAdd4000Members(b *testing.B) {
	d, _ := doc.Groups.From(bigGroup())
	var members strings.Builder
	for i := range 4000 {
		fmt.Fprintf(&members, `{"value":"new-%d"},`, i)
	}
	ops, o := decode(b, `{"op":"add","path":"members","value":[`+strings.TrimSuffix(members.String(), ",")+`]}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := patch.Apply(d, ops, o); err != nil {
			b.Fatal(err)
		}
	}
}
