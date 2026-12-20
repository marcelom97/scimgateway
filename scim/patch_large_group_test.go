package scim

import (
	"fmt"
	"testing"
)

func largeGroup(n int) *Group {
	g := &Group{ID: "g", DisplayName: "G"}
	for i := range n {
		g.Members = append(g.Members, MemberRef{Value: fmt.Sprintf("user-%05d", i)})
	}
	return g
}

// One value-filter removal walks the members once; it re-encoded each
// member as JSON, which made a PATCH on a large group slow per operation
func BenchmarkRemoveMemberByFilterLargeGroup(b *testing.B) {
	patch := &PatchOp{Schemas: []string{SchemaPatchOp}, Operations: []PatchOperation{
		{Op: "remove", Path: `members[value eq "user-10000"]`},
	}}
	for b.Loop() {
		b.StopTimer()
		g := largeGroup(20000)
		b.StartTimer()
		if err := NewPatchProcessor().ApplyPatch(g, patch); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRemoveTenMembersByFilterLargeGroup(b *testing.B) {
	patch := &PatchOp{Schemas: []string{SchemaPatchOp}}
	for i := range 10 {
		patch.Operations = append(patch.Operations, PatchOperation{Op: "remove", Path: fmt.Sprintf(`members[value eq "user-%05d"]`, 1000*i)})
	}
	for b.Loop() {
		b.StopTimer()
		g := largeGroup(20000)
		b.StartTimer()
		if err := NewPatchProcessor().ApplyPatch(g, patch); err != nil {
			b.Fatal(err)
		}
	}
}
