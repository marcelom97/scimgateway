package scim

import (
	"math"
	"testing"
)

func TestPaginationDoesNotOverflow(t *testing.T) {
	items := []int{1, 2, 3}

	cases := []struct {
		name              string
		startIndex, count int
		want              int
	}{
		{"huge count", 2, math.MaxInt, 2},
		{"huge startIndex", math.MaxInt, 10, 0},
		{"huge both", math.MaxInt, math.MaxInt, 0},
		{"negative count", 1, -1, 3},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _, _ := ApplyResourcePagination(items, tc.startIndex, tc.count); len(got) != tc.want {
				t.Errorf("ApplyResourcePagination returned %d items, want %d", len(got), tc.want)
			}
			if got, _, _ := ApplyPagination(items, tc.startIndex, tc.count); len(got) != tc.want {
				t.Errorf("ApplyPagination returned %d items, want %d", len(got), tc.want)
			}
		})
	}
}
