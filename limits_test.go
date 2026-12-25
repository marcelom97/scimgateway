package scimgateway

import (
	"testing"
	"time"
)

// COMPATIBILITY.md promises that a default goes down only to fix a
// vulnerability, and the comments of Limits name them. A change of one of
// these numbers is a change for clients.
func TestTheDefaultsOfTheLimits(t *testing.T) {
	want := Limits{
		MaxBodyBytes: 10 << 20, MaxBulkBytes: 1 << 20, MaxBodyValues: 500_000, MaxBulkOperations: 1000,
		MaxPatchOperations: 1000, MaxPatchValues: 10_000, MaxPatchComparisons: 50_000_000,
		MaxPageSize: 1000, DefaultPageSize: 100,
		MaxFilterBytes: 64 << 10, MaxFilterDepth: 64, MaxFilterComparisons: 100, MaxAttributePaths: 100,
		WriteContentionTimeout: 10 * time.Second, BodyReadTimeout: 30 * time.Second,
	}
	if got := (Limits{}).withDefaults(); got != want {
		t.Errorf("the defaults are\n%+v, want\n%+v", got, want)
	}
	negative := Limits{-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1}
	if got := negative.withDefaults(); got != want {
		t.Errorf("a negative limit is not the default:\n%+v", got)
	}
}
