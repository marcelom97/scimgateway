// Package testutil provides test utilities for the scimgateway project.
// This package is internal and not part of the public API.
package testutil

import "github.com/marcelom97/scimgateway/scimtest"

// MemoryPlugin is the public in-memory plugin of package scimtest
type MemoryPlugin = scimtest.MemoryPlugin

// NewMemoryPlugin creates an in-memory plugin
func NewMemoryPlugin(name string) *MemoryPlugin {
	return scimtest.NewMemoryPlugin(name)
}
