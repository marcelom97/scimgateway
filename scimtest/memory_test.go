package scimtest_test

import (
	"testing"

	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The contract check, run against the reference backend: the store checks,
// the gateway's write path, and the client fixtures. The backend tells the
// kit how to try a password, so the kit can also check that one is kept.
func TestTheMemoryBackendKeepsTheContract(t *testing.T) {
	var b *scimtest.MemoryBackend
	scimtest.TestBackend(t,
		func(*testing.T) scim.Backend { b = scimtest.NewMemoryBackend(); return b.Backend() },
		scimtest.VerifyPassword(func(id, password string) bool { return b.CheckPassword(id, password) }))
}

// A users-only backend is a Backend without Groups: no stubs, and the kit
// checks only what is there.
func TestAUsersOnlyBackendKeepsTheContract(t *testing.T) {
	var b *scimtest.MemoryBackend
	scimtest.TestBackend(t,
		func(*testing.T) scim.Backend { b = scimtest.NewMemoryBackend(); return scim.Backend{Users: b.Users} },
		scimtest.VerifyPassword(func(id, password string) bool { return b.CheckPassword(id, password) }))
}
