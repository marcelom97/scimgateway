package scimtest_test

import (
	"net/http"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The contract check, run against the reference backend: the store checks
// and the gateway's write path. The backend tells the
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

// The sequences of clients are for any endpoint. One that serves no groups
// skips those that need them, and replays the rest.
func TestTheSequencesOfClientsNeedOnlyWhatIsServed(t *testing.T) {
	replayed := func(t *testing.T, serve func(b scim.Backend) scim.Backend) (sequences int) {
		scimtest.RunClientFixtures(t, func(t *testing.T) http.Handler {
			h, err := scimgateway.NewHandler(serve(scimtest.NewMemoryBackend().Backend()), auth.None(), scimgateway.Options{BaseURL: "https://scim.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if strings.Contains(t.Name(), ".json") && !t.Skipped() {
					sequences++
				}
			})
			return h
		}, scimtest.ClientOptions{})
		return sequences
	}
	all := replayed(t, func(b scim.Backend) scim.Backend { return b })
	users := replayed(t, func(b scim.Backend) scim.Backend { return scim.Backend{Users: b.Users} })
	groups := replayed(t, func(b scim.Backend) scim.Backend { return scim.Backend{Groups: b.Groups} })
	t.Logf("%d sequences: %d for users alone, %d for groups alone", all, users, groups)
	if names := len(scimtest.ClientFixtureNames()); all != names || users < 15 || users >= all || groups < 5 || groups >= all {
		t.Errorf("of %d sequences: %d replayed for both types, %d for users, %d for groups", names, all, users, groups)
	}
}
