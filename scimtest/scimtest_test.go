package scimtest

import (
	"context"
	"testing"

	"github.com/marcelom97/scimgateway/plugin"
	"github.com/marcelom97/scimgateway/scim"
)

func TestMemoryPluginKeepsTheContract(t *testing.T) {
	TestPlugin(t, func(t *testing.T) plugin.Plugin { return NewMemoryPlugin("memory") })
}

// The known failures stay current: one that starts to pass must be removed
// from KnownClientFailures
func TestKnownClientFailuresStillFail(t *testing.T) {
	for name := range KnownClientFailures() {
		r := &fixtureRunner{t: t, h: gatewayFor(t, NewMemoryPlugin("c")), prefix: "/c"}
		if len(r.run(name, map[string]string{})) == 0 {
			t.Errorf("%s passes now; remove it from KnownClientFailures", name)
		}
	}
}

// ignoringPlugin answers PATCH with success and changes nothing
type ignoringPlugin struct{ *MemoryPlugin }

func (ignoringPlugin) ModifyGroup(ctx context.Context, id string, patch *scim.PatchOp) error {
	return nil
}

// Fixtures that check a PATCH must fail against a plugin that ignores it
func TestFixturesCatchIgnoredGroupPatches(t *testing.T) {
	for _, name := range []string{
		"microsoft-entra/group-members-remove.json",
		"okta/group-rename-patch.json",
		"microsoft-entra/group-patch-displayname.json",
	} {
		r := &fixtureRunner{t: t, h: gatewayFor(t, ignoringPlugin{NewMemoryPlugin("c")}), prefix: "/c"}
		if len(r.run(name, map[string]string{})) == 0 {
			t.Errorf("%s passes against a plugin that ignores PATCH", name)
		}
	}
}

// keepingPlugin answers DELETE with success and deletes nothing
type keepingPlugin struct{ *MemoryPlugin }

func (keepingPlugin) DeleteUser(ctx context.Context, id string) error  { return nil }
func (keepingPlugin) DeleteGroup(ctx context.Context, id string) error { return nil }

// A delete fixture must fail against a plugin that deletes nothing
func TestFixturesCatchIgnoredDeletes(t *testing.T) {
	for _, name := range []string{
		"microsoft-entra/user-delete.json",
		"microsoft-entra/group-delete.json",
		"okta/group-delete.json",
	} {
		r := &fixtureRunner{t: t, h: gatewayFor(t, keepingPlugin{NewMemoryPlugin("c")}), prefix: "/c"}
		if len(r.run(name, map[string]string{})) == 0 {
			t.Errorf("%s passes against a plugin that deletes nothing", name)
		}
	}
}
