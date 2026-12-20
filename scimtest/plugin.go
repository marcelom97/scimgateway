package scimtest

import (
	"context"
	"net/http"
	"testing"

	"github.com/marcelom97/scimgateway/plugin"
	"github.com/marcelom97/scimgateway/scim"
)

// TestPlugin checks, as subtests, that a plugin keeps the contract the
// gateway relies on, and then replays the client fixtures (RunClientFixtures)
// against a gateway that serves the plugin. newPlugin is called for each
// check and must return a plugin with no users and no groups.
//
// The contract:
//   - A missing resource is scim.ErrNotFound on get, modify and delete.
//   - userName is unique without case, on create and on a rename through
//     ModifyUser; a taken name is scim.ErrUniqueness.
//   - Created resources get an id.
//   - Returned resources are copies: changing one changes nothing stored.
//   - A PATCH that fails changes nothing, and a PATCH that would leave a
//     user without a valid userName fails, as CreateUser's input would
//     (ModifyUser must enforce CreateUser's rules).
func TestPlugin(t *testing.T, newPlugin func(t *testing.T) plugin.Plugin) {
	t.Helper()
	ctx := context.Background()

	t.Run("missing resources are scim.ErrNotFound", func(t *testing.T) {
		p := newPlugin(t)
		patch := &scim.PatchOp{Schemas: []string{scim.SchemaPatchOp}, Operations: []scim.PatchOperation{{Op: "replace", Path: "displayName", Value: "x"}}}
		_, getUser := p.GetUser(ctx, "no-such-id", nil)
		_, getGroup := p.GetGroup(ctx, "no-such-id", nil)
		for name, err := range map[string]error{
			"GetUser":     getUser,
			"ModifyUser":  p.ModifyUser(ctx, "no-such-id", patch),
			"DeleteUser":  p.DeleteUser(ctx, "no-such-id"),
			"GetGroup":    getGroup,
			"ModifyGroup": p.ModifyGroup(ctx, "no-such-id", patch),
			"DeleteGroup": p.DeleteGroup(ctx, "no-such-id"),
		} {
			if !scim.IsNotFound(err) {
				t.Errorf("%s: %v, want scim.ErrNotFound", name, err)
			}
		}
	})

	t.Run("created resources get an id", func(t *testing.T) {
		p := newPlugin(t)
		user, err := p.CreateUser(ctx, &scim.User{UserName: "alice"})
		if err != nil || user == nil || user.ID == "" {
			t.Fatalf("CreateUser: %+v, %v", user, err)
		}
		group, err := p.CreateGroup(ctx, &scim.Group{DisplayName: "Admins"})
		if err != nil || group == nil || group.ID == "" {
			t.Fatalf("CreateGroup: %+v, %v", group, err)
		}
	})

	t.Run("userName is unique without case", func(t *testing.T) {
		p := newPlugin(t)
		if _, err := p.CreateUser(ctx, &scim.User{UserName: "Alice"}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.CreateUser(ctx, &scim.User{UserName: "alice"}); !scim.IsUniqueness(err) {
			t.Errorf("second create with alice: %v, want scim.ErrUniqueness", err)
		}
		bob, err := p.CreateUser(ctx, &scim.User{UserName: "bob"})
		if err != nil {
			t.Fatal(err)
		}
		rename := &scim.PatchOp{Schemas: []string{scim.SchemaPatchOp}, Operations: []scim.PatchOperation{{Op: "replace", Path: "userName", Value: "ALICE"}}}
		if err := p.ModifyUser(ctx, bob.ID, rename); !scim.IsUniqueness(err) {
			t.Errorf("rename bob to ALICE: %v, want scim.ErrUniqueness", err)
		}
	})

	t.Run("a PATCH cannot leave a user without a userName", func(t *testing.T) {
		p := newPlugin(t)
		user, err := p.CreateUser(ctx, &scim.User{UserName: "erin"})
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range []scim.PatchOperation{
			{Op: "remove", Path: "userName"},
			{Op: "replace", Path: "userName", Value: "   "},
		} {
			patch := &scim.PatchOp{Schemas: []string{scim.SchemaPatchOp}, Operations: []scim.PatchOperation{op}}
			if err := p.ModifyUser(ctx, user.ID, patch); err == nil {
				t.Errorf("%s userName %v: accepted", op.Op, op.Value)
			}
		}
		if got, _ := p.GetUser(ctx, user.ID, nil); got == nil || got.UserName != "erin" {
			t.Errorf("userName = %q after rejected PATCHes, want erin", userNameOf(got))
		}
	})

	t.Run("returned resources are copies", func(t *testing.T) {
		p := newPlugin(t)
		created, err := p.CreateUser(ctx, &scim.User{UserName: "carol", Title: "stored"})
		if err != nil {
			t.Fatal(err)
		}
		created.Title = "changed after create"
		got, err := p.GetUser(ctx, created.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		got.Title = "changed after get"
		listed, err := p.GetUsers(ctx, scim.QueryParams{})
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range listed {
			u.Title = "changed after list"
		}
		if again, _ := p.GetUser(ctx, created.ID, nil); again == nil || again.Title != "stored" {
			t.Errorf("title = %q, want the stored value: the plugin returned its own state", titleOf(again))
		}
	})

	t.Run("a failed PATCH changes nothing", func(t *testing.T) {
		p := newPlugin(t)
		user, err := p.CreateUser(ctx, &scim.User{UserName: "dave", Title: "before"})
		if err != nil {
			t.Fatal(err)
		}
		err = p.ModifyUser(ctx, user.ID, &scim.PatchOp{Schemas: []string{scim.SchemaPatchOp}, Operations: []scim.PatchOperation{
			{Op: "replace", Path: "title", Value: "after"},
			{Op: "replace", Path: "emails[", Value: "x"},
		}})
		if err == nil {
			t.Fatal("an invalid PATCH succeeded")
		}
		if got, _ := p.GetUser(ctx, user.ID, nil); got == nil || got.Title != "before" {
			t.Errorf("title = %q after a failed PATCH, want before", titleOf(got))
		}
	})

	t.Run("client fixtures", func(t *testing.T) {
		RunClientFixtures(t, func(t *testing.T) http.Handler {
			return gatewayFor(t, newPlugin(t))
		}, ClientOptions{Prefix: "/" + newPlugin(t).Name()})
	})
}

// gatewayFor serves a plugin without authentication, as the gateway does at
// /{plugin}/. It is built from packages scim and plugin rather than the
// gateway, so that the gateway's own tests can use this package.
func gatewayFor(t *testing.T, p plugin.Plugin) http.Handler {
	t.Helper()
	manager := plugin.NewManager()
	manager.RegisterWithAuthenticator(p, nil)
	return scim.NewServer("http://localhost", plugin.NewAdaptedManager(manager))
}

func titleOf(u *scim.User) string {
	if u == nil {
		return "<no user>"
	}
	return u.Title
}

func userNameOf(u *scim.User) string {
	if u == nil {
		return "<no user>"
	}
	return u.UserName
}
