package scim

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
)

// UserReplacer is an optional interface for a plugin. When it is implemented,
// PUT /Users/{id} calls ReplaceUser with the complete new user, whose ID is the
// one from the URL and whose Meta is nil. Return the stored user.
//
// Groups and, when the client sent none, Password hold what GetUser returned
// for the stored user, because the client cannot change groups and GET does not
// return the password. If GetUser hides the password, Password is empty: keep
// the stored one then.
//
// Without it, or when ReplaceUser returns an error made with ErrNotImplemented,
// the gateway applies the replacement through ModifyUser as a PATCH that
// replaces every writable attribute. The resource is never deleted.
type UserReplacer interface {
	ReplaceUser(ctx context.Context, id string, user *User) (*User, error)
}

// GroupReplacer is UserReplacer for groups
type GroupReplacer interface {
	ReplaceGroup(ctx context.Context, id string, group *Group) (*Group, error)
}

// replaceUserResource replaces a user, without ever deleting it. current is the
// user as the plugin returned it before the replacement.
func replaceUserResource(ctx context.Context, logger *slog.Logger, plugin PluginGetter, id string, current, user *User) (*User, error) {
	user.ID = id
	user.Meta = nil

	if replacer, ok := plugin.(UserReplacer); ok {
		replacement := *user
		if current != nil {
			// groups is read-only (RFC 7643 section 4.1.2): keep the stored value
			replacement.Groups = current.Groups
			// GET never returns the password, so a client that reads, edits and
			// puts a user back does not send it. Keep the stored one.
			if replacement.Password == "" {
				replacement.Password = current.Password
			}
		}
		replaced, err := replacer.ReplaceUser(ctx, id, &replacement)
		if !isNotImplemented(err) {
			return replaced, err
		}
	}

	// groups is read-only; a PUT without a password keeps the stored one
	keep := []string{"id", "meta", "groups"}
	if user.Password == "" {
		keep = append(keep, "password")
	}
	patch, err := replacementPatch(current, user, keep...)
	if err != nil {
		return nil, err
	}
	if err := plugin.ModifyUser(ctx, id, patch); err != nil {
		return nil, err
	}
	return getUser(ctx, logger, plugin, id)
}

// replaceGroupResource is replaceUserResource for groups
func replaceGroupResource(ctx context.Context, logger *slog.Logger, plugin PluginGetter, id string, current, group *Group) (*Group, error) {
	group.ID = id
	group.Meta = nil

	if replacer, ok := plugin.(GroupReplacer); ok {
		replaced, err := replacer.ReplaceGroup(ctx, id, group)
		if !isNotImplemented(err) {
			return replaced, err
		}
	}

	patch, err := replacementPatch(current, group, "id", "meta")
	if err != nil {
		return nil, err
	}
	if err := plugin.ModifyGroup(ctx, id, patch); err != nil {
		return nil, err
	}
	return getGroup(ctx, logger, plugin, id)
}

// replacementPatch returns the PATCH request that turns current into
// replacement (RFC 7644 section 3.5.1): every attribute of current that the
// replacement leaves out is removed, complex attributes are removed before they
// are set again so that no old sub-attribute survives, and the replacement's
// attributes are set. Attributes in keep are neither removed nor set: id and
// meta belong to the service provider, and a PUT without a password keeps it.
func replacementPatch(current, replacement any, keep ...string) (*PatchOp, error) {
	currentAttrs, err := attributesOf(current)
	if err != nil {
		return nil, err
	}
	newAttrs, err := attributesOf(replacement)
	if err != nil {
		return nil, err
	}

	kept := func(key string) bool {
		return slices.ContainsFunc(keep, func(k string) bool { return strings.EqualFold(k, key) })
	}
	for key, value := range newAttrs {
		// A missing schemas list would clear the stored one
		if kept(key) || (strings.EqualFold(key, "schemas") && value == nil) {
			delete(newAttrs, key)
		}
	}

	keys := make([]string, 0, len(currentAttrs))
	for key := range currentAttrs {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	patch := &PatchOp{Schemas: []string{SchemaPatchOp}}
	for _, key := range keys {
		if kept(key) || strings.EqualFold(key, "schemas") {
			continue
		}
		_, isComplex := currentAttrs[key].(map[string]any)
		if _, stays := newAttrs[key]; !stays || isComplex {
			patch.Operations = append(patch.Operations, PatchOperation{Op: "remove", Path: key})
		}
	}
	patch.Operations = append(patch.Operations, PatchOperation{Op: "replace", Value: newAttrs})
	return patch, nil
}

// attributesOf returns the JSON attributes of a resource
func attributesOf(resource any) (map[string]any, error) {
	attrs := map[string]any{}
	if resource == nil {
		return attrs, nil
	}
	data, err := json.Marshal(resource)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &attrs); err != nil {
		return nil, err
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	return attrs, nil
}

func isNotImplemented(err error) bool {
	scimErr, ok := asSCIMError(err)
	return ok && scimErr.Status == http.StatusNotImplemented
}
