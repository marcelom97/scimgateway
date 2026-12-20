package scim

import (
	"context"
	"log/slog"
)

// The helpers below are the gateway's only way to read resources from a
// plugin. They make results the server can rely on: a plugin that returns no
// resource and no error, a common Go way to say "not found", gets 404 rather
// than a nil dereference, and lists carry no nil entries.

// getUser reads one user from a plugin
func getUser(ctx context.Context, logger *slog.Logger, p PluginGetter, id string) (*User, error) {
	user, err := p.GetUser(ctx, id, nil)
	if err == nil && user == nil {
		warnNoResource(logger, "GetUser", id)
		return nil, ErrNotFound("User", id)
	}
	return user, err
}

// getGroup reads one group from a plugin
func getGroup(ctx context.Context, logger *slog.Logger, p PluginGetter, id string) (*Group, error) {
	group, err := p.GetGroup(ctx, id, nil)
	if err == nil && group == nil {
		warnNoResource(logger, "GetGroup", id)
		return nil, ErrNotFound("Group", id)
	}
	return group, err
}

// listUsers lists users through a plugin
func listUsers(ctx context.Context, logger *slog.Logger, p PluginGetter, params QueryParams) (*ListResponse[*User], error) {
	response, err := p.GetUsers(ctx, params)
	if err != nil {
		return nil, err
	}
	return wellFormedList(logger, "users", response), nil
}

// listGroups lists groups through a plugin
func listGroups(ctx context.Context, logger *slog.Logger, p PluginGetter, params QueryParams) (*ListResponse[*Group], error) {
	response, err := p.GetGroups(ctx, params)
	if err != nil {
		return nil, err
	}
	return wellFormedList(logger, "groups", response), nil
}

// wellFormedList returns a copy of a plugin's list without nil entries and
// with the ListResponse schema, which a plugin may leave out. A nil list is
// empty.
func wellFormedList[T any](logger *slog.Logger, kind string, response *ListResponse[*T]) *ListResponse[*T] {
	list := ListResponse[*T]{}
	if response != nil {
		list = *response
	}
	list.Schemas = []string{SchemaListResponse}
	resources := make([]*T, 0, len(list.Resources))
	for _, resource := range list.Resources {
		if resource != nil {
			resources = append(resources, resource)
		}
	}
	if dropped := len(list.Resources) - len(resources); dropped > 0 {
		logger.Warn("plugin returned a list with nil entries; they are left out, but totalResults still counts them",
			"resources", kind, "nil_entries", dropped)
		if list.ItemsPerPage >= dropped {
			list.ItemsPerPage -= dropped
		}
	}
	list.Resources = resources
	return &list
}

// warnNoResource logs a plugin that returned neither a resource nor an error
func warnNoResource(logger *slog.Logger, method, id string) {
	logger.Warn("plugin returned no resource and no error; the client gets 404. Return scim.ErrNotFound for a missing resource",
		"method", method, "id", id)
}
