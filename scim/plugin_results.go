package scim

import "context"

// The helpers below are the gateway's only way to read resources from a
// plugin. They make results the server can rely on: a plugin that returns no
// resource and no error, a common Go way to say "not found", gets 404 rather
// than a nil dereference, and lists carry no nil entries.

// getUser reads one user from a plugin
func getUser(ctx context.Context, p PluginGetter, id string) (*User, error) {
	user, err := p.GetUser(ctx, id, nil)
	if err == nil && user == nil {
		return nil, ErrNotFound("User", id)
	}
	return user, err
}

// getGroup reads one group from a plugin
func getGroup(ctx context.Context, p PluginGetter, id string) (*Group, error) {
	group, err := p.GetGroup(ctx, id, nil)
	if err == nil && group == nil {
		return nil, ErrNotFound("Group", id)
	}
	return group, err
}

// listUsers lists users through a plugin
func listUsers(ctx context.Context, p PluginGetter, params QueryParams) (*ListResponse[*User], error) {
	response, err := p.GetUsers(ctx, params)
	if err != nil {
		return nil, err
	}
	return wellFormedList(response), nil
}

// listGroups lists groups through a plugin
func listGroups(ctx context.Context, p PluginGetter, params QueryParams) (*ListResponse[*Group], error) {
	response, err := p.GetGroups(ctx, params)
	if err != nil {
		return nil, err
	}
	return wellFormedList(response), nil
}

// wellFormedList returns a copy of a plugin's list without nil entries and
// with the ListResponse schema, which a plugin may leave out. A nil list is
// empty.
func wellFormedList[T any](response *ListResponse[*T]) *ListResponse[*T] {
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
	if dropped := len(list.Resources) - len(resources); dropped > 0 && list.ItemsPerPage >= dropped {
		list.ItemsPerPage -= dropped
	}
	list.Resources = resources
	return &list
}
