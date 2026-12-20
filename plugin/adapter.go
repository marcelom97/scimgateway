package plugin

import (
	"context"

	"github.com/marcelom97/scimgateway/auth"
	"github.com/marcelom97/scimgateway/scim"
)

// Adapter adapts the plugin interface to the scim.PluginGetter interface
type Adapter struct {
	plugin Plugin
}

// NewAdapter creates a new plugin adapter
func NewAdapter(plugin Plugin) *Adapter {
	return &Adapter{plugin: plugin}
}

// GetUsers implements scim.PluginGetter
// The adapter applies SCIM protocol operations (filtering, pagination, attribute selection)
func (a *Adapter) GetUsers(ctx context.Context, params scim.QueryParams) (*scim.ListResponse[*scim.User], error) {
	// A plugin that filters, sorts and pages itself returns the page as it is
	if querier, ok := a.plugin.(scim.UserQuerier); ok {
		list, err := querier.QueryUsers(ctx, params)
		return completeList(params, list, err)
	}

	// Get raw data from plugin
	users, err := a.plugin.GetUsers(ctx, params)
	if err != nil {
		return nil, err
	}

	// Apply SCIM query operations internally. Attribute selection is left
	// to the server, which computes meta.version on the whole resource first.
	query := params
	query.Attributes, query.ExcludedAttr = nil, nil
	return scim.ProcessListQuery(users, query)
}

// CreateUser implements scim.PluginGetter
func (a *Adapter) CreateUser(ctx context.Context, user *scim.User) (*scim.User, error) {
	return a.plugin.CreateUser(ctx, user)
}

// GetUser implements scim.PluginGetter
func (a *Adapter) GetUser(ctx context.Context, id string, attributes []string) (*scim.User, error) {
	return a.plugin.GetUser(ctx, id, attributes)
}

// ModifyUser implements scim.PluginGetter
func (a *Adapter) ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error {
	return a.plugin.ModifyUser(ctx, id, patch)
}

// DeleteUser implements scim.PluginGetter
func (a *Adapter) DeleteUser(ctx context.Context, id string) error {
	return a.plugin.DeleteUser(ctx, id)
}

// GetGroups implements scim.PluginGetter
// The adapter applies SCIM protocol operations (filtering, pagination, attribute selection)
func (a *Adapter) GetGroups(ctx context.Context, params scim.QueryParams) (*scim.ListResponse[*scim.Group], error) {
	// A plugin that filters, sorts and pages itself returns the page as it is
	if querier, ok := a.plugin.(scim.GroupQuerier); ok {
		list, err := querier.QueryGroups(ctx, params)
		return completeList(params, list, err)
	}

	// Get raw data from plugin
	groups, err := a.plugin.GetGroups(ctx, params)
	if err != nil {
		return nil, err
	}

	// Apply SCIM query operations internally. Attribute selection is left
	// to the server, which computes meta.version on the whole resource first.
	query := params
	query.Attributes, query.ExcludedAttr = nil, nil
	return scim.ProcessListQuery(groups, query)
}

// CreateGroup implements scim.PluginGetter
func (a *Adapter) CreateGroup(ctx context.Context, group *scim.Group) (*scim.Group, error) {
	return a.plugin.CreateGroup(ctx, group)
}

// GetGroup implements scim.PluginGetter
func (a *Adapter) GetGroup(ctx context.Context, id string, attributes []string) (*scim.Group, error) {
	return a.plugin.GetGroup(ctx, id, attributes)
}

// ModifyGroup implements scim.PluginGetter
func (a *Adapter) ModifyGroup(ctx context.Context, id string, patch *scim.PatchOp) error {
	return a.plugin.ModifyGroup(ctx, id, patch)
}

// DeleteGroup implements scim.PluginGetter
func (a *Adapter) DeleteGroup(ctx context.Context, id string) error {
	return a.plugin.DeleteGroup(ctx, id)
}

// AdaptedManager wraps Manager to provide adapted plugins
type AdaptedManager struct {
	manager *Manager
}

// NewAdaptedManager creates a new adapted manager
func NewAdaptedManager(manager *Manager) *AdaptedManager {
	return &AdaptedManager{manager: manager}
}

// Get retrieves an adapted plugin by name
func (am *AdaptedManager) Get(name string) (scim.PluginGetter, bool) {
	plugin, ok := am.manager.Get(name)
	if !ok {
		return nil, false
	}
	return NewAdapter(plugin), true
}

// List returns all registered plugin names
func (am *AdaptedManager) List() []string {
	return am.manager.List()
}

// ReplaceUser implements scim.UserReplacer. It calls the plugin's ReplaceUser
// when the plugin implements scim.UserReplacer; otherwise it reports that it is
// not implemented, and the server replaces the user through ModifyUser.
func (a *Adapter) ReplaceUser(ctx context.Context, id string, user *scim.User) (*scim.User, error) {
	if replacer, ok := a.plugin.(scim.UserReplacer); ok {
		return replacer.ReplaceUser(ctx, id, user)
	}
	return nil, scim.ErrNotImplemented("ReplaceUser")
}

// ReplaceGroup implements scim.GroupReplacer, as ReplaceUser does for users
func (a *Adapter) ReplaceGroup(ctx context.Context, id string, group *scim.Group) (*scim.Group, error) {
	if replacer, ok := a.plugin.(scim.GroupReplacer); ok {
		return replacer.ReplaceGroup(ctx, id, group)
	}
	return nil, scim.ErrNotImplemented("ReplaceGroup")
}

// AuthenticationSchemes implements scim.AuthenticationSchemeProvider.
// It reports the schemes of the plugin's authenticator, the first one as primary.
// The result is empty if the plugin has no authentication or its authenticator
// does not implement auth.SchemeProvider.
func (am *AdaptedManager) AuthenticationSchemes(pluginName string) []scim.AuthenticationScheme {
	authenticator, _ := am.manager.GetAuthenticator(pluginName)
	schemes := auth.SchemesOf(authenticator)

	result := make([]scim.AuthenticationScheme, 0, len(schemes))
	for i, scheme := range schemes {
		result = append(result, scim.AuthenticationScheme{
			Type:             scheme.Type,
			Name:             scheme.Name,
			Description:      scheme.Description,
			SpecURI:          scheme.SpecURI,
			DocumentationURI: scheme.DocumentationURI,
			Primary:          i == 0,
		})
	}
	return result
}

// completeList fills in the fields of a querier's list response that the
// plugin may leave out: the schema, the start index, the page size and an
// empty page
func completeList[T any](params scim.QueryParams, list *scim.ListResponse[T], err error) (*scim.ListResponse[T], error) {
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = &scim.ListResponse[T]{}
	}
	if len(list.Schemas) == 0 {
		list.Schemas = []string{scim.SchemaListResponse}
	}
	if list.Resources == nil {
		list.Resources = []T{}
	}
	if list.StartIndex == 0 {
		list.StartIndex = max(params.StartIndex, 1)
	}
	if list.ItemsPerPage == 0 {
		list.ItemsPerPage = len(list.Resources)
	}
	return list, nil
}
