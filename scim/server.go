package scim

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
)

// discardLogger returns a no-op logger that discards all output
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// PluginGetter defines the interface for getting plugin operations.
//
// Design Note: GetUser and GetGroup accept attributes []string rather than full QueryParams.
// This is intentional - single resource retrieval doesn't need filters, pagination, or sorting.
// The 'attributes' parameter enables plugins to optimize queries (e.g., SQL column projection),
// while 'excludedAttributes' is efficiently handled by the server layer after retrieval.
type PluginGetter interface {
	GetUsers(ctx context.Context, params QueryParams) (*ListResponse[*User], error)
	CreateUser(ctx context.Context, user *User) (*User, error)
	GetUser(ctx context.Context, id string, attributes []string) (*User, error)
	ModifyUser(ctx context.Context, id string, patch *PatchOp) error
	DeleteUser(ctx context.Context, id string) error
	GetGroups(ctx context.Context, params QueryParams) (*ListResponse[*Group], error)
	CreateGroup(ctx context.Context, group *Group) (*Group, error)
	GetGroup(ctx context.Context, id string, attributes []string) (*Group, error)
	ModifyGroup(ctx context.Context, id string, patch *PatchOp) error
	DeleteGroup(ctx context.Context, id string) error
}

// PluginManager defines the interface for managing plugins
type PluginManager interface {
	Get(name string) (PluginGetter, bool)
	List() []string
}

// AuthenticationSchemeProvider is an optional interface for a PluginManager.
// When implemented, ServiceProviderConfig reports the schemes it returns for the
// requested plugin. An empty, non-nil slice means there are none to report.
type AuthenticationSchemeProvider interface {
	AuthenticationSchemes(pluginName string) []AuthenticationScheme
}

// Server represents a SCIM server instance
type Server struct {
	baseURL       string
	handler       *Handler
	pluginManager PluginManager
	mux           *http.ServeMux
	etagGen       *ETagGenerator
	logger        *slog.Logger
	limits        Limits
	// strictPluginErrors answers a plugin error that is not a *SCIMError with
	// 500 everywhere, instead of 404 where the resource was looked up
	strictPluginErrors bool
}

// NewServer creates a new SCIM server without logging
func NewServer(baseURL string, pluginManager PluginManager) *Server {
	return NewServerWithLogger(baseURL, pluginManager, nil)
}

// NewServerWithLogger creates a new SCIM server with an optional logger.
// Pass nil for logger to disable logging.
func NewServerWithLogger(baseURL string, pluginManager PluginManager, logger *slog.Logger) *Server {
	if logger == nil {
		logger = discardLogger()
	}

	s := &Server{
		baseURL:       strings.TrimSuffix(baseURL, "/"),
		handler:       NewHandler(strings.TrimSuffix(baseURL, "/")),
		pluginManager: pluginManager,
		mux:           http.NewServeMux(),
		etagGen:       NewETagGenerator(),
		logger:        logger,
		limits:        DefaultLimits(),
	}

	s.setupRoutes()
	return s
}

// setupRoutes sets up HTTP routes using Go 1.22+ enhanced routing patterns
func (s *Server) setupRoutes() {
	// Per-plugin discovery endpoints (public, plugin.PerPluginAuthMiddleware skips auth for them)
	s.mux.HandleFunc("GET /{plugin}/ServiceProviderConfig", s.handleServiceProviderConfig)
	s.mux.HandleFunc("GET /{plugin}/ResourceTypes", s.handleResourceTypes)
	s.mux.HandleFunc("GET /{plugin}/ResourceTypes/{id}", s.handleResourceType)
	s.mux.HandleFunc("GET /{plugin}/Schemas", s.handleSchemas)
	s.mux.HandleFunc("GET /{plugin}/Schemas/{id}", s.handleSchema)

	// Search endpoints
	// The route decides the scope (RFC 7644 section 3.4.3)
	s.mux.HandleFunc("POST /{plugin}/.search", s.searchHandler(searchScope{users: true, groups: true}))
	s.mux.HandleFunc("POST /{plugin}/Users/.search", s.searchHandler(searchScope{users: true}))
	s.mux.HandleFunc("POST /{plugin}/Groups/.search", s.searchHandler(searchScope{groups: true}))

	// Bulk endpoint
	s.mux.HandleFunc("POST /{plugin}/Bulk", s.handleBulkEndpoint)

	// User endpoints
	s.mux.HandleFunc("GET /{plugin}/Users", s.handleGetUsers)
	s.mux.HandleFunc("POST /{plugin}/Users", s.handleCreateUser)
	s.mux.HandleFunc("GET /{plugin}/Users/{id}", s.handleGetUser)
	s.mux.HandleFunc("PUT /{plugin}/Users/{id}", s.handleReplaceUser)
	s.mux.HandleFunc("PATCH /{plugin}/Users/{id}", s.handlePatchUser)
	s.mux.HandleFunc("DELETE /{plugin}/Users/{id}", s.handleDeleteUser)

	// Group endpoints
	s.mux.HandleFunc("GET /{plugin}/Groups", s.handleGetGroups)
	s.mux.HandleFunc("POST /{plugin}/Groups", s.handleCreateGroup)
	s.mux.HandleFunc("GET /{plugin}/Groups/{id}", s.handleGetGroup)
	s.mux.HandleFunc("PUT /{plugin}/Groups/{id}", s.handleReplaceGroup)
	s.mux.HandleFunc("PATCH /{plugin}/Groups/{id}", s.handlePatchGroup)
	s.mux.HandleFunc("DELETE /{plugin}/Groups/{id}", s.handleDeleteGroup)
}

// ServeHTTP implements http.Handler
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if fromAnotherSite(r) {
		s.handler.WriteError(w, http.StatusForbidden, "a page of another origin may not send this request; if yours should, send it as application/scim+json", "")
		return
	}
	if !s.limitRequestBody(w, r) {
		return
	}
	s.mux.ServeHTTP(&routerErrors{ResponseWriter: w, handler: s.handler}, r)
}

// routerErrors turns the plain-text 404 and 405 that http.ServeMux writes, for
// a path no route matches or a method a route does not take, into SCIM
// errors. The handlers' own responses are SCIM JSON and pass through, and a
// 405 keeps its Allow header.
type routerErrors struct {
	http.ResponseWriter
	handler  *Handler
	replaced bool
}

func (w *routerErrors) WriteHeader(code int) {
	if (code == http.StatusNotFound || code == http.StatusMethodNotAllowed) &&
		strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		w.replaced = true
		w.Header().Del("X-Content-Type-Options")
		detail := "no SCIM endpoint at this path"
		if code == http.StatusMethodNotAllowed {
			detail = "this endpoint does not support the method"
		}
		w.handler.WriteError(w.ResponseWriter, code, detail, "")
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *routerErrors) Write(b []byte) (int, error) {
	if w.replaced {
		return len(b), nil // the router's plain-text body
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer
func (w *routerErrors) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// SetStrictPluginErrors chooses how the server answers an error from a plugin
// that is not a *SCIMError. By default such an error on GET, PATCH, PUT or
// DELETE of one resource is answered 404, which tells a client that the
// resource does not exist although the backend may only be down; Okta and
// Entra ID then act on a deletion that did not happen. With strict set, every
// such error is 500. Plugins should return scim.ErrNotFound for a missing
// resource either way. v2 will make strict the only behaviour.
func (s *Server) SetStrictPluginErrors(strict bool) {
	s.strictPluginErrors = strict
}

// getPlugin retrieves a plugin by name and logs if not found
func (s *Server) getPlugin(pluginName, endpoint string, r *http.Request) (PluginGetter, bool) {
	plugin, ok := s.pluginManager.Get(pluginName)
	if !ok {
		s.logger.Warn("plugin not found",
			"plugin", pluginName,
			"endpoint", endpoint,
			"remote_addr", r.RemoteAddr,
		)
	}
	return plugin, ok
}

// handleServiceProviderConfig handles GET /{plugin}/ServiceProviderConfig
func (s *Server) handleServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")

	// Verify plugin exists
	_, ok := s.getPlugin(pluginName, "ServiceProviderConfig", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	var authSchemes []AuthenticationScheme
	if provider, ok := s.pluginManager.(AuthenticationSchemeProvider); ok {
		authSchemes = provider.AuthenticationSchemes(pluginName)
	}

	config := GetServiceProviderConfig(authSchemes)
	config.Bulk.MaxOperations = s.limits.MaxBulkOperations
	config.Bulk.MaxPayloadSize = int(s.limits.MaxBulkPayloadBytes)
	config.Filter.MaxResults = s.limits.MaxResults
	s.handler.WriteJSON(w, http.StatusOK, config)
}

// schemaResourceType and resourceTypeSchema are the schemas of discovery resources
const (
	schemaSchema       = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	schemaResourceType = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
)

// discoverySchemas returns the supported schemas, with their meta, for a plugin
func (s *Server) discoverySchemas(pluginName string) []*SchemaDefinition {
	schemas := []*SchemaDefinition{GetUserSchema(), GetEnterpriseUserSchema(), GetGroupSchema()}
	for _, schema := range schemas {
		schema.Schemas = []string{schemaSchema}
		schema.Meta = &Meta{ResourceType: "Schema", Location: s.handler.GetResourceLocation(pluginName, "Schemas", schema.ID)}
	}
	return schemas
}

// discoveryResourceTypes returns the resource types, with their meta, for a plugin
func (s *Server) discoveryResourceTypes(pluginName string) []ResourceTypeDefinition {
	types := GetResourceTypes()
	for i := range types {
		types[i].Meta = &Meta{ResourceType: "ResourceType", Location: s.handler.GetResourceLocation(pluginName, "ResourceTypes", types[i].ID)}
	}
	return types
}

// discoveryList is the ListResponse of a discovery endpoint (RFC 7644 section 4)
func discoveryList[T any](resources []T) *ListResponse[T] {
	return &ListResponse[T]{
		Schemas:      []string{SchemaListResponse},
		TotalResults: len(resources),
		StartIndex:   1,
		ItemsPerPage: len(resources),
		Resources:    resources,
	}
}

// discoveryPlugin checks that the plugin of a discovery request exists
func (s *Server) discoveryPlugin(w http.ResponseWriter, r *http.Request, endpoint string) (string, bool) {
	pluginName := r.PathValue("plugin")
	if _, ok := s.getPlugin(pluginName, endpoint, r); !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return "", false
	}
	return pluginName, true
}

// handleResourceTypes handles GET /{plugin}/ResourceTypes
func (s *Server) handleResourceTypes(w http.ResponseWriter, r *http.Request) {
	if pluginName, ok := s.discoveryPlugin(w, r, "ResourceTypes"); ok {
		s.handler.WriteJSON(w, http.StatusOK, discoveryList(s.discoveryResourceTypes(pluginName)))
	}
}

// handleResourceType handles GET /{plugin}/ResourceTypes/{id}
func (s *Server) handleResourceType(w http.ResponseWriter, r *http.Request) {
	pluginName, ok := s.discoveryPlugin(w, r, "ResourceTypes/{id}")
	if !ok {
		return
	}
	for _, resourceType := range s.discoveryResourceTypes(pluginName) {
		if strings.EqualFold(resourceType.ID, r.PathValue("id")) {
			s.handler.WriteJSON(w, http.StatusOK, resourceType)
			return
		}
	}
	s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Resource type %s not found", r.PathValue("id")), "")
}

// handleSchemas handles GET /{plugin}/Schemas
func (s *Server) handleSchemas(w http.ResponseWriter, r *http.Request) {
	if pluginName, ok := s.discoveryPlugin(w, r, "Schemas"); ok {
		s.handler.WriteJSON(w, http.StatusOK, discoveryList(s.discoverySchemas(pluginName)))
	}
}

// handleSchema handles GET /{plugin}/Schemas/{id}
func (s *Server) handleSchema(w http.ResponseWriter, r *http.Request) {
	pluginName, ok := s.discoveryPlugin(w, r, "Schemas/{id}")
	if !ok {
		return
	}
	for _, schema := range s.discoverySchemas(pluginName) {
		if strings.EqualFold(schema.ID, r.PathValue("id")) {
			s.handler.WriteJSON(w, http.StatusOK, schema)
			return
		}
	}
	s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Schema %s not found", r.PathValue("id")), "")
}

// searchHandler returns the handler for a search route with its scope
func (s *Server) searchHandler(scope searchScope) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pluginName := r.PathValue("plugin")

		plugin, ok := s.pluginManager.Get(pluginName)
		if !ok {
			s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
			return
		}

		s.handleSearch(w, r, plugin, scope)
	}
}

// handleBulkEndpoint handles POST /{plugin}/Bulk
func (s *Server) handleBulkEndpoint(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	s.handleBulk(w, r, pluginName)
}

// handleGetUsers handles GET /{plugin}/Users
func (s *Server) handleGetUsers(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")

	plugin, ok := s.getPlugin(pluginName, "GET /Users", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.getUsers(w, r, plugin, pluginName)
}

// handleCreateUser handles POST /{plugin}/Users
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")

	plugin, ok := s.getPlugin(pluginName, "POST /Users", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.createUser(w, r, plugin, pluginName)
}

// handleGetUser handles GET /{plugin}/Users/{id}
func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	id := r.PathValue("id")

	plugin, ok := s.getPlugin(pluginName, "GET /Users/{id}", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.getUser(w, r, plugin, pluginName, id)
}

// handleReplaceUser handles PUT /{plugin}/Users/{id}
func (s *Server) handleReplaceUser(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	id := r.PathValue("id")

	plugin, ok := s.getPlugin(pluginName, "PUT /Users/{id}", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.replaceUser(w, r, plugin, pluginName, id)
}

// handlePatchUser handles PATCH /{plugin}/Users/{id}
func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	id := r.PathValue("id")

	plugin, ok := s.getPlugin(pluginName, "PATCH /Users/{id}", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.modifyUser(w, r, plugin, pluginName, id)
}

// handleDeleteUser handles DELETE /{plugin}/Users/{id}
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	id := r.PathValue("id")

	plugin, ok := s.getPlugin(pluginName, "DELETE /Users/{id}", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.deleteUser(w, r, plugin, pluginName, id)
}

// handleGetGroups handles GET /{plugin}/Groups
func (s *Server) handleGetGroups(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")

	plugin, ok := s.getPlugin(pluginName, "GET /Groups", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.getGroups(w, r, plugin, pluginName)
}

// handleCreateGroup handles POST /{plugin}/Groups
func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")

	plugin, ok := s.getPlugin(pluginName, "POST /Groups", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.createGroup(w, r, plugin, pluginName)
}

// handleGetGroup handles GET /{plugin}/Groups/{id}
func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	id := r.PathValue("id")

	plugin, ok := s.getPlugin(pluginName, "GET /Groups/{id}", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.getGroup(w, r, plugin, pluginName, id)
}

// handleReplaceGroup handles PUT /{plugin}/Groups/{id}
func (s *Server) handleReplaceGroup(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	id := r.PathValue("id")

	plugin, ok := s.getPlugin(pluginName, "PUT /Groups/{id}", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.replaceGroup(w, r, plugin, pluginName, id)
}

// handlePatchGroup handles PATCH /{plugin}/Groups/{id}
func (s *Server) handlePatchGroup(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	id := r.PathValue("id")

	plugin, ok := s.getPlugin(pluginName, "PATCH /Groups/{id}", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.modifyGroup(w, r, plugin, pluginName, id)
}

// handleDeleteGroup handles DELETE /{plugin}/Groups/{id}
func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	pluginName := r.PathValue("plugin")
	id := r.PathValue("id")

	plugin, ok := s.getPlugin(pluginName, "DELETE /Groups/{id}", r)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	s.deleteGroup(w, r, plugin, pluginName, id)
}

// getUsers handles GET /plugin/Users
func (s *Server) getUsers(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string) {
	params, err := s.handler.ParseQueryParams(r)
	if err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, err.Error(), "invalidFilter")
		return
	}
	if scimErr := checkQueryAttributes(params); scimErr != nil {
		s.handler.WriteSCIMError(w, scimErr)
		return
	}

	// The plugin returns whole users: meta.version is computed on the whole
	// resource, and the attributes are selected below
	listQuery := params
	listQuery.Attributes, listQuery.ExcludedAttr = nil, nil
	countOnly := requestsCountOnly(r)
	if countOnly {
		listQuery.Count = 1
	}
	response, err := listUsers(r.Context(), s.logger, plugin, listQuery)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusInternalServerError, "")
		return
	}
	if countOnly {
		response = countOnlyList[*User](response.TotalResults, params.StartIndex)
	}

	users := make([]*User, len(response.Resources))
	for i, user := range response.Resources {
		users[i] = s.prepareUser(user, pluginName)
		s.versioned(users[i])
	}
	prepared := *response
	prepared.Resources = users
	response = &prepared

	// Apply attribute selection if specified
	if len(params.Attributes) > 0 || len(params.ExcludedAttr) > 0 {
		selector := NewAttributeSelector(params.Attributes, params.ExcludedAttr)
		// Convert to []any for filtering
		resources := make([]any, len(response.Resources))
		for i, user := range response.Resources {
			resources[i] = user
		}

		filteredResources, err := selector.FilterResources(resources)
		if err != nil {
			s.handler.WriteError(w, http.StatusInternalServerError, "Failed to select attributes", "")
			return
		}

		// Return filtered response with []any type
		filteredResponse := &ListResponse[any]{
			Schemas:      response.Schemas,
			TotalResults: response.TotalResults,
			StartIndex:   response.StartIndex,
			ItemsPerPage: response.ItemsPerPage,
			Resources:    filteredResources,
		}
		s.handler.WriteJSON(w, http.StatusOK, filteredResponse)
		return
	}

	s.handler.WriteJSON(w, http.StatusOK, response)
}

// createUser handles POST /plugin/Users
func (s *Server) createUser(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}

	var user User
	if err := json.Unmarshal(body, &user); err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid JSON", "invalidSyntax")
		return
	}

	// Validate user
	validator := NewValidator()
	if err := validator.ValidateUser(&user); err != nil {
		s.writeValidationError(w, err)
		return
	}

	// Set active to true by default if not provided. The decoder matches
	// "active" in any case, so a nil value means the request had none.
	if user.Active == nil {
		user.Active = Bool(true)
	}

	// The service provider assigns id and meta (RFC 7643 section 3.1). A plugin
	// that keeps a given id would otherwise let a client overwrite a resource.
	// groups is read-only too (section 4.1.2): membership is set on groups.
	user.ID = ""
	user.Meta = nil
	user.Groups = nil

	created, err := plugin.CreateUser(r.Context(), &user)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusInternalServerError, "")
		return
	}
	if created == nil {
		s.handlePluginError(w, r, errNoResource, http.StatusInternalServerError, "")
		return
	}
	response := s.prepareUser(created, pluginName)

	// Set location header
	w.Header().Set("Location", s.handler.GetResourceLocation(pluginName, "Users", response.ID))

	s.writeResource(w, http.StatusCreated, response, response.Meta)
}

// getUser handles GET /plugin/Users/{id}
func (s *Server) getUser(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string, id string) {
	params, err := s.handler.ParseQueryParams(r)
	if err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, err.Error(), "invalidFilter")
		return
	}

	// The whole resource, whatever the client selects: the ETag is a hash of
	// all of it, and attributes are selected after
	user, err := getUser(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}
	response := s.prepareUser(user, pluginName)

	// Generate ETag for the resource
	etag, err := s.etagGen.Generate(response)
	if err != nil {
		s.handler.WriteError(w, http.StatusInternalServerError, "Failed to generate ETag", "")
		return
	}

	// Check If-None-Match for conditional GET (304 Not Modified)
	status, err := s.etagGen.CheckPreconditions(r, etag)
	if err != nil && status == http.StatusNotModified {
		// Resource hasn't changed, return 304
		s.etagGen.SetETag(w, etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}

	// Update meta.version with ETag value
	UpdateResourceVersion(response.Meta, etag)

	// Set ETag header on response
	s.etagGen.SetETag(w, etag)

	// Apply attribute selection
	if len(params.Attributes) > 0 || len(params.ExcludedAttr) > 0 {
		selector := NewAttributeSelector(params.Attributes, params.ExcludedAttr)
		filtered, err := selector.FilterResource(response)
		if err != nil {
			s.handler.WriteError(w, http.StatusInternalServerError, "Failed to select attributes", "")
			return
		}
		// Return the filtered map directly to preserve exact attribute selection
		s.handler.WriteJSON(w, http.StatusOK, filtered)
		return
	}

	s.handler.WriteJSON(w, http.StatusOK, response)
}

// currentETag returns the ETag of a resource as the client last received it,
// for checking If-Match and If-None-Match
func (s *Server) currentETag(w http.ResponseWriter, r *http.Request, resource any) (string, bool) {
	etag, err := s.etagGen.Generate(resource)
	if err != nil {
		s.handler.WriteError(w, http.StatusInternalServerError, "Failed to generate ETag", "")
		return "", false
	}

	status, err := s.etagGen.CheckPreconditions(r, etag)
	if err != nil && status == http.StatusPreconditionFailed {
		s.handler.WriteError(w, http.StatusPreconditionFailed, err.Error(), "invalidVers")
		return "", false
	}
	return etag, true
}

// writeResource sets the ETag of a resource prepared for the client and writes it
func (s *Server) writeResource(w http.ResponseWriter, status int, resource any, meta *Meta) {
	etag, err := s.etagGen.Generate(resource)
	if err != nil {
		s.handler.WriteError(w, http.StatusInternalServerError, "Failed to generate ETag", "")
		return
	}
	UpdateResourceVersion(meta, etag)
	s.etagGen.SetETag(w, etag)
	s.handler.WriteJSON(w, status, resource)
}

// replaceUser handles PUT /plugin/Users/{id}
func (s *Server) replaceUser(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string, id string) {
	// Get current resource to check ETag preconditions
	currentUser, err := getUser(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}
	if _, ok := s.currentETag(w, r, s.prepareUser(currentUser, pluginName)); !ok {
		return
	}

	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var user User
	if err := json.Unmarshal(body, &user); err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid JSON", "invalidSyntax")
		return
	}

	// Validate user
	validator := NewValidator()
	if err := validator.ValidateUser(&user); err != nil {
		s.writeValidationError(w, err)
		return
	}

	// The id comes from the URL and meta from the service provider. The user
	// is replaced in place, never deleted and created again.
	replaced, err := replaceUserResource(r.Context(), s.logger, plugin, id, currentUser, &user)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusInternalServerError, "")
		return
	}
	if replaced == nil {
		s.handlePluginError(w, r, errNoResource, http.StatusInternalServerError, "")
		return
	}

	response := s.prepareUser(replaced, pluginName)
	s.writeResource(w, http.StatusOK, response, response.Meta)
}

// modifyUser handles PATCH /plugin/Users/{id}
func (s *Server) modifyUser(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string, id string) {
	// Get current resource to check ETag preconditions
	currentUser, err := getUser(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}
	if _, ok := s.currentETag(w, r, s.prepareUser(currentUser, pluginName)); !ok {
		return
	}

	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var patch PatchOp
	if err := json.Unmarshal(body, &patch); err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid JSON", "invalidSyntax")
		return
	}

	// Validate patch
	validator := NewValidator()
	if err := validator.ValidatePatchOp(&patch); err != nil {
		s.writeValidationError(w, err)
		return
	}
	if scimErr := s.checkPatchSize(&patch); scimErr != nil {
		s.handler.WriteSCIMError(w, scimErr)
		return
	}
	if scimErr := checkPatchOperations(&patch, clientReadOnlyUserAttributes); scimErr != nil {
		s.handler.WriteSCIMError(w, scimErr)
		return
	}

	if err := s.newPatchWork(false).during(&patch, func() error { return plugin.ModifyUser(r.Context(), id, &patch) }); err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}

	// Return updated user
	user, err := getUser(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}

	response := s.prepareUser(user, pluginName)
	s.writeResource(w, http.StatusOK, response, response.Meta)
}

// deleteUser handles DELETE /plugin/Users/{id}
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string, id string) {
	// Get current resource to check ETag preconditions
	currentUser, err := getUser(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}
	if _, ok := s.currentETag(w, r, s.prepareUser(currentUser, pluginName)); !ok {
		return
	}

	if err := plugin.DeleteUser(r.Context(), id); err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// getGroups handles GET /plugin/Groups
func (s *Server) getGroups(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string) {
	params, err := s.handler.ParseQueryParams(r)
	if err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, err.Error(), "invalidFilter")
		return
	}
	if scimErr := checkQueryAttributes(params); scimErr != nil {
		s.handler.WriteSCIMError(w, scimErr)
		return
	}

	listQuery := params
	listQuery.Attributes, listQuery.ExcludedAttr = nil, nil
	countOnly := requestsCountOnly(r)
	if countOnly {
		listQuery.Count = 1
	}
	response, err := listGroups(r.Context(), s.logger, plugin, listQuery)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusInternalServerError, "")
		return
	}
	if countOnly {
		response = countOnlyList[*Group](response.TotalResults, params.StartIndex)
	}

	groups := make([]*Group, len(response.Resources))
	for i, group := range response.Resources {
		groups[i] = s.prepareGroup(group, pluginName)
		s.versioned(groups[i])
	}
	prepared := *response
	prepared.Resources = groups
	response = &prepared

	// Apply attribute selection if specified
	if len(params.Attributes) > 0 || len(params.ExcludedAttr) > 0 {
		selector := NewAttributeSelector(params.Attributes, params.ExcludedAttr)
		// Convert to []any for filtering
		resources := make([]any, len(response.Resources))
		for i, group := range response.Resources {
			resources[i] = group
		}

		filteredResources, err := selector.FilterResources(resources)
		if err != nil {
			s.handler.WriteError(w, http.StatusInternalServerError, "Failed to select attributes", "")
			return
		}

		// Return filtered response with []any type
		filteredResponse := &ListResponse[any]{
			Schemas:      response.Schemas,
			TotalResults: response.TotalResults,
			StartIndex:   response.StartIndex,
			ItemsPerPage: response.ItemsPerPage,
			Resources:    filteredResources,
		}
		s.handler.WriteJSON(w, http.StatusOK, filteredResponse)
		return
	}

	s.handler.WriteJSON(w, http.StatusOK, response)
}

// createGroup handles POST /plugin/Groups
func (s *Server) createGroup(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var group Group
	if err := json.Unmarshal(body, &group); err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid JSON", "invalidSyntax")
		return
	}

	// Validate group
	validator := NewValidator()
	if err := validator.ValidateGroup(&group); err != nil {
		s.writeValidationError(w, err)
		return
	}

	// The service provider assigns id and meta (RFC 7643 section 3.1)
	group.ID = ""
	group.Meta = nil

	created, err := plugin.CreateGroup(r.Context(), &group)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusInternalServerError, "")
		return
	}
	if created == nil {
		s.handlePluginError(w, r, errNoResource, http.StatusInternalServerError, "")
		return
	}
	response := s.prepareGroup(created, pluginName)

	// Set location header
	w.Header().Set("Location", s.handler.GetResourceLocation(pluginName, "Groups", response.ID))

	s.writeResource(w, http.StatusCreated, response, response.Meta)
}

// getGroup handles GET /plugin/Groups/{id}
func (s *Server) getGroup(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string, id string) {
	params, err := s.handler.ParseQueryParams(r)
	if err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, err.Error(), "invalidFilter")
		return
	}

	// The whole resource: see getUser above
	group, err := getGroup(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}
	response := s.prepareGroup(group, pluginName)

	// Generate ETag for the resource
	etag, err := s.etagGen.Generate(response)
	if err != nil {
		s.handler.WriteError(w, http.StatusInternalServerError, "Failed to generate ETag", "")
		return
	}

	// Check If-None-Match for conditional GET (304 Not Modified)
	status, err := s.etagGen.CheckPreconditions(r, etag)
	if err != nil && status == http.StatusNotModified {
		// Resource hasn't changed, return 304
		s.etagGen.SetETag(w, etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}

	// Update meta.version with ETag value
	UpdateResourceVersion(response.Meta, etag)

	// Set ETag header on response
	s.etagGen.SetETag(w, etag)

	// Apply attribute selection
	if len(params.Attributes) > 0 || len(params.ExcludedAttr) > 0 {
		selector := NewAttributeSelector(params.Attributes, params.ExcludedAttr)
		filtered, err := selector.FilterResource(response)
		if err != nil {
			s.handler.WriteError(w, http.StatusInternalServerError, "Failed to select attributes", "")
			return
		}
		// Return the filtered map directly to preserve exact attribute selection
		s.handler.WriteJSON(w, http.StatusOK, filtered)
		return
	}

	s.handler.WriteJSON(w, http.StatusOK, response)
}

// replaceGroup handles PUT /plugin/Groups/{id}
func (s *Server) replaceGroup(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string, id string) {
	// Get current resource to check ETag preconditions
	currentGroup, err := getGroup(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}
	if _, ok := s.currentETag(w, r, s.prepareGroup(currentGroup, pluginName)); !ok {
		return
	}

	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var group Group
	if err := json.Unmarshal(body, &group); err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid JSON", "invalidSyntax")
		return
	}

	// Validate group
	validator := NewValidator()
	if err := validator.ValidateGroup(&group); err != nil {
		s.writeValidationError(w, err)
		return
	}

	// The id comes from the URL and meta from the service provider. The group
	// is replaced in place, never deleted and created again.
	replaced, err := replaceGroupResource(r.Context(), s.logger, plugin, id, currentGroup, &group)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusInternalServerError, "")
		return
	}
	if replaced == nil {
		s.handlePluginError(w, r, errNoResource, http.StatusInternalServerError, "")
		return
	}

	response := s.prepareGroup(replaced, pluginName)
	s.writeResource(w, http.StatusOK, response, response.Meta)
}

// modifyGroup handles PATCH /plugin/Groups/{id}
func (s *Server) modifyGroup(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string, id string) {
	// Get current resource to check ETag preconditions
	currentGroup, err := getGroup(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}
	if _, ok := s.currentETag(w, r, s.prepareGroup(currentGroup, pluginName)); !ok {
		return
	}

	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var patch PatchOp
	if err := json.Unmarshal(body, &patch); err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid JSON", "invalidSyntax")
		return
	}

	// Validate patch
	validator := NewValidator()
	if err := validator.ValidatePatchOp(&patch); err != nil {
		s.writeValidationError(w, err)
		return
	}
	if scimErr := s.checkPatchSize(&patch); scimErr != nil {
		s.handler.WriteSCIMError(w, scimErr)
		return
	}
	if scimErr := checkPatchOperations(&patch, readOnlyAttributes); scimErr != nil {
		s.handler.WriteSCIMError(w, scimErr)
		return
	}

	if err := s.newPatchWork(false).during(&patch, func() error { return plugin.ModifyGroup(r.Context(), id, &patch) }); err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}

	// Return updated group
	group, err := getGroup(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}

	response := s.prepareGroup(group, pluginName)
	s.writeResource(w, http.StatusOK, response, response.Meta)
}

// deleteGroup handles DELETE /plugin/Groups/{id}
func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request, plugin PluginGetter, pluginName string, id string) {
	// Get current resource to check ETag preconditions
	currentGroup, err := getGroup(r.Context(), s.logger, plugin, id)
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}
	if _, ok := s.currentETag(w, r, s.prepareGroup(currentGroup, pluginName)); !ok {
		return
	}

	if err := plugin.DeleteGroup(r.Context(), id); err != nil {
		s.handlePluginError(w, r, err, http.StatusNotFound, "")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
