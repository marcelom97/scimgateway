package scim

import (
	"errors"
	"net/http"
	"slices"
)

// prepareUser returns the copy of a plugin's user that the server sends to the
// client. The server never modifies the plugin's object: plugins may return the
// object they store, and concurrent requests would race on it.
//
// The copy has no password, which is never returned (RFC 7643 section 4.1.1),
// and meta.location is set on every response, so that the ETag computed from the
// copy is the same for every request that returns an unchanged user.
func (s *Server) prepareUser(user *User, pluginName string) *User {
	if user == nil {
		return nil
	}
	prepared := *user
	ownUserData(&prepared)
	prepared.Password = ""
	if len(prepared.Schemas) == 0 {
		// RFC 7643 section 3 requires schemas; a plugin may leave them out
		prepared.Schemas = []string{SchemaUser}
		if len(prepared.EnterpriseUser) > 0 {
			prepared.Schemas = append(prepared.Schemas, schemaEnterpriseUser)
		}
	}
	prepared.Meta = s.prepareMeta(user.Meta, pluginName, "Users", "User", user.ID)
	return &prepared
}

// prepareGroup is prepareUser for groups
func (s *Server) prepareGroup(group *Group, pluginName string) *Group {
	if group == nil {
		return nil
	}
	prepared := *group
	prepared.Schemas = slices.Clone(prepared.Schemas)
	prepared.Members = slices.Clone(prepared.Members)
	if len(prepared.Schemas) == 0 {
		prepared.Schemas = []string{SchemaGroup}
	}
	prepared.Meta = s.prepareMeta(group.Meta, pluginName, "Groups", "Group", group.ID)
	return &prepared
}

// prepareMeta returns a copy of a resource's meta with its location, and
// with its resource type when the plugin left it out
func (s *Server) prepareMeta(meta *Meta, pluginName, endpoint, resourceType, id string) *Meta {
	prepared := Meta{}
	if meta != nil {
		prepared = *meta
	}
	if prepared.ResourceType == "" {
		prepared.ResourceType = resourceType
	}
	if id != "" {
		prepared.Location = s.handler.GetResourceLocation(pluginName, endpoint, id)
	}
	return &prepared
}

// versioned sets meta.version of a resource prepared for the client to its
// ETag (RFC 7643 section 3.1), and returns the resource
func (s *Server) versioned(resource any) any {
	var meta *Meta
	switch r := resource.(type) {
	case *User:
		if r != nil {
			meta = r.Meta
		}
	case *Group:
		if r != nil {
			meta = r.Meta
		}
	}
	if meta == nil {
		return resource
	}
	if etag, err := s.etagGen.Generate(resource); err == nil {
		UpdateResourceVersion(meta, etag)
	}
	return resource
}

// errNoResource stands in for a plugin that returned neither a resource nor an error
var errNoResource = errors.New("plugin returned no resource and no error")

// handlePluginError writes the response for an error a plugin returned.
//
// A *SCIMError, also when wrapped, is sent as it is. Any other error is logged,
// and the client gets the fallback status with a generic message, because the
// error's text can describe the backend: hosts, queries, file paths.
func (s *Server) handlePluginError(w http.ResponseWriter, r *http.Request, err error, fallbackStatus int, fallbackScimType string) {
	var scimErr *SCIMError
	if errors.As(err, &scimErr) {
		// WriteSCIMError answers 500 for a nil error or an invalid status
		s.handler.WriteSCIMError(w, scimErr)
		return
	}
	status := s.pluginErrorStatus(fallbackStatus)
	if status != fallbackStatus {
		fallbackScimType = ""
	}
	s.logPluginError(r, err, status)
	s.handler.WriteError(w, status, genericDetail(status), fallbackScimType)
}

// pluginErrorStatus is the status for a plugin error that is not a
// *SCIMError: the fallback, or 500 with strict plugin errors
func (s *Server) pluginErrorStatus(fallback int) int {
	if s.strictPluginErrors {
		return http.StatusInternalServerError
	}
	return fallback
}

func (s *Server) logPluginError(r *http.Request, err error, status int) {
	if status == http.StatusNotFound {
		s.logger.Warn("plugin returned an error that is not a *scim.SCIMError; the client gets 404, which tells it the resource does not exist. "+
			"Return scim.ErrNotFound for a missing resource, and enable StrictPluginErrors to answer other errors with 500, as v2 will",
			"method", r.Method,
			"path", r.URL.Path,
			"error", err,
		)
		return
	}
	level := s.logger.Warn
	if status >= http.StatusInternalServerError {
		level = s.logger.Error
	}
	level("plugin returned an error; the client gets a generic message (return a *scim.SCIMError to choose the status and detail)",
		"method", r.Method,
		"path", r.URL.Path,
		"status", status,
		"error", err,
	)
}

func asSCIMError(err error) (*SCIMError, bool) {
	var scimErr *SCIMError
	if errors.As(err, &scimErr) && scimErr != nil {
		return scimErr, true
	}
	return nil, false
}

func genericDetail(status int) string {
	if status == http.StatusNotFound {
		return "Resource not found"
	}
	return http.StatusText(status)
}

// writeValidationError answers a request that failed validation with 400 and
// the scimType of the validation error, such as noTarget for a remove without
// a path (RFC 7644 section 3.5.2.2), or invalidValue
func (s *Server) writeValidationError(w http.ResponseWriter, err error) {
	scimType := ScimTypeInvalidValue
	if scimErr, ok := asSCIMError(err); ok && scimErr.ScimType != "" {
		scimType = scimErr.ScimType
	}
	s.handler.WriteError(w, http.StatusBadRequest, err.Error(), scimType)
}

// ownUserData gives a copied user its own lists, name, active flag and
// extension data, so that a response shares nothing with the plugin's
// object. The response is encoded after the plugin call returns, and a map
// the plugin changes meanwhile would make Go stop the process.
func ownUserData(u *User) {
	u.Schemas = slices.Clone(u.Schemas)
	if u.Name != nil {
		name := *u.Name
		u.Name = &name
	}
	if u.Active != nil {
		active := *u.Active
		u.Active = &active
	}
	u.Emails = slices.Clone(u.Emails)
	u.PhoneNumbers = slices.Clone(u.PhoneNumbers)
	u.IMs = slices.Clone(u.IMs)
	u.Photos = slices.Clone(u.Photos)
	u.Addresses = slices.Clone(u.Addresses)
	u.Groups = slices.Clone(u.Groups)
	u.Entitlements = slices.Clone(u.Entitlements)
	u.Roles = slices.Clone(u.Roles)
	u.X509Certificates = slices.Clone(u.X509Certificates)
	if u.EnterpriseUser != nil {
		u.EnterpriseUser = deepCopyJSON(u.EnterpriseUser).(map[string]any)
	}
}

// deepCopyJSON copies a value of the JSON model: maps and lists are copied
// all the way down
func deepCopyJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		copied := make(map[string]any, len(x))
		for k, e := range x {
			copied[k] = deepCopyJSON(e)
		}
		return copied
	case []any:
		copied := make([]any, len(x))
		for i, e := range x {
			copied[i] = deepCopyJSON(e)
		}
		return copied
	}
	return v
}
