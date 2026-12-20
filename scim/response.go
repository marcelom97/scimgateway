package scim

import (
	"errors"
	"net/http"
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
	s.logPluginError(r, err, fallbackStatus)
	s.handler.WriteError(w, fallbackStatus, genericDetail(fallbackStatus), fallbackScimType)
}

func (s *Server) logPluginError(r *http.Request, err error, status int) {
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
