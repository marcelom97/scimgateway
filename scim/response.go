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
	prepared.Meta = s.prepareMeta(user.Meta, pluginName, "Users", user.ID)
	return &prepared
}

// prepareGroup is prepareUser for groups
func (s *Server) prepareGroup(group *Group, pluginName string) *Group {
	if group == nil {
		return nil
	}
	prepared := *group
	prepared.Meta = s.prepareMeta(group.Meta, pluginName, "Groups", group.ID)
	return &prepared
}

func (s *Server) prepareMeta(meta *Meta, pluginName, resourceType, id string) *Meta {
	if meta == nil {
		return nil
	}
	prepared := *meta
	if id != "" {
		prepared.Location = s.handler.GetResourceLocation(pluginName, resourceType, id)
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

// clientDetail returns the error detail a client may see for a plugin error
// inside a bulk response, logging errors whose text is not meant for clients
func (s *Server) clientDetail(r *http.Request, err error, status int) string {
	if scimErr, ok := asSCIMError(err); ok {
		return scimErr.Detail
	}
	s.logPluginError(r, err, status)
	return genericDetail(status)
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
