package scim

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// Limits on what one request can make the server do. ServiceProviderConfig
// advertises the bulk and result limits, and the server enforces them.
const (
	// maxRequestBodyBytes bounds the body of a request other than bulk
	maxRequestBodyBytes = 10 << 20

	// maxBulkPayloadBytes and maxBulkOperations bound a bulk request
	// (RFC 7644 section 3.7.4)
	maxBulkPayloadBytes = 1 << 20
	maxBulkOperations   = 1000

	// maxResults bounds the resources returned in one page
	maxResults = 1000

	// defaultCount is the page size when the client does not give one
	defaultCount = 100
)

// limitRequestBody caps how much of the request body a handler can read, and
// rejects a request that announces a larger body before anything is read
func (s *Server) limitRequestBody(w http.ResponseWriter, r *http.Request) bool {
	limit := int64(maxRequestBodyBytes)
	if parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/"); len(parts) == 2 && parts[1] == "Bulk" {
		limit = maxBulkPayloadBytes
	}

	if r.ContentLength > limit {
		s.writeTooLarge(w, limit)
		return false
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, limit)
	}
	return true
}

// readBody reads the request body. It writes 413 when the body exceeds the limit
// set by limitRequestBody and 400 when it cannot be read, and reports success.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Body == nil {
		return nil, true
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.writeTooLarge(w, tooLarge.Limit)
		} else {
			s.handler.WriteError(w, http.StatusBadRequest, "Failed to read request body", ScimTypeInvalidSyntax)
		}
		return nil, false
	}
	return body, true
}

func (s *Server) writeTooLarge(w http.ResponseWriter, limit int64) {
	s.handler.WriteError(w, http.StatusRequestEntityTooLarge,
		fmt.Sprintf("Request body is larger than the maximum of %d bytes", limit), "")
}

// normalizePaging applies the defaults and limits for startIndex and count
// (RFC 7644 section 3.4.2.4)
func normalizePaging(params *QueryParams) {
	if params.StartIndex < 1 {
		params.StartIndex = 1
	}
	if params.Count <= 0 {
		params.Count = defaultCount
	}
	if params.Count > maxResults {
		params.Count = maxResults
	}
}

// checkQueryAttributes rejects a filter or sortBy on an attribute that is never
// returned. The password is write-only (RFC 7643 section 4.1.1), and matching or
// ordering on it would let a client recover it one guess at a time.
//
// It recognises the spellings the gateway's own parser understands. A plugin
// that parses filters or sortBy itself must still refuse the password.
func checkQueryAttributes(params QueryParams) *SCIMError {
	// sortBy is a single attribute name, so any mention of password is one,
	// also qualified with the core schema URN
	if passwordToken.MatchString(params.SortBy) {
		return ErrInvalidValue("sortBy cannot use the password attribute")
	}
	if params.Filter == "" {
		return nil
	}

	parser := NewFilterParser(params.Filter)
	filter, err := parser.Parse()
	parser.skipWhitespace()
	if err != nil || parser.pos < len(parser.input) {
		// The built-in parser could not read all of this filter, but a plugin
		// may (for example URN-qualified attribute names), so it is passed on
		// unless it mentions the password anywhere. That includes what the
		// parser left unread at the end.
		if passwordToken.MatchString(params.Filter) {
			return ErrInvalidFilter("filter cannot use the password attribute")
		}
		return nil
	}
	if filterReferencesAttribute(filter, "password") {
		return ErrInvalidFilter("filter cannot use the password attribute")
	}
	return nil
}

// passwordToken matches "password" as a whole attribute name, also when it is
// qualified with a schema URN or followed by a sub-attribute or value filter
var passwordToken = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_$-])password($|[^A-Za-z0-9_$-])`)

func filterReferencesAttribute(filter Filter, name string) bool {
	switch f := filter.(type) {
	case *AttributeExpression:
		return pathReferencesAttribute(f.AttributePath, name)
	case *LogicalExpression:
		return filterReferencesAttribute(f.Left, name) ||
			(f.Right != nil && filterReferencesAttribute(f.Right, name))
	case *GroupExpression:
		return filterReferencesAttribute(f.Filter, name)
	}
	return false
}

// pathReferencesAttribute reports whether an attribute path starts with the
// top-level attribute name, as in "name", "name.sub" or "name[filter]"
func pathReferencesAttribute(path, name string) bool {
	first := strings.TrimSpace(path)
	if i := strings.IndexAny(first, ".["); i >= 0 {
		first = first[:i]
	}
	return strings.EqualFold(first, name)
}
