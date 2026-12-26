package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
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

// Limits bounds what one request can make the server do. ServiceProviderConfig
// advertises the bulk and result limits. A zero field keeps its default.
type Limits struct {
	// MaxRequestBodyBytes bounds the body of a request other than bulk
	// (default 10 MiB)
	MaxRequestBodyBytes int64

	// MaxBulkOperations and MaxBulkPayloadBytes bound a bulk request.
	// MaxBulkOperations also bounds the operations of one PATCH request.
	// (defaults 1,000 operations and 1 MiB)
	MaxBulkOperations   int
	MaxBulkPayloadBytes int64

	// MaxResults bounds the resources in one page (default 1,000). A search
	// over users and groups sorted by an attribute can page through the
	// first 10 times MaxResults results.
	MaxResults int
}

// DefaultLimits returns the limits a server has unless SetLimits changes them
func DefaultLimits() Limits {
	return Limits{
		MaxRequestBodyBytes: maxRequestBodyBytes,
		MaxBulkOperations:   maxBulkOperations,
		MaxBulkPayloadBytes: maxBulkPayloadBytes,
		MaxResults:          maxResults,
	}
}

// withDefaults replaces zero and negative fields with their defaults
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxRequestBodyBytes <= 0 {
		l.MaxRequestBodyBytes = d.MaxRequestBodyBytes
	}
	if l.MaxBulkOperations <= 0 {
		l.MaxBulkOperations = d.MaxBulkOperations
	}
	if l.MaxBulkPayloadBytes <= 0 {
		l.MaxBulkPayloadBytes = d.MaxBulkPayloadBytes
	}
	if l.MaxResults <= 0 {
		l.MaxResults = d.MaxResults
	}
	return l
}

// SetLimits sets the server's limits. Call it before the server handles
// requests. A zero field keeps its default.
func (s *Server) SetLimits(limits Limits) {
	s.limits = limits.withDefaults()
	s.handler.maxResults = s.limits.MaxResults
}

// limitRequestBody caps how much of the request body a handler can read, and
// rejects a request that announces a larger body before anything is read
func (s *Server) limitRequestBody(w http.ResponseWriter, r *http.Request) bool {
	limit := s.limits.MaxRequestBodyBytes
	if parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/"); len(parts) == 2 && parts[1] == "Bulk" {
		limit = s.limits.MaxBulkPayloadBytes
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
	if limit := max(maxBodyValues, s.limits.MaxRequestBodyBytes/bytesPerValue); int64(countJSONValues(body)) > limit {
		s.handler.WriteError(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("Request body has more than the maximum of %d JSON values", limit), "")
		return nil, false
	}
	return body, true
}

// maxBodyValues bounds the JSON values of a request body: in memory, a value
// of three bytes takes a hundred. A server that accepts larger bodies than
// the default also accepts more values, one for every bytesPerValue.
const (
	maxBodyValues = 500_000
	bytesPerValue = 21
)

// countJSONValues counts the values of a JSON text without decoding it:
// objects, lists and what they hold, but no names. Of a text that is no JSON
// it says something, and the decoder refuses it.
func countJSONValues(data []byte) int {
	n, last := 1, byte(0) // the text itself, and the last character outside strings and space
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '"':
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
		case ',', '{', '[': // each has a value behind it
			n++
		case '}', ']':
			if last == '{' || last == '[' { // but for these
				n--
			}
		}
		last = c
	}
	return n
}

// readQuery reads the query of a URL and drops nothing: net/url leaves out a
// pair that it cannot read, and a list without its filter is everybody. A ";"
// is a character like others.
func readQuery(r *http.Request) (url.Values, error) {
	q, err := url.ParseQuery(strings.ReplaceAll(r.URL.RawQuery, ";", "%3B"))
	if err != nil {
		return nil, ErrInvalidValue("the query of the URL cannot be read: a % in a value is written %25")
	}
	return q, nil
}

// fromAnotherSite reports a POST that a page of another origin made a browser
// send without asking first: the browser adds the credentials it has for this
// one, such as those of Basic authentication or a client certificate. It asks
// first (CORS) for every other method that writes, and when the body is said
// to be JSON. Clients that are no browser send neither of the headers this
// goes by.
func fromAnotherSite(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err == nil && (media == "application/json" || strings.HasSuffix(media, "+json")) {
		return false
	}
	return crossOrigin.Check(r) != nil
}

var crossOrigin = http.NewCrossOriginProtection()

func (s *Server) writeTooLarge(w http.ResponseWriter, limit int64) {
	s.handler.WriteError(w, http.StatusRequestEntityTooLarge,
		fmt.Sprintf("Request body is larger than the maximum of %d bytes", limit), "")
}

// normalizePaging applies the defaults and limits for startIndex and count
// (RFC 7644 section 3.4.2.4). A limit of 0 means the default.
func normalizePaging(params *QueryParams, limit int) {
	if limit <= 0 {
		limit = maxResults
	}
	if params.StartIndex < 1 {
		params.StartIndex = 1
	}
	if params.Count <= 0 {
		params.Count = defaultCount
	}
	if params.Count > limit {
		params.Count = limit
	}
}

// checkQueryAttributes rejects a filter or sortBy on an attribute that is never
// returned. The password is write-only (RFC 7643 section 4.1.1), and matching or
// ordering on it would let a client recover it one guess at a time.
//
// It recognises the spellings the gateway's own parser understands. A plugin
// that parses filters or sortBy itself must still refuse the password.
func checkQueryAttributes(params QueryParams) *SCIMError {
	if err := checkAttributeNames(params); err != nil {
		return err
	}
	if len(params.SortBy) > maxAttributeName {
		return ErrInvalidValue(fmt.Sprintf("sortBy is longer than %d bytes", maxAttributeName))
	}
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

// A name is split and folded again for every value that it is looked for in, so
// its length is bounded, and how many of them a request selects. Users and
// their enterprise extension have fewer than a hundred attributes.
const (
	maxAttributeName       = 1024
	maxAttributeNames      = 200
	maxAttributeNamesBytes = 16 << 10 // of all of them together
)

// checkAttributeNames bounds attributes and excludedAttributes
func checkAttributeNames(params QueryParams) *SCIMError {
	for _, names := range [][]string{params.Attributes, params.ExcludedAttr} {
		if len(names) > maxAttributeNames {
			return ErrInvalidValue(fmt.Sprintf("attributes and excludedAttributes can have at most %d names", maxAttributeNames))
		}
		total := 0
		for _, name := range names {
			if total += len(name); total > maxAttributeNamesBytes {
				return ErrInvalidValue(fmt.Sprintf("the names in attributes or excludedAttributes are longer than %d bytes together", maxAttributeNamesBytes))
			}
			if len(name) > maxAttributeName {
				return ErrInvalidValue(fmt.Sprintf("a name in attributes or excludedAttributes is longer than %d bytes", maxAttributeName))
			}
		}
	}
	return nil
}

// passwordToken matches "password" as a whole attribute name, also when it is
// qualified with a schema URN or followed by a sub-attribute or value filter
var passwordToken = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_$-])password($|[^A-Za-z0-9_$-])`)

func filterReferencesAttribute(filter Filter, name string) bool {
	switch f := filter.(type) {
	case *AttributeExpression:
		return pathMentionsPassword(f.AttributePath)
	case *LogicalExpression:
		return filterReferencesAttribute(f.Left, name) ||
			(f.Right != nil && filterReferencesAttribute(f.Right, name))
	case *GroupExpression:
		return filterReferencesAttribute(f.Filter, name)
	}
	return false
}

// requestsCountOnly reports whether a list request asks for no resources, only
// totalResults: count=0, or a negative count, which counts as 0 (RFC 7644
// section 3.4.2.4). QueryParams cannot carry a count of 0, because 0 there
// means the default page.
func requestsCountOnly(r *http.Request) bool {
	query, err := readQuery(r)
	if err != nil {
		return false
	}
	raw := query.Get("count")
	if raw == "" {
		return false
	}
	count, err := strconv.Atoi(raw)
	return err == nil && count <= 0
}

// searchRequestsCountOnly is requestsCountOnly for the JSON body of a search
func searchRequestsCountOnly(body []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return false
	}
	for key, raw := range fields {
		if asciiEqualFold(key, "count") {
			// null means unassigned (RFC 7643 section 2.5), not 0
			var count *float64
			return json.Unmarshal(raw, &count) == nil && count != nil && *count <= 0
		}
	}
	return false
}

// countOnlyList is the response to a request for totalResults only
func countOnlyList[T any](total, startIndex int) *ListResponse[T] {
	return &ListResponse[T]{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   startIndex,
		ItemsPerPage: 0,
		Resources:    []T{},
	}
}

// quotedStringPattern matches a JSON string inside an attribute path
var quotedStringPattern = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// pathMentionsPassword reports whether any attribute name in a path is
// "password": its first segment, a sub-attribute, an attribute inside a value
// filter, or one behind a schema URN. Plugins whose resources embed User
// resolve such paths to the password too. Quoted values do not count.
func pathMentionsPassword(path string) bool {
	return passwordToken.MatchString(quotedStringPattern.ReplaceAllString(path, `""`))
}

// checkPatchSize bounds the operations of one PATCH request by
// MaxBulkOperations, as for a bulk request: each operation can walk a whole
// multi-valued attribute, such as a group's members
func (s *Server) checkPatchSize(patch *PatchOp) *SCIMError {
	if n := len(patch.Operations); n > s.limits.MaxBulkOperations {
		return NewSCIMError(http.StatusRequestEntityTooLarge,
			fmt.Sprintf("PATCH request has %d operations; the maximum is %d", n, s.limits.MaxBulkOperations), "")
	}
	return nil
}
