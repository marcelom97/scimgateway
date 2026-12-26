package scim

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

const (
	SchemaBulkRequest  = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
	SchemaBulkResponse = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"
)

// BulkRequest represents a SCIM bulk request
type BulkRequest struct {
	Schemas      []string        `json:"schemas"`
	FailOnErrors int             `json:"failOnErrors,omitempty"`
	Operations   []BulkOperation `json:"Operations"`
}

// BulkResponse represents a SCIM bulk response
type BulkResponse struct {
	Schemas    []string                `json:"schemas"`
	Operations []BulkOperationResponse `json:"Operations"`
}

// BulkOperation represents a single bulk operation
type BulkOperation struct {
	Method  string         `json:"method"`
	BulkID  string         `json:"bulkId,omitempty"`
	Version string         `json:"version,omitempty"`
	Path    string         `json:"path"`
	Data    map[string]any `json:"data,omitempty"`
}

// BulkOperationResponse represents a bulk operation response
type BulkOperationResponse struct {
	Method   string `json:"method,omitempty"`
	BulkID   string `json:"bulkId,omitempty"`
	Version  string `json:"version,omitempty"`
	Location string `json:"location,omitempty"`
	Response any    `json:"response,omitempty"`
	Status   string `json:"status"`
}

// handleBulk handles bulk operations
func (s *Server) handleBulk(w http.ResponseWriter, r *http.Request, pluginName string) {
	if r.Method != http.MethodPost {
		s.handler.WriteError(w, http.StatusMethodNotAllowed, "Method not allowed", "")
		return
	}

	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var bulkReq BulkRequest
	if err := json.Unmarshal(body, &bulkReq); err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid JSON", "invalidSyntax")
		return
	}

	// RFC 7644 section 3.7.4: a request over maxOperations gets 413
	if len(bulkReq.Operations) > s.limits.MaxBulkOperations {
		s.handler.WriteError(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("Bulk request has %d operations; the maximum is %d", len(bulkReq.Operations), s.limits.MaxBulkOperations), "")
		return
	}

	// Validate schemas
	validSchema := slices.Contains(bulkReq.Schemas, SchemaBulkRequest)
	if !validSchema {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid schema", "invalidValue")
		return
	}

	// Validate for circular references (RFC 7644 Section 3.7.3)
	if err := validateBulkOperations(bulkReq.Operations); err != nil {
		s.handler.WriteSCIMError(w, err)
		return
	}

	// Get plugin
	plugin, ok := s.pluginManager.Get(pluginName)
	if !ok {
		s.handler.WriteError(w, http.StatusNotFound, fmt.Sprintf("Plugin '%s' not found", pluginName), "invalidPath")
		return
	}

	// Process operations
	bulkResp := BulkResponse{
		Schemas:    []string{SchemaBulkResponse},
		Operations: make([]BulkOperationResponse, 0, len(bulkReq.Operations)),
	}

	bc := &bulkContext{r: r, plugin: plugin, pluginName: pluginName, bulkIDs: map[string]string{}, patchWork: workFor(s.limits.MaxBulkOperations)}
	if s.maxPatchWork > 0 {
		bc.patchWork.limit = s.maxPatchWork
	}
	errorCount := 0
	for _, op := range bulkReq.Operations {
		opResp := s.processBulkOperation(bc, op)
		bulkResp.Operations = append(bulkResp.Operations, opResp)

		// Check error count
		if status, _ := strconv.Atoi(opResp.Status); status >= 400 {
			errorCount++
			if bulkReq.FailOnErrors > 0 && errorCount >= bulkReq.FailOnErrors {
				break
			}
		}
	}

	s.handler.WriteJSON(w, http.StatusOK, bulkResp)
}

// bulkContext is the state shared by the operations of one bulk request
type bulkContext struct {
	patchWork  *patchWork // of all operations together
	r          *http.Request
	plugin     PluginGetter
	pluginName string
	bulkIDs    map[string]string // bulkId to the id of the resource it created
}

// bulkKind describes how bulk operations reach one resource type
type bulkKind[T any] struct {
	endpoint string   // "Users" or "Groups"
	readOnly []string // attributes a client's PATCH must not change
	get      func(ctx context.Context, id string) (*T, error)
	create   func(ctx context.Context, resource *T) (*T, error)
	replace  func(ctx context.Context, id string, current, resource *T) (*T, error)
	modify   func(ctx context.Context, id string, patch *PatchOp) error
	remove   func(ctx context.Context, id string) error
	validate func(resource *T) error
	prepare  func(resource *T) any    // the representation sent to the client
	assign   func(resource *T)        // clears what the service provider assigns
	idOf     func(resource *T) string // the id of a created resource
}

func (s *Server) userKind(bc *bulkContext) bulkKind[User] {
	v := NewValidator()
	return bulkKind[User]{
		endpoint: "Users",
		readOnly: clientReadOnlyUserAttributes,
		get:      func(ctx context.Context, id string) (*User, error) { return getUser(ctx, s.logger, bc.plugin, id) },
		create:   bc.plugin.CreateUser,
		replace: func(ctx context.Context, id string, current, user *User) (*User, error) {
			return replaceUserResource(ctx, s.logger, bc.plugin, id, current, user)
		},
		modify:   bc.plugin.ModifyUser,
		remove:   bc.plugin.DeleteUser,
		validate: v.ValidateUser,
		prepare:  func(user *User) any { return s.prepareUser(user, bc.pluginName) },
		assign:   func(user *User) { user.ID, user.Meta, user.Groups = "", nil, nil },
		idOf:     func(user *User) string { return user.ID },
	}
}

func (s *Server) groupKind(bc *bulkContext) bulkKind[Group] {
	v := NewValidator()
	return bulkKind[Group]{
		endpoint: "Groups",
		readOnly: readOnlyAttributes,
		get:      func(ctx context.Context, id string) (*Group, error) { return getGroup(ctx, s.logger, bc.plugin, id) },
		create:   bc.plugin.CreateGroup,
		replace: func(ctx context.Context, id string, current, group *Group) (*Group, error) {
			return replaceGroupResource(ctx, s.logger, bc.plugin, id, current, group)
		},
		modify:   bc.plugin.ModifyGroup,
		remove:   bc.plugin.DeleteGroup,
		validate: v.ValidateGroup,
		prepare:  func(group *Group) any { return s.prepareGroup(group, bc.pluginName) },
		assign:   func(group *Group) { group.ID, group.Meta = "", nil },
		idOf:     func(group *Group) string { return group.ID },
	}
}

// processBulkOperation processes a single bulk operation
func (s *Server) processBulkOperation(bc *bulkContext, op BulkOperation) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	path, err := resolveBulkPath(op.Path, bc.bulkIDs)
	if err != nil {
		return s.bulkFailure(bc, resp, err, http.StatusConflict, "")
	}
	data, err := resolveBulkData(op.Data, bc.bulkIDs)
	if err != nil {
		return s.bulkFailure(bc, resp, err, http.StatusConflict, "")
	}

	parts := strings.Split(strings.Trim(path, "/"), "/")
	endpoint, id := parts[0], ""
	if len(parts) == 2 {
		id = parts[1]
	}
	method := strings.ToUpper(op.Method)
	if len(parts) > 2 || id == "" && method != http.MethodPost || id != "" && method == http.MethodPost {
		return s.bulkFailure(bc, resp, ErrInvalidPath(fmt.Sprintf("invalid path %q for %s", op.Path, op.Method)), 0, "")
	}

	switch endpoint {
	case "Users":
		return runBulkOperation(s, bc, s.userKind(bc), resp, method, id, op, data)
	case "Groups":
		return runBulkOperation(s, bc, s.groupKind(bc), resp, method, id, op, data)
	}
	return s.bulkFailure(bc, resp, ErrInvalidPath(fmt.Sprintf("unknown resource type in path %q", op.Path)), 0, "")
}

// runBulkOperation runs one operation on one resource type, with the same
// validation, checks and replacement as the HTTP endpoints
func runBulkOperation[T any](s *Server, bc *bulkContext, kind bulkKind[T], resp BulkOperationResponse, method, id string, op BulkOperation, data map[string]any) BulkOperationResponse {
	ctx := bc.r.Context()
	location := func(id string) string { return s.handler.GetResourceLocation(bc.pluginName, kind.endpoint, id) }

	// RFC 7644 section 3.7.3: location is required in every operation
	// response except a failed POST
	if method != http.MethodPost {
		resp.Location = location(id)
	}

	decode := func() (*T, error) {
		var resource T
		raw, _ := json.Marshal(data)
		if err := json.Unmarshal(raw, &resource); err != nil {
			return nil, ErrInvalidSyntax(fmt.Sprintf("invalid %s data", kind.endpoint))
		}
		if err := kind.validate(&resource); err != nil {
			return nil, ErrInvalidValue(err.Error())
		}
		return &resource, nil
	}

	// current returns the resource before the operation, checking op.version
	// as If-Match (RFC 7644 section 3.7)
	current := func() (*T, error) {
		if scimErr := bc.patchWork.add(0); scimErr != nil {
			return nil, scimErr // the operations before have used it up
		}
		resource, err := kind.get(ctx, id)
		if err != nil {
			return nil, err
		}
		// Whatever the operation changes, all of the resource is read and written
		if op.Version == "" {
			data, err := json.Marshal(resource)
			if err != nil {
				return nil, err
			}
			if scimErr := bc.patchWork.add(len(data) / 4); scimErr != nil {
				return nil, scimErr
			}
		} else {
			etag, size, err := s.etagGen.generate(kind.prepare(resource))
			if err != nil {
				return nil, err
			}
			if scimErr := bc.patchWork.add(size / 4); scimErr != nil {
				return nil, scimErr
			}
			if op.Version != etag && `W/"`+op.Version+`"` != etag {
				return nil, NewSCIMError(http.StatusPreconditionFailed, "precondition failed: version mismatch", ScimTypeInvalidVers)
			}
		}
		return resource, nil
	}

	switch method {
	case http.MethodPost:
		resource, err := decode()
		if err != nil {
			return s.bulkFailure(bc, resp, err, 0, "")
		}
		kind.assign(resource)
		if user, ok := any(resource).(*User); ok && !hasKeyFold(data, "active") {
			user.Active = Bool(true) // as POST /Users does
		}
		created, err := kind.create(ctx, resource)
		if err == nil && created == nil {
			err = errNoResource
		}
		if err != nil {
			return s.bulkFailure(bc, resp, err, http.StatusInternalServerError, "")
		}
		if op.BulkID != "" {
			bc.bulkIDs[op.BulkID] = kind.idOf(created)
		}
		resp.Status = "201"
		resp.Location = location(kind.idOf(created))
		resp.Response = s.versioned(kind.prepare(created))
		resp.Version = versionOf(resp.Response)

	case http.MethodPut:
		resource, err := decode()
		if err != nil {
			return s.bulkFailure(bc, resp, err, 0, "")
		}
		existing, err := current()
		if err != nil {
			return s.bulkFailure(bc, resp, err, http.StatusNotFound, "")
		}
		replaced, err := kind.replace(ctx, id, existing, resource)
		if err == nil && replaced == nil {
			err = errNoResource
		}
		if err != nil {
			return s.bulkFailure(bc, resp, err, http.StatusInternalServerError, "")
		}
		resp.Status = "200"
		resp.Location = location(id)
		resp.Version = versionOf(s.versioned(kind.prepare(replaced)))

	case http.MethodPatch:
		var patch PatchOp
		raw, _ := json.Marshal(data)
		if err := json.Unmarshal(raw, &patch); err != nil {
			return s.bulkFailure(bc, resp, ErrInvalidSyntax("invalid patch data"), 0, "")
		}
		// RFC 7644's bulk example sends PATCH data without "schemas"
		if len(patch.Schemas) == 0 {
			patch.Schemas = []string{SchemaPatchOp}
		}
		if err := NewValidator().ValidatePatchOp(&patch); err != nil {
			return s.bulkFailure(bc, resp, ErrInvalidValue(err.Error()), 0, "")
		}
		if scimErr := s.checkPatchSize(&patch); scimErr != nil {
			return s.bulkFailure(bc, resp, scimErr, 0, "")
		}
		if scimErr := checkPatchOperations(&patch, kind.readOnly); scimErr != nil {
			return s.bulkFailure(bc, resp, scimErr, 0, "")
		}
		if _, err := current(); err != nil {
			return s.bulkFailure(bc, resp, err, http.StatusNotFound, "")
		}
		if err := bc.patchWork.during(&patch, func() error { return kind.modify(ctx, id, &patch) }); err != nil {
			return s.bulkFailure(bc, resp, err, http.StatusNotFound, "")
		}
		resp.Status = "204"
		resp.Location = location(id)

	case http.MethodDelete:
		if op.Version != "" {
			if _, err := current(); err != nil {
				return s.bulkFailure(bc, resp, err, http.StatusNotFound, "")
			}
		}
		if err := kind.remove(ctx, id); err != nil {
			return s.bulkFailure(bc, resp, err, http.StatusNotFound, "")
		}
		resp.Status = "204"
		resp.Location = location(id)

	default:
		return s.bulkFailure(bc, resp, ErrInvalidValue(fmt.Sprintf("invalid method %q", op.Method)), 0, "")
	}
	return resp
}

// bulkFailure fills an operation response for an error. A *SCIMError keeps its
// status, scimType and detail; any other error is logged and gets the fallback
// status with a generic detail. The response is a SCIM error (RFC 7644 section 3.7.3).
func (s *Server) bulkFailure(bc *bulkContext, resp BulkOperationResponse, err error, fallbackStatus int, fallbackScimType string) BulkOperationResponse {
	status, detail, scimType := fallbackStatus, "", fallbackScimType
	if scimErr, ok := asSCIMError(err); ok && scimErr.Status >= 400 && scimErr.Status <= 599 {
		status, detail, scimType = scimErr.Status, scimErr.Detail, scimErr.ScimType
	} else {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		if strict := s.pluginErrorStatus(status); strict != status {
			status, scimType = strict, ""
		}
		s.logPluginError(bc.r, err, status)
		detail = genericDetail(status)
	}

	resp.Status = strconv.Itoa(status)
	resp.Response = Error{
		Schemas:  []string{SchemaError},
		Status:   resp.Status,
		Detail:   detail,
		ScimType: scimType,
	}
	return resp
}

// resolveBulkPath replaces a "bulkId:<id>" path segment with the id of the
// resource that operation created. The whole segment must match.
func resolveBulkPath(path string, bulkIDs map[string]string) (string, error) {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if bulkID, ok := strings.CutPrefix(segment, "bulkId:"); ok {
			id, found := bulkIDs[bulkID]
			if !found {
				return "", NewSCIMError(http.StatusConflict, fmt.Sprintf("bulkId %q could not be resolved", bulkID), "")
			}
			segments[i] = id
		}
	}
	return strings.Join(segments, "/"), nil
}

// resolveBulkData replaces "bulkId:<id>" values, such as group members, with
// the id of the resource that operation created. A bulkId that no earlier
// operation created is an error: it used to be stored as it was.
func resolveBulkData(data map[string]any, bulkIDs map[string]string) (map[string]any, error) {
	if data == nil {
		return nil, nil
	}
	var unresolved string
	var resolve func(any) any
	resolve = func(value any) any {
		switch v := value.(type) {
		case map[string]any:
			out := make(map[string]any, len(v))
			for key, val := range v {
				if str, ok := val.(string); ok && key == "value" {
					if bulkID, isRef := strings.CutPrefix(str, "bulkId:"); isRef {
						id, found := bulkIDs[bulkID]
						if !found && unresolved == "" {
							unresolved = bulkID
						}
						out[key] = id
						continue
					}
				}
				out[key] = resolve(val)
			}
			return out
		case []any:
			out := make([]any, len(v))
			for i, item := range v {
				out[i] = resolve(item)
			}
			return out
		}
		return value
	}

	resolved := resolve(data).(map[string]any)
	if unresolved != "" {
		return nil, NewSCIMError(http.StatusConflict, fmt.Sprintf("bulkId %q could not be resolved", unresolved), "")
	}
	return resolved, nil
}

func hasKeyFold(data map[string]any, name string) bool {
	for key := range data {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// versionOf returns the ETag of a resource prepared for the client, from its meta.version
func versionOf(resource any) string {
	switch r := resource.(type) {
	case *User:
		if r.Meta != nil {
			return r.Meta.Version
		}
	case *Group:
		if r.Meta != nil {
			return r.Meta.Version
		}
	}
	return ""
}

// extractBulkIdReferences recursively searches for bulkId references in operation data
// Returns a list of bulkIds that this operation depends on
func extractBulkIdReferences(data any) []string {
	var references []string

	switch v := data.(type) {
	case map[string]any:
		for key, val := range v {
			// Check if this is a bulkId reference
			if key == "value" {
				if strVal, ok := val.(string); ok {
					if after, ok0 := strings.CutPrefix(strVal, "bulkId:"); ok0 {
						bulkId := after
						references = append(references, bulkId)
					}
				}
			}
			// Recursively check nested structures
			references = append(references, extractBulkIdReferences(val)...)
		}
	case []any:
		for _, item := range v {
			references = append(references, extractBulkIdReferences(item)...)
		}
	}

	return references
}

// buildDependencyGraph creates a directed graph of bulkId dependencies
// Returns: adjacency list (graph), bulkId to index mapping, error if duplicate bulkIds found
func buildDependencyGraph(operations []BulkOperation) (map[int][]int, map[string]int, error) {
	// Map bulkId to operation index
	bulkIdToIndex := make(map[string]int)
	for i, op := range operations {
		if op.BulkID != "" {
			if _, exists := bulkIdToIndex[op.BulkID]; exists {
				return nil, nil, fmt.Errorf("duplicate bulkId: %s", op.BulkID)
			}
			bulkIdToIndex[op.BulkID] = i
		}
	}

	// Build adjacency list: graph[i] = list of operations that operation i depends on
	graph := make(map[int][]int)
	for i, op := range operations {
		references := extractBulkIdReferences(op.Data)
		for _, bulkId := range references {
			if depIndex, exists := bulkIdToIndex[bulkId]; exists {
				graph[i] = append(graph[i], depIndex)
			}
			// Note: References to non-existent bulkIds will be caught during execution
		}
	}

	return graph, bulkIdToIndex, nil
}

// detectCycle uses DFS with coloring to detect cycles in dependency graph
// Returns: (hasCycle bool, cycle []int with operation indices in cycle)
func detectCycle(graph map[int][]int, numNodes int) (bool, []int) {
	const (
		white = 0 // not visited
		gray  = 1 // visiting (in current DFS path)
		black = 2 // visited (completed)
	)

	color := make([]int, numNodes)
	parent := make([]int, numNodes)
	for i := range parent {
		parent[i] = -1
	}

	var dfs func(node int) (bool, []int)
	dfs = func(node int) (bool, []int) {
		color[node] = gray

		for _, neighbor := range graph[node] {
			if color[neighbor] == gray {
				// Found cycle - build path
				cycle := []int{neighbor}
				current := node
				for current != neighbor && current != -1 {
					cycle = append(cycle, current)
					current = parent[current]
				}
				cycle = append(cycle, neighbor)
				return true, cycle
			}

			if color[neighbor] == white {
				parent[neighbor] = node
				if found, cycle := dfs(neighbor); found {
					return true, cycle
				}
			}
		}

		color[node] = black
		return false, nil
	}

	// Try DFS from each unvisited node
	for i := range numNodes {
		if color[i] == white {
			if found, cycle := dfs(i); found {
				return true, cycle
			}
		}
	}

	return false, nil
}

// validateBulkOperations checks for circular dependencies per RFC 7644 Section 3.7.3
// Returns error if circular bulkId references are detected
func validateBulkOperations(operations []BulkOperation) *SCIMError {
	if len(operations) == 0 {
		return nil
	}

	// Build dependency graph
	graph, bulkIdToIndex, err := buildDependencyGraph(operations)
	if err != nil {
		return ErrInvalidValue(err.Error())
	}

	// Detect cycles
	hasCycle, cycle := detectCycle(graph, len(operations))
	if hasCycle {
		// Build error message with bulkIds in cycle
		cycleIds := make([]string, 0, len(cycle))
		for _, idx := range cycle {
			// Find the bulkId for this index
			for bulkId, bulkIdx := range bulkIdToIndex {
				if bulkIdx == idx {
					cycleIds = append(cycleIds, bulkId)
					break
				}
			}
		}
		// RFC 7644 section 3.7.1: a service provider that cannot resolve
		// circular references returns 409 (Conflict)
		return NewSCIMError(http.StatusConflict, fmt.Sprintf("circular bulkId reference detected: %s", strings.Join(cycleIds, " → ")), ScimTypeInvalidValue)
	}

	return nil
}
