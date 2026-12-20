package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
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
		s.handler.WriteError(w, http.StatusMethodNotAllowed, "Method not allowed", "invalidMethod")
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
	if len(bulkReq.Operations) > maxBulkOperations {
		s.handler.WriteError(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("Bulk request has %d operations; the maximum is %d", len(bulkReq.Operations), maxBulkOperations), "")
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
		s.handler.WriteError(w, http.StatusBadRequest, err.Error(), "invalidValue")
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

	errorCount := 0
	bulkIDMap := make(map[string]string) // Maps bulkId to actual resource ID

	for _, op := range bulkReq.Operations {
		// Replace bulkId references in path
		path := op.Path
		for bulkID, resourceID := range bulkIDMap {
			path = strings.ReplaceAll(path, "bulkId:"+bulkID, resourceID)
		}

		// Replace bulkId references in operation data
		if op.Data != nil {
			if replaced := replaceBulkIdReferences(op.Data, bulkIDMap); replaced != nil {
				op.Data = replaced.(map[string]any)
			}
		}

		// Process operation
		opResp := s.processBulkOperation(r, plugin, pluginName, op, path, bulkIDMap)
		bulkResp.Operations = append(bulkResp.Operations, opResp)

		// Check error count
		if opResp.Status != "200" && opResp.Status != "201" && opResp.Status != "204" {
			errorCount++
			if bulkReq.FailOnErrors > 0 && errorCount >= bulkReq.FailOnErrors {
				break
			}
		}
	}

	s.handler.WriteJSON(w, http.StatusOK, bulkResp)
}

// processBulkOperation processes a single bulk operation
func (s *Server) processBulkOperation(r *http.Request, plugin PluginGetter, pluginName string, op BulkOperation, path string, bulkIDMap map[string]string) BulkOperationResponse {
	resp := BulkOperationResponse{
		Method: op.Method,
		BulkID: op.BulkID,
	}

	// Parse path to determine resource type and ID
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 1 {
		resp.Status = "400"
		resp.Response = map[string]any{
			"detail": "Invalid path",
		}
		return resp
	}

	resourceType := parts[0]
	var resourceID string
	if len(parts) > 1 {
		resourceID = parts[1]
	}

	switch strings.ToUpper(op.Method) {
	case "POST":
		switch resourceType {
		case "Users":
			resp = s.bulkCreateUser(r, plugin, op, pluginName, bulkIDMap)
		case "Groups":
			resp = s.bulkCreateGroup(r, plugin, op, pluginName, bulkIDMap)
		}

	case "PUT":
		switch resourceType {
		case "Users":
			resp = s.bulkUpdateUser(r, plugin, resourceID, op)
		case "Groups":
			resp = s.bulkUpdateGroup(r, plugin, resourceID, op)
		}

	case "PATCH":
		switch resourceType {
		case "Users":
			resp = s.bulkPatchUser(r, plugin, resourceID, op)
		case "Groups":
			resp = s.bulkPatchGroup(r, plugin, resourceID, op)
		}

	case "DELETE":
		switch resourceType {
		case "Users":
			resp = s.bulkDeleteUser(r, plugin, resourceID, op)
		case "Groups":
			resp = s.bulkDeleteGroup(r, plugin, resourceID, op)
		}

	default:
		resp.Status = "400"
		resp.Response = map[string]any{
			"detail": "Invalid method",
		}
	}

	return resp
}

// Bulk operation helpers

func (s *Server) bulkCreateUser(r *http.Request, plugin PluginGetter, op BulkOperation, pluginName string, bulkIDMap map[string]string) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	data, _ := json.Marshal(op.Data)
	var user User
	if err := json.Unmarshal(data, &user); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": "Invalid user data"}
		return resp
	}

	// The service provider assigns id and meta (RFC 7643 section 3.1)
	user.ID = ""
	user.Meta = nil

	created, err := plugin.CreateUser(r.Context(), &user)
	if err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusBadRequest)}
		return resp
	}

	// Store bulkId mapping
	if op.BulkID != "" {
		bulkIDMap[op.BulkID] = created.ID
	}

	resp.Status = "201"
	resp.Location = s.handler.GetResourceLocation(pluginName, "Users", created.ID)
	resp.Response = s.versioned(s.prepareUser(created, pluginName))
	return resp
}

func (s *Server) bulkCreateGroup(r *http.Request, plugin PluginGetter, op BulkOperation, pluginName string, bulkIDMap map[string]string) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	data, _ := json.Marshal(op.Data)
	var group Group
	if err := json.Unmarshal(data, &group); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": "Invalid group data"}
		return resp
	}

	// The service provider assigns id and meta (RFC 7643 section 3.1)
	group.ID = ""
	group.Meta = nil

	created, err := plugin.CreateGroup(r.Context(), &group)
	if err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusBadRequest)}
		return resp
	}

	if op.BulkID != "" {
		bulkIDMap[op.BulkID] = created.ID
	}

	resp.Status = "201"
	resp.Location = s.handler.GetResourceLocation(pluginName, "Groups", created.ID)
	resp.Response = s.versioned(s.prepareGroup(created, pluginName))
	return resp
}

func (s *Server) bulkUpdateUser(r *http.Request, plugin PluginGetter, id string, op BulkOperation) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	data, _ := json.Marshal(op.Data)
	var user User
	if err := json.Unmarshal(data, &user); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": "Invalid user data"}
		return resp
	}
	if err := NewValidator().ValidateUser(&user); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": err.Error()}
		return resp
	}

	current, err := plugin.GetUser(r.Context(), id, nil)
	if err != nil {
		resp.Status = "404"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusNotFound)}
		return resp
	}

	// The same replacement as PUT outside bulk: in place, never a merge
	if _, err := replaceUserResource(r.Context(), plugin, id, current, &user); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusBadRequest)}
		return resp
	}

	resp.Status = "200"
	return resp
}

func (s *Server) bulkUpdateGroup(r *http.Request, plugin PluginGetter, id string, op BulkOperation) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	data, _ := json.Marshal(op.Data)
	var group Group
	if err := json.Unmarshal(data, &group); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": "Invalid group data"}
		return resp
	}
	if err := NewValidator().ValidateGroup(&group); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": err.Error()}
		return resp
	}

	current, err := plugin.GetGroup(r.Context(), id, nil)
	if err != nil {
		resp.Status = "404"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusNotFound)}
		return resp
	}

	if _, err := replaceGroupResource(r.Context(), plugin, id, current, &group); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusBadRequest)}
		return resp
	}

	resp.Status = "200"
	return resp
}

func (s *Server) bulkPatchUser(r *http.Request, plugin PluginGetter, id string, op BulkOperation) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	data, _ := json.Marshal(op.Data)
	var patch PatchOp
	if err := json.Unmarshal(data, &patch); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": "Invalid patch data"}
		return resp
	}

	// The same checks as PATCH outside bulk, before the plugin sees the request.
	// RFC 7644's bulk example sends PATCH data without "schemas", so it is not
	// required here.
	if len(patch.Schemas) == 0 {
		patch.Schemas = []string{SchemaPatchOp}
	}
	if err := NewValidator().ValidatePatchOp(&patch); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": err.Error()}
		return resp
	}
	if scimErr := checkPatchOperations(&patch); scimErr != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": scimErr.Detail}
		return resp
	}

	if err := plugin.ModifyUser(r.Context(), id, &patch); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusBadRequest)}
		return resp
	}

	resp.Status = "204"
	return resp
}

func (s *Server) bulkPatchGroup(r *http.Request, plugin PluginGetter, id string, op BulkOperation) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	data, _ := json.Marshal(op.Data)
	var patch PatchOp
	if err := json.Unmarshal(data, &patch); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": "Invalid patch data"}
		return resp
	}

	// The same checks as PATCH outside bulk, before the plugin sees the request.
	// RFC 7644's bulk example sends PATCH data without "schemas", so it is not
	// required here.
	if len(patch.Schemas) == 0 {
		patch.Schemas = []string{SchemaPatchOp}
	}
	if err := NewValidator().ValidatePatchOp(&patch); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": err.Error()}
		return resp
	}
	if scimErr := checkPatchOperations(&patch); scimErr != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": scimErr.Detail}
		return resp
	}

	if err := plugin.ModifyGroup(r.Context(), id, &patch); err != nil {
		resp.Status = "400"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusBadRequest)}
		return resp
	}

	resp.Status = "204"
	return resp
}

func (s *Server) bulkDeleteUser(r *http.Request, plugin PluginGetter, id string, op BulkOperation) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	if err := plugin.DeleteUser(r.Context(), id); err != nil {
		resp.Status = "404"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusNotFound)}
		return resp
	}

	resp.Status = "204"
	return resp
}

func (s *Server) bulkDeleteGroup(r *http.Request, plugin PluginGetter, id string, op BulkOperation) BulkOperationResponse {
	resp := BulkOperationResponse{Method: op.Method, BulkID: op.BulkID}

	if err := plugin.DeleteGroup(r.Context(), id); err != nil {
		resp.Status = "404"
		resp.Response = map[string]any{"detail": s.clientDetail(r, err, http.StatusNotFound)}
		return resp
	}

	resp.Status = "204"
	return resp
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
func validateBulkOperations(operations []BulkOperation) error {
	if len(operations) == 0 {
		return nil
	}

	// Build dependency graph
	graph, bulkIdToIndex, err := buildDependencyGraph(operations)
	if err != nil {
		return err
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
		return fmt.Errorf("circular bulkId reference detected: %s", strings.Join(cycleIds, " → "))
	}

	return nil
}

// replaceBulkIdReferences recursively replaces bulkId references in operation data
// with actual resource IDs from the bulkIDMap
func replaceBulkIdReferences(data any, bulkIDMap map[string]string) any {
	switch v := data.(type) {
	case map[string]any:
		result := make(map[string]any)
		for key, val := range v {
			// Check if this is a bulkId reference value
			if key == "value" {
				if strVal, ok := val.(string); ok {
					if after, found := strings.CutPrefix(strVal, "bulkId:"); found {
						// Replace with actual resource ID if available
						if resourceID, exists := bulkIDMap[after]; exists {
							result[key] = resourceID
							continue
						}
					}
				}
			}
			// Recursively process nested structures
			result[key] = replaceBulkIdReferences(val, bulkIDMap)
		}
		return result
	case []any:
		result := make([]any, len(v))
		for i, item := range v {
			result[i] = replaceBulkIdReferences(item, bulkIDMap)
		}
		return result
	default:
		return v
	}
}
