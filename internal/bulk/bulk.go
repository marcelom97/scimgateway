// Package bulk plans a bulk request (RFC 7644 section 3.7) and runs each
// of its operations through the service, exactly as a single request runs.
// It has no lifecycle of its own, so an operation cannot behave one way over
// HTTP and another way in bulk, as it did in v1 ("active": null defaulted to
// true over HTTP and stayed unset in bulk).
//
// TODO(v2 alpha.3): Run. This is the types and the rules.
//
// The rules:
//
//   - Order: the order of the request, as in v1. An operation that refers
//     to the bulkId of a later one answers 409, as in v1; reordering by the
//     dependency graph is left for a later release, since neither Entra ID
//     nor Okta uses /Bulk.
//   - References: "bulkId:x" is replaced in the path and in the data at
//     attributes whose schema type is reference, or whose sibling is $ref,
//     not at every key named "value". A store never sees a bulkId.
//   - Cycles: the operations of a cycle answer 409.
//   - failOnErrors: counted in execution order; the rest do not run.
//   - Results: listed in the order of the request.
//   - Each operation's path is resolved through the same route table as
//     HTTP, so bulk works for every mounted resource type.
//   - version becomes the operation's precondition through the same parser
//     as If-Match.
//   - Limits: operations and payload size, checked before the body is read.
//     The operations of a PATCH inside a bulk request count against
//     MaxPatchOperations, as they do over HTTP.
package bulk

import (
	"context"
	"encoding/json"

	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Operation is one operation of a BulkRequest.
type Operation struct {
	Method  string          `json:"method"`
	BulkID  string          `json:"bulkId,omitempty"`
	Version string          `json:"version,omitempty"`
	Path    string          `json:"path"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Result is one operation of a BulkResponse.
type Result struct {
	Method   string            `json:"method"`
	BulkID   string            `json:"bulkId,omitempty"`
	Version  string            `json:"version,omitempty"`
	Location string            `json:"location,omitempty"`
	Status   string            `json:"status"`
	Response *scimerr.Response `json:"response,omitempty"`
}

// Processor runs bulk requests for one mounted backend.
type Processor struct {
	Service *service.Service
	Kinds   []*service.Kind
	// MaxOperations and MaxPayloadBytes are advertised in ServiceProviderConfig
	MaxOperations   int
	MaxPayloadBytes int64
}

// Run executes a planned request and returns one result per operation, in
// the order of the request.
func (p *Processor) Run(ctx context.Context, ops []Operation, failOnErrors int) ([]Result, error) {
	return nil, scim.Errorf(scim.ErrNotSupported, "bulk is not implemented yet")
}
