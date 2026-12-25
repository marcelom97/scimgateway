// Package bulk runs a bulk request (RFC 7644 section 3.7). Each operation is
// the service call that the same request over HTTP makes: bulk has no
// lifecycle of its own, so an operation cannot behave one way over HTTP and
// another way in bulk, as it did in v1 ("active": null defaulted to true
// over HTTP and stayed unset in bulk).
//
// The rules:
//
//   - Order: the order of the request, as in v1. An operation that refers
//     to the bulkId of a later one, or to its own, answers 409, as in v1.
//     Reordering by the dependency graph is left for a later release, since
//     neither Entra ID nor Okta uses /Bulk.
//   - References: "bulkId:x" is replaced in the path, and in the data where
//     the schema says that a value names a resource: at an attribute that has
//     a $ref beside its value. Elsewhere it is text. A store never sees a
//     bulkId.
//   - failOnErrors: counted in the order of execution; the rest do not run
//     and have no result.
//   - version is the operation's precondition, read by the parser of
//     If-Match.
//
// Rendering the results, with their locations and logged errors, is the
// server's: this package knows no URLs.
package bulk

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/patch"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
)

const requestSchema = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"

// Operation is one operation of a BulkRequest.
type Operation struct {
	Method  string          `json:"method"`
	BulkID  string          `json:"bulkId"`
	Version string          `json:"version"`
	Path    string          `json:"path"`
	Data    json.RawMessage `json:"data"`
}

// Request is a BulkRequest message.
type Request struct {
	Schemas      []string    `json:"schemas"`
	FailOnErrors int         `json:"failOnErrors"`
	Operations   []Operation `json:"Operations"`
}

// Result is the outcome of one operation.
type Result struct {
	Operation Operation
	// Kind and ID name the resource, when the operation names or created one
	Kind *service.Kind
	ID   string
	// Status is the HTTP status of a success, and Err the error otherwise
	Status  int
	Outcome service.Result
	Err     error
}

// Decode reads a BulkRequest message with at most max operations. A bulkId
// that two operations have is refused: a reference to it would name either.
func Decode(body []byte, max int) (Request, error) {
	var r Request
	if err := json.Unmarshal(body, &r); err != nil {
		return r, scim.Errorf(scimerr.ErrInvalidSyntax, "the body is not a BulkRequest message")
	}
	isBulk := false
	for _, s := range r.Schemas {
		isBulk = isBulk || strings.EqualFold(s, requestSchema)
	}
	if !isBulk {
		return r, scim.Errorf(scimerr.ErrInvalidSyntax, "schemas must hold %s", requestSchema)
	}
	if len(r.Operations) > max {
		return r, scim.Errorf(scimerr.ErrTooLarge, "a bulk request may hold at most %d operations", max)
	}
	seen := map[string]bool{}
	for _, op := range r.Operations {
		if op.BulkID != "" && seen[op.BulkID] {
			return r, scim.Errorf(scim.ErrInvalidValue, "two operations have the bulkId %q", op.BulkID)
		}
		seen[op.BulkID] = true
	}
	return r, nil
}

// Run executes the operations in order and returns the results of those
// that ran. It ends early at failOnErrors, and with an error when the client
// has gone.
func Run(ctx context.Context, svc *service.Service, kinds []*service.Kind, r Request) ([]Result, error) {
	x := &run{svc: svc, kinds: kinds, work: svc.Work(), created: map[string]string{}}
	var results []Result
	failed := 0
	for _, op := range r.Operations {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		result := x.one(ctx, op)
		results = append(results, result)
		if result.Err != nil {
			if failed++; r.FailOnErrors > 0 && failed >= r.FailOnErrors {
				break
			}
		} else if op.BulkID != "" && result.Status == http.StatusCreated {
			x.created[op.BulkID] = result.ID
		}
	}
	return results, nil
}

type run struct {
	svc     *service.Service
	kinds   []*service.Kind
	work    *patch.Work
	created map[string]string // the id of the resource each bulkId stands for
}

func (x *run) one(ctx context.Context, op Operation) Result {
	r := Result{Operation: op}
	fail := func(err error) Result {
		r.Err = err
		return r
	}
	method := strings.ToUpper(op.Method)
	endpoint, segment, _ := strings.Cut(strings.Trim(op.Path, "/"), "/")
	var k *service.Kind
	for _, candidate := range x.kinds {
		if candidate.Type.Endpoint == "/"+endpoint {
			k = candidate
		}
	}
	id, err := service.ParseID(segment)
	named := k != nil && err == nil
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		if named && !strings.HasPrefix(segment, prefix) {
			r.Kind, r.ID = k, id // the result of anything but a POST has its location
		}
		return fail(scim.Errorf(scim.ErrInvalidValue, "method %q cannot be used in a bulk request", op.Method))
	}
	if !named || (id == "") != (method == http.MethodPost) {
		return fail(scim.Errorf(scim.ErrInvalidPath, "%s %q names no resource or resource type", method, op.Path))
	}
	r.Kind = k
	refs := references{created: x.created}
	if strings.HasPrefix(segment, prefix) {
		if id = refs.resolve(id); refs.err() != nil {
			return fail(refs.err())
		}
	}
	r.ID = id

	pre := service.ParseIfMatch(op.Version)
	switch method {
	case http.MethodPost, http.MethodPut:
		body, err := service.DecodeBody(k, op.Data)
		if err != nil {
			return fail(err)
		}
		body = schema.MapReferences(body, k.Type, refs.resolve)
		if refs.err() != nil {
			return fail(refs.err())
		}
		if method == http.MethodPut {
			r.Status = http.StatusOK
			r.Outcome, r.Err = x.svc.ReplaceWithin(ctx, x.work, k, id, body, pre)
			return r
		}
		r.Status = http.StatusCreated
		if r.Outcome, r.Err = x.svc.Create(ctx, k, body); r.Err == nil {
			r.ID = r.Outcome.Doc.ID()
		}
	case http.MethodPatch:
		ops, err := x.svc.DecodeBulkPatch(k, op.Data)
		if err != nil {
			return fail(err)
		}
		patch.MapReferences(ops, k.Type, refs.resolve)
		if refs.err() != nil {
			return fail(refs.err())
		}
		r.Status = http.StatusOK
		if r.Outcome, r.Err = x.svc.PatchWithin(ctx, x.work, k, id, ops, pre); r.Outcome.Doc == nil {
			r.Status = http.StatusNoContent // a group behind a member store
		}
	case http.MethodDelete:
		r.Status = http.StatusNoContent
		r.Err = x.svc.Delete(ctx, k, id, pre)
	}
	return r
}

const prefix = "bulkId:"

// references resolves the references of one operation and remembers the
// first that names nothing
type references struct {
	created map[string]string
	missing string
}

func (r *references) resolve(value string) string {
	name, isReference := strings.CutPrefix(value, prefix)
	if !isReference {
		return value
	}
	id, ok := r.created[name]
	if !ok && r.missing == "" {
		r.missing = value
	}
	return id
}

func (r *references) err() error {
	if r.missing == "" {
		return nil
	}
	return scim.Errorf(scimerr.ErrReference, "%s names no resource that an earlier operation created", r.missing)
}
