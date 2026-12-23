package service_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/query"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// counting counts the List calls that reach a user store
type counting struct {
	scim.Store[scim.User]
	lists   int
	last    scim.Query
	caps    scim.Capabilities
	nilPage bool
}

func (c *counting) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	c.lists, c.last = c.lists+1, q
	page, err := c.Store.List(ctx, q)
	if c.nilPage && len(page.Resources) > 0 {
		page.Resources[0] = nil
	}
	return page, err
}

func (c *counting) Capabilities() scim.Capabilities { return c.caps }

// TestFiltersOnWhatTheGatewayOwns: meta.resourceType, schemas and
// meta.location are set by the gateway and kept by no store, and a store
// answers every filter exactly. So the gateway answers these conditions
// itself, before the store sees the filter. RFC 7644 section 3.4.2.1 uses
// meta.resourceType eq "User" as its example; in the first version of this
// design it matched only where a store happened to keep the value.
func TestFiltersOnWhatTheGatewayOwns(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	store := &counting{Store: backend.Users, caps: scim.Capabilities{Sort: true}}
	k := service.Kinds(scim.Backend{Users: store}, "test")[0]
	svc := service.New(service.Options{})
	ctx := context.Background()
	var ids []string
	for i := range 3 {
		body := map[string]any{"userName": fmt.Sprint("user", i)}
		if i == 0 {
			body[scim.SchemaEnterpriseUser] = map[string]any{"department": "Sales"}
		}
		created, err := svc.Create(ctx, k, body)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, created.Doc.ID())
	}
	const location = "https://id.example.com/hr/Users/"
	for filter, want := range map[string]struct {
		total int
		asked bool   // the store was asked
		left  string // the filter the store saw
	}{
		`meta.resourceType eq "User"`:                                           {3, true, ""},
		`meta.resourceType eq "user"`:                                           {3, true, ""},
		`meta.resourceType eq "Group"`:                                          {0, false, ""},
		`meta.resourceType ne "User"`:                                           {0, false, ""},
		`meta.resourceType eq "User" and userName eq "user1"`:                   {1, true, `userName eq "user1"`},
		`meta.resourceType eq "Group" or userName eq "user1"`:                   {1, true, `userName eq "user1"`},
		`not (meta.resourceType eq "Group")`:                                    {3, true, ""},
		`schemas eq "urn:ietf:params:scim:schemas:core:2.0:User"`:               {3, true, ""},
		`schemas eq "` + scim.SchemaEnterpriseUser + `"`:                        {1, true, scim.SchemaEnterpriseUser + " pr"},
		`schemas eq "urn:ietf:params:scim:schemas:core:2.0:Group"`:              {0, false, ""},
		`meta.location eq "` + location + ids[2] + `"`:                          {1, true, `id eq "` + ids[2] + `"`},
		`meta.location eq "https://elsewhere.example.com/Users/` + ids[2] + `"`: {0, false, ""},
	} {
		f, err := scim.ParseFilter(filter, svc.ParseOptions(k))
		if err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
		before := store.lists
		page, err := svc.List(ctx, k, service.ListRequest{Filter: f, Location: location})
		left := ""
		if store.lists > before && store.last.Filter != nil {
			left = store.last.Filter.String()
		}
		if err != nil || page.Total != want.total || (store.lists > before) != want.asked || left != want.left {
			t.Errorf("%s: total %d, store asked %v with %q (%v); want %d, %v, %q", filter, page.Total, store.lists > before, left, err, want.total, want.asked, want.left)
		}
	}
}

// TestListRequestsAreNormalised: what a store is asked is already within
// the gateway's limits and its own, and only what it declared.
func TestListRequestsAreNormalised(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	store := &counting{Store: backend.Users, caps: scim.Capabilities{MaxCount: 50}}
	k := service.Kinds(scim.Backend{Users: store}, "test")[0]
	svc := service.New(service.Options{})
	ctx := context.Background()
	for _, c := range []struct {
		request service.ListRequest
		start   int
		count   int
	}{
		{service.ListRequest{}, 1, 50},                                         // the default page, capped by the store's own limit
		{service.ListRequest{StartIndex: -5, Count: -1, HasCount: true}, 1, 0}, // RFC 7644 section 3.4.2.4
		{service.ListRequest{StartIndex: 7, Count: 20, HasCount: true}, 7, 20},
		{service.ListRequest{Count: 100000, HasCount: true}, 1, 50},
	} {
		if _, err := svc.List(ctx, k, c.request); err != nil || store.last.StartIndex != c.start || store.last.Count != c.count {
			t.Errorf("%+v: the store was asked for startIndex %d count %d (%v); want %d and %d", c.request, store.last.StartIndex, store.last.Count, err, c.start, c.count)
		}
	}
	by, _ := scim.ParsePath("userName", svc.ParseOptions(k))
	before := store.lists
	if _, err := svc.List(ctx, k, service.ListRequest{Sort: &scim.Sort{By: by.AttrPath}}); !errors.Is(err, scim.ErrInvalidValue) || store.lists != before {
		t.Errorf("sortBy for a store that cannot sort: %v; the store must not be asked", err)
	}
	// A nil entry in a page is a bug of the store, as a nil resource is: 500, not a shorter page
	if _, err := svc.Create(ctx, k, map[string]any{"userName": "u"}); err != nil {
		t.Fatal(err)
	}
	store.nilPage = true
	if _, err := svc.List(ctx, k, service.ListRequest{}); !errors.Is(err, scimerr.ErrContract) {
		t.Errorf("a nil entry in a page: %v, want a contract violation", err)
	}
}

// ---- a third resource type ----

// docs is a store of documents: what a resource type without a Go struct
// is served from. It is 60 lines and knows nothing about devices.
type docs struct {
	mu   sync.Mutex
	rows map[string]doc.Doc
	seq  int
}

func (s *docs) Get(_ context.Context, id string, _ scim.Projection) (doc.Doc, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.rows[id]
	if !ok {
		return nil, scim.ErrNotFound
	}
	return d.Clone(), nil
}

func (s *docs) List(_ context.Context, q scim.Query) (service.Page, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []doc.Doc
	for _, d := range s.rows {
		all = append(all, d.Clone())
	}
	indexes, total := query.List(all, q)
	page := service.Page{Total: total}
	for _, i := range indexes {
		page.Docs = append(page.Docs, all[i])
	}
	return page, nil
}

func (s *docs) put(id string, d doc.Doc, version int) doc.Doc {
	stored := d.Clone()
	stored["id"] = id
	stored["meta"] = map[string]any{"created": "2026-01-01T00:00:00Z", "lastModified": "2026-01-01T00:00:00Z", "version": strconv.Itoa(version)}
	s.rows[id] = stored
	return stored.Clone()
}

func (s *docs) Create(_ context.Context, d doc.Doc) (doc.Doc, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	return s.put("d"+strconv.Itoa(s.seq), d, 1), nil
}

func (s *docs) Replace(_ context.Context, id string, d doc.Doc, expected string) (doc.Doc, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.rows[id]
	if !ok {
		return nil, scim.ErrNotFound
	}
	if expected != "" && expected != cur.Version() {
		return nil, scim.ErrVersionMismatch
	}
	version, _ := strconv.Atoi(cur.Version())
	return s.put(id, d, version+1), nil
}

func (s *docs) Delete(_ context.Context, id, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, id)
	return nil
}

// deviceType is Device, after RFC 9944, with a secret that is never
// returned: 12 lines of data.
func deviceType() *scim.ResourceType {
	return (&scim.ResourceType{
		Name: "Device", Endpoint: "/Devices",
		Schema: &scim.Schema{ID: "urn:ietf:params:scim:schemas:core:2.0:Device", Name: "Device", Attributes: []*scim.Attribute{
			{Name: "displayName", Type: scim.String, Required: true},
			{Name: "active", Type: scim.Boolean, Default: true},
			{Name: "serialNumber", Type: scim.String, CaseExact: true, Mutability: scim.Immutable, Uniqueness: scim.UniqueServer},
			{Name: "ports", Type: scim.Integer, MultiValued: true},
			{Name: "pairingSecret", Type: scim.String, Mutability: scim.WriteOnly, Returned: scim.ReturnedNever},
		}},
	}).Clone()
}

// TestTheEngineIsGeneric is the test of ADR 0001 now that v2.0 mounts only
// users and groups. A third resource type is a schema table and a store of
// documents; the service, PATCH, validation, defaults, filters and the
// boundary to the store work from the table, with no line written for
// devices. Opening this to backends in a later release is a field of
// scim.Backend and a codec, not a change to the engine.
func TestTheEngineIsGeneric(t *testing.T) {
	typ := deviceType()
	store := &docs{rows: map[string]doc.Doc{}}
	k := &service.Kind{Type: typ, Store: service.Guard(store, typ, scim.Capabilities{}), Scope: "test"}
	svc := service.New(service.Options{})
	ctx := context.Background()

	created, err := svc.Create(ctx, k, map[string]any{"DISPLAYNAME": "Sensor 7", "serialNumber": "SN-7", "ports": []any{int64(9007199254740993), int64(443)}, "pairingSecret": "s3cret", "bogus": 1})
	if err != nil {
		t.Fatal(err)
	}
	d := created.Doc
	if d["displayName"] != "Sensor 7" || d["active"] != true || d["bogus"] != nil || d["ports"].([]any)[0] != int64(9007199254740993) {
		t.Errorf("created: %v; names are the schema's, the default is applied, an unknown attribute is dropped, an integer keeps its digits", d)
	}
	// The secret went to the store and did not come back, though the store returns it
	if store.rows[d.ID()]["pairingSecret"] != "s3cret" || d["pairingSecret"] != nil {
		t.Errorf("the never-returned attribute: stored %v, returned %v", store.rows[d.ID()]["pairingSecret"], d["pairingSecret"])
	}
	patch := func(ops string) (service.Result, error) {
		decoded, err := svc.DecodePatch(k, []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+ops+`]}`))
		if err != nil {
			return service.Result{}, err
		}
		return svc.Patch(ctx, k, d.ID(), decoded, service.Precondition{})
	}
	res, err := patch(`{"op":"Replace","path":"active","value":"False"},{"op":"add","path":"ports","value":[8443]}`)
	if err != nil || res.Doc["active"] != false || len(res.Doc["ports"].([]any)) != 3 || res.Version != "2" {
		t.Errorf("patch: %v %v", res.Doc, err)
	}
	// The stored secret is still there: the PATCH never saw it, and a
	// Replace without one means keep. The engine does not hand a store its
	// own secret back as if it were new.
	if got := store.rows[d.ID()]["pairingSecret"]; got != nil && got != "s3cret" {
		t.Errorf("the secret after a PATCH that did not name it: %v", got)
	}
	for name, c := range map[string]struct {
		ops  string
		kind error
	}{
		"a required attribute cannot be removed": {`{"op":"remove","path":"displayName"}`, scimerr.ErrMutability},
		"meta is read-only":                      {`{"op":"replace","path":"meta.created","value":"2000-01-01T00:00:00Z"}`, scimerr.ErrMutability},
		"an immutable attribute cannot change":   {`{"op":"replace","path":"serialNumber","value":"SN-8"}`, scimerr.ErrMutability},
		"a value has the type of its row":        {`{"op":"replace","path":"displayName","value":7}`, scim.ErrInvalidValue},
		"a write-only attribute is not removed":  {`{"op":"remove","path":"pairingSecret"}`, scim.ErrInvalidValue},
	} {
		if _, err := patch(c.ops); !errors.Is(err, c.kind) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A filter on the secret is refused where every filter is parsed
	if _, err := scim.ParseFilter(`pairingSecret sw "s"`, svc.ParseOptions(k)); !errors.Is(err, scim.ErrInvalidFilter) {
		t.Errorf("a filter on a never-returned attribute: %v", err)
	}
	f, _ := scim.ParseFilter(`serialNumber eq "sn-7" or ports eq 443`, svc.ParseOptions(k))
	if page, err := svc.List(ctx, k, service.ListRequest{Filter: f}); err != nil || page.Total != 1 {
		t.Errorf("list: %d (%v); serialNumber compares with case, ports is an integer", page.Total, err)
	}
}

// pages is a store whose List returns what it is told to
type pages struct {
	scim.Store[scim.User]
	page scim.Page[scim.User]
}

func (p pages) List(context.Context, scim.Query) (scim.Page[scim.User], error) { return p.page, nil }

// A page that contradicts itself is a bug of the backend, and a 500: a
// client that pages by it would skip users, or never come to an end.
func TestAPageMustAddUp(t *testing.T) {
	one := func(id string) *scim.User {
		return &scim.User{ID: id, UserName: id, Meta: &scim.Meta{Version: "1"}}
	}
	svc := service.New(service.Options{})
	for name, c := range map[string]struct {
		page scim.Page[scim.User]
		ok   bool
	}{
		"right":                  {scim.Page[scim.User]{Total: 5, Resources: []*scim.User{one("a"), one("b")}}, true},
		"more than was asked":    {scim.Page[scim.User]{Total: 5, Resources: []*scim.User{one("a"), one("b"), one("c")}}, false},
		"more than there are":    {scim.Page[scim.User]{Total: 1, Resources: []*scim.User{one("a"), one("b")}}, false},
		"less than none":         {scim.Page[scim.User]{Total: -1}, false},
		"a resource that is nil": {scim.Page[scim.User]{Total: 2, Resources: []*scim.User{one("a"), nil}}, false},
	} {
		k := service.Kinds(scim.Backend{Users: pages{scimtest.NewMemoryBackend().Users, c.page}}, "test")[0]
		_, err := svc.List(context.Background(), k, service.ListRequest{Count: 2, HasCount: true})
		if (err == nil) != c.ok || err != nil && !errors.Is(err, scimerr.ErrContract) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
