package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
)

const assetURN = "urn:acme:params:scim:schemas:extension:asset:2.0:Device"

const storedAsset = `{"note":"n","tag":"T1","bookValue":"100","owner":{"value":"o1","displayName":"Bob"},"place":{"room":"1","site":"Athens","region":"EU"},
	"keepers":[{"value":"k1","since":"2020"},{"value":"k2","since":"2021"}]}`

// kept is what is left of storedAsset when a request sends nothing for it but
// more: what only the server sets, at every level
func kept(more string) string {
	if more != "" {
		more = "," + more
	}
	return `{"tag":"T1","bookValue":"100","place":{"site":"Athens","region":"EU"}` + more + `}`
}

// assetType is a device with an extension that has attributes of every
// mutability, at every level
func assetType() *scim.ResourceType {
	typ := deviceType()
	typ.Extensions = []scim.SchemaExtension{{Schema: &scim.Schema{ID: assetURN, Name: "Asset", Attributes: []*scim.Attribute{
		{Name: "note", Type: scim.String},
		{Name: "tag", Type: scim.String, Mutability: scim.Immutable},
		{Name: "bookValue", Type: scim.String, Mutability: scim.ReadOnly},
		{Name: "owner", Type: scim.Complex, SubAttributes: []*scim.Attribute{
			{Name: "value", Type: scim.String, CaseExact: true},
			{Name: "displayName", Type: scim.String, Mutability: scim.ReadOnly},
		}},
		{Name: "place", Type: scim.Complex, SubAttributes: []*scim.Attribute{
			{Name: "room", Type: scim.String},
			{Name: "site", Type: scim.String, Mutability: scim.Immutable},
			{Name: "region", Type: scim.String, Mutability: scim.ReadOnly},
		}},
		{Name: "keepers", Type: scim.Complex, MultiValued: true, SubAttributes: []*scim.Attribute{
			{Name: "value", Type: scim.String, CaseExact: true},
			{Name: "since", Type: scim.String, Mutability: scim.ReadOnly},
		}},
	}}}}
	return typ
}

// A PUT sets what the client may set (RFC 7644 section 3.5.1). A read-only
// or immutable attribute it leaves out, or cannot know about, stays as it is
// stored, at the top level and inside a registered extension.
func TestPutKeepsWhatAClientCannotSet(t *testing.T) {
	typ := assetType()
	for name, c := range map[string]struct {
		stored string // the extension in the store
		put    string // members of the body besides displayName
		want   string // the extension afterwards; "" for none
		err    error
	}{
		"nothing sent":                 {storedAsset, ``, kept(``), nil},
		"an empty extension":           {storedAsset, `"` + assetURN + `":{}`, kept(``), nil},
		"read-only values are not set": {storedAsset, `"` + assetURN + `":{"bookValue":"1","tag":"T1"}`, kept(``), nil},
		"another immutable value":      {storedAsset, `"` + assetURN + `":{"tag":"T2"}`, ``, scimerr.ErrMutability},
		"the first immutable value":    {`{"note":"n"}`, `"` + assetURN + `":{"tag":"T2"}`, `{"tag":"T2"}`, nil},
		"the same owner":               {storedAsset, `"` + assetURN + `":{"owner":{"value":"o1"}}`, kept(`"owner":{"value":"o1","displayName":"Bob"}`), nil},
		"another owner":                {storedAsset, `"` + assetURN + `":{"owner":{"value":"o2","displayName":"x"}}`, kept(`"owner":{"value":"o2"}`), nil},
		"parts of an object":           {storedAsset, `"` + assetURN + `":{"place":{"room":"2"}}`, `{"tag":"T1","bookValue":"100","place":{"room":"2","site":"Athens","region":"EU"}}`, nil},
		"another immutable part":       {storedAsset, `"` + assetURN + `":{"place":{"room":"2","site":"Rome"}}`, ``, scimerr.ErrMutability},
		"a list":                       {storedAsset, `"` + assetURN + `":{"keepers":[{"value":"k3"},{"value":"k2"}]}`, kept(`"keepers":[{"value":"k3"},{"value":"k2","since":"2021"}]`), nil},
		"stored in another case":       {`{"TAG":"T1","BookValue":"100","Owner":{"VALUE":"o1","DISPLAYNAME":"Bob"}}`, `"` + assetURN + `":{"owner":{"value":"o1"}}`, `{"tag":"T1","bookValue":"100","owner":{"value":"o1","displayName":"Bob"}}`, nil},
		"another part after none":      {`{"place":{"site":"Athens"}}`, `"` + assetURN + `":{"place":{"site":"Rome"}}`, ``, scimerr.ErrMutability},
		"nothing stored":               {``, `"` + assetURN + `":{"note":"m"}`, `{"note":"m"}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			store := &docs{rows: map[string]doc.Doc{}}
			k := &service.Kind{Type: typ, Store: service.Guard(store, typ), Scope: "test"}
			svc := service.New(service.Options{})
			ctx := context.Background()
			created, err := svc.Create(ctx, k, map[string]any{"displayName": "d", "serialNumber": "SN-7"})
			if err != nil {
				t.Fatal(err)
			}
			id := created.Doc.ID()
			if c.stored != "" {
				store.rows[id][assetURN] = json.RawMessage(c.stored)
			}
			before, _ := json.Marshal(store.rows[id])

			put := `{"displayName":"e"}`
			if c.put != "" {
				put = `{"displayName":"e",` + c.put + `}`
			}
			body, err := doc.Decode([]byte(put))
			if err != nil {
				t.Fatal(err)
			}
			_, err = svc.Replace(ctx, k, id, body.(map[string]any), service.Precondition{})
			if c.err != nil {
				after, _ := json.Marshal(store.rows[id])
				if !errors.Is(err, c.err) || string(before) != string(after) {
					t.Errorf("error %v, want %v and nothing written\n before %s\n after  %s", err, c.err, before, after)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			row := store.rows[id]
			want, _ := doc.Decode([]byte(c.want))
			if !doc.Equal(row[assetURN], want) {
				got, _ := json.Marshal(row[assetURN])
				t.Errorf("stored\n got  %s\n want %s", got, c.want)
			}
			if row["displayName"] != "e" || row["serialNumber"] != "SN-7" {
				t.Errorf("displayName %v, serialNumber %v; an immutable value stays when a PUT leaves it out, or two PUTs could change it", row["displayName"], row["serialNumber"])
			}
		})
	}
}

// An id that cannot change cannot be taken away with the reference around it
func TestAPatchKeepsAnImmutableReference(t *testing.T) {
	typ := assetType()
	for _, a := range typ.Extensions[0].Schema.Attributes {
		if a.Name == "owner" {
			a.SubAttributes[0].Mutability = scim.Immutable
			a.SubAttributes = append(a.SubAttributes, &scim.Attribute{Name: "$ref", Type: scim.Reference})
		}
	}
	store := &docs{rows: map[string]doc.Doc{}}
	k := &service.Kind{Type: typ, Store: service.Guard(store, typ), Scope: "test"}
	svc := service.New(service.Options{})
	ctx := context.Background()
	created, err := svc.Create(ctx, k, map[string]any{"displayName": "d"})
	if err != nil {
		t.Fatal(err)
	}
	id := created.Doc.ID()
	store.rows[id][assetURN] = json.RawMessage(storedAsset)
	for _, op := range []string{`{"op":"remove","path":"` + assetURN + `:owner.value"}`, `{"op":"replace","path":"` + assetURN + `:owner.value","value":""}`,
		`{"op":"replace","path":"` + assetURN + `:owner","value":{"value":null,"$ref":"r2"}}`} {
		ops, err := svc.DecodePatch(k, []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+op+`]}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Patch(ctx, k, id, ops, service.Precondition{}); !errors.Is(err, scimerr.ErrMutability) {
			t.Errorf("%s: %v, want a refusal", op, err)
		}
	}
}

// The same after a PATCH: what the server said about a value goes with the
// value, and removing an extension removes what the client may remove.
func TestPatchKeepsWhatAClientCannotSet(t *testing.T) {
	typ := assetType()
	for name, c := range map[string]struct {
		op   string
		want string
	}{
		"another owner":       {`{"op":"replace","path":"` + assetURN + `:owner","value":{"value":"o2"}}`, `"owner":{"value":"o2"}`},
		"another owner.value": {`{"op":"replace","path":"` + assetURN + `:owner.value","value":"o2"}`, `"owner":{"value":"o2"}`},
		"no owner.value":      {`{"op":"remove","path":"` + assetURN + `:owner.value"}`, ``},
		"the same owner":      {`{"op":"replace","path":"` + assetURN + `:owner","value":{"value":"o1"}}`, `"owner":{"value":"o1","displayName":"Bob"}`},
		"there and back":      {`{"op":"replace","path":"` + assetURN + `:owner.value","value":"o2"},{"op":"replace","path":"` + assetURN + `:owner.value","value":"o1"}`, `"owner":{"value":"o1","displayName":"Bob"}`},
		"removed and set":     {`{"op":"remove","path":"` + assetURN + `:owner"},{"op":"add","path":"` + assetURN + `:owner","value":{"value":"o1"}}`, `"owner":{"value":"o1","displayName":"Bob"}`},
		"a part of the place": {`{"op":"replace","path":"` + assetURN + `:place.room","value":"2"}`, `"place":{"room":"2","site":"Athens","region":"EU"}`},
		"another keeper":      {`{"op":"replace","path":"` + assetURN + `:keepers[value eq \"k1\"].value","value":"k9"}`, `"keepers":[{"value":"k9"},{"value":"k2","since":"2021"}]`},
		"a new list":          {`{"op":"replace","path":"` + assetURN + `:keepers","value":[{"value":"k2"},{"value":"k3"}]}`, `"keepers":[{"value":"k2","since":"2021"},{"value":"k3"}]`},
		"without a path":      {`{"op":"replace","value":{"` + assetURN + `":{"owner":{"value":"o2"}}}}`, `"owner":{"value":"o2"}`},
		"the extension":       {`{"op":"remove","path":"` + assetURN + `"}`, `the extension`},
		"something else":      {`{"op":"replace","path":"active","value":false}`, `nothing`},
	} {
		t.Run(name, func(t *testing.T) {
			store := &docs{rows: map[string]doc.Doc{}}
			k := &service.Kind{Type: typ, Store: service.Guard(store, typ), Scope: "test"}
			svc := service.New(service.Options{})
			ctx := context.Background()
			created, err := svc.Create(ctx, k, map[string]any{"displayName": "d"})
			if err != nil {
				t.Fatal(err)
			}
			id := created.Doc.ID()
			store.rows[id][assetURN] = json.RawMessage(storedAsset)
			ops, err := svc.DecodePatch(k, []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+c.op+`]}`))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.Patch(ctx, k, id, ops, service.Precondition{}); err != nil {
				t.Fatal(err)
			}

			// want is the stored extension with the named member changed
			decoded, _ := doc.Decode([]byte(storedAsset))
			want := decoded.(map[string]any)
			switch c.want {
			case "nothing":
			case "the extension":
				left, _ := doc.Decode([]byte(kept(``)))
				want = left.(map[string]any)
			case "":
				delete(want, "owner")
			default:
				changed, _ := doc.Decode([]byte("{" + c.want + "}"))
				for key, v := range changed.(map[string]any) {
					want[key] = v
				}
			}
			if got := store.rows[id][assetURN]; !doc.Equal(got, want) {
				g, _ := json.Marshal(got)
				w, _ := json.Marshal(want)
				t.Errorf("stored\n got  %s\n want %s", g, w)
			}
		})
	}
}
