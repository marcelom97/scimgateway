package doc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/marcelom97/scimgateway/v2/scim"
)

// Codec converts between a typed resource and a Doc. From copies everything
// it reads, so the engine never shares memory with a value a store
// returned; To builds a fresh value that is the store's to keep.
type Codec[T any] struct {
	From func(*T) (Doc, error)
	To   func(Doc) (*T, error)
}

// The codecs of the built-in types are written by hand: no reflection and
// no JSON round trip at run time. A test walks the schema tables and fails
// when a codec misses an attribute.
//
// Two rules hold at this boundary, whatever the schema tables say:
//
//   - From never emits a password. A value a store returns in that field
//     stops here, so no response, filter, sort, hash, comparison or later
//     Replace can see it.
//   - To refuses a value of the wrong shape. The request decoder checks
//     shapes first; this is the second line, so that a number where a
//     userName belongs can never reach a store as an empty string.
var (
	Users  = Codec[scim.User]{From: fromUser, To: toUser}
	Groups = Codec[scim.Group]{From: fromGroup, To: toGroup}
)

// ---- small readers and writers ----

func putStr(m map[string]any, key, value string) {
	if value != "" {
		m[key] = value
	}
}

// reader reads values out of a document and remembers the first one that
// has the wrong shape
type reader struct{ err error }

func (r *reader) wrong(key, want string) {
	if r.err == nil {
		r.err = scim.Errorf(scim.ErrInvalidValue, "%s must be %s", key, want)
	}
}

func (r *reader) str(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, isString := v.(string)
	if !isString {
		r.wrong(key, "a string")
	}
	return s
}

func (r *reader) flag(m map[string]any, key string) (value, present bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return false, false
	}
	b, isBool := v.(bool)
	if !isBool {
		r.wrong(key, "true or false")
	}
	return b, true
}

func (r *reader) strs(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	list, isList := v.([]any)
	if !isList {
		r.wrong(key, "an array of strings")
	}
	var out []string
	for _, e := range list {
		s, isString := e.(string)
		if !isString {
			r.wrong(key, "an array of strings")
		}
		out = append(out, s)
	}
	return out
}

func (r *reader) object(m map[string]any, key string) map[string]any {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	o, isObject := v.(map[string]any)
	if !isObject {
		r.wrong(key, "an object")
	}
	return o
}

func (r *reader) objects(m map[string]any, key string) []map[string]any {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	list, isList := v.([]any)
	if !isList {
		r.wrong(key, "an array of objects")
	}
	var out []map[string]any
	for _, e := range list {
		o, isObject := e.(map[string]any)
		if !isObject {
			r.wrong(key, "an array of objects")
			continue
		}
		out = append(out, o)
	}
	return out
}

func isURN(key string) bool { return len(key) > 4 && strings.EqualFold(key[:4], "urn:") }

func putCommon(d Doc, id, externalID string, schemas []string, meta *scim.Meta) {
	putStr(d, "id", id)
	putStr(d, "externalId", externalID)
	if len(schemas) > 0 {
		list := make([]any, len(schemas))
		for i, s := range schemas {
			list[i] = s
		}
		d["schemas"] = list
	}
	if meta == nil {
		return
	}
	m := map[string]any{}
	putStr(m, "resourceType", meta.ResourceType)
	putStr(m, "location", meta.Location)
	putStr(m, "version", meta.Version)
	if meta.Created != nil {
		m["created"] = meta.Created.UTC().Format(time.RFC3339Nano)
	}
	if meta.LastModified != nil {
		m["lastModified"] = meta.LastModified.UTC().Format(time.RFC3339Nano)
	}
	if len(m) > 0 {
		d["meta"] = m
	}
}

func (r *reader) meta(d Doc) *scim.Meta {
	m := r.object(d, "meta")
	if m == nil {
		return nil
	}
	meta := &scim.Meta{ResourceType: r.str(m, "resourceType"), Location: r.str(m, "location"), Version: r.str(m, "version")}
	if t, err := time.Parse(time.RFC3339Nano, r.str(m, "created")); err == nil {
		meta.Created = &t
	}
	if t, err := time.Parse(time.RFC3339Nano, r.str(m, "lastModified")); err == nil {
		meta.LastModified = &t
	}
	return meta
}

// putExtensions copies the extension objects of a typed resource into d, as
// they are: raw JSON. Only members whose name is a URN and whose value is
// an object are extensions; whatever else the catch-all field picked up is
// not SCIM data.
func putExtensions(d Doc, extensions map[string]json.RawMessage) error {
	for key, raw := range extensions {
		if !isURN(key) {
			continue
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || string(trimmed) == "null" || string(trimmed) == "{}" {
			continue
		}
		if trimmed[0] != '{' || !json.Valid(trimmed) {
			return fmt.Errorf("extension %s is not a JSON object", key)
		}
		d[key] = append(json.RawMessage(nil), trimmed...)
	}
	return nil
}

// getExtensions returns every extension object of d. One the engine never
// looked into is handed on byte for byte. One it changed is encoded, and an
// encoding error is an error: nothing is dropped silently.
func getExtensions(d Doc) (map[string]json.RawMessage, error) {
	var out map[string]json.RawMessage
	for key, v := range d {
		if !isURN(key) || Empty(v) {
			continue
		}
		raw, isRaw := v.(json.RawMessage)
		if !isRaw {
			if _, isObject := v.(map[string]any); !isObject {
				return nil, scim.Errorf(scim.ErrInvalidValue, "%s must be an object", key)
			}
			encoded, err := json.Marshal(v)
			if err != nil {
				return nil, scim.Errorf(scim.ErrInvalidValue, "%s holds a value that cannot be encoded", key)
			}
			raw = encoded
		}
		if out == nil {
			out = map[string]json.RawMessage{}
		}
		out[key] = append(json.RawMessage(nil), raw...)
	}
	return out, nil
}

// valued is the set of simple multi-valued attribute types, which share
// one underlying struct
type valued interface {
	scim.Email | scim.PhoneNumber | scim.IM | scim.Photo | scim.Entitlement | scim.Role | scim.X509Certificate
}

func putValued[E valued](d Doc, key string, in []E) {
	if len(in) == 0 {
		return
	}
	list := make([]any, len(in))
	for i, e := range in {
		v := scim.MultiValue(e)
		m := map[string]any{"value": v.Value}
		putStr(m, "type", v.Type)
		putStr(m, "display", v.Display)
		if v.Primary {
			m["primary"] = true
		}
		list[i] = m
	}
	d[key] = list
}

func getValued[E valued](r *reader, d Doc, key string) []E {
	var out []E
	for _, m := range r.objects(d, key) {
		primary, _ := r.flag(m, "primary")
		out = append(out, E(scim.MultiValue{Value: r.str(m, "value"), Type: r.str(m, "type"), Display: r.str(m, "display"), Primary: primary}))
	}
	return out
}

// ---- User ----

func fromUser(u *scim.User) (Doc, error) {
	if u == nil {
		return nil, fmt.Errorf("nil user")
	}
	d := Doc{}
	putCommon(d, u.ID, u.ExternalID, u.Schemas, u.Meta)
	putStr(d, "userName", u.UserName)
	if n := u.Name; n != nil {
		m := map[string]any{}
		putStr(m, "formatted", n.Formatted)
		putStr(m, "familyName", n.FamilyName)
		putStr(m, "givenName", n.GivenName)
		putStr(m, "middleName", n.MiddleName)
		putStr(m, "honorificPrefix", n.HonorificPrefix)
		putStr(m, "honorificSuffix", n.HonorificSuffix)
		if len(m) > 0 {
			d["name"] = m
		}
	}
	putStr(d, "displayName", u.DisplayName)
	putStr(d, "nickName", u.NickName)
	putStr(d, "profileUrl", u.ProfileURL)
	putStr(d, "title", u.Title)
	putStr(d, "userType", u.UserType)
	putStr(d, "preferredLanguage", u.PreferredLanguage)
	putStr(d, "locale", u.Locale)
	putStr(d, "timezone", u.Timezone)
	if u.Active != nil {
		d["active"] = *u.Active
	}
	// u.Password is not read. This line that is not here is the boundary.
	putValued(d, "emails", u.Emails)
	putValued(d, "phoneNumbers", u.PhoneNumbers)
	putValued(d, "ims", u.IMs)
	putValued(d, "photos", u.Photos)
	putValued(d, "entitlements", u.Entitlements)
	putValued(d, "roles", u.Roles)
	putValued(d, "x509Certificates", u.X509Certificates)
	if len(u.Addresses) > 0 {
		list := make([]any, len(u.Addresses))
		for i, a := range u.Addresses {
			m := map[string]any{}
			putStr(m, "formatted", a.Formatted)
			putStr(m, "streetAddress", a.StreetAddress)
			putStr(m, "locality", a.Locality)
			putStr(m, "region", a.Region)
			putStr(m, "postalCode", a.PostalCode)
			putStr(m, "country", a.Country)
			putStr(m, "type", a.Type)
			if a.Primary {
				m["primary"] = true
			}
			list[i] = m
		}
		d["addresses"] = list
	}
	if len(u.Groups) > 0 {
		list := make([]any, len(u.Groups))
		for i, g := range u.Groups {
			m := map[string]any{"value": g.Value}
			putStr(m, "$ref", g.Ref)
			putStr(m, "display", g.Display)
			putStr(m, "type", g.Type)
			list[i] = m
		}
		d["groups"] = list
	}
	return d, putExtensions(d, u.Extensions)
}

func toUser(d Doc) (*scim.User, error) {
	r := &reader{}
	u := &scim.User{
		ID: r.str(d, "id"), ExternalID: r.str(d, "externalId"), Schemas: r.strs(d, "schemas"), Meta: r.meta(d),
		UserName: r.str(d, "userName"), DisplayName: r.str(d, "displayName"), NickName: r.str(d, "nickName"),
		ProfileURL: r.str(d, "profileUrl"), Title: r.str(d, "title"), UserType: r.str(d, "userType"),
		PreferredLanguage: r.str(d, "preferredLanguage"), Locale: r.str(d, "locale"), Timezone: r.str(d, "timezone"),
		Password:         r.str(d, "password"), // present only when the request set one
		Emails:           getValued[scim.Email](r, d, "emails"),
		PhoneNumbers:     getValued[scim.PhoneNumber](r, d, "phoneNumbers"),
		IMs:              getValued[scim.IM](r, d, "ims"),
		Photos:           getValued[scim.Photo](r, d, "photos"),
		Entitlements:     getValued[scim.Entitlement](r, d, "entitlements"),
		Roles:            getValued[scim.Role](r, d, "roles"),
		X509Certificates: getValued[scim.X509Certificate](r, d, "x509Certificates"),
	}
	if n := r.object(d, "name"); n != nil {
		u.Name = &scim.Name{
			Formatted: r.str(n, "formatted"), FamilyName: r.str(n, "familyName"), GivenName: r.str(n, "givenName"),
			MiddleName: r.str(n, "middleName"), HonorificPrefix: r.str(n, "honorificPrefix"), HonorificSuffix: r.str(n, "honorificSuffix"),
		}
	}
	if active, present := r.flag(d, "active"); present {
		u.Active = &active
	}
	for _, a := range r.objects(d, "addresses") {
		primary, _ := r.flag(a, "primary")
		u.Addresses = append(u.Addresses, scim.Address{
			Formatted: r.str(a, "formatted"), StreetAddress: r.str(a, "streetAddress"), Locality: r.str(a, "locality"),
			Region: r.str(a, "region"), PostalCode: r.str(a, "postalCode"), Country: r.str(a, "country"),
			Type: r.str(a, "type"), Primary: primary,
		})
	}
	for _, g := range r.objects(d, "groups") {
		u.Groups = append(u.Groups, scim.GroupRef{Value: r.str(g, "value"), Ref: r.str(g, "$ref"), Display: r.str(g, "display"), Type: r.str(g, "type")})
	}
	if r.err != nil {
		return nil, r.err
	}
	var err error
	u.Extensions, err = getExtensions(d)
	return u, err
}

// ---- Group ----

func fromGroup(g *scim.Group) (Doc, error) {
	if g == nil {
		return nil, fmt.Errorf("nil group")
	}
	d := Doc{}
	putCommon(d, g.ID, g.ExternalID, g.Schemas, g.Meta)
	putStr(d, "displayName", g.DisplayName)
	if len(g.Members) > 0 {
		d["members"] = MembersToList(g.Members)
	}
	return d, putExtensions(d, g.Extensions)
}

func toGroup(d Doc) (*scim.Group, error) {
	r := &reader{}
	g := &scim.Group{
		ID: r.str(d, "id"), ExternalID: r.str(d, "externalId"), Schemas: r.strs(d, "schemas"), Meta: r.meta(d),
		DisplayName: r.str(d, "displayName"),
	}
	for _, m := range r.objects(d, "members") {
		g.Members = append(g.Members, scim.MemberRef{Value: r.str(m, "value"), Ref: r.str(m, "$ref"), Type: r.str(m, "type"), Display: r.str(m, "display")})
	}
	if r.err != nil {
		return nil, r.err
	}
	var err error
	g.Extensions, err = getExtensions(d)
	return g, err
}

// MembersToList converts member references to their Doc form.
func MembersToList(members []scim.MemberRef) []any {
	list := make([]any, len(members))
	for i, m := range members {
		e := map[string]any{"value": m.Value}
		putStr(e, "$ref", m.Ref)
		putStr(e, "type", m.Type)
		putStr(e, "display", m.Display)
		list[i] = e
	}
	return list
}

// ListToMembers converts the Doc form of members to references. Entries
// that are not objects are left out; the caller compares the lengths.
func ListToMembers(v any) []scim.MemberRef {
	list, _ := v.([]any)
	var out []scim.MemberRef
	for _, e := range list {
		if m, ok := e.(map[string]any); ok {
			value, _ := m["value"].(string)
			ref, _ := m["$ref"].(string)
			kind, _ := m["type"].(string)
			display, _ := m["display"].(string)
			out = append(out, scim.MemberRef{Value: value, Ref: ref, Type: kind, Display: display})
		}
	}
	return out
}
