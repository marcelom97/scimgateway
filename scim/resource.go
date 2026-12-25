package scim

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Schema URNs of the built-in resource types.
const (
	SchemaUser           = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup          = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaEnterpriseUser = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
)

// Meta is the meta attribute of a resource.
//
// A store sets Created, LastModified and Version. The gateway sets
// ResourceType and Location, and overwrites what a store put there.
type Meta struct {
	ResourceType string     `json:"resourceType"`
	Created      *time.Time `json:"created,omitempty"`
	LastModified *time.Time `json:"lastModified,omitempty"`
	Location     string     `json:"location,omitempty"`
	// Version is the store's own version token for the resource: a counter,
	// a change number, an upstream ETag without its quotes. It is opaque to
	// the gateway, which sends it as the weak ETag W/"<Version>" and passes
	// it back as the expected version of a write.
	//
	// It holds visible ASCII without the double quote, changes whenever what
	// the store returns for the resource changes, and does not depend on
	// which attributes were asked for. See [Store] for what it covers.
	Version string `json:"version,omitempty"`
}

// User is a SCIM User (RFC 7643 section 4.1). The JSON member names are
// those of v1, and every document a v1 plugin stored with
// json.Marshal(scim.User) decodes, whatever JSON types its extension data
// holds: extensions are kept as raw JSON.
type User struct {
	ID                string   `json:"id"`
	ExternalID        string   `json:"externalId,omitempty"`
	Meta              *Meta    `json:"meta,omitempty"`
	Schemas           []string `json:"schemas"`
	UserName          string   `json:"userName,omitempty"`
	Name              *Name    `json:"name,omitempty"`
	DisplayName       string   `json:"displayName,omitempty"`
	NickName          string   `json:"nickName,omitempty"`
	ProfileURL        string   `json:"profileUrl,omitempty"`
	Title             string   `json:"title,omitempty"`
	UserType          string   `json:"userType,omitempty"`
	PreferredLanguage string   `json:"preferredLanguage,omitempty"`
	Locale            string   `json:"locale,omitempty"`
	Timezone          string   `json:"timezone,omitempty"`
	// Active is true when a client creates a user without saying: the
	// gateway sets it, from the Default of the user type. A PUT that does
	// not say keeps what is stored. So in Replace it is nil only when a
	// client takes the value away, or when none was stored. That is no
	// value, and means neither true nor false: a request that does not say
	// would enable or disable the user. A store that can hold only true and
	// false keeps what it has.
	Active *bool `json:"active,omitempty"`
	// Password is write-only, and travels one way: from a request to the
	// store. In Create and Replace a non-empty Password is new clear text
	// and an empty one means "keep what is stored".
	//
	// The gateway discards whatever a store returns in this field before
	// anything else sees it, so a store that returns its stored value by
	// mistake neither leaks it nor gets it back as "new clear text".
	Password         string            `json:"password,omitempty"`
	Emails           []Email           `json:"emails,omitempty"`
	PhoneNumbers     []PhoneNumber     `json:"phoneNumbers,omitempty"`
	IMs              []IM              `json:"ims,omitempty"`
	Photos           []Photo           `json:"photos,omitempty"`
	Addresses        []Address         `json:"addresses,omitempty"`
	Groups           []GroupRef        `json:"groups,omitempty"`
	Entitlements     []Entitlement     `json:"entitlements,omitempty"`
	Roles            []Role            `json:"roles,omitempty"`
	X509Certificates []X509Certificate `json:"x509Certificates,omitempty"`
	// Extensions holds every JSON member this struct does not declare,
	// keyed by member name. That is every extension schema, the enterprise
	// extension included, keyed by URN, each a JSON object.
	//
	// There is one home for extension data and it is this map. A store
	// that persists json.Marshal(user) keeps it without further code; a
	// store with columns needs one JSON column for it. The values are raw
	// JSON: a store that only passes them on pays nothing to decode them,
	// and the gateway leaves an extension it has no reason to touch byte
	// for byte as it was.
	//
	// Read one with [Extension], or the enterprise extension with
	// [User.Enterprise].
	Extensions map[string]json.RawMessage `json:",embed"`
}

// Enterprise returns the enterprise extension of the user, or nil when it
// has none. It is a copy, decoded from Extensions on each call: a change to
// it reaches the user only through [User.SetEnterprise].
func (u *User) Enterprise() (*EnterpriseUser, error) {
	e, ok, err := Extension[EnterpriseUser](u.Extensions, SchemaEnterpriseUser)
	if !ok || err != nil {
		return nil, err
	}
	return &e, nil
}

// SetEnterprise stores e as the enterprise extension. Nil removes it.
func (u *User) SetEnterprise(e *EnterpriseUser) error {
	if e == nil {
		return SetExtension(&u.Extensions, SchemaEnterpriseUser, nil)
	}
	return SetExtension(&u.Extensions, SchemaEnterpriseUser, e)
}

// Name holds the components of a user's name.
type Name struct {
	Formatted       string `json:"formatted,omitempty"`
	FamilyName      string `json:"familyName,omitempty"`
	GivenName       string `json:"givenName,omitempty"`
	MiddleName      string `json:"middleName,omitempty"`
	HonorificPrefix string `json:"honorificPrefix,omitempty"`
	HonorificSuffix string `json:"honorificSuffix,omitempty"`
}

// MultiValue is the shape the simple multi-valued attributes share. The
// attribute types below are distinct types, so a []Role cannot be assigned
// to a []Email, as it could in v1.
type MultiValue struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
	Display string `json:"display,omitempty"`
}

type (
	// Email is one e-mail address of a user
	Email MultiValue
	// PhoneNumber is one phone number of a user
	PhoneNumber MultiValue
	// IM is one instant-messaging address of a user
	IM MultiValue
	// Photo is the URL of one photo of a user
	Photo MultiValue
	// Entitlement is one entitlement of a user
	Entitlement MultiValue
	// Role is one role of a user
	Role MultiValue
	// X509Certificate is one certificate of a user, DER in base64
	X509Certificate MultiValue
)

// Address is one postal address of a user.
type Address struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"streetAddress,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postalCode,omitempty"`
	Country       string `json:"country,omitempty"`
	Type          string `json:"type,omitempty"`
	Primary       bool   `json:"primary,omitempty"`
}

// GroupRef is one entry of a user's read-only groups attribute. The store
// keeps it up to date; the gateway fills Ref.
type GroupRef struct {
	Value   string `json:"value"`
	Ref     string `json:"$ref,omitempty"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
}

// EnterpriseUser is a typed view of the enterprise extension (RFC 7643
// section 4.3). It is not a field of [User]: the extension lives in
// [User.Extensions] like every other, and this type reads and writes it.
//
// Decoding is lenient, because v1 kept the extension as a map and stored
// whatever JSON types clients sent: a number or a boolean becomes its text,
// and a manager that is a plain string becomes the manager's value.
type EnterpriseUser struct {
	EmployeeNumber string   `json:"employeeNumber,omitempty"`
	CostCenter     string   `json:"costCenter,omitempty"`
	Organization   string   `json:"organization,omitempty"`
	Division       string   `json:"division,omitempty"`
	Department     string   `json:"department,omitempty"`
	Manager        *Manager `json:"manager,omitempty"`
	// Extra keeps members of the extension that this struct does not declare
	Extra map[string]json.RawMessage `json:",embed"`
}

// Manager is the manager of a user in the enterprise extension.
type Manager struct {
	Value       string `json:"value,omitempty"`
	Ref         string `json:"$ref,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	// Extra keeps members of the manager that this struct does not declare
	Extra map[string]json.RawMessage `json:",embed"`
}

// text reads a JSON scalar as text: a string as it is, a number or a
// boolean as its JSON form, null as nothing
func text(raw json.RawMessage) (string, error) {
	raw = bytes.TrimSpace(raw)
	switch {
	case len(raw) == 0 || string(raw) == "null":
		return "", nil
	case raw[0] == '"':
		var s string
		err := json.Unmarshal(raw, &s)
		return s, err
	case raw[0] == '{' || raw[0] == '[':
		return "", errors.New("an object or an array where a value was expected")
	}
	return string(raw), nil
}

// UnmarshalJSON decodes the extension leniently. EnterpriseUser is never a
// field of User, so this method is promoted into no other type.
func (e *EnterpriseUser) UnmarshalJSON(data []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	*e = EnterpriseUser{}
	fields := map[string]*string{
		"employeenumber": &e.EmployeeNumber, "costcenter": &e.CostCenter, "organization": &e.Organization,
		"division": &e.Division, "department": &e.Department,
	}
	for key, raw := range members {
		lower := strings.ToLower(key)
		if field, ok := fields[lower]; ok {
			s, err := text(raw)
			if err != nil {
				return fmt.Errorf("scim: enterprise %s: %w", key, err)
			}
			*field = s
			continue
		}
		if lower != "manager" {
			if e.Extra == nil {
				e.Extra = map[string]json.RawMessage{}
			}
			e.Extra[key] = raw
			continue
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || string(trimmed) == "null" {
			continue
		}
		if trimmed[0] != '{' { // "manager": "<id>", as Entra ID sends it and v1 stored it
			s, err := text(trimmed)
			if err != nil {
				return fmt.Errorf("scim: enterprise manager: %w", err)
			}
			e.Manager = &Manager{Value: s}
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return err
		}
		e.Manager = &Manager{}
		managerFields := map[string]*string{"value": &e.Manager.Value, "$ref": &e.Manager.Ref, "displayname": &e.Manager.DisplayName}
		for k, v := range m {
			field, ok := managerFields[strings.ToLower(k)]
			if !ok {
				if e.Manager.Extra == nil {
					e.Manager.Extra = map[string]json.RawMessage{}
				}
				e.Manager.Extra[k] = v
				continue
			}
			s, err := text(v)
			if err != nil {
				return fmt.Errorf("scim: enterprise manager.%s: %w", k, err)
			}
			*field = s
		}
	}
	return nil
}

// Group is a SCIM Group (RFC 7643 section 4.2).
type Group struct {
	ID          string      `json:"id"`
	ExternalID  string      `json:"externalId,omitempty"`
	Meta        *Meta       `json:"meta,omitempty"`
	Schemas     []string    `json:"schemas"`
	DisplayName string      `json:"displayName"`
	Members     []MemberRef `json:"members,omitempty"`
	// Extensions is as [User.Extensions]
	Extensions map[string]json.RawMessage `json:",embed"`
}

// MemberRef is one member of a group.
type MemberRef struct {
	Value   string `json:"value"`
	Ref     string `json:"$ref,omitempty"`
	Type    string `json:"type,omitempty"`
	Display string `json:"display,omitempty"`
}

// Extension decodes the extension with this schema URN into E, from the
// Extensions map of a [User] or [Group]. ok is false when the resource has
// no such extension. The URN is matched without case.
func Extension[E any](extensions map[string]json.RawMessage, urn string) (ext E, ok bool, err error) {
	for key, raw := range extensions {
		if strings.EqualFold(key, urn) {
			if err := json.Unmarshal(raw, &ext); err != nil {
				return ext, true, fmt.Errorf("scim: extension %s: %w", urn, err)
			}
			return ext, true, nil
		}
	}
	return ext, false, nil
}

// SetExtension stores v as the extension with this schema URN, replacing
// one stored under another spelling of the URN. A v that is nil, or a nil
// pointer or map, removes it; any other must be a JSON object. The key
// must be a schema URN: anything else would collide with a member of the
// resource itself.
func SetExtension(extensions *map[string]json.RawMessage, urn string, v any) error {
	if len(urn) < 5 || !strings.EqualFold(urn[:4], "urn:") {
		return fmt.Errorf("scim: %q is not a schema URN", urn)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("scim: extension %s: %w", urn, err)
	}
	if raw = bytes.TrimSpace(raw); string(raw) != "null" && raw[0] != '{' {
		return fmt.Errorf("scim: extension %s: %T is not a JSON object", urn, v)
	}
	for key := range *extensions {
		if strings.EqualFold(key, urn) {
			delete(*extensions, key)
		}
	}
	if string(raw) == "null" {
		return nil
	}
	if *extensions == nil {
		*extensions = map[string]json.RawMessage{}
	}
	(*extensions)[urn] = raw
	return nil
}

// KeepNeverReturned copies into next, the extensions of a resource that is
// about to replace a stored one, the stored values that are never returned
// (Returned is [ReturnedNever]) and that next does not have. The gateway
// removes such values from everything a store returns, so what it gives to
// Replace, or to a member store as Attributes, has one only when a request
// sets it. An absent one, null or "" means "keep what is stored", as with
// the password.
//
// t is the type the backend is mounted with: what [Backend] has as UserType
// or GroupType. Nil stands for the built-in type there and here, and that
// one has no such values.
//
// It is for a store that keeps an extension as one document. A store that
// has a column for such a value leaves the column alone instead. Such a
// value is never in a list: no backend with such a schema can be mounted.
func KeepNeverReturned(t *ResourceType, stored map[string]json.RawMessage, next *map[string]json.RawMessage) error {
	if t == nil {
		return nil
	}
	for _, e := range t.Extensions {
		if !holdsNever(e.Schema.Attributes) {
			continue
		}
		was, ok, err := Extension[map[string]json.RawMessage](stored, e.Schema.ID)
		if !ok || err != nil {
			if err != nil {
				return err
			}
			continue
		}
		into, _, err := Extension[map[string]json.RawMessage](*next, e.Schema.ID)
		if err != nil {
			return err
		}
		if into == nil {
			into = map[string]json.RawMessage{}
		}
		if keepNever(e.Schema.Attributes, was, into) {
			if err := SetExtension(next, e.Schema.ID, into); err != nil {
				return err
			}
		}
	}
	return nil
}

func holdsNever(rows []*Attribute) bool {
	return slices.ContainsFunc(rows, func(a *Attribute) bool { return a.Returned == ReturnedNever || holdsNever(a.SubAttributes) })
}

// keepNever is KeepNeverReturned for one object. It reports whether it
// changed next.
func keepNever(rows []*Attribute, stored, next map[string]json.RawMessage) (changed bool) {
	find := func(m map[string]json.RawMessage, name string) (string, json.RawMessage) {
		for key, v := range m {
			if strings.EqualFold(key, name) && string(v) != "null" && string(v) != `""` {
				return key, v
			}
		}
		return name, nil
	}
	for _, a := range rows {
		_, was := find(stored, a.Name)
		key, now := find(next, a.Name)
		switch {
		case was == nil:
		case a.Returned == ReturnedNever:
			if now == nil {
				next[key], changed = was, true
			}
		case a.MultiValued || !holdsNever(a.SubAttributes):
		default:
			var old, object map[string]json.RawMessage
			if json.Unmarshal(was, &old) != nil || now != nil && json.Unmarshal(now, &object) != nil {
				continue
			}
			if object == nil {
				object = map[string]json.RawMessage{}
			}
			if keepNever(a.SubAttributes, old, object) {
				next[key], _ = json.Marshal(object)
				changed = true
			}
		}
	}
	return changed
}

// CheckEncoding reports whether this build's encoding/json writes extension
// data where SCIM wants it. The resource types rely on the embed struct tag
// option of Go 1.27; a build with GOEXPERIMENT=nojsonv2, or a future
// encoder that drops the option, would write a nested "Extensions" member
// and lose extension data on decode, silently. scimgateway.New and
// scimtest.TestBackend both call this and refuse to go on.
func CheckEncoding() error {
	probe := User{ID: "x", Extensions: map[string]json.RawMessage{"urn:probe": json.RawMessage(`{"n":1}`)}}
	data, err := json.Marshal(probe)
	var back User
	if err == nil {
		err = json.Unmarshal(data, &back)
	}
	if err != nil || !bytes.Contains(data, []byte(`"urn:probe":{"n":1}`)) || string(back.Extensions["urn:probe"]) != `{"n":1}` {
		return errors.New("scim: this build of encoding/json does not support the embed option that scim.User needs; build with Go 1.27 or later and without GOEXPERIMENT=nojsonv2")
	}
	return nil
}

// Bool returns a pointer to b, for [User.Active].
func Bool(b bool) *bool { return &b }
