// Package quirk is the one table of what the gateway tolerates from real
// clients beyond what RFC 7644 and the interoperability profile allow.
//
// Each tolerance is a named switch with the client that needs it and the
// fixture that proves it. The request decoder, the PATCH binder and the
// filter parser are handed the set and consult nothing else, so there is no
// "booleans as strings" rule in three files with three behaviours; the
// evaluator tolerates nothing by itself. Tolerant mode has every switch on
// and is what the gateway runs. Strict mode has every switch off and
// answers the same request with the scimType in the last column; in v2.0 it
// exists for the tests that prove each switch does something, and has no
// public option.
package quirk

// Set is a set of switches.
type Set uint32

// The switches.
const (
	// OpAnyCase: "op": "Add", "Replace", "Remove"
	OpAnyCase Set = 1 << iota
	// StringBoolean: "True" and "False" for a boolean attribute, in a POST
	// or PUT body, in a PATCH value and in a filter
	StringBoolean
	// PathKeysInValue: a PATCH value without a path whose keys are paths:
	// "name.givenName", "urn:...:User:employeeNumber"
	PathKeysInValue
	// RemoveWithValue: remove on a multi-valued attribute with a value
	// list removes those values, not all
	RemoveWithValue
	// ReadOnlyInValue: id, meta, groups or schemas inside a PATCH value
	// without a path is ignored
	ReadOnlyInValue
	// UnknownSchemaURN: a URN in "schemas" that names no registered schema
	UnknownSchemaURN
	// UnlistedExtension: extension data whose URN is not in "schemas"
	UnlistedExtension
	// UnregisteredExtension: data and PATCH paths under an extension URN
	// that was not registered at mount are kept, untyped
	UnregisteredExtension
	// UnknownAttribute: an attribute no schema describes is dropped from a
	// body and matches nothing in a filter
	UnknownAttribute
	// ReplaceCreatesTarget: replace or add with a value filter that matches
	// no value creates the value from the filter's equalities
	ReplaceCreatesTarget
	// JSONContentType: Content-Type: application/json
	JSONContentType
	// ValueForComplex: a plain string where a single-valued complex
	// attribute with a value sub-attribute is expected is read as that
	// value: "manager": "<id>"
	ValueForComplex

	// Tolerant is the default: every switch
	Tolerant Set = 1<<iota - 1
	// Strict is no switch
	Strict Set = 0
)

// Has reports whether every switch of q is on.
func (s Set) Has(q Set) bool { return s&q == q }

// Info documents one switch. The table is rendered into the client guides
// and the compliance document, and a test fails when a fixture named here
// does not exist or passes with its switch off.
type Info struct {
	Switch    Set
	Name      string
	Tolerates string
	Clients   string
	Fixtures  []string // under scimtest/clients
	Strict    string   // what strict mode answers
}

// Table lists every switch.
var Table = []Info{
	{OpAnyCase, "OpAnyCase", `"op": "Add"`, "Entra ID", []string{"microsoft-entra/group-members-add.json", "microsoft-entra/user-disable.json"}, "400 invalidSyntax"},
	{StringBoolean, "StringBoolean", `"value": "False" for active or primary`, "Entra ID without aadOptscim062020", []string{"microsoft-entra/user-disable-legacy-string-false.json"}, "400 invalidValue"},
	{PathKeysInValue, "PathKeysInValue", `{"op":"replace","value":{"name.givenName":"x","urn:...:User:employeeNumber":"1"}}`, "Entra ID with aadOptscim062020", []string{"microsoft-entra/user-patch-replace-multiple-flag.json"}, "400 invalidPath"},
	{RemoveWithValue, "RemoveWithValue", `{"op":"Remove","path":"members","value":[{"value":"id"}]}`, "Entra ID", []string{"microsoft-entra/group-members-remove.json"}, "the whole attribute is removed, as RFC 7644 section 3.5.2.2 says"},
	{ReadOnlyInValue, "ReadOnlyInValue", `{"op":"replace","value":{"id":"...","displayName":"x"}}`, "Okta", []string{"okta/group-rename-patch.json"}, "400 mutability"},
	{UnknownSchemaURN, "UnknownSchemaURN", `"schemas": [..., "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"]`, "Entra ID", []string{"microsoft-entra/group-create.json"}, "400 invalidValue"},
	{UnlistedExtension, "UnlistedExtension", "extension data without its URN in schemas", "Entra ID", []string{"microsoft-entra/user-custom-extension-representation.json"}, "400 invalidValue"},
	{UnregisteredExtension, "UnregisteredExtension", "an extension that was not registered at mount", "Entra ID custom extensions", []string{"microsoft-entra/user-custom-extension-representation.json"}, "400 invalidValue"},
	{UnknownAttribute, "UnknownAttribute", "an attribute no schema describes", "several", nil, "400 invalidValue, or invalidFilter in a filter"},
	{ReplaceCreatesTarget, "ReplaceCreatesTarget", `replace emails[type eq "work"].value on a user with no work e-mail`, "Entra ID", []string{"microsoft-entra/user-patch-multivalued-and-name.json"}, "400 noTarget"},
	{JSONContentType, "JSONContentType", "Content-Type: application/json", "Okta", []string{"okta/user-lookup-then-create.json"}, "415"},
	{ValueForComplex, "ValueForComplex", `{"op":"Add","path":"urn:...:User:manager","value":"<id>"}`, "Entra ID, as server projects report it; v1 stored the string", nil, "400 invalidValue"},
}
