// Package quirk is the one table of what the gateway tolerates from real
// clients beyond what RFC 7644 and the interoperability profile allow.
//
// Each tolerance is a named switch, with the client that needs it and, where
// there is one, the fixture under scimtest/clients that shows it. The
// request decoder, the PATCH binder and the filter parser are handed the set
// and consult nothing else, so there is no "booleans as strings" rule in
// three files with three behaviours; the evaluator tolerates nothing by
// itself. Tolerant mode has every switch on and is what the gateway runs.
// Strict mode has every switch off. It exists for the tests that prove each
// switch does something, and has no public option.
package quirk

// Set is a set of switches.
type Set uint32

// The switches.
const (
	// OpAnyCase: "op": "Add", "Replace", "Remove". Entra ID:
	// microsoft-entra/group-members-add.json
	OpAnyCase Set = 1 << iota
	// StringBoolean: "True" and "False" for a boolean attribute, in a POST
	// or PUT body, in a PATCH value and in a filter. Entra ID without
	// aadOptscim062020: microsoft-entra/user-disable-legacy-string-false.json
	StringBoolean
	// PathKeysInValue: a PATCH value without a path whose keys are paths:
	// "name.givenName", "urn:...:User:employeeNumber". Entra ID with
	// aadOptscim062020: microsoft-entra/user-patch-replace-multiple-flag.json
	PathKeysInValue
	// RemoveWithValue: remove on a multi-valued attribute with a value
	// list removes those values, not all as RFC 7644 section 3.5.2.2 says.
	// Entra ID: microsoft-entra/group-members-remove.json
	RemoveWithValue
	// ReadOnlyInValue: id, meta, groups or schemas inside a PATCH value
	// without a path is ignored. Okta: okta/group-rename-patch.json
	ReadOnlyInValue
	// UnknownSchemaURN: a URN in "schemas" that names no registered schema.
	// Entra ID: microsoft-entra/group-create.json
	UnknownSchemaURN
	// UnregisteredExtension: data and PATCH paths under an extension URN
	// that was not registered at mount are kept, untyped. Entra ID:
	// microsoft-entra/user-custom-extension-representation.json
	UnregisteredExtension
	// UnknownAttribute: an attribute no schema describes is dropped from a
	// body and matches nothing in a filter. Several clients
	UnknownAttribute
	// ReplaceCreatesTarget: replace or add with a value filter that matches
	// no value creates the value from the filter's equalities. Entra ID:
	// microsoft-entra/user-patch-multivalued-and-name.json
	ReplaceCreatesTarget
	// ValueForComplex: a plain string, or a list of one, where a single-valued complex
	// attribute with a value sub-attribute is expected is read as that
	// value: "manager": "<id>". Entra ID, as server projects report it
	ValueForComplex
	// NumberAsText: a number for a string attribute of an extension is its
	// text: "employeeNumber": 701984. For a core attribute it is an error, as
	// it was in v1.
	NumberAsText
	// ExtensionWithoutURN: the path of a PATCH, a key in its value, or a
	// name in the filter of a list, that is no core attribute names the
	// attribute of the one extension that has it: "path": "manager", and
	// filter=manager eq "7". Examples 4 and 5 of Microsoft's tutorial for
	// SCIM and Entra ID
	ExtensionWithoutURN
	// EmptyReference: an empty text where one resource is named, as a string
	// or as its "value", names none, as null does: "manager": "". Nothing is
	// left of such an object, a $ref neither. Entra ID:
	// microsoft-entra/captured-user-lifecycle.json
	EmptyReference
	// EmptyEntry: an entry of a list whose texts are all empty is none:
	// "phoneNumbers": [{"primary": true, "type": "", "value": ""}]. So is one
	// that says only whether it is primary. An entry that names a resource,
	// such as a member, is still refused without its id. Okta, for a phone
	// number or an address that was cleared:
	// okta/captured-user-and-group-lifecycle.json
	EmptyEntry

	// Tolerant is the default: every switch
	Tolerant Set = 1<<iota - 1
	// Strict is no switch
	Strict Set = 0
)

// Has reports whether every switch of q is on.
func (s Set) Has(q Set) bool { return s&q == q }
