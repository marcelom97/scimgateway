package v1check

// differences is the list of what v2 answers differently from v1.4.1, with
// both answers. The migration guide's table is this list. A probe that is
// not here must give the same answer on both, and TestWire fails when an
// entry here stops being true.
var differences = map[string]struct{ v1, v2, why string }{
	"the ETag":                                     {"a hash of the response", "the store's version", "every ETag changes once at migration"},
	"externalId in another case":                   {"total 1", "total 0", "RFC 7643 section 3.1: externalId is case-exact"},
	"a PATCH that changes nothing":                 {"same ETag false, same lastModified false", "same ETag true, same lastModified true", "no write is made"},
	"a second primary e-mail":                      {"2 primary", "1 primary", "RFC 7644 section 3.5.2: the new primary value takes the flag"},
	"remove a group's displayName":                 {"200", "400", "a required attribute cannot be removed, for any type (mutability)"},
	"PATCH on schemas":                             {"200", "400", "schemas is derived from the data (mutability)"},
	"PATCH on manager.displayName":                 {"200", "400", "/Schemas says it is read-only, and now the engine reads the same row"},
	"an unknown sub-attribute":                     {"400 200", "200 200", "one answer in every spelling: nothing happens"},
	"an unknown attribute in a PATCH path":         {"400", "200", "the same: nothing happens, as when the attribute comes in a body"},
	"primary: definitely":                          {"200", "400", "a boolean is true, false, or, from Entra ID, their text"},
	"a string boolean in a POST":                   {"400", "201", "accepted in a POST as it is in a PATCH: one rule"},
	"a custom extension":                           {"kept false", "kept true", "extension data is kept, registered or not"},
	"a filter on an extension URN":                 {"total 0", "total 1", "the URN is a path like any other"},
	"count=abc":                                    {"200", "400", "a value that is not a number is an error, not the default"},
	"a malformed sortBy":                           {"200", "400", "sortBy is parsed and bound like every other path"},
	"attributes on a PATCH response":               {"200 true", "200 false", "RFC 7644 section 3.9: attributes applies to every response that holds a resource"},
	"remove the password":                          {"200", "400", "an empty password means keep, so a removal could only pretend"},
	"$ref of a member":                             {"has it false", "has it true", "the gateway fills $ref"},
	"a group without members":                      {"has a list false", "has a list true", "RFC 7643 section 2.5 has them as the same; Microsoft's SCIM Validator wants the list"},
	"If-Match: * on a missing user":                {"404", "412", "RFC 9110 section 13.1.1: the condition is false"},
	"a boolean for department":                     {"201 true", "400 <nil>", "a request is checked against the schema; what v1 stored like this still reads, and can be patched"},
	"a member the enterprise schema does not have": {"201 red", "201 <nil>", "dropped from a request, as an unknown core attribute is; kept where it is already stored"},
	"the Group schema lists display":               {"listed false", "listed true", "/Schemas is rendered from the table the engine uses"},
}
