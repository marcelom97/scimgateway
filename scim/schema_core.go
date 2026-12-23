package scim

// The built-in schema tables. They are the source of truth: discovery
// renders them, the decoder, the PATCH binder, the PUT merge, the filter
// binder and the encoder read their columns, and a test checks that the
// JSON tags of User and Group name exactly these attributes.

type mod func(*Attribute)

func attr(name string, t AttrType, mods ...mod) *Attribute {
	a := &Attribute{Name: name, Type: t}
	for _, m := range mods {
		m(a)
	}
	return a
}

func multi(a *Attribute)     { a.MultiValued = true }
func required(a *Attribute)  { a.Required = true }
func exact(a *Attribute)     { a.CaseExact = true }
func readOnly(a *Attribute)  { a.Mutability = ReadOnly }
func immutable(a *Attribute) { a.Mutability = Immutable }
func always(a *Attribute)    { a.Returned = ReturnedAlways }
func unique(a *Attribute)    { a.Uniqueness = UniqueServer }
func writeOnlyNever(a *Attribute) {
	a.Mutability = WriteOnly
	a.Returned = ReturnedNever
}
func sub(attrs ...*Attribute) mod { return func(a *Attribute) { a.SubAttributes = attrs } }
func refs(types ...string) mod    { return func(a *Attribute) { a.ReferenceTypes = types } }

// valued is the sub-attribute list of a simple multi-valued attribute
func valued(valueType AttrType, valueMods ...mod) mod {
	return sub(
		attr("value", valueType, valueMods...),
		attr("display", String),
		attr("type", String),
		attr("primary", Boolean),
	)
}

// externalId and schemas compare without case, as in v1. RFC 7643 makes
// externalId case-exact; v1.4.1 made only id and the values of member and
// group references exact, and a lookup by externalId that stops matching
// makes a client create a duplicate. The deviation is deliberate and is
// listed in the compliance document.
var commonSchema = &Schema{Attributes: []*Attribute{
	attr("id", String, exact, readOnly, always, unique),
	attr("externalId", String),
	attr("schemas", String, multi, always),
	attr("meta", Complex, readOnly, always, sub(
		attr("resourceType", String, exact, readOnly),
		attr("created", DateTime, readOnly),
		attr("lastModified", DateTime, readOnly),
		attr("location", Reference, exact, readOnly),
		attr("version", String, exact, readOnly),
	)),
}}

var userSchema = &Schema{
	ID: SchemaUser, Name: "User", Description: "User Account",
	Attributes: []*Attribute{
		attr("userName", String, required, unique),
		attr("name", Complex, sub(
			attr("formatted", String), attr("familyName", String), attr("givenName", String),
			attr("middleName", String), attr("honorificPrefix", String), attr("honorificSuffix", String),
		)),
		attr("displayName", String),
		attr("nickName", String),
		attr("profileUrl", Reference, exact, refs("external")),
		attr("title", String),
		attr("userType", String),
		attr("preferredLanguage", String),
		attr("locale", String),
		attr("timezone", String),
		attr("active", Boolean, func(a *Attribute) { a.Default = true }),
		attr("password", String, exact, writeOnlyNever),
		attr("emails", Complex, multi, valued(String)),
		attr("phoneNumbers", Complex, multi, valued(String)),
		attr("ims", Complex, multi, valued(String)),
		attr("photos", Complex, multi, valued(Reference, exact, refs("external"))),
		attr("addresses", Complex, multi, sub(
			attr("formatted", String), attr("streetAddress", String), attr("locality", String),
			attr("region", String), attr("postalCode", String), attr("country", String),
			attr("type", String), attr("primary", Boolean),
		)),
		attr("groups", Complex, multi, readOnly, sub(
			attr("value", String, exact, readOnly),
			attr("$ref", Reference, exact, readOnly, refs("Group")),
			attr("display", String, readOnly),
			attr("type", String, readOnly),
		)),
		attr("entitlements", Complex, multi, valued(String)),
		attr("roles", Complex, multi, valued(String)),
		attr("x509Certificates", Complex, multi, valued(Binary, exact)),
	},
}

var enterpriseSchema = &Schema{
	ID: SchemaEnterpriseUser, Name: "EnterpriseUser", Description: "Enterprise User",
	Attributes: []*Attribute{
		attr("employeeNumber", String),
		attr("costCenter", String),
		attr("organization", String),
		attr("division", String),
		attr("department", String),
		attr("manager", Complex, sub(
			attr("value", String, exact),
			attr("$ref", Reference, exact, refs("User")),
			attr("displayName", String, readOnly),
		)),
	},
}

var groupSchema = &Schema{
	ID: SchemaGroup, Name: "Group", Description: "Group",
	Attributes: []*Attribute{
		attr("displayName", String, required),
		attr("members", Complex, multi, sub(
			attr("value", String, exact, immutable),
			attr("$ref", Reference, exact, immutable, refs("User", "Group")),
			attr("type", String, immutable),
			attr("display", String),
		)),
	},
}

// UserType returns the built-in description of User, with the enterprise
// extension. Each call returns a fresh copy that the caller may change
// before mounting: add an extension schema, make an attribute read-only,
// remove an attribute the backend does not store. Pass the result as
// [Backend.UserType].
func UserType() *ResourceType {
	return (&ResourceType{
		Name: "User", Endpoint: "/Users", Description: "User Account",
		Schema:     userSchema,
		Extensions: []SchemaExtension{{Schema: enterpriseSchema}},
		common:     commonSchema.Attributes,
	}).Clone()
}

// GroupType returns the built-in description of Group, as [UserType] does
// for User.
func GroupType() *ResourceType {
	return (&ResourceType{
		Name: "Group", Endpoint: "/Groups", Description: "Group",
		Schema: groupSchema,
		common: commonSchema.Attributes,
	}).Clone()
}
