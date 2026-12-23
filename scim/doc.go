// Package scim is the vocabulary of the gateway: the resource types, the
// contract a backend implements, the errors it returns, the schema tables,
// and the parsers for filters and attribute paths.
//
// It is a leaf: it imports nothing from this module and nothing from
// net/http, so a backend that imports only this package pulls in no server
// code. The engine that filters, patches and pages lives in internal
// packages; the helpers that run it over values held in memory are in
// package scim/inmem.
//
// # The contract in one paragraph
//
// A backend is a [Backend] value: a [Store] for users, a Store for groups,
// optionally a [MemberStore] for groups too large to load, and optionally
// further resource types. A Store has six required methods and no optional
// ones. The gateway applies PATCH and PUT itself: it reads the resource,
// computes the new state, and calls Replace with the version it read. The
// store compares that version and writes in one step, and the gateway
// retries a lost race when the client sent no precondition. A store never
// sees a PATCH operation.
package scim
