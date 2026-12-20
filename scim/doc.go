// Package scim implements the SCIM 2.0 protocol: the resource types (User,
// Group), filters, PATCH, attribute selection, sorting and paging, bulk,
// search, ETags, discovery and SCIM errors.
//
// Plugin authors use its resource types and errors, and helpers that do the
// protocol work in memory: ProcessListQuery filters, sorts and pages a list
// as the gateway would, and PatchProcessor applies a PATCH request to a
// resource. Return scim.ErrNotFound for a missing resource and
// scim.ErrUniqueness for a taken name; any *SCIMError is sent to the client
// as it is.
//
// The optional interfaces UserQuerier, GroupQuerier, UserReplacer and
// GroupReplacer let a plugin filter and page in its backend, and replace a
// resource in one write.
//
// Server is the HTTP handler the gateway mounts; most programs use package
// scimgateway instead of creating one.
package scim
