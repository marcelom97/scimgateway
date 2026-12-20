package scim

import "context"

// UserQuerier is an optional interface for a plugin that filters, sorts and
// pages users in its backend, such as a database plugin.
//
// Without it, the gateway calls GetUsers, which must return every user, and
// applies filter, sorting and pagination itself. With it, the gateway calls
// QueryUsers instead and uses the result as it is: Resources must hold the
// requested page (params.StartIndex is 1-based, params.Count the page size) and
// TotalResults the number of all matching users. The plugin must apply every
// part of params.Filter it is given; when it cannot translate a filter, it can
// fall back to ProcessListQuery on all users. The gateway still applies
// attribute selection.
//
// params.Count is at most Limits.MaxResults (default 1,000) for lists and scoped
// searches, but a search over users and groups sorted by an attribute asks for
// up to 10 times that, the first startIndex-1+count values, to merge both types.
type UserQuerier interface {
	QueryUsers(ctx context.Context, params QueryParams) (*ListResponse[*User], error)
}

// GroupQuerier is UserQuerier for groups
type GroupQuerier interface {
	QueryGroups(ctx context.Context, params QueryParams) (*ListResponse[*Group], error)
}
