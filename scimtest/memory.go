package scimtest

import (
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/memstore"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// MemoryBackend is an in-memory backend with users and groups: the
// reference implementation of the store contract, for tests and for trying
// the gateway out.
//
// It keeps whole resources, passwords in clear text included, and answers
// every query with inmem.List. That is the right trade for tests, and the
// wrong one for real passwords or a directory of a million users.
type MemoryBackend struct {
	Users  scim.Store[scim.User]
	Groups scim.Store[scim.Group]

	userType, groupType *scim.ResourceType // nil for the built-in types
	users               *memstore.Table[scim.User]
}

// NewMemoryBackend returns an empty in-memory backend. It serves the
// built-in User and Group, or the given types in their place: start from
// [scim.UserType] or [scim.GroupType]. It panics for a type of another name.
func NewMemoryBackend(types ...*scim.ResourceType) *MemoryBackend {
	b := &MemoryBackend{}
	for _, t := range types {
		switch {
		case t == nil: // the built-in one
		case t.Name == "User":
			b.userType = t
		case t.Name == "Group":
			b.groupType = t
		default:
			panic("scimtest: a memory backend has users and groups, and no " + t.Name)
		}
	}
	b.users = memstore.NewTable(memstore.Config[scim.User]{
		Head:   func(u *scim.User) (*string, **scim.Meta) { return &u.ID, &u.Meta },
		Unique: func(u *scim.User) string { return strings.ToLower(u.UserName) },
		Keep: func(stored, next *scim.User) error {
			if next.Password == "" {
				next.Password = stored.Password
			}
			return scim.KeepNeverReturned(b.userType, stored.Extensions, &next.Extensions)
		},
		Hide: func(u *scim.User) { u.Password = "" },
	})
	b.Groups = memstore.NewTable(memstore.Config[scim.Group]{
		// No Unique: a directory can hold two groups with one name, and
		// Entra ID provisions both
		Head: func(g *scim.Group) (*string, **scim.Meta) { return &g.ID, &g.Meta },
		Keep: func(stored, next *scim.Group) error {
			return scim.KeepNeverReturned(b.groupType, stored.Extensions, &next.Extensions)
		},
	})
	b.Users = b.users
	return b
}

// Backend returns what a gateway mounts, with the types the backend was
// made for. Membership is part of the group: there is no member store, so a
// PATCH of members is a read, an apply and a Replace with the version that
// was read.
func (b *MemoryBackend) Backend() scim.Backend {
	return scim.Backend{Users: b.Users, Groups: b.Groups, UserType: b.userType, GroupType: b.groupType}
}

// CheckPassword reports whether a user's stored password is this one. It is
// what a sign-in would do, and what [VerifyPassword] needs: a store never
// returns a password, so the only way to check that it kept one is to try it.
func (b *MemoryBackend) CheckPassword(id, password string) bool {
	stored, ok := b.users.Stored(id)
	return ok && stored.Password != "" && stored.Password == password
}
