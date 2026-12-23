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

	// UserType and GroupType are what Backend mounts, and nil for the
	// built-in types. Set them before the first use.
	UserType  *scim.ResourceType
	GroupType *scim.ResourceType

	users *memstore.Table[scim.User]
}

// NewMemoryBackend returns an empty in-memory backend.
func NewMemoryBackend() *MemoryBackend {
	b := &MemoryBackend{}
	b.users = memstore.NewTable(memstore.Config[scim.User]{
		Head:   func(u *scim.User) (*string, **scim.Meta) { return &u.ID, &u.Meta },
		Unique: func(u *scim.User) string { return strings.ToLower(u.UserName) },
		Keep: func(stored, next *scim.User) error {
			if next.Password == "" {
				next.Password = stored.Password
			}
			return scim.KeepNeverReturned(b.UserType, stored.Extensions, &next.Extensions)
		},
		Hide: func(u *scim.User) { u.Password = "" },
	})
	b.Groups = memstore.NewTable(memstore.Config[scim.Group]{
		// No Unique: a directory can hold two groups with one name, and
		// Entra ID provisions both
		Head: func(g *scim.Group) (*string, **scim.Meta) { return &g.ID, &g.Meta },
		Keep: func(stored, next *scim.Group) error {
			return scim.KeepNeverReturned(b.GroupType, stored.Extensions, &next.Extensions)
		},
	})
	b.Users = b.users
	return b
}

// Backend returns what a gateway mounts. Membership is part of the group:
// there is no member store, so a PATCH of members is a read, an apply and a
// Replace with the version that was read.
func (b *MemoryBackend) Backend() scim.Backend {
	return scim.Backend{Users: b.Users, Groups: b.Groups, UserType: b.UserType, GroupType: b.GroupType}
}

// CheckPassword reports whether a user's stored password is this one. It is
// what a sign-in would do, and what [VerifyPassword] needs: a store never
// returns a password, so the only way to check that it kept one is to try it.
func (b *MemoryBackend) CheckPassword(id, password string) bool {
	stored, ok := b.users.Stored(id)
	return ok && stored.Password != "" && stored.Password == password
}
