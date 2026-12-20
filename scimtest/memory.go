// This file is a copy of examples/memory/plugin.go with the names changed; keep the two the same.

package scimtest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/marcelom97/scimgateway/scim"
)

// MemoryPlugin implements an in-memory SCIM plugin. It is the reference for how a
// plugin should behave:
//
//   - It stores and returns copies, so that no caller shares its state: the
//     gateway reads what a plugin returns after the plugin's lock is released.
//   - A missing resource is scim.ErrNotFound, and a taken userName is
//     scim.ErrUniqueness, on create and on a rename through PATCH or PUT.
//   - A PATCH is applied to a copy, which is stored only when the whole
//     PATCH succeeds.
type MemoryPlugin struct {
	name   string
	users  map[string]*scim.User
	groups map[string]*scim.Group
	mu     sync.RWMutex
}

// NewMemoryPlugin creates a new in-memory plugin
func NewMemoryPlugin(name string) *MemoryPlugin {
	return &MemoryPlugin{
		name:   name,
		users:  make(map[string]*scim.User),
		groups: make(map[string]*scim.Group),
	}
}

// Name returns the plugin name
func (p *MemoryPlugin) Name() string {
	return p.name
}

// GetUsers returns every user. The gateway filters, sorts and pages them.
func (p *MemoryPlugin) GetUsers(ctx context.Context, params scim.QueryParams) ([]*scim.User, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	users := make([]*scim.User, 0, len(p.users))
	for _, user := range p.users {
		copied, err := clone(user)
		if err != nil {
			return nil, err
		}
		users = append(users, copied)
	}
	return users, nil
}

// CreateUser stores a new user
func (p *MemoryPlugin) CreateUser(ctx context.Context, user *scim.User) (*scim.User, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.userNameTaken(user.UserName, "") {
		return nil, scim.ErrUniqueness(fmt.Sprintf("userName '%s' already exists", user.UserName))
	}

	stored, err := clone(user)
	if err != nil {
		return nil, err
	}
	stored.ID = uuid.New().String()
	if len(stored.Schemas) == 0 {
		stored.Schemas = []string{scim.SchemaUser}
	}
	now := time.Now()
	stored.Meta = &scim.Meta{
		ResourceType: "User",
		Created:      &now,
		LastModified: &now,
	}

	p.users[stored.ID] = stored
	return clone(stored)
}

// GetUser returns one user. The gateway selects attributes, so the
// attributes hint is not needed here.
func (p *MemoryPlugin) GetUser(ctx context.Context, id string, attributes []string) (*scim.User, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	user, ok := p.users[id]
	if !ok {
		return nil, scim.ErrNotFound("User", id)
	}
	return clone(user)
}

// ModifyUser applies a PATCH. The gateway also uses it for PUT when the
// plugin has no ReplaceUser.
func (p *MemoryPlugin) ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	current, ok := p.users[id]
	if !ok {
		return scim.ErrNotFound("User", id)
	}

	patched, err := clone(current)
	if err != nil {
		return err
	}
	if err := scim.NewPatchProcessor().ApplyPatch(patched, patch); err != nil {
		return err // a *scim.SCIMError with the right status and scimType
	}
	// The same rules as CreateUser: a PATCH must not remove userName
	if err := scim.NewValidator().ValidateUser(patched); err != nil {
		return err
	}
	if p.userNameTaken(patched.UserName, id) {
		return scim.ErrUniqueness(fmt.Sprintf("userName '%s' already exists", patched.UserName))
	}

	now := time.Now()
	patched.Meta.LastModified = &now
	p.users[id] = patched
	return nil
}

// DeleteUser deletes a user
func (p *MemoryPlugin) DeleteUser(ctx context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if _, ok := p.users[id]; !ok {
		return scim.ErrNotFound("User", id)
	}
	delete(p.users, id)
	return nil
}

// GetGroups returns every group. The gateway filters, sorts and pages them.
func (p *MemoryPlugin) GetGroups(ctx context.Context, params scim.QueryParams) ([]*scim.Group, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	groups := make([]*scim.Group, 0, len(p.groups))
	for _, group := range p.groups {
		copied, err := clone(group)
		if err != nil {
			return nil, err
		}
		groups = append(groups, copied)
	}
	return groups, nil
}

// CreateGroup stores a new group
func (p *MemoryPlugin) CreateGroup(ctx context.Context, group *scim.Group) (*scim.Group, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	stored, err := clone(group)
	if err != nil {
		return nil, err
	}
	stored.ID = uuid.New().String()
	if len(stored.Schemas) == 0 {
		stored.Schemas = []string{scim.SchemaGroup}
	}
	now := time.Now()
	stored.Meta = &scim.Meta{
		ResourceType: "Group",
		Created:      &now,
		LastModified: &now,
	}

	p.groups[stored.ID] = stored
	return clone(stored)
}

// GetGroup returns one group
func (p *MemoryPlugin) GetGroup(ctx context.Context, id string, attributes []string) (*scim.Group, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	group, ok := p.groups[id]
	if !ok {
		return nil, scim.ErrNotFound("Group", id)
	}
	return clone(group)
}

// ModifyGroup applies a PATCH
func (p *MemoryPlugin) ModifyGroup(ctx context.Context, id string, patch *scim.PatchOp) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	current, ok := p.groups[id]
	if !ok {
		return scim.ErrNotFound("Group", id)
	}

	patched, err := clone(current)
	if err != nil {
		return err
	}
	if err := scim.NewPatchProcessor().ApplyPatch(patched, patch); err != nil {
		return err
	}

	now := time.Now()
	patched.Meta.LastModified = &now
	p.groups[id] = patched
	return nil
}

// DeleteGroup deletes a group
func (p *MemoryPlugin) DeleteGroup(ctx context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if _, ok := p.groups[id]; !ok {
		return scim.ErrNotFound("Group", id)
	}
	delete(p.groups, id)
	return nil
}

// userNameTaken reports whether another user than exceptID has userName,
// compared without case (RFC 7643 section 4.1.1). The caller holds the lock.
func (p *MemoryPlugin) userNameTaken(userName, exceptID string) bool {
	for id, user := range p.users {
		if id != exceptID && strings.EqualFold(user.UserName, userName) {
			return true
		}
	}
	return false
}

// clone returns a deep copy of a resource through its JSON form, which holds
// every attribute the plugin stores. An error is a 500 for the client.
func clone[T any](resource *T) (*T, error) {
	data, err := json.Marshal(resource)
	if err != nil {
		return nil, scim.ErrInternalServer("could not copy the resource")
	}
	var copied T
	if err := json.Unmarshal(data, &copied); err != nil {
		return nil, scim.ErrInternalServer("could not copy the resource")
	}
	return &copied, nil
}
