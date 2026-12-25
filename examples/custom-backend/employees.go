package main

import (
	"context"
	"crypto/rand"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
)

// Employee is a user as this application has always known them. It was not
// made for SCIM, and does not change for it.
type Employee struct {
	ID         string
	Login      string // the e-mail address they sign in with
	FirstName  string
	LastName   string
	Department string
	Suspended  bool
	ExternalID string // what the identity provider calls them: the one new column, with Revision
	Revision   int    // counts the changes
	Hired      time.Time
	Changed    time.Time
}

// Employees stands for the application's own storage
type Employees struct {
	mu   sync.RWMutex
	byID map[string]Employee // values, so that what is read is a copy
}

// NewEmployees returns an empty company.
func NewEmployees() *Employees { return &Employees{byID: map[string]Employee{}} }

// Backend is what a gateway mounts: employees as SCIM users, and no groups.
func (e *Employees) Backend() scim.Backend {
	return scim.Backend{Users: provisioning{e}, UserType: employeeType()}
}

// employeeType is the SCIM User without what an Employee has no field for.
// The gateway then drops the rest from requests, does not list it in
// /Schemas, and the store below never sees it. An identity provider learns
// that a title is not kept, instead of sending it again with every sync.
func employeeType() *scim.ResourceType {
	t := scim.UserType()
	for _, a := range slices.Clone(t.Schema.Attributes) {
		if a.Name != "userName" && a.Name != "name" && a.Name != "active" {
			t.Remove(a.Name)
		}
	}
	keep := func(rows *[]*scim.Attribute, names ...string) {
		*rows = slices.DeleteFunc(*rows, func(a *scim.Attribute) bool { return !slices.Contains(names, a.Name) })
	}
	keep(&t.Attr("name").SubAttributes, "givenName", "familyName")
	keep(&t.Extensions[0].Schema.Attributes, "department") // the enterprise extension
	t.DropUnregistered = true                              // and no place for any other
	return t
}

// provisioning is the store the gateway uses: scim.Store[scim.User]
type provisioning struct{ *Employees }

// toSCIM is one half of the work of a backend, and fromSCIM the other
func toSCIM(e Employee) (*scim.User, error) {
	u := &scim.User{
		ID: e.ID, ExternalID: e.ExternalID, UserName: e.Login, Active: scim.Bool(!e.Suspended),
		Meta: &scim.Meta{Created: &e.Hired, LastModified: &e.Changed, Version: strconv.Itoa(e.Revision)},
	}
	if e.FirstName != "" || e.LastName != "" {
		u.Name = &scim.Name{GivenName: e.FirstName, FamilyName: e.LastName}
	}
	if e.Department == "" {
		return u, nil
	}
	return u, scim.SetExtension(&u.Extensions, scim.SchemaEnterpriseUser, scim.EnterpriseUser{Department: e.Department})
}

// fromSCIM sets the fields a client may change, all of them: what a request
// leaves out is empty in u, and has to become empty here
func fromSCIM(e *Employee, u *scim.User) error {
	enterprise, _, err := scim.Extension[scim.EnterpriseUser](u.Extensions, scim.SchemaEnterpriseUser)
	if err != nil {
		return scim.Errorf(scim.ErrInvalidValue, "the enterprise extension cannot be read")
	}
	e.Login, e.ExternalID, e.Department = u.UserName, u.ExternalID, enterprise.Department
	if u.Active != nil { // nil: the request does not say, so it stays as it is
		e.Suspended = !*u.Active
	}
	e.FirstName, e.LastName = "", ""
	if u.Name != nil {
		e.FirstName, e.LastName = u.Name.GivenName, u.Name.FamilyName
	}
	return nil
}

func (p provisioning) Capabilities() scim.Capabilities { return scim.Capabilities{Sort: true} }

func (p provisioning) Get(_ context.Context, id string, _ scim.GetOptions) (*scim.User, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e, ok := p.byID[id]
	if !ok {
		return nil, scim.ErrNotFound
	}
	return toSCIM(e)
}

// List leaves filters, sorting and paging to inmem.List. That reads every
// employee for every request, which is fine for some thousands.
func (p provisioning) List(_ context.Context, q scim.Query) (scim.Page[scim.User], error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	all := make([]*scim.User, 0, len(p.byID))
	for _, e := range p.byID {
		u, err := toSCIM(e)
		if err != nil {
			return scim.Page[scim.User]{}, err
		}
		all = append(all, u)
	}
	return inmem.List(all, q)
}

func (p provisioning) Create(_ context.Context, u *scim.User, _ scim.CreateOptions) (*scim.User, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now().UTC()
	return p.write(Employee{ID: rand.Text(), Hired: now}, u, now)
}

// Replace is called for PUT and for PATCH alike: the gateway has applied
// the operations, and u is what the employee should become
func (p provisioning) Replace(_ context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	p.mu.Lock() // the comparison and the write are one step
	defer p.mu.Unlock()
	e, err := p.expect(id, o.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	return p.write(e, u, time.Now().UTC())
}

func (p provisioning) Delete(_ context.Context, id string, o scim.DeleteOptions) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.expect(id, o.ExpectedVersion); err != nil {
		return err
	}
	delete(p.byID, id)
	return nil
}

// expect returns an employee if they have the version the caller knows
func (p provisioning) expect(id, version string) (Employee, error) {
	e, ok := p.byID[id]
	switch {
	case !ok:
		return e, scim.ErrNotFound
	case version != "" && version != strconv.Itoa(e.Revision):
		return e, scim.ErrVersionMismatch
	}
	return e, nil
}

func (p provisioning) write(e Employee, u *scim.User, now time.Time) (*scim.User, error) {
	if err := fromSCIM(&e, u); err != nil {
		return nil, err
	}
	for id, other := range p.byID {
		if id != e.ID && scim.Fold(other.Login) == scim.Fold(e.Login) {
			return nil, scim.Errorf(scim.ErrUniqueness, "userName is already in use")
		}
	}
	e.Revision, e.Changed = e.Revision+1, now
	p.byID[e.ID] = e
	return toSCIM(e)
}
