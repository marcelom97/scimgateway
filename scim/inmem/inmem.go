// Package inmem runs the gateway's own engine over resources a store holds
// in memory. A store that cannot push a query, or part of one, down to its
// backend answers it here and gets exactly the gateway's meaning of every
// operator, of case, of missing values and of sort order, because it is the
// same code.
//
// The helpers are in this package and not in package scim so that scim can
// stay a leaf that the engine imports. A store that does everything in its
// backend never imports inmem.
package inmem

import (
	"errors"
	"io"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/eval"
	"github.com/marcelom97/scimgateway/v2/internal/query"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Resource is the set of resource types the helpers work on: the two the
// gateway has codecs for.
type Resource interface{ scim.User | scim.Group }

// toDoc converts a typed resource with the codec the gateway itself uses.
// A password is not in the result, so no helper here can filter on one,
// sort by one or hash one.
func toDoc[T Resource](v *T) (doc.Doc, error) {
	switch x := any(v).(type) {
	case *scim.User:
		return doc.Users.From(x)
	case *scim.Group:
		return doc.Groups.From(x)
	}
	return nil, errors.New("inmem: not a resource")
}

// List answers q from a slice that holds every resource the query ranges
// over: it filters, sorts by the rules of RFC 7644 section 3.4.2.3, and
// cuts the page. The total is exact. Without a sort the order is
// meta.created, then id, which is v1's default order.
//
// The resources of the page are the pointers of all, not copies. A store
// that passes its stored values copies the page before returning it.
//
// It reads every resource once, so it is for stores that are small or
// already hold their data in memory, and for the rest of a query after a
// store has narrowed it in its backend: List applies the whole filter
// again, so the answer is exact whatever part was pushed down.
func List[T Resource](all []*T, q scim.Query) (scim.Page[T], error) {
	docs := make([]doc.Doc, len(all))
	for i, v := range all {
		d, err := toDoc(v)
		if err != nil {
			return scim.Page[T]{}, err
		}
		docs[i] = d
	}
	indexes, total := query.List(docs, q)
	page := scim.Page[T]{Total: total, Resources: make([]*T, len(indexes))}
	for i, index := range indexes {
		page.Resources[i] = all[index]
	}
	return page, nil
}

// Scan answers q from a store that can iterate its resources and cannot
// filter them. next returns io.EOF after the last resource. Scan gives up
// with scim.ErrTooMany once it has read more than maxScan resources, so a
// query cannot make a store read without bound.
func Scan[T Resource](next func() (*T, error), q scim.Query, maxScan int) (scim.Page[T], error) {
	var all []*T
	for {
		v, err := next()
		if errors.Is(err, io.EOF) {
			return List(all, q)
		}
		if err != nil {
			return scim.Page[T]{}, err
		}
		if all = append(all, v); len(all) > maxScan {
			return scim.Page[T]{}, scim.Errorf(scim.ErrTooMany, "the query would read more than %d resources", maxScan)
		}
	}
}

// Match reports whether one resource satisfies a filter. A nil filter
// matches.
func Match[T Resource](f scim.Filter, v *T) (bool, error) {
	if f == nil {
		return true, nil
	}
	d, err := toDoc(v)
	if err != nil {
		return false, err
	}
	return eval.Match(f, d), nil
}

// ContentVersion returns a version token computed from the content of a
// user or a group, for a store that has no version of its own. It leaves out
// meta.version and meta.location, and it cannot see a password. Everything
// else counts, also the order of names and the spaces inside an extension,
// which a jsonb column writes anew: compute it from what the store reads
// back, not from what it was given. A release may compute it differently; the
// ETags of all resources then change once.
//
// The store calls it on the whole resource, when it writes or when it reads
// one in full, and compares it inside its own lock or transaction:
//
//	if o.ExpectedVersion != "" && inmem.ContentVersion(stored) != o.ExpectedVersion {
//	    return nil, scim.ErrVersionMismatch
//	}
//
// The order of e-mail addresses, members and other lists is content: return
// them in the same order each time, or an unchanged resource gets a new
// version. A resource read without some attributes hashes differently. A store that
// honours projections and has no version column keeps the token it computed
// at the last write. A counter is simpler when the backend can hold one.
func ContentVersion[T Resource](v *T) string {
	d, err := toDoc(v)
	if err != nil {
		return ""
	}
	return doc.ContentVersion(d)
}
