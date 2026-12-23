package service

import (
	"context"
	"strconv"
	"strings"
	"sync"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
)

// noticed remembers which unregistered extensions were logged. Clients
// choose the URNs, so it holds no more than maxNoticed of them.
type noticed struct {
	mu   sync.Mutex
	seen map[string]bool
}

const (
	maxNoticed    = 100
	maxNoticedURN = 200
)

// notice logs, once per URN, that a resource holds data of an extension
// nobody registered. The data is kept, but untyped: nothing checks it, and
// a path under its URN is a guess. The line says how to end that.
func (s *Service) notice(ctx context.Context, k *Kind, d doc.Doc) {
	for key := range d {
		if len(key) <= 4 || len(key) > maxNoticedURN || !strings.EqualFold(key[:4], "urn:") || k.Type.SchemaFor(key) != nil {
			continue
		}
		id := k.Type.Name + " " + strings.ToLower(key)
		s.noticed.mu.Lock()
		first := !s.noticed.seen[id] && len(s.noticed.seen) < maxNoticed
		if first {
			if s.noticed.seen == nil {
				s.noticed.seen = map[string]bool{}
			}
			s.noticed.seen[id] = true
		}
		s.noticed.mu.Unlock()
		if first {
			s.logger.InfoContext(ctx, "keeping data of an extension that is not registered; register it to have it checked and to filter on it reliably",
				"resourceType", k.Type.Name, "urn", key,
				"register", "backend."+k.Type.Name+"Type.Extensions = append(..., scim.SchemaExtension{Schema: &scim.Schema{ID: "+strconv.Quote(key)+", Attributes: ...}})")
		}
	}
}
