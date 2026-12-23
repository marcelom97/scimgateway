package service_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// An extension nobody registered is logged once, with how to register it,
// and a client that makes up URNs cannot fill the log or the memory.
func TestUnregisteredExtensionsAreLoggedOnce(t *testing.T) {
	var log bytes.Buffer
	svc := service.New(service.Options{Logger: slog.New(slog.NewTextHandler(&log, nil))})
	k := service.Kinds(scimtest.NewMemoryBackend().Backend(), "test")[0]
	ctx := context.Background()
	const urn = "urn:acme:hr:2.0:User"
	var id string
	for i := range 3 {
		res, err := svc.Create(ctx, k, map[string]any{"userName": fmt.Sprint("u", i), urn: map[string]any{"badge": "7"}})
		if err != nil {
			t.Fatal(err)
		}
		id = res.Doc.ID()
	}
	patch := func(urn string) {
		ops, err := svc.DecodePatch(k, fmt.Appendf(nil, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"%s:badge","value":"8"}]}`, urn))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Patch(ctx, k, id, ops, service.Precondition{}); err != nil {
			t.Fatal(err)
		}
	}
	patch(urn)
	if n := strings.Count(log.String(), "not registered"); n != 1 || !strings.Contains(log.String(), "UserType.Extensions") {
		t.Errorf("logged %d times, want once: %s", n, log.String())
	}
	for i := range 150 {
		patch(fmt.Sprintf("urn:made:up%d:2.0:User", i))
	}
	if n := strings.Count(log.String(), "not registered"); n != 100 {
		t.Errorf("%d lines after 151 URNs, want 100", n)
	}
}
