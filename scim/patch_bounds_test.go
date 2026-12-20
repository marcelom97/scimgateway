package scim

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func patchWithOps(n int) string {
	ops := make([]string, n)
	for i := range ops {
		ops[i] = fmt.Sprintf(`{"op":"replace","path":"displayName","value":"G%d"}`, i)
	}
	return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + strings.Join(ops, ",") + `]}`
}

// The operations of one PATCH were not counted, so one request could make
// the gateway apply thousands of them; they count against MaxBulkOperations
func TestPatchOperationsAreBounded(t *testing.T) {
	mock := newMockPlugin()
	mock.groups["g"] = &Group{ID: "g", DisplayName: "G"}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	srv.SetLimits(Limits{MaxBulkOperations: 10})

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("PATCH", "/test/Groups/g", strings.NewReader(patchWithOps(11))))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("11 operations with a limit of 10: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("PATCH", "/test/Groups/g", strings.NewReader(patchWithOps(10))))
	if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
		t.Errorf("10 operations: %d %s", w.Code, w.Body.String())
	}
}
