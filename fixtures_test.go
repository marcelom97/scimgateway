package scimgateway_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The 39 request sequences that Microsoft Entra ID, Okta and OneLogin
// document, replayed against a gateway over each kind of backend: one where
// membership is part of the group, and one with a member store, whose group
// PATCH answers 204. They are v1.4.1's fixtures and v1.4.1's runner,
// unchanged. This is the evidence that v2 keeps v1's answers to real
// clients. What Entra ID and Okta were seen to send is replayed with them: the
// fixtures whose names start with "captured".
//
// The runner checks what the clients need. The golden files in
// testdata/golden hold everything the gateway answered, so that no answer to
// a real client changes unseen: go test -run TestClientFixtures -update
// writes them again, and a changed file needs a changelog entry.
func TestClientFixtures(t *testing.T) {
	backends := map[string]func() scim.Backend{
		"memory":       func() scim.Backend { return scimtest.NewMemoryBackend().Backend() },
		"member store": func() scim.Backend { return sqlish.Open().For("acme") },
	}
	for name, backend := range backends {
		t.Run(name, func(t *testing.T) {
			scimtest.RunClientFixtures(t, func(t *testing.T) http.Handler {
				gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://scim.example.com"})
				if err != nil {
					t.Fatal(err)
				}
				if err := gw.Mount("hr", backend(), auth.None()); err != nil {
					t.Fatal(err)
				}
				return &recorder{t: t, h: gw}
			}, scimtest.ClientOptions{Prefix: "/hr"})
		})
	}
}

var update = flag.Bool("update", false, "write the golden files of the client fixtures again")

// recorder writes down the answers of a gateway and compares them with the
// golden file of the fixture when its test ends
type recorder struct {
	t       *testing.T
	h       http.Handler
	out     strings.Builder
	started bool
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if strings.HasSuffix(req.URL.Path, "/ResourceTypes") { // the runner asks what is served
		r.h.ServeHTTP(w, req)
		return
	}
	if !r.started {
		r.started = true
		r.t.Cleanup(r.compare)
	}
	target := req.URL.String() // before the handler, which may change it
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	fmt.Fprintf(&r.out, "%s %s\n%d\n", req.Method, target, rec.Code)
	for _, name := range []string{"Allow", "Content-Type", "ETag", "Location", "Retry-After", "WWW-Authenticate"} {
		if v := rec.Header().Get(name); v != "" {
			fmt.Fprintf(&r.out, "%s: %s\n", name, v)
		}
	}
	if rec.Body.Len() > 0 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, rec.Body.Bytes(), "", "  "); err != nil {
			r.t.Errorf("%s %s: the body is not JSON: %v", req.Method, target, err)
		}
		r.out.WriteString(pretty.String())
	}
	r.out.WriteString("\n\n")
	for name, v := range rec.Header() {
		w.Header()[name] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

var (
	idMember = regexp.MustCompile(`"id": "([^"]+)"`)
	instant  = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`)
)

func (r *recorder) compare() {
	got := r.out.String()
	// ids and times differ in every run. An id is named by the order in
	// which it first appears; ids that a schema gives are not random.
	n := 0
	for _, m := range idMember.FindAllStringSubmatch(got, -1) {
		if id := m[1]; !strings.HasPrefix(id, "urn:") && id != "User" && id != "Group" && strings.Contains(got, id) {
			n++
			got = strings.ReplaceAll(got, id, fmt.Sprintf("{id-%d}", n))
		}
	}
	got = instant.ReplaceAllString(got, "{time}")

	_, name, _ := strings.Cut(r.t.Name(), "/")
	file := filepath.Join("testdata", "golden", filepath.FromSlash(strings.TrimSuffix(name, ".json"))+".txt")
	if *update {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			r.t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		r.t.Errorf("no golden file (write it with -update): %v", err)
		return
	}
	if got != string(want) {
		a, b := strings.Split(string(want), "\n"), strings.Split(got, "\n")
		for i := range min(len(a), len(b)) {
			if a[i] != b[i] {
				r.t.Errorf("%s, line %d:\n was %s\n is  %s", file, i+1, a[i], b[i])
				return
			}
		}
		r.t.Errorf("%s: %d lines, was %d", file, len(b), len(a))
	}
}
