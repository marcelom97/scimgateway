package v1check

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"

	v2 "github.com/marcelom97/scimgateway/v2"
	v2auth "github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

func v2Gateway(t *testing.T) http.Handler {
	t.Helper()
	gw, err := v2.New(v2.Options{BaseURL: "https://scim.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), v2auth.None()); err != nil {
		t.Fatal(err)
	}
	return gw
}

type response struct {
	status int
	etag   string
	body   map[string]any
	raw    string
}

// session is one gateway with one user and one group in it
type session struct {
	h           http.Handler
	user, group string
	etag        string
}

func (s *session) do(method, path, body string, headers ...string) response {
	path = strings.NewReplacer("{user}", s.user, "{group}", s.group).Replace(path)
	req := httptest.NewRequest(method, "/hr"+path, strings.NewReader(strings.NewReplacer("{user}", s.user, "{group}", s.group).Replace(body)))
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], strings.ReplaceAll(headers[i+1], "{etag}", s.etag))
	}
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, req)
	out := response{status: rec.Code, etag: rec.Header().Get("ETag"), raw: rec.Body.String()}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

func newSession(t *testing.T, h http.Handler) *session {
	t.Helper()
	s := &session{h: h}
	user := s.do("POST", "/Users", `{"userName":"CORP\\jdoe","externalId":"AbC-1","displayName":"J Doe","emails":[{"value":"j@work.example","type":"work","primary":true}]}`)
	if user.status != 201 {
		t.Fatalf("set-up: %d %s", user.status, user.raw)
	}
	s.user, s.etag = user.body["id"].(string), user.etag
	group := s.do("POST", "/Groups", `{"displayName":"Engineering","members":[{"value":"{user}"}]}`)
	if group.status != 201 {
		t.Fatalf("set-up: %d %s", group.status, group.raw)
	}
	s.group = group.body["id"].(string)
	return s
}

func patchBody(ops string) string {
	return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`
}

func filter(f string) string { return "?filter=" + url.QueryEscape(f) }

const customURN = "urn:ietf:params:scim:schemas:extension:CustomExtensionName:2.0:User"

// probes are requests and what to observe of each answer. The observation
// of v1.4.1 and of v2 must be the same, unless the probe is listed in
// differences with both observations.
var probes = map[string]func(s *session) string{
	"get a user":           func(s *session) string { return status(s.do("GET", "/Users/{user}", "")) },
	"get an unknown user":  func(s *session) string { return status(s.do("GET", "/Users/nobody", "")) },
	"a duplicate userName": func(s *session) string { return status(s.do("POST", "/Users", `{"userName":"corp\\JDOE"}`)) },
	"delete, then get": func(s *session) string {
		return status(s.do("DELETE", "/Users/{user}", "")) + " " + status(s.do("GET", "/Users/{user}", ""))
	},
	"a lookup by userName":     func(s *session) string { return total(s.do("GET", "/Users"+filter(`userName eq "corp\\jdoe"`), "")) },
	"a lookup without a match": func(s *session) string { return total(s.do("GET", "/Users"+filter(`userName eq "nobody"`), "")) },
	"externalId in another case": func(s *session) string {
		return total(s.do("GET", "/Users"+filter(`externalId eq "abc-1"`), ""))
	},
	"a backslash that is not escaped": func(s *session) string {
		return total(s.do("GET", "/Users"+filter(`userName eq "CORP\jdoe"`), ""))
	},
	"a group lookup without members": func(s *session) string {
		r := s.do("GET", "/Groups"+filter(`displayName eq "engineering"`)+"&excludedAttributes=members", "")
		return total(r) + has(first(r), "members")
	},
	"a group without members": func(s *session) string {
		return "has a list" + has(s.do("POST", "/Groups", `{"displayName":"Empty"}`).body, "members")
	},
	"count=0": func(s *session) string {
		r := s.do("GET", "/Users?count=0", "")
		return total(r) + fmt.Sprint(" resources ", len(resources(r)))
	},
	"pagination": func(s *session) string {
		r := s.do("GET", "/Users?startIndex=1&count=1", "")
		return total(r) + fmt.Sprint(" itemsPerPage ", r.body["itemsPerPage"], " startIndex ", r.body["startIndex"])
	},
	"a search": func(s *session) string {
		return total(s.do("POST", "/Users/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName sw \"corp\"","sortBy":"userName"}`))
	},
	"Okta: PUT with read-only attributes": func(s *session) string {
		r := s.do("PUT", "/Users/{user}", `{"id":"{user}","userName":"CORP\\jdoe","displayName":"Renamed","groups":[],"meta":{"resourceType":"User"}}`)
		return status(r) + fmt.Sprint(" ", r.body["displayName"]) + has(r.body, "emails")
	},
	"Entra: a string boolean in a PATCH": func(s *session) string {
		r := s.do("PATCH", "/Users/{user}", patchBody(`{"op":"Replace","path":"active","value":"False"}`))
		return status(r) + fmt.Sprint(" active ", r.body["active"])
	},
	"Entra: remove a member with a value list": func(s *session) string {
		r := s.do("PATCH", "/Groups/{group}", patchBody(`{"op":"Remove","path":"members","value":[{"value":"{user}"}]}`))
		return fmt.Sprint(r.status/100, "xx") + fmt.Sprint(" ", len(list(s.do("GET", "/Groups/{group}", "").body, "members")))
	},
	"Entra: a string manager": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"Add","path":"`+enterprise+`:manager","value":"26118915"}`)))
	},
	"add without a value": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"add","path":"displayName"}`)))
	},
	"a PatchOp without its schema": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", `{"Operations":[{"op":"add","path":"nickName","value":"x"}]}`))
	},
	"content after the JSON": func(s *session) string { return status(s.do("POST", "/Users", `{"userName":"x"} {"userName":"y"}`)) },
	"a path-less key that is no path": func(s *session) string {
		r := s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","value":{"display name!":"x","nickName":"Bee"}}`))
		return status(r) + fmt.Sprint(" ", r.body["nickName"])
	},
	"a stale If-Match": func(s *session) string {
		s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"displayName","value":"Changed"}`))
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"displayName","value":"Again"}`), "If-Match", "{etag}"))
	},
	"a control character in userName": func(s *session) string { return status(s.do("POST", "/Users", `{"userName":"a\u0007b"}`)) },
	"PATCH on groups": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"add","path":"groups","value":[{"value":"g"}]}`)))
	},
	"a filter on the password": func(s *session) string { return status(s.do("GET", "/Users"+filter(`password sw "a"`), "")) },
	"filters on a primary that is not set": func(s *session) string {
		s.do("POST", "/Users", `{"userName":"p","emails":[{"value":"p@home.example","type":"home"}]}`)
		var out []string
		for _, f := range []string{`emails[type eq "home" and primary eq false]`, `emails.primary eq false`, `emails.primary ne true`, `emails.primary ne false`} {
			out = append(out, total(s.do("GET", "/Users"+filter(f), "")))
		}
		return strings.Join(out, ", ")
	},
	"pr and null on a primary that is not set": func(s *session) string {
		s.do("POST", "/Users", `{"userName":"p","emails":[{"value":"p@home.example","type":"home"}]}`)
		return total(s.do("GET", "/Users"+filter(`emails.primary pr`), "")) + ", " + total(s.do("GET", "/Users"+filter(`emails.primary eq null`), ""))
	},
	"a PATCH on the values that are not primary": func(s *session) string {
		r := s.do("PATCH", "/Users/{user}", patchBody(`{"op":"add","path":"emails","value":[{"value":"j@home.example","type":"home"}]},{"op":"replace","path":"emails[primary eq false].display","value":"Second"}`))
		list, _ := r.body["emails"].([]any)
		out := fmt.Sprint(status(r), " ", len(list))
		if len(list) == 2 {
			out += fmt.Sprint(" ", list[1].(map[string]any)["display"])
		}
		return out
	},
	"a broken filter in a PATCH path": func(s *session) string {
		var out []string
		for _, path := range []string{`emails[]`, `emails[type eq]`, `emails[type eq \"work\"`, `emails[type eq \"work\"]x`} {
			out = append(out, fmt.Sprint(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"remove","path":"`+path+`"}`)).body["scimType"]))
		}
		return strings.Join(out, " ")
	},
	"an unknown attribute in a PATCH path": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"doesNotExist","value":"x"}`)))
	},

	// v1 held the enterprise extension as a map and checked nothing in it
	"a number for employeeNumber": func(s *session) string {
		r := s.do("POST", "/Users", `{"userName":"n1","`+enterprise+`":{"employeeNumber":12345}}`)
		return status(r) + fmt.Sprint(" ", ext(r)["employeeNumber"])
	},
	"a boolean for department": func(s *session) string {
		r := s.do("POST", "/Users", `{"userName":"n2","`+enterprise+`":{"department":true}}`)
		return status(r) + fmt.Sprint(" ", ext(r)["department"])
	},
	"a member the enterprise schema does not have": func(s *session) string {
		r := s.do("POST", "/Users", `{"userName":"n3","`+enterprise+`":{"badgeColour":"red"}}`)
		return status(r) + fmt.Sprint(" ", ext(r)["badgeColour"])
	},
	"a string manager in a POST": func(s *session) string {
		r := s.do("POST", "/Users", `{"userName":"n4","`+enterprise+`":{"manager":"26118915"}}`)
		return status(r)
	},

	// the differences
	"a second primary e-mail": func(s *session) string {
		r := s.do("PATCH", "/Users/{user}", patchBody(`{"op":"add","path":"emails","value":[{"value":"j@home.example","type":"home","primary":true}]}`))
		n := 0
		for _, e := range r.body["emails"].([]any) {
			if e.(map[string]any)["primary"] == true {
				n++
			}
		}
		return fmt.Sprint(n, " primary")
	},
	"remove a group's displayName": func(s *session) string {
		return status(s.do("PATCH", "/Groups/{group}", patchBody(`{"op":"remove","path":"displayName"}`)))
	},
	"PATCH on schemas": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"schemas","value":["urn:x"]}`)))
	},
	"PATCH on manager.displayName": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"`+enterprise+`:manager.displayName","value":"x"}`)))
	},
	"an unknown sub-attribute": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"name.bogus","value":"x"}`))) + " " +
			status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"emails[type eq \"work\"].bogus","value":"x"}`)))
	},
	"primary: definitely": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"add","path":"emails","value":[{"value":"x@y.z","primary":"definitely"}]}`)))
	},
	"a string boolean in a POST": func(s *session) string { return status(s.do("POST", "/Users", `{"userName":"b","active":"true"}`)) },
	"a custom extension": func(s *session) string {
		s.do("PATCH", "/Users/{user}", patchBody(`{"op":"add","path":"`+customURN+`:CustomAttribute","value":"x"}`))
		return "kept" + has(s.do("GET", "/Users/{user}", "").body, customURN)
	},
	"a filter on an extension URN": func(s *session) string {
		s.do("PATCH", "/Users/{user}", patchBody(`{"op":"add","path":"`+enterprise+`:department","value":"Sales"}`))
		return total(s.do("GET", "/Users"+filter(enterprise+" pr"), ""))
	},
	"a filter on meta.resourceType": func(s *session) string { return total(s.do("GET", "/Users"+filter(`meta.resourceType eq "User"`), "")) },
	"count=abc":                     func(s *session) string { return status(s.do("GET", "/Users?count=abc", "")) },
	"a malformed sortBy":            func(s *session) string { return status(s.do("GET", "/Users?sortBy="+url.QueryEscape("emails[[["), "")) },
	"attributes on a PATCH response": func(s *session) string {
		r := s.do("PATCH", "/Users/{user}?attributes=userName", patchBody(`{"op":"replace","path":"nickName","value":"N"}`))
		return status(r) + has(r.body, "nickName")
	},
	"the ETag": func(s *session) string {
		if strings.HasPrefix(s.etag, `W/"`) && len(s.etag) < 8 {
			return "the store's version"
		}
		return "a hash of the response"
	},
	"a PATCH that changes nothing": func(s *session) string {
		a := s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"displayName","value":"Same"}`))
		b := s.do("PATCH", "/Users/{user}", patchBody(`{"op":"replace","path":"displayName","value":"Same"}`))
		return fmt.Sprint("same ETag ", a.etag == b.etag, ", same lastModified ", a.body["meta"].(map[string]any)["lastModified"] == b.body["meta"].(map[string]any)["lastModified"])
	},
	"remove the password": func(s *session) string {
		return status(s.do("PATCH", "/Users/{user}", patchBody(`{"op":"remove","path":"password"}`)))
	},
	"$ref of a member": func(s *session) string { return "has it" + has(first(s.do("GET", "/Groups", "")), "members.$ref") },
	"If-Match: * on a missing user": func(s *session) string {
		return status(s.do("PATCH", "/Users/nobody", patchBody(`{"op":"replace","path":"displayName","value":"x"}`), "If-Match", "*"))
	},
	"HEAD of a user":             func(s *session) string { return status(s.do("HEAD", "/Users/{user}", "")) },
	"filter on a discovery list": func(s *session) string { return status(s.do("GET", "/Schemas"+filter(`name eq "User"`), "")) },
	"the values of type in /Schemas": func(s *session) string {
		var found []string
		for _, id := range []string{"User", "Group"} {
			attributes, _ := s.do("GET", "/Schemas/urn:ietf:params:scim:schemas:core:2.0:"+id, "").body["attributes"].([]any)
			for _, a := range attributes {
				subs, _ := a.(map[string]any)["subAttributes"].([]any)
				for _, sub := range subs {
					if row := sub.(map[string]any); row["canonicalValues"] != nil {
						found = append(found, fmt.Sprint(a.(map[string]any)["name"], ".", row["name"], row["canonicalValues"]))
					}
				}
			}
		}
		slices.Sort(found)
		return fmt.Sprint(len(found), found)
	},
	"the Group schema lists display": func(s *session) string {
		return "listed" + has(first(s.do("GET", "/Schemas/urn:ietf:params:scim:schemas:core:2.0:Group", "")), "")
	},
}

// sameWithoutMembers takes the empty list of members away that v2 answers
// for a group without any: "a group without members" in differences. The
// comparisons of bodies and patches are about everything else.
func sameWithoutMembers(body map[string]any) {
	if list, isList := body["members"].([]any); isList && len(list) == 0 {
		delete(body, "members")
	}
}

func list(body map[string]any, name string) []any {
	values, _ := body[name].([]any)
	return values
}

func status(r response) string { return fmt.Sprint(r.status) }
func ext(r response) map[string]any {
	m, _ := r.body[enterprise].(map[string]any)
	return m
}
func total(r response) string {
	if r.status != 200 {
		return fmt.Sprint(r.status)
	}
	return fmt.Sprint("total ", r.body["totalResults"])
}
func resources(r response) []any { list, _ := r.body["Resources"].([]any); return list }
func first(r response) map[string]any {
	if list := resources(r); len(list) > 0 {
		m, _ := list[0].(map[string]any)
		return m
	}
	return r.body
}

// has reports, as text, whether a body has a member; "a.b" looks into the
// first element of a list
func has(body map[string]any, path string) string {
	if path == "" {
		raw, _ := json.Marshal(body)
		return fmt.Sprint(" ", strings.Contains(string(raw), `"name":"display"`))
	}
	name, sub := path, ""
	if !strings.HasPrefix(path, "urn:") {
		name, sub, _ = strings.Cut(path, ".")
	}
	v, ok := body[name]
	if list, isList := v.([]any); ok && sub != "" && isList && len(list) > 0 {
		_, ok = list[0].(map[string]any)[sub]
	}
	return fmt.Sprint(" ", ok)
}

// TestWire is the direct comparison the migration guide's table of wire
// differences is generated from. Each gateway runs its own engine over its
// own reference backend; there is no adapter between them, so a difference
// is v2's and a sameness is v2's too.
//
// It fails on a difference that differences.go does not list, and on a
// listed difference that no longer occurs.
func TestWire(t *testing.T) {
	names := make([]string, 0, len(probes))
	for name := range probes {
		names = append(names, name)
	}
	sort.Strings(names)
	same := 0
	for _, name := range names {
		gw1, _ := v1Gateway(t)
		was := probes[name](newSession(t, gw1))
		now := probes[name](newSession(t, v2Gateway(t)))
		want, listed := differences[name]
		switch {
		case !listed && was == now:
			same++
		case !listed:
			t.Errorf("%s: v1.4.1 %q, v2 %q, and the difference is not listed", name, was, now)
		case was != want.v1 || now != want.v2:
			t.Errorf("%s: v1.4.1 %q, v2 %q; the list says %q and %q", name, was, now, want.v1, want.v2)
		default:
			t.Logf("differs  %-34s v1.4.1: %-26s v2: %-24s %s", name, was, now, want.why)
		}
	}
	for name := range differences {
		if probes[name] == nil {
			t.Errorf("differences lists %q, which is not a probe", name)
		}
	}
	t.Logf("%d probes: %d the same, %d listed differences", len(names), same, len(differences))
}
