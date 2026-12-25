package scimgateway_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// COMPATIBILITY.md lets a minor release add fields to a struct. A struct that
// == can compare may only ever get fields that == can compare too: a slice or
// a function in it would break whoever compares it, and gorelease refuses the
// release. So those that are meant to grow cannot be compared from the start,
// and the few that can are a decision.
func TestStructsThatGrowCannotBeCompared(t *testing.T) {
	decided := map[string]bool{}
	name := func(typ reflect.Type) string {
		n, _, _ := strings.Cut(typ.String(), "[") // without the type argument
		decided[n] = true
		return n
	}
	for _, grows := range []any{
		scimgateway.Options{}, scimgateway.PerCaller{}, scim.Backend{}, scim.Shape{}, scim.TypeShape{}, scim.Capabilities{}, scim.GetOptions{}, scim.CreateOptions{}, scim.ReplaceOptions{},
		scim.DeleteOptions{}, scim.Query{}, scim.Page[scim.User]{}, scim.MemberChange{}, scim.Attribute{}, scim.Schema{}, scim.ResourceType{},
		scim.ParseOptions{}, scim.Projection{}, scim.User{}, scim.Group{}, scim.EnterpriseUser{}, scim.Manager{},
		auth.Principal{}, auth.Refusal{}, auth.Scheme{}, auth.Token{}, scimtest.ClientOptions{},
	} {
		if typ := reflect.TypeOf(grows); typ.Comparable() {
			t.Errorf("%s can be compared, so no slice, map or function can be added to it in v2", name(typ))
		} else {
			name(typ)
		}
	}
	for _, compared := range []any{
		// Numbers and switches, small enough to compare in a test
		scimgateway.Limits{}, scim.AttrInfo{}, scim.Sort{}, scim.SchemaExtension{}, scimtest.Finding{},
		// Values whose parts RFC 7643 fixes
		scim.Meta{}, scim.Name{}, scim.MultiValue{}, scim.Address{}, scim.GroupRef{}, scim.MemberRef{},
		// The filter language, which is fixed for v2, and an error with its cause
		scim.AttrPath{}, scim.Path{}, scim.Compare{}, scim.Present{}, scim.And{}, scim.Or{}, scim.Not{}, scim.ValuePath{}, scim.Error{},
	} {
		if typ := reflect.TypeOf(compared); !typ.Comparable() {
			t.Errorf("%s cannot be compared any more, which breaks whoever does", name(typ))
		} else {
			name(typ)
		}
	}
	// Used through a pointer from a constructor, never as a value
	decided["scimgateway.Gateway"], decided["scimtest.MemoryBackend"] = true, true

	for pkg, dir := range map[string]string{"scimgateway": ".", "auth": "auth", "scim": "scim", "inmem": "scim/inmem", "scimtest": "scimtest"} {
		for _, n := range exportedStructs(t, dir) {
			if !decided[pkg+"."+n] {
				t.Errorf("%s.%s is new: decide here whether it may get fields of any kind", pkg, n)
			}
		}
	}
}

func exportedStructs(t *testing.T, dir string) (names []string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files in %s: %v", dir, err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if spec, ok := n.(*ast.TypeSpec); ok && spec.Name.IsExported() {
				if _, ok := spec.Type.(*ast.StructType); ok {
					names = append(names, spec.Name.Name)
				}
			}
			return true
		})
	}
	return names
}

// scim.Filter promises "no other nodes or operators" in v2: a backend that
// switches over them all would answer a new one wrongly
func TestTheFilterLanguageIsFixed(t *testing.T) {
	src, err := os.ReadFile("scim/filter.go")
	if err != nil {
		t.Fatal(err)
	}
	var nodes []string
	for _, m := range regexp.MustCompile(`func \((?:\w+ )?\*?(\w+)\) isFilter\(\)`).FindAllStringSubmatch(string(src), -1) {
		nodes = append(nodes, m[1])
	}
	slices.Sort(nodes)
	if want := []string{"And", "Compare", "Not", "Or", "Present", "ValuePath"}; !slices.Equal(nodes, want) {
		t.Errorf("the nodes of a filter are %v, want %v", nodes, want)
	}
	var ops []string
	for op := scim.Op(0); op < 50; op++ {
		if s := op.String(); len(s) == 2 {
			ops = append(ops, s)
		}
	}
	if want := []string{"eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le"}; !slices.Equal(ops, want) {
		t.Errorf("the operators are %v, want %v", ops, want)
	}
}
