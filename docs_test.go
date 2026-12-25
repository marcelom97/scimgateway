package scimgateway_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// documents are the Markdown files that show v2 code
var documents = []string{"README.md", "SECURITY.md", "COMPATIBILITY.md", "docs/authentication.md", "docs/migration/v1-to-v2.md", "docs/releasing.md"}

// Code that a document takes from a file stands there word for word, or one
// tab further in. The files are compiled and tested; a document is not.
func TestExcerpts(t *testing.T) {
	needsRepository(t)
	excerpt := regexp.MustCompile("(?s)<!-- from (\\S+) -->\n```\\w+\n(.*?)\n```")
	n := 0
	for _, document := range documents {
		for _, m := range excerpt.FindAllStringSubmatch(read(t, document), -1) {
			indented := "\t" + strings.ReplaceAll(strings.ReplaceAll(m[2], "\n", "\n\t"), "\n\t\n", "\n\n")
			if n++; !strings.Contains(read(t, m[1]), m[2]) && !strings.Contains(read(t, m[1]), indented) {
				t.Errorf("%s shows code that is not in %s:\n%s", document, m[1], m[2])
			}
		}
	}
	if n == 0 {
		t.Error("no document has an excerpt")
	}
}

// What a document calls scim.X, auth.X and so on exists. Of the migration
// guide this leaves out what is about v1: the first column of a table that
// begins with v1, code that begins with a comment // v1, sections with the
// title Before, and lines that speak of v1.
func TestDocumentedNames(t *testing.T) {
	needsRepository(t)
	packages := map[string]map[string]bool{}
	for name, dir := range map[string]string{"scimgateway": ".", "scim": "scim", "inmem": "scim/inmem", "auth": "auth", "scimtest": "scimtest", "sqlfilter": "contrib/sqlfilter"} {
		packages[name] = exported(t, dir)
	}
	for _, gone := range []string{"plugin", "config"} {
		packages[gone] = nil
	}
	qualified := regexp.MustCompile(`\b(scimgateway|scim|inmem|auth|scimtest|sqlfilter|plugin|config)\.([A-Z]\w*)`)
	n := 0
	for _, document := range documents {
		var before, code, old, table bool
		for i, line := range strings.Split(read(t, document), "\n") {
			switch {
			case strings.HasPrefix(line, "```"):
				code, old = !code, false
				continue
			case code && strings.HasPrefix(line, "// v1"):
				old = true
			case code && strings.HasPrefix(line, "// v2"):
				old = false
			case !code && strings.HasPrefix(line, "#"):
				before = strings.Contains(line, "Before")
			}
			if !code && strings.HasPrefix(line, "| v1") {
				table = true
			} else if !strings.HasPrefix(line, "|") {
				table = false
			}
			if table {
				if cells := strings.SplitN(line, "|", 3); len(cells) == 3 {
					line = cells[2]
				}
			} else if !code && strings.Contains(line, "v1") {
				continue
			}
			if before || old {
				continue
			}
			for _, m := range qualified.FindAllStringSubmatch(line, -1) {
				if n++; !packages[m[1]][m[2]] {
					t.Errorf("%s:%d: there is no %s", document, i+1, m[0])
				}
			}
		}
	}
	if n < 50 {
		t.Errorf("only %d names were looked up", n)
	}
}

// Links between the documents, and into the repository, lead somewhere.
func TestDocumentLinks(t *testing.T) {
	needsRepository(t)
	link := regexp.MustCompile(`\]\(([^)#\s]+)(?:#[^)]*)?\)`)
	for _, document := range append([]string{"examples/README.md", "CHANGELOG.md"}, documents...) {
		text := read(t, document)
		if document == "CHANGELOG.md" { // what v1 linked to is not here any more
			text, _, _ = strings.Cut(text, "\n## [v1.")
		}
		for _, m := range link.FindAllStringSubmatch(text, -1) {
			if strings.Contains(m[1], "://") {
				continue
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(document), m[1])); err != nil {
				t.Errorf("%s: %v", document, err)
			}
		}
	}
}

// needsRepository skips a test that reads other modules of the repository,
// when the package is tested from the module cache or a vendored copy
func needsRepository(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("examples/custom-backend"); err != nil {
		t.Skip("the examples are modules of their own and not here")
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// exported returns the exported names a package declares at its top level
func exported(t *testing.T, dir string) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files in %s: %v", dir, err)
	}
	names := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					names[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						names[s.Name.Name] = true
					case *ast.ValueSpec:
						for _, name := range s.Names {
							names[name.Name] = true
						}
					}
				}
			}
		}
	}
	return names
}
