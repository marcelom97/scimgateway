# What CI runs (.github/workflows/test.yml), for the machine you are at.
# Every directory below is a module of its own.
MODULES := . contrib/sqlfilter examples/custom-backend examples/jwt-auth examples/memory examples/postgres examples/sqlite v1check
FUZZTIME ?= 30s

# Modules find each other through their replace directives, also when there
# is a go.work
export GOWORK := off
TOOL := go tool -modfile=$(CURDIR)/tools/go.mod

# All but fuzz, which CI runs too
.PHONY: ci
ci: tidy-check test lint vuln api

.PHONY: test
test:
	for dir in $(MODULES); do (cd $$dir && go vet ./... && go test -race -timeout 20m ./...) || exit 1; done

.PHONY: lint
lint:
	for dir in $(MODULES); do (cd $$dir && golangci-lint run ./...) || exit 1; done

.PHONY: vuln
vuln:
	for dir in $(MODULES); do (cd $$dir && $(TOOL) govulncheck ./...) || exit 1; done

# The Go API against the last release
.PHONY: api
api:
	.github/api-check.sh

# Without a cap, go test spends up to a minute on making one input smaller, and
# runs no other in that time
.PHONY: fuzz
fuzz:
	for target in $$(grep -oh 'func Fuzz[A-Za-z]*' fuzz_test.go | cut -c6-); do \
		go test -run '^$$' -fuzz "^$$target\$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 20x . || exit 1; done

.PHONY: tidy
tidy:
	for dir in $(MODULES) tools; do (cd $$dir && go mod tidy) || exit 1; done

.PHONY: tidy-check
tidy-check:
	for dir in $(MODULES) tools; do (cd $$dir && go mod tidy -diff) || exit 1; done

.PHONY: fmt
fmt:
	for dir in $(MODULES); do (cd $$dir && go fmt ./...) || exit 1; done

# A go.work for editors. It is not committed.
.PHONY: work
work:
	rm -f go.work go.work.sum
	GOWORK= go work init $(MODULES)

# make release-check VERSION=v2.0.0-beta.1 [MODULE=contrib/sqlfilter]
.PHONY: release-check
release-check:
	.github/release-check.sh "$(VERSION)" "$(MODULE)"
