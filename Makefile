# The same checks as CI (.github/workflows/test.yml). v1check is a module of
# its own: it runs v1.4.1 and this code side by side.
MODULES := . v1check

.PHONY: tidy
tidy:
	for dir in $(MODULES); do (cd $$dir && go mod tidy) || exit 1; done

.PHONY: fmt
fmt:
	for dir in $(MODULES); do (cd $$dir && go fmt ./...) || exit 1; done

.PHONY: build
build:
	go build ./...

.PHONY: test
test:
	for dir in $(MODULES); do (cd $$dir && go vet ./... && go test -race ./...) || exit 1; done

.PHONY: lint
lint:
	for dir in $(MODULES); do (cd $$dir && golangci-lint run ./...) || exit 1; done

.PHONY: vuln
vuln:
	for dir in $(MODULES); do (cd $$dir && go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...) || exit 1; done

.PHONY: all
all: tidy fmt build test lint
