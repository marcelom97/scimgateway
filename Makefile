# The same checks as CI (.github/workflows/test.yml), so they can run
# before a push. Each example is its own module.
EXAMPLES := $(wildcard examples/*/)

.PHONY: tidy
tidy:
	go mod tidy
	for dir in $(EXAMPLES); do (cd $$dir && go mod tidy); done

.PHONY: fmt
fmt:
	go fmt ./...
	for dir in $(EXAMPLES); do (cd $$dir && go fmt ./...); done

.PHONY: build
build:
	go build ./...

.PHONY: test
test:
	go test -race ./...

.PHONY: examples
examples:
	for dir in $(EXAMPLES); do (cd $$dir && go build -o /dev/null ./... && go test -race ./...) || exit 1; done

.PHONY: lint
lint:
	golangci-lint run ./...
	for dir in $(EXAMPLES); do (cd $$dir && golangci-lint run ./...) || exit 1; done

.PHONY: vuln
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
	for dir in $(EXAMPLES); do (cd $$dir && go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...) || exit 1; done

.PHONY: all
all: tidy fmt build test examples lint
