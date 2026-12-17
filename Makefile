# ldapctl build targets.
#
# Everything needed for a release lives in this file so a contributor can
# reproduce the artefacts with plain `make`, without CI.

BINARY   := ldapctl
PKG      := ./cmd/ldapctl
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
GOFLAGS  := -trimpath

.PHONY: all build test vet fmt lint tidy clean snapshot

all: build

## build: static binary for the host platform
build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(BINARY) $(PKG)

## test: unit tests
test:
	go test ./...

## vet: go vet
vet:
	go vet ./...

## fmt: gofmt the tree
fmt:
	gofmt -s -w .

## lint: golangci-lint if installed
lint:
	@command -v golangci-lint >/dev/null || { echo "golangci-lint not installed"; exit 0; }
	golangci-lint run

## tidy: refresh go.mod and go.sum
tidy:
	go mod tidy

## snapshot: local release artefacts under dist/
snapshot:
	goreleaser release --snapshot --clean

## clean: drop build output
clean:
	rm -rf $(BINARY) dist
