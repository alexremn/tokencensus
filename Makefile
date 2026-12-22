# Everything runs in Docker by default so the host needs no Go toolchain.
# NATIVE=1 runs the same commands directly (for use inside a container).
# Never pipe make into tail or head: that hides its exit code.

# Pinned by digest, because these images run with the repository mounted. The tag
# is for readers: Docker uses the digest, so change both together.
GO_IMAGE         ?= golang:1.26.12@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f
LINT_IMAGE       ?= golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93
SHELLCHECK_IMAGE ?= koalaman/shellcheck:v0.12.0@sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149
ACTIONLINT_IMAGE ?= rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667

GOVULNCHECK ?= golang.org/x/vuln/cmd/govulncheck@v1.11.0

# Build for the host platform even though the compiler runs in a Linux container.
GOOS    ?= $(shell uname -s | tr '[:upper:]' '[:lower:]')
GOARCH  ?= $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Narrow a run: make test PKG=./internal/score/... RUN=TestApply
#               make fmt-check FMT_PATH=internal/score
PKG      ?= ./...
RUN      ?=
FMT_PATH ?= .

SHELL_FILES    := $(wildcard action/*.sh examples/*.sh scripts/*.sh)
WORKFLOW_FILES := $(wildcard .github/workflows/*.yml examples/workflow.yml)

ifdef NATIVE
GO_RUN     :=
LINT_RUN   :=
SHELLCHECK := shellcheck
ACTIONLINT := actionlint
else
DOCKER := docker run --rm -v "$(CURDIR)":/src -w /src \
	-v tokencensus-gomod:/go/pkg/mod \
	-v tokencensus-gocache:/root/.cache/go-build \
	-e GOFLAGS=-buildvcs=false
GO_RUN     := $(DOCKER) $(GO_IMAGE)
LINT_RUN   := $(DOCKER) -v tokencensus-lintcache:/root/.cache/golangci-lint $(LINT_IMAGE)
SHELLCHECK := docker run --rm -v "$(CURDIR)":/src:ro -w /src $(SHELLCHECK_IMAGE)
ACTIONLINT := docker run --rm -v "$(CURDIR)":/src:ro -w /src $(ACTIONLINT_IMAGE)
endif

.PHONY: build test test-hostile vet fmt fmt-check lint lint-ci vuln spdx licenses licenses-check tidy examples check clean

build:
	$(GO_RUN) env CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
		go build -trimpath -ldflags '-s -w -X main.version=$(VERSION)' -o bin/tokencensus ./cmd/tokencensus

test:
	$(GO_RUN) go test -race -count=1 $(if $(RUN),-run '$(RUN)') $(PKG)

# Files of the largest accepted size, made to be slow. Takes 1 to 2 minutes, so
# it is not part of check, which runs the same cases on smaller files.
test-hostile:
	$(GO_RUN) go test -count=1 -v -run Hostile ./internal/discover/...

vet:
	$(GO_RUN) go vet $(PKG)

fmt:
	$(GO_RUN) gofmt -w $(FMT_PATH)

fmt-check:
	$(GO_RUN) sh -c 'out=$$(gofmt -l $(FMT_PATH)) || exit 1; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi'

lint:
	$(LINT_RUN) golangci-lint run $(PKG)

# Each linter is skipped while it has no file to check.
lint-ci:
	$(if $(SHELL_FILES),$(SHELLCHECK) $(SHELL_FILES))
	$(if $(WORKFLOW_FILES),$(ACTIONLINT) $(WORKFLOW_FILES))

# Known vulnerabilities in the dependencies and the standard library. Needs the network.
vuln:
	$(GO_RUN) go run $(GOVULNCHECK) ./...

spdx:
	$(GO_RUN) sh scripts/check_spdx.sh

# Run licenses after a change of dependencies; the releases ship the file.
licenses:
	$(GO_RUN) sh scripts/third_party_licenses.sh > THIRD_PARTY_LICENSES

licenses-check:
	$(GO_RUN) sh -c 'sh scripts/third_party_licenses.sh | diff -u THIRD_PARTY_LICENSES - || { echo "run make licenses" >&2; exit 1; }'

tidy:
	$(GO_RUN) go mod tidy

# Regenerates examples/outputs from the materialised fixture.
examples:
	$(GO_RUN) go test ./cmd/tokencensus -run TestExamples -update

# The gate for every commit.
check: fmt-check vet lint test lint-ci spdx licenses-check

clean:
	rm -rf bin dist
