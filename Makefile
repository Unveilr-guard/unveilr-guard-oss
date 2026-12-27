# SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
# SPDX-License-Identifier: AGPL-3.0-only

GO      ?= go
PKG     := ./...
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X go.unveilr.ai/guard/internal/version.Version=$(VERSION)

.DEFAULT_GOAL := check

.PHONY: build
build: ## Build the unveilr binary into ./bin
	$(GO) build -ldflags '$(LDFLAGS)' -o bin/unveilr ./cmd/unveilr

.PHONY: test
test: ## Run all tests with the race detector
	$(GO) test -race $(PKG)

.PHONY: conformance
conformance: ## Shared policy + discovery contracts (see conformance/README.md)
	# Whole packages, not name filters: a renamed test must not silently drop a
	# security contract from CI.
	$(GO) test -v -count=1 ./pkg/schema/ ./internal/discovery/mcp/

.PHONY: activation
activation: ## OSS v1 acceptance (ACT-03..ACT-14): fixture, finding, preview, apply, verify, compare, rollback
	$(GO) test -v -count=1 ./internal/fixture/ ./internal/protect/ ./internal/scanner/repo/

.PHONY: quickstart
quickstart: build ## Run every command in docs/quickstart.md against ./bin/unveilr in a temporary HOME
	sh scripts/activation-quickstart.sh ./bin/unveilr

.PHONY: dist
dist: ## Versioned archives and SHA256SUMS in ./dist (VERSION=x.y.z). Publishes nothing
	sh scripts/dist.sh $(VERSION)

.PHONY: release-check
release-check: ## What still blocks a release of VERSION=x.y.z
	sh scripts/release-check.sh $(VERSION)

.PHONY: trust
trust: conformance activation ## Release-blocking local product claims: offline policy, evidence, proxy, docs, activation
	$(GO) test -v -count=1 ./cmd/unveilr/ ./internal/adapters/mcp/ ./internal/evidence/ ./internal/policy/loader/

.PHONY: fuzz
fuzz: ## Short fuzz run over the offline detector
	$(GO) test -run '^$$' -fuzz FuzzScan -fuzztime 30s ./internal/scanner/detect/

.PHONY: fmt
fmt: ## Rewrite source with gofmt
	gofmt -w .

.PHONY: lint
lint: ## gofmt check + go vet
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	$(GO) vet $(PKG)

.PHONY: license-check
license-check: ## ADR-007: the AGPL binary must not import proprietary Unveilr code
	bash scripts/check-no-proprietary-imports.sh

.PHONY: check
check: lint test license-check ## Everything CI runs
	@echo "ok"

.PHONY: help
help:
	@grep -hE '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'
