export GOWORK := off

# Rebuild on asset, source, receipt (including removal), or toolchain change.
# Git inputs are immutable and selected by constants in the generator.
inputs := $(sort $(wildcard *.go *.json *.js *.css) go.mod page.html)
.PHONY: refresh observe check drift
refresh:
	@set -eu; key="$$( (go version; git rev-parse HEAD origin/main; git hash-object $(inputs)) | git hash-object --stdin )"; \
	if test -f index.html && test "$$key" = "$$(cat .refresh-key 2>/dev/null || true)" && test "$$(git hash-object index.html)" = "$$(cat .refresh-page 2>/dev/null || true)"; then \
	  echo 'Guide is up to date'; \
	else \
	  go run .; git hash-object index.html >.refresh-page; echo "$$key" >.refresh-key; \
	fi

observe:
	go run . -observe

check:
	go vet ./...
	go test -count=1 ./...
	go run . -review | diff -u reviewed.json -

drift:
	@go run . -drift

PORT ?= 8080
VIA ?= lan
export PORT VIA LAN_IP

.PHONY: serve serve-mobile .guide-server
serve: refresh .guide-server
	@exec ./.guide-server -port "$$PORT"

serve-mobile: refresh .guide-server
	@exec ./.guide-server -port "$$PORT" -via "$$VIA" -lan-ip "$$LAN_IP"

.guide-server:
	@go build -o $@ ./cmd/serve
