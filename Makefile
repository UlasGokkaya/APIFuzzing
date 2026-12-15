SHELL := /bin/sh

GO ?= go
BIN := bin/apifuzz
TARGET_BIN := bin/target
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COVERPROFILE ?= coverage.out
REPORTS ?= reports

.DEFAULT_GOAL := help
.PHONY: help build test cover vet fmt-check lint target demo demo-local clean

help:
	@echo "apifuzz targets:"
	@echo "  build       build $(BIN) (version $(VERSION))"
	@echo "  test        run go test -race -cover ./..."
	@echo "  cover       write $(COVERPROFILE) and print the total coverage"
	@echo "  vet         run go vet ./..."
	@echo "  fmt-check   fail if any Go file needs gofmt"
	@echo "  lint        vet + fmt-check"
	@echo "  target      run the demo target locally on :8080"
	@echo "  demo        docker compose up --build, exit with the fuzzer"
	@echo "  demo-local  run the target locally, fuzz it for 20s into $(REPORTS)/local"
	@echo "  clean       remove build and coverage artifacts"

build:
	@mkdir -p $(dir $(BIN))
	$(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN) ./cmd/apifuzz

test:
	$(GO) test -race -cover ./...

cover:
	$(GO) test -race -coverprofile=$(COVERPROFILE) ./...
	@$(GO) tool cover -func=$(COVERPROFILE) | tail -n 1

vet:
	$(GO) vet ./...

fmt-check:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt required for:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

lint: vet fmt-check

target:
	ADDR=:8080 $(GO) run ./target

# Run the fuzzer container as the invoking user (so reports/ stays owned by
# you) with the Docker socket's group (so the memory monitor can read stats).
DEMO_ENV = HOST_UID=$$(id -u) DOCKER_GID=$$(stat -c %g /var/run/docker.sock)

demo:
	$(DEMO_ENV) docker compose up --build --abort-on-container-exit --exit-code-from fuzzer

demo-local: build
	@mkdir -p $(REPORTS)/local
	@$(GO) build -trimpath -ldflags "-s -w" -o $(TARGET_BIN) ./target
	@set -eu; \
	ADDR=:8080 ./$(TARGET_BIN) & target_pid=$$!; \
	trap 'kill $$target_pid 2>/dev/null || true; wait $$target_pid 2>/dev/null || true' EXIT INT TERM; \
	sleep 0.5; \
	./$(BIN) run --spec target/openapi.yaml --target http://localhost:8080 \
		--seed 42 --concurrency 50 --timeout 1s --duration 20s \
		--watch-pid $$target_pid --out $(REPORTS)/local --fail-on none; \
	kill $$target_pid 2>/dev/null || true; \
	wait $$target_pid 2>/dev/null || true; \
	trap - EXIT INT TERM

clean:
	rm -rf $(dir $(BIN)) $(TARGET_BIN) $(COVERPROFILE) $(REPORTS)/local
	rm -f $(REPORTS)/report.json $(REPORTS)/report.html
