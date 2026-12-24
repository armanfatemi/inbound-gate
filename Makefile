GO        ?= go
BIN       ?= bin/gate
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X github.com/armanfatemi/inbound-gate/internal/version.Version=$(VERSION)
FUZZTIME  ?= 20s

.PHONY: demo attacks all build test race cover fuzz vet lint fmt tidy docker dist clean

all: vet test build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/gate

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

cover:
	$(GO) test -coverprofile=coverage.out ./internal/... ./envelope/...
	$(GO) tool cover -func=coverage.out | tail -1

# Runs every fuzz target for FUZZTIME each.
fuzz:
	@for pkg in ./internal/sanitize/ ./internal/auth/; do \
		for target in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz'); do \
			echo "fuzz $$target"; \
			$(GO) test -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) $$pkg || exit 1; \
		done; \
	done

vet:
	$(GO) vet ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -s -w .

tidy:
	$(GO) mod tidy

dist:
	scripts/build-release.sh $(VERSION)

docker:
	docker build --build-arg VERSION=$(VERSION) -t inbound-gate:$(VERSION) .

clean:
	rm -rf bin build dist coverage.out

# Run the attack corpus on its own.
attacks:
	go test -run TestAttackCorpus -v ./internal/gate

# Run a gate with the web UI, the example agent and sample traffic.
demo:
	scripts/demo.sh
