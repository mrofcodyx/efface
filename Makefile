BINARY  := efface
VERSION := 0.1.0
LDFLAGS := -s -w -X main.version=$(VERSION)
GO      ?= go

.PHONY: build static test integration fmt vet clean

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

static:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 .
	@ls -la dist

test:
	$(GO) test ./...

integration: build
	bash test/integration.sh

fmt:
	gofmt -l -w .

vet:
	$(GO) vet ./...

clean:
	rm -f $(BINARY)
	rm -rf dist
