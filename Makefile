BINARY     := wg-mesh
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS    := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

.PHONY: build build-all build-darwin checksums test vet clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/wg-mesh

build-darwin:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64 ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64 ./cmd/wg-mesh

build-all:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64          go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64       ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64          go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64       ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm   GOARM=7  go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-armv7       ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=linux   GOARCH=riscv64        go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-riscv64     ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64          go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64      ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64          go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64      ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64          go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-windows-amd64.exe ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64          go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-windows-arm64.exe ./cmd/wg-mesh
	@$(MAKE) checksums

checksums:
	@cd dist && sha256sum $(BINARY)-* > SHA256SUMS

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

clean:
	rm -rf $(BINARY) $(BINARY)-* dist/