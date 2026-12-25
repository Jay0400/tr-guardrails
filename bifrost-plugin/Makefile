# tr-guard: Bifrost native plugin.
#
# A Go plugin loads only into a dynamically linked host built with the same Go toolchain, the
# same libc, the same -trimpath setting and the same version of every shared package. The
# published maximhq/bifrost image is statically linked and cannot load plugins, so
# Dockerfile.plugin rebuilds Bifrost $(BIFROST_VERSION) dynamically and builds the plugin in the
# same builder (go1.27.4, Alpine/musl, CGO, -trimpath).
#
#   make docker      dist/tr-guard.so, built and tested in the matching container (any host OS)
#   make image       tr-bifrost:$(BIFROST_VERSION): Bifrost with tr-guard installed
#   make sync-deps   re-pin go.mod/go.sum to the modules linked into Bifrost $(BIFROST_VERSION)
#   make test        unit tests (Linux, Go 1.27.4)
#   make build       tr-guard.so on a Linux host with Go 1.27.4 and a C toolchain

PLUGIN          := tr-guard.so
BIFROST_VERSION ?= v2.9.1
GO_IMAGE        ?= golang:1.27.4-alpine3.24
DIST            := dist
BUILD_ARGS      := --build-arg BIFROST_VERSION=$(BIFROST_VERSION) --build-arg GO_IMAGE=$(GO_IMAGE)

.PHONY: build test vet docker image sync-deps clean

build:
	CGO_ENABLED=1 go build -buildmode=plugin -trimpath -o $(PLUGIN) .

test:
	go test -count=1 ./...

vet:
	go vet ./...

docker:
	docker build -f Dockerfile.plugin $(BUILD_ARGS) --target export --output type=local,dest=$(DIST) .

image:
	docker build -f Dockerfile.plugin $(BUILD_ARGS) --target runtime -t tr-bifrost:$(BIFROST_VERSION) .

sync-deps:
	docker build -f Dockerfile.plugin $(BUILD_ARGS) --target host --output type=local,dest=$(DIST) .
	docker run --rm -v "$(CURDIR):/src" -w /src $(GO_IMAGE) sh scripts/sync-host-deps.sh /src/$(DIST)/bifrost
	rm -f $(DIST)/bifrost

clean:
	rm -rf $(PLUGIN) $(DIST)
