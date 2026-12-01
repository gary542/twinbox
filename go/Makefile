GO ?= $(HOME)/.local/go/bin/go
BINARY ?= bin/twinbox
VERSION ?= 0.1.0

.PHONY: build test clean embed-studio

embed-studio:
	@if [ -d "../web-studio/dist" ]; then \
		rm -rf internal/studio/dist && \
		mkdir -p internal/studio/dist && \
		cp -R ../web-studio/dist/. internal/studio/dist/; \
	fi

build:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w -X github.com/twinbox-dev/twinbox/internal/version.Version=$(VERSION)" -o $(BINARY) ./cmd/twinbox

test:
	CGO_ENABLED=0 $(GO) test -v -race ./... || CGO_ENABLED=0 $(GO) test -v ./...

clean:
	rm -rf bin
