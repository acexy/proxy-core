.DEFAULT_GOAL := all

GO ?= go
GOOS ?= $(shell $(GO) env GOHOSTOS)
GOARCH ?= $(shell $(GO) env GOHOSTARCH)
OUT_DIR ?= dist

PLATFORMS := darwin-amd64 darwin-arm64 linux-amd64 linux-arm64

.PHONY: build all $(PLATFORMS)

build:
	@case "$(GOOS)" in \
		darwin|linux) ;; \
		*) echo "proxy-core supports macOS and Linux only" >&2; exit 2 ;; \
	esac
	mkdir -p "$(OUT_DIR)/$(GOOS)-$(GOARCH)"
	CGO_ENABLED=0 GOOS="$(GOOS)" GOARCH="$(GOARCH)" $(GO) build -trimpath -o "$(OUT_DIR)/$(GOOS)-$(GOARCH)/proxy-core" .

all: $(PLATFORMS)

$(PLATFORMS):
	$(MAKE) build GOOS=$(word 1,$(subst -, ,$@)) GOARCH=$(word 2,$(subst -, ,$@))
