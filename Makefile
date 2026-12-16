VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
SKILL_DIR ?= $(HOME)/.claude/skills/session-secrets
BIN_DIR   ?= $(HOME)/bin

.PHONY: build install test clean

# Hardened runtime (ad-hoc signed): from the first instruction, macOS refuses
# DYLD_* injection and other same-user processes' task-port and debugger access.
build:
	go build -ldflags "-X main.version=$(VERSION)" -o session-secrets ./cmd/session-secrets
	codesign --force --sign - --options runtime session-secrets

# Builds before touching the install, so a failed build leaves the old one working.
install: build
	rm -rf "$(SKILL_DIR)"
	mkdir -p "$(SKILL_DIR)" "$(BIN_DIR)"
	cp skill/SKILL.md "$(SKILL_DIR)/"
	rm -f "$(BIN_DIR)/session-secrets"
	cp session-secrets "$(BIN_DIR)/session-secrets"
	@echo "Installed session-secrets $(VERSION) -> $(SKILL_DIR) and $(BIN_DIR)/session-secrets"

test:
	go test ./...

clean:
	rm -f session-secrets
