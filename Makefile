VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo local)
LDFLAGS := -s -w -X github.com/talisk/droplane/internal/cli.Version=$(VERSION) -X github.com/talisk/droplane/internal/cli.Commit=$(COMMIT)

.PHONY: build build-linux-amd64 build-linux-arm64 test vet install install-skill clean

build:
	@mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/droplane ./cmd/droplane

build-linux-amd64:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o bin/droplane-linux-amd64 ./cmd/droplane

build-linux-arm64:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o bin/droplane-linux-arm64 ./cmd/droplane

vet:
	go vet ./...

test:
	go test -race -v ./...

install: build
	@mkdir -p "$(HOME)/.local/bin"
	install -m 0755 bin/droplane "$(HOME)/.local/bin/droplane"
	@echo "Installed $(HOME)/.local/bin/droplane"

install-skill:
	@mkdir -p "$(HOME)/.agents/skills/droplane"
	install -m 0644 skill/droplane/SKILL.md "$(HOME)/.agents/skills/droplane/SKILL.md"
	@if [ -d "$(HOME)/.claude/skills" ]; then ln -sfn "$(HOME)/.agents/skills/droplane" "$(HOME)/.claude/skills/droplane"; fi
	@if [ -d "$(HOME)/.codex/skills" ]; then ln -sfn "$(HOME)/.agents/skills/droplane" "$(HOME)/.codex/skills/droplane"; fi
	@if [ -d "$(HOME)/.cursor/skills" ]; then ln -sfn "$(HOME)/.agents/skills/droplane" "$(HOME)/.cursor/skills/droplane"; fi
	@if [ -d "$(HOME)/.gemini/config/skills" ]; then ln -sfn "$(HOME)/.agents/skills/droplane" "$(HOME)/.gemini/config/skills/droplane"; fi
	@echo "Installed global Droplane skill to $(HOME)/.agents/skills/droplane/SKILL.md"

clean:
	rm -rf bin/
