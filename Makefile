VERSION ?= $(shell git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$$' || echo 0.1.0-dev)
COMMIT  ?= $(shell git describe --always --dirty --abbrev=40 --match '' 2>/dev/null || echo local)
LDFLAGS := -s -w -X github.com/talisk/droplane/internal/cli.Version=$(VERSION) -X github.com/talisk/droplane/internal/cli.Commit=$(COMMIT)

.PHONY: build build-linux-amd64 build-linux-arm64 dist test vet install install-skill clean

build:
	@mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/droplane ./cmd/droplane

build-linux-amd64:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o bin/droplane-linux-amd64 ./cmd/droplane

build-linux-arm64:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o bin/droplane-linux-arm64 ./cmd/droplane

dist:
	@mkdir -p dist
	@set -eu; set --; \
	for target in linux-amd64 linux-arm64 darwin-arm64; do \
		echo "Building droplane $(VERSION) ($(COMMIT)) for $$target"; \
		CGO_ENABLED=0 GOOS=$${target%-*} GOARCH=$${target#*-} go build -trimpath -ldflags "$(LDFLAGS)" -o "dist/droplane-$$target" ./cmd/droplane; \
		set -- "$$@" "droplane-$$target"; \
	done; \
	cd dist; \
	if command -v sha256sum >/dev/null; then sha256sum "$$@" > SHA256SUMS; else shasum -a 256 "$$@" > SHA256SUMS; fi

vet:
	go vet ./...

test:
	go test -race -v ./...

install: build
	@mkdir -p "$(HOME)/.local/bin"
	install -m 0755 bin/droplane "$(HOME)/.local/bin/droplane"
	@echo "Installed $(HOME)/.local/bin/droplane"
	@case ":$$PATH:" in *":$(HOME)/.local/bin:"*) ;; *) \
		echo "Note: $(HOME)/.local/bin is not in your PATH. Add it to your shell profile:"; \
		echo '  export PATH="$$HOME/.local/bin:$$PATH"';; \
	esac

install-skill:
	@for s in droplane droplane-manage droplane-deploy; do \
		mkdir -p "$(HOME)/.agents/skills/$$s"; \
		install -m 0644 "skill/$$s/SKILL.md" "$(HOME)/.agents/skills/$$s/SKILL.md"; \
		if [ -d "$(HOME)/.claude/skills" ]; then ln -sfn "$(HOME)/.agents/skills/$$s" "$(HOME)/.claude/skills/$$s"; fi; \
		if [ -d "$(HOME)/.codex/skills" ]; then ln -sfn "$(HOME)/.agents/skills/$$s" "$(HOME)/.codex/skills/$$s"; fi; \
		if [ -d "$(HOME)/.cursor/skills" ]; then ln -sfn "$(HOME)/.agents/skills/$$s" "$(HOME)/.cursor/skills/$$s"; fi; \
		if [ -d "$(HOME)/.gemini/config/skills" ]; then ln -sfn "$(HOME)/.agents/skills/$$s" "$(HOME)/.gemini/config/skills/$$s"; fi; \
	done
	@echo "Installed global Droplane skills (droplane, droplane-manage, droplane-deploy) to $(HOME)/.agents/skills/"

clean:
	rm -rf bin/
