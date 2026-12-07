# scav-server development tasks

set positional-arguments

default:
    @just --list

# Run the Go server and Vite together, Vite proxies /api to :8080
dev:
    #!/usr/bin/env bash
    set -euo pipefail
    go run ./cmd/scav-server serve -c config.yml &
    trap 'kill $(jobs -p) 2>/dev/null' EXIT
    cd web && npm run dev

# Build the frontend and the server binary
build:
    cd web && npm ci && npm run build
    go build -o scav-server ./cmd/scav-server

# Download the pinned k3s into deploy/bundle
fetch:
    deploy/bundle/fetch.sh

# Build release scav and scav-server with their files inside
release version="dev": fetch
    #!/usr/bin/env bash
    set -euo pipefail
    ldflags="-X github.com/juanfont/scavengers/internal/version.Version={{version}}"
    b=deploy/bundle
    rm -f $b/scav $b/scav.sig $b/scav-hook $b/built.go $b/built_agent.go
    (cd web && npm ci && npm run build)
    CGO_ENABLED=0 go build -ldflags "$ldflags" -o $b/scav-hook ./cmd/scav-hook
    printf '//go:build release\n\npackage bundle\n\nconst HookSHA256 = "%s"\n' \
        "$(sha256sum $b/scav-hook | cut -d' ' -f1)" > $b/built.go
    go build -tags release -ldflags "$ldflags" -o scav ./cmd/scav
    ./scav version --bundle
    cp scav $b/scav
    # Agents update only to a signed scav. Without SCAV_RELEASE_KEY this is an
    # unsigned dev build, and without $b/scav.sig the server carries scav but
    # never offers it.
    if [ -n "${SCAV_RELEASE_KEY:-}" ]; then go run ./deploy/release/sign.go $b/scav; fi
    printf '//go:build release && withagent\n\npackage bundle\n\nconst ScavSHA256 = "%s"\n\nconst ScavSig = "%s"\n' \
        "$(sha256sum $b/scav | cut -d' ' -f1)" "$(tr -d '\n' < $b/scav.sig 2>/dev/null || true)" > $b/built_agent.go
    go build -tags release,withagent -ldflags "$ldflags" -o scav-server ./cmd/scav-server
    ./scav-server version --bundle
    go test -tags release,withagent ./deploy/bundle/
    ls -l scav scav-server

# Run the server
serve:
    go run ./cmd/scav-server serve -c config.yml

# Run the background task worker (needs Redis and tasks.enabled)
worker:
    go run ./cmd/scav-server worker -c config.yml

# Run tests
test:
    go test -race ./...

# Back up the SQLite database
db-backup path:
    go run ./cmd/scav-server db backup "$1"

# Show database statistics
db-stats:
    go run ./cmd/scav-server db stats
