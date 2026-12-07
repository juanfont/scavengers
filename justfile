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

# Build release scav and scav-server with their files inside, signing scav
# when SCAV_RELEASE_KEY is set
release version="dev": fetch (release-scav version) release-sign (release-server version)

# Build release scav, with scav-hook and k3s inside, into deploy/bundle
release-scav version="dev": fetch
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

# Sign deploy/bundle/scav with SCAV_RELEASE_KEY and check the signature
# against deploy/release/release.pub. Without the key it does nothing, and
# the server built after it is an unsigned dev build.
release-sign:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "${SCAV_RELEASE_KEY:-}" ]; then
        go run ./deploy/release/sign.go deploy/bundle/scav
        go run ./deploy/release/sign.go -verify deploy/bundle/scav
    else
        echo "SCAV_RELEASE_KEY is not set, scav is not signed"
    fi

# Build release scav-server, carrying the scav and signature in deploy/bundle
release-server version="dev":
    #!/usr/bin/env bash
    set -euo pipefail
    ldflags="-X github.com/juanfont/scavengers/internal/version.Version={{version}}"
    b=deploy/bundle
    # Agents update only to a signed scav. Without $b/scav.sig the server
    # carries scav but never offers it.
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
