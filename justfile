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
