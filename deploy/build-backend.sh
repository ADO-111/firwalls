#!/bin/sh
# Rebuilds deploy/separ-linux-amd64 with Docker (no local Go needed).
# Run after every backend change, then commit the binary: the hosting
# platform has no Go toolchain, so it runs this prebuilt file.
set -eu
cd "$(dirname "$0")/.."
root="$(pwd -W 2>/dev/null || pwd)" # Git Bash on Windows needs the C:/ form
MSYS_NO_PATHCONV=1 docker run --rm -v "$root:/src" -v separ-gomod:/go/pkg/mod -w /src/backend golang:1.26-alpine sh -c '
  set -e
  test -z "$(gofmt -l .)" || { gofmt -l .; echo "run gofmt"; exit 1; }
  go vet ./...
  go test -count=1 ./...
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../deploy/separ-linux-amd64 ./cmd/separ
'
echo "built deploy/separ-linux-amd64"
