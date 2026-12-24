#!/usr/bin/env bash
# Write THIRD_PARTY_LICENSES: the licence texts of Go and of every module linked
# into the MeshGate programs. Run it after changing go.mod.
set -euo pipefail
cd "$(dirname "$0")/.."
export CGO_ENABLED=0 GOOS=linux

{
    echo "MeshGate's programs contain the following third-party code."
    echo "The add-on programs are not part of MeshGate: see docs/THIRD-PARTY.md."
    print_licence() { # title, directory
        printf '\n%s\n%s\n%s\n\n' "$(printf '=%.0s' {1..80})" "$1" "$(printf '=%.0s' {1..80})"
        cat "$2"/LICENSE*
    }
    print_licence "The Go standard library and runtime — https://go.dev" "$(go env GOROOT)"
    go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/... |
        sort -u | while IFS='|' read -r module dir; do
        print_licence "$module" "$dir"
    done
} > THIRD_PARTY_LICENSES
