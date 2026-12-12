#!/usr/bin/env bash
# Verify the plugin and tested host use the same external Go dependency graph.
# Keep this check before any dynamic plugin load so ABI drift fails explicitly.
set -euo pipefail

: "${BUILD_WORKSPACE:?BUILD_WORKSPACE is required}"
: "${HOST_WORKSPACE:?HOST_WORKSPACE is required}"
: "${BUILD_CWD:?BUILD_CWD is required}"
: "${HOST_CWD:?HOST_CWD is required}"
: "${RANGE_ID:?RANGE_ID is required}"
: "${BUILD_VERSION:?BUILD_VERSION is required}"
: "${BUILD_REVISION:?BUILD_REVISION is required}"
: "${HOST_VERSION:?HOST_VERSION is required}"
: "${HOST_REVISION:?HOST_REVISION is required}"
: "${BUILD_GO_VERSION:?BUILD_GO_VERSION is required}"
: "${HOST_GO_VERSION:?HOST_GO_VERSION is required}"

actual_go_version=$(go version | awk '{print $3}')
if [[ "$BUILD_GO_VERSION" != "$HOST_GO_VERSION" || "$actual_go_version" != "go${BUILD_GO_VERSION}" ]]; then
    printf 'Bifrost ABI preflight failed: range=%s build=%s@%s host=%s@%s build_go=%s host_go=%s runner_go=%s (toolchain drift)\n' \
        "$RANGE_ID" "$BUILD_VERSION" "$BUILD_REVISION" "$HOST_VERSION" \
        "$HOST_REVISION" "$BUILD_GO_VERSION" "$HOST_GO_VERSION" "$actual_go_version" >&2
    exit 1
fi

build_graph=$(mktemp)
host_graph=$(mktemp)
graph_error=$(mktemp)
cleanup() {
    rm -f "$build_graph" "$host_graph" "$graph_error"
}
trap cleanup EXIT

module_graph() {
    local workspace=$1
    local directory=$2
    (
        cd "$directory"
        GOWORK="$workspace" go list -mod=readonly -m -f \
            '{{printf "%s\t%s\t" .Path .Version}}{{with .Replace}}{{printf "%s\t%s" .Path .Version}}{{end}}' all
    ) 2>"$graph_error" \
        | awk -F '\t' '
            $1 !~ /^github.com\/maximhq\/bifrost\// &&
            $1 != "bifrost-plugin-loader" &&
            $1 != "github.com\/RedHatProductSecurity\/ai-guardian\/go\/bifrost-middleware" {
                print
            }
        ' \
        | LC_ALL=C sort
}

if ! module_graph "$BUILD_WORKSPACE" "$BUILD_CWD" >"$build_graph"; then
    printf 'Bifrost ABI preflight failed: range=%s build=%s@%s host=%s@%s (build dependency graph unavailable)\n' \
        "$RANGE_ID" "$BUILD_VERSION" "$BUILD_REVISION" "$HOST_VERSION" "$HOST_REVISION" >&2
    exit 1
fi
if ! module_graph "$HOST_WORKSPACE" "$HOST_CWD" >"$host_graph"; then
    printf 'Bifrost ABI preflight failed: range=%s build=%s@%s host=%s@%s (host dependency graph unavailable)\n' \
        "$RANGE_ID" "$BUILD_VERSION" "$BUILD_REVISION" "$HOST_VERSION" "$HOST_REVISION" >&2
    exit 1
fi

if ! diff -u "$build_graph" "$host_graph" >"$graph_error"; then
    printf 'Bifrost ABI preflight failed: range=%s build=%s@%s host=%s@%s (dependency graph drift)\n' \
        "$RANGE_ID" "$BUILD_VERSION" "$BUILD_REVISION" "$HOST_VERSION" "$HOST_REVISION" >&2
    sed -n '1,80p' "$graph_error" >&2
    exit 1
fi

printf 'Bifrost ABI preflight passed: range=%s build=%s@%s host=%s@%s Go=%s\n' \
    "$RANGE_ID" "$BUILD_VERSION" "$BUILD_REVISION" "$HOST_VERSION" "$HOST_REVISION" "$BUILD_GO_VERSION"
