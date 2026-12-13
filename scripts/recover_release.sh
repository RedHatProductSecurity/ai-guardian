#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/recover_release.sh --tag TAG --source-sha SHA \
  --publish-run-id ID --bifrost-run-id ID --assets DIR

Resume a partially published release without rebuilding or republishing PyPI.
EOF
}

TAG=""
SOURCE_SHA=""
PUBLISH_RUN_ID=""
BIFROST_RUN_ID=""
ASSETS=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag) TAG="$2"; shift 2 ;;
        --source-sha) SOURCE_SHA="$2"; shift 2 ;;
        --publish-run-id) PUBLISH_RUN_ID="$2"; shift 2 ;;
        --bifrost-run-id) BIFROST_RUN_ID="$2"; shift 2 ;;
        --assets) ASSETS="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "$TAG" && -n "$SOURCE_SHA" && -n "$PUBLISH_RUN_ID" && \
    -n "$BIFROST_RUN_ID" && -n "$ASSETS" ]] || { usage >&2; exit 2; }
[[ -d "$ASSETS" ]] || { echo "Assets directory does not exist: $ASSETS" >&2; exit 1; }

python3 scripts/release_bifrost.py recover-published-release \
    --tag "$TAG" \
    --source-sha "$SOURCE_SHA" \
    --publish-run-id "$PUBLISH_RUN_ID" \
    --bifrost-run-id "$BIFROST_RUN_ID" \
    --directory "$ASSETS"

version="${TAG#v}"
python3 scripts/release_helper.py refresh-notebooklm "$version"

cat <<EOF
Release recovery completed for $TAG.
Verify ReadTheDocs manually:
  https://ai-guardian.readthedocs.io/en/$TAG/
  https://ai-guardian.readthedocs.io/en/stable/
EOF
