#!/usr/bin/env bash
# Wire the current gosnowflake checkout into sibling arrow-adbc, run offline
# Snowflake driver tests, and build libadbc_driver_snowflake.<ext> for fs.
# Restores arrow-adbc/go/adbc/go.mod and go.sum automatically on exit.

set -euo pipefail

CHECK_ONLY=0
CHECK_CGO0=0

for arg in "$@"; do
  case "$arg" in
    --check-only) CHECK_ONLY=1 ;;
    --check-cgo0) CHECK_CGO0=1 ;;
    -h|--help)
      echo "Usage: $0 [--check-only] [--check-cgo0]"
      echo "Env overrides: ARROW_ADBC_DIR, FS_DIR"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

GOSNOWFLAKE_DIR="$(git rev-parse --show-toplevel)"
GIT_COMMON_DIR="$(cd "$(git rev-parse --git-common-dir)" && pwd)"
MAIN_REPO_DIR="$(dirname "$GIT_COMMON_DIR")"
PARENT_DIR="$(dirname "$MAIN_REPO_DIR")"

ARROW_ADBC_DIR="${ARROW_ADBC_DIR:-$PARENT_DIR/arrow-adbc}"
FS_DIR="${FS_DIR:-$PARENT_DIR/fs}"
ADBC_GO_DIR="$ARROW_ADBC_DIR/go/adbc"

# Detect module path in current gosnowflake checkout
MOD_PATH="$(awk '/^module /{print $2; exit}' "$GOSNOWFLAKE_DIR/go.mod")"

echo "gosnowflake : $GOSNOWFLAKE_DIR (module: $MOD_PATH)"
echo "arrow-adbc  : $ARROW_ADBC_DIR"
echo "fs          : $FS_DIR"

if [[ ! -d "$ADBC_GO_DIR" ]]; then
  echo "ERROR: arrow-adbc not found at $ADBC_GO_DIR (set ARROW_ADBC_DIR)" >&2
  exit 1
fi

if [[ ! -d "$FS_DIR" ]]; then
  echo "WARNING: fs repo not found at $FS_DIR (set FS_DIR for fs tests)"
fi

# Detect v1 vs v2 mismatch
ADBC_MOD_REF="$(grep -E 'github\.com/snowflakedb/gosnowflake(/v2)?' "$ADBC_GO_DIR/go.mod" | head -n 1 || true)"
if [[ "$MOD_PATH" == */v2 && "$ADBC_MOD_REF" != */v2* ]]; then
  echo "NOTE: gosnowflake is on v2 ($MOD_PATH) while arrow-adbc still references v1."
  echo "      Consumer build is expected to fail until arrow-adbc migrates to v2 (doc.md Steps 14-18)."
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    exit 0
  fi
  exit 3
fi

# Determine shared library suffix
GOOS="$(go env GOOS)"
case "$GOOS" in
  linux)   SUFFIX="so" ;;
  windows) SUFFIX="dll" ;;
  *)       SUFFIX="dylib" ;;
esac
LIB_NAME="libadbc_driver_snowflake.$SUFFIX"

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  echo "Target driver artifact: $ADBC_GO_DIR/pkg/$LIB_NAME"
  echo "Preflight check passed."
  exit 0
fi

# Ensure arrow-adbc go.mod/go.sum are restored on exit
TMP_BACKUP="$(mktemp -d)"
cp "$ADBC_GO_DIR/go.mod" "$TMP_BACKUP/go.mod"
cp "$ADBC_GO_DIR/go.sum" "$TMP_BACKUP/go.sum"

restore_mod() {
  cp "$TMP_BACKUP/go.mod" "$ADBC_GO_DIR/go.mod"
  cp "$TMP_BACKUP/go.sum" "$ADBC_GO_DIR/go.sum"
  rm -rf "$TMP_BACKUP"
  echo "Restored $ADBC_GO_DIR/go.mod and go.sum."
}
trap restore_mod EXIT

echo ""
echo "==> Wiring local replace: $MOD_PATH => $GOSNOWFLAKE_DIR"
(
  cd "$ADBC_GO_DIR"
  go mod edit -replace "${MOD_PATH}=${GOSNOWFLAKE_DIR}"
  go mod tidy

  echo ""
  echo "==> Running arrow-adbc Snowflake driver tests..."
  go test -v ./driver/snowflake/...

  if [[ "$CHECK_CGO0" -eq 1 ]]; then
    echo ""
    echo "==> Checking CGO_ENABLED=0 build..."
    CGO_ENABLED=0 go build ./driver/snowflake/...
  fi
)

echo ""
echo "==> Building $LIB_NAME in $ADBC_GO_DIR/pkg..."
make -C "$ADBC_GO_DIR/pkg" "$LIB_NAME"

if [[ "$CHECK_CGO0" -eq 1 ]]; then
  echo ""
  echo "==> Inspecting linked libraries for $LIB_NAME:"
  if command -v otool >/dev/null 2>&1; then
    otool -L "$ADBC_GO_DIR/pkg/$LIB_NAME"
  elif command -v ldd >/dev/null 2>&1; then
    ldd "$ADBC_GO_DIR/pkg/$LIB_NAME"
  fi
fi

echo ""
echo "SUCCESS: Built $ADBC_GO_DIR/pkg/$LIB_NAME"
echo "To run fs against this local driver:"
echo "  export DISABLE_CDN_DRIVER_CACHE=true"
echo "  export DISABLE_AUTO_DRIVER_REBUILD=true"
