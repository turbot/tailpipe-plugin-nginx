#!/usr/bin/env bash
# Checks the Linux release binaries goreleaser built into a dist folder:
#   - there is one for amd64 and one for arm64;
#   - each is statically linked and was built with cgo off, so it needs no glibc;
#   - each reports the Go version go.mod pins (its `toolchain` line).
# With --newest-patch it also checks that the pinned version is the newest patch of its Go line today,
# which a release must be (the PR check leaves it out, so a Go patch release never fails an unrelated PR).
#
# Usage: check-release-binaries.sh [--newest-patch] [dist-dir]   (run from the repo root; dist-dir defaults to dist)
set -euo pipefail

newest=false
if [ "${1:-}" = "--newest-patch" ]; then
  newest=true
  shift
fi
dist="${1:-dist}"

fail() {
  echo "::error::$*"
  exit 1
}

command -v file >/dev/null || fail "the 'file' command is needed to read a binary's linking"

pin=$(awk '$1 == "toolchain" { print $2 }' go.mod)
[ -n "$pin" ] || fail "go.mod has no 'toolchain' line, so no Go version is pinned"
echo "pinned Go version: $pin"

for arch in amd64 arm64; do
  # goreleaser writes dist/<build id>_<os>_<arch>[_<variant>]/<binary>
  found=$(find "$dist" -type f -path "*_linux_${arch}*" -name '*.plugin' | sort)
  [ -n "$found" ] || fail "no linux/$arch binary under $dist"
  while IFS= read -r bin; do
    kind=$(file -b "$bin")
    case "$kind" in
      *"statically linked"* | *"static-pie linked"*) ;;
      *) fail "$bin is not statically linked: $kind" ;;
    esac
    info=$(go version -m "$bin")
    printf '%s\n' "$info" | grep -q $'\tbuild\tCGO_ENABLED=0$' ||
      fail "$bin was not built with cgo off (no 'CGO_ENABLED=0' in its build settings)"
    built=$(printf '%s\n' "$info" | head -n 1 | awk '{ print $NF }')
    [ "$built" = "$pin" ] || fail "$bin was built with $built, but go.mod pins $pin"
    echo "ok: $bin is static and built with $built"
  done <<<"$found"
done

if [ "$newest" = true ]; then
  line=${pin%.*} # go1.26.12 -> go1.26
  latest=$(curl -fsSL --retry 3 'https://go.dev/dl/?mode=json' | jq -r '.[].version' |
    { grep -E "^${line//./\\.}\.[0-9]+$" || true; } | sort -V | tail -n 1)
  [ -n "$latest" ] || fail "go.dev lists no release of $line (is that Go line out of support?)"
  [ "$latest" = "$pin" ] || fail "go.mod pins $pin, but the newest $line patch is $latest: bump the toolchain line"
  echo "ok: $pin is the newest patch of $line"
fi
