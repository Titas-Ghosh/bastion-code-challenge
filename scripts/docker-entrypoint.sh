#!/bin/sh
# Usage: entrypoint [vulnerable|hardened] [seconds]
set -eu
variant="${1:-vulnerable}"
seconds="${2:-30}"
case "$variant" in
  vulnerable)
    bin=target/release/bastion-sfm-fuzz
    "$bin" fuzz --seconds "$seconds" --out out --expect-crash
    "$bin" triage out/crashes --json out/triage.json
    ;;
  hardened)
    target/hardened/release/bastion-sfm-fuzz fuzz --seconds "$seconds" --out out --fail-on-crash
    ;;
  *)
    echo "usage: entrypoint [vulnerable|hardened] [seconds]" >&2
    exit 2
    ;;
esac
