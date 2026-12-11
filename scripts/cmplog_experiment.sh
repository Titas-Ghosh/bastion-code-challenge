#!/bin/sh
# Does CmpLog help the fuzzer find bug 3 (the off-by-one ACK check)?
# Runs N seeds with and without CmpLog and counts the runs whose crashes
# include each bug, according to `triage`.
#
#   scripts/cmplog_experiment.sh [runs=10] [seconds=20] [outdir=out-experiment]
set -eu
runs="${1:-10}"
seconds="${2:-20}"
outdir="${3:-out-experiment}"
# Respect CARGO_TARGET_DIR, or the binary is looked for in the wrong place.
bin="${CARGO_TARGET_DIR:-target}/release/bastion-sfm-fuzz"

cargo build --release --quiet
if [ ! -x "$bin" ]; then
  echo "error: fuzzer binary not found at $bin" >&2
  exit 1
fi
rm -rf "$outdir"

for mode in cmplog plain; do
  flag=""
  [ "$mode" = plain ] && flag="--no-cmplog"
  for seed in $(seq 1 "$runs"); do
    # One run at a time: parallel runs compete for CPU and skew the result.
    "$bin" fuzz --seconds "$seconds" --seed "$seed" $flag --out "$outdir/$mode-$seed" >/dev/null 2>&1
  done
done

for mode in cmplog plain; do
  b1=0; b2=0; b3=0
  for seed in $(seq 1 "$runs"); do
    t=$("$bin" triage "$outdir/$mode-$seed/crashes")
    echo "$t" | grep -q "in parse_topic" && b1=$((b1 + 1))
    echo "$t" | grep -q "in parse_data" && b2=$((b2 + 1))
    echo "$t" | grep -q "in parse_ack" && b3=$((b3 + 1))
  done
  echo "$mode: bug1 $b1/$runs, bug2 $b2/$runs, bug3 $b3/$runs  (${seconds}s per run)"
done
