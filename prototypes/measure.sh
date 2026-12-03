#!/usr/bin/env bash
# Measure both prototypes: clean release build time, binary size, dependency
# count, idle memory and the scroll benchmark. Needs an X display ($DISPLAY).
# Usage: prototypes/measure.sh [egui|iced]...   Output: prototypes/results/
set -euo pipefail
cd "$(dirname "$0")"
out=$PWD/results
mkdir -p "$out"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} TRIAL_OUT=$out

rss_after() { # rss_after SECONDS CMD... -> VmRSS in KiB after SECONDS
  local secs=$1; shift
  "$@" >/dev/null 2>&1 &
  local pid=$!
  sleep "$secs"
  local rss
  rss=$(awk '/VmRSS/ {print $2}' /proc/$pid/status)
  kill $pid; wait $pid 2>/dev/null || true
  echo "$rss"
}

for kit in "${@:-egui iced}"; do
  for k in $kit; do
    dir=$k-trial bin=$k-trial/target/release/$k-trial
    (cd "$dir" && cargo clean -q)
    start=$(date +%s)
    (cd "$dir" && cargo build --release --locked -q)
    build_s=$(( $(date +%s) - start ))
    size=$(stat -c %s "$bin")
    strip -o "/tmp/$k-stripped" "$bin"
    stripped=$(stat -c %s "/tmp/$k-stripped")
    crates=$(cd "$dir" && cargo tree -e normal --prefix none --target x86_64-unknown-linux-gnu | sed 's/ (\*)//' | sort -u | wc -l)
    idle_history=$(rss_after 6 "$bin")
    idle_editor=$(rss_after 6 "$bin" --view editor)
    {
      echo "$k: clean release build ${build_s}s (CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS, $(nproc) cpus)"
      echo "$k: binary $size bytes, stripped $stripped bytes, $crates crates (linux target)"
      echo "$k: idle RSS history view ${idle_history} KiB, editor view ${idle_editor} KiB"
    } | tee "$out/$k-build.txt"
    for run in 1 2 3; do
      "$bin" --bench 2>/dev/null | tee "$out/$k-bench-$run.txt"
      cp "$out/$k-frames.csv" "$out/$k-frames-$run.csv"
    done
  done
done
