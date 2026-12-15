#!/usr/bin/env bash
# Runs every measurement the paper's evaluation is drawn from and keeps the raw output.
#
#   scripts/run_benchmarks.sh [--full] [output-dir]
#
# Writes into <output-dir> (default: results/<UTC timestamp>):
#   environment.txt       machine, toolchain and commit
#   time.log, time.txt       Table 3: record generation and verification time per ballot,
#                            Haechi over three groups and the ElectionGuard baseline
#   benchmark.log         all four rules at 100 candidates, the tally proof, and the
#                         serialized proof / ballot record / tally proof sizes
#   amortized-*.log       the amortized proof for 100 candidates and 1M voters: prover
#                         and verifier time, proof size, peak memory
#   amortized.log         (--full only) the amortized proof swept over candidate and
#                         voter counts; this alone takes a few hours
#
# Run it on an otherwise idle machine: the times are wall-clock.
set -euo pipefail
cd "$(dirname "$0")/.."

full=0
if [ "${1:-}" = "--full" ]; then full=1; shift; fi
out="${1:-results/$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$out"

{
    echo "date:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)$(git diff --quiet HEAD 2>/dev/null || echo ' (with uncommitted changes)')"
    echo "rustc:  $(rustc --version)"
    echo "cargo:  $(cargo --version)"
    echo "os:     $(uname -srm)"
    if [ "$(uname -s)" = Darwin ]; then
        echo "cpu:    $(sysctl -n machdep.cpu.brand_string), $(sysctl -n hw.ncpu) cores"
        echo "memory: $(( $(sysctl -n hw.memsize) / 1073741824 )) GiB"
    else
        echo "cpu:    $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs), $(nproc) cores"
        echo "memory: $(awk '/MemTotal/ {printf "%d GiB", $2 / 1048576}' /proc/meminfo)"
    fi
} > "$out/environment.txt"
cat "$out/environment.txt"

run_bench() {
    echo "== cargo bench --bench $1  ->  $out/$1.log"
    cargo bench --bench "$1" 2>&1 | tee "$out/$1.log" | grep -E '^(Benchmarking .*: Analyzing|.* bytes)' || true
}

run_bench time
python3 scripts/time.py | tee "$out/time.txt"

run_bench benchmark

for run in "p256 stream" "p256 memory" "p384 stream" "ff stream"; do
    set -- $run
    echo "== amortized proof, $1, 100 candidates, 1M voters, witnesses: $2"
    scripts/amortized_scale.sh "$1" 100 1000000 "$2" 2>&1 | grep -v -E '^ *(Compiling|Finished|warning|-->|\||=|[0-9]+ \|)' | tee "$out/amortized-$1-$2.log"
done

if [ "$full" = 1 ]; then
    run_bench amortized
fi

echo "done: $out"
