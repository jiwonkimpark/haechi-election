#!/usr/bin/env bash
# Amortized proof at election scale: prover and verifier time, proof size and peak memory.
#
#   scripts/amortized_scale.sh <p256|p384|ff> <candidates> <voters> <stream|memory> [prove-only]
#
# With prove-only the run stops after proving, so that the peak memory is the prover's.
#
# e.g. the paper's memory comparison (P-256, 100 candidates, 1M voters):
#   scripts/amortized_scale.sh p256 100 1000000 memory prove-only    # needs about 9 GB of RAM
#   scripts/amortized_scale.sh p256 100 1000000 stream prove-only
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --example amortized_scale
bin=target/release/examples/amortized_scale

if [ "$(uname -s)" = Darwin ]; then
    # The footprint counts pages the system has compressed; the resident set size does not,
    # and so under-reports a prover holding a million mostly-zero witnesses.
    /usr/bin/time -l "$bin" "$@" 2> >(awk '/peak memory footprint/ {printf "peak memory: %.2f GB\n", $1 / 1e9}')
else
    /usr/bin/time -v "$bin" "$@" 2> >(awk -F: '/Maximum resident set size/ {printf "peak memory: %.2f GB\n", $2 / 1e6}')
fi
wait
