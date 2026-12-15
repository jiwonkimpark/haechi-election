# Haechi

A Rust library for Haechi, a keyless in-person end-to-end verifiable election scheme built on
Pedersen vector commitments. It contains:

- **Ballot well-formedness proofs** for the four common election rules — Π₁ (choose one), Π₂
  (choose up to `k`), Π₃ (cumulative, spend all `k`), Π₄ (cumulative, up to `k`) —
  `src/proofs/`.
- **Compressed variants** of all four, which replace the linear-size response with a
  logarithmic Compressed-Σ argument, for elliptic-curve groups — `src/proofs/compressed/`.
- **Amortized variants**, which share one well-formedness proof across the whole election —
  `src/proofs/amortized/`, `src/proofs/compressed/amortized/`.
- **Tally correctness proofs** (Π_Tally), which prove the announced tally opens the aggregate
  commitment without publishing the aggregate randomness or the auxiliary values —
  `src/proofs/tally.rs`, `src/proofs/compressed/tally.rs`.
- **Three group instantiations**: the finite field group of ElectionGuard 2.1 (4096-bit
  modulus, uncompressed proofs) and the NIST curves P-256 and P-384 (compressed proofs) —
  `src/group/`.

## Building

```
cargo build --release
```

## One-time setup: commitment generators

Every instantiation needs 65 536 Pedersen generators. Deriving them by hash-to-curve /
hash-to-group takes a while, so they are computed once and cached in the repository root as
`p256_generators`, `p384_generators` and `integer4096_generators`.

```
cargo test --release group::elliptic::tests::generators    # P-256 and P-384
cargo test --release group::integer::tests::generators     # 4096-bit finite field group
```

Both write their file to the directory holding `Cargo.toml`. Any later test or benchmark
reuses the cache; if a file is missing it is regenerated on first use, which is why a first run
of the full suite is much slower than later ones. Delete a file to force regeneration — note
that a cached file is only accepted at the count it was written with, so changing
`NUM_GENERATORS` (`src/instances/mod.rs`) means deleting the caches too.

## Running the tests

With the generators in place:

```
cargo test --release
```

Expected result — 50 tests, about 30 seconds on a laptop:

```
test result: ok. 50 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

`--release` matters: the same suite takes roughly ten minutes in the default debug profile,
because the 4096-bit group is exercised throughout.

### Running part of the suite

Cargo filters on a substring of the test path:

```
cargo test --release tally                    # tally correctness proofs, all four rules
cargo test --release proofs::compressed       # compressed well-formedness proofs
cargo test --release proofs::amortized        # amortized well-formedness proofs
cargo test --release instances                # end-to-end elections over each instantiation
cargo test --release integration_test         # cast, verify, tally, confirmation-code chain
```


### What the tests cover

| area | what is checked |
|---|---|
| `group::*` | generator derivation, hash-to-field, 4096-bit field arithmetic |
| `pedersen`, `polynomial`, `hash` | commitment homomorphism, barycentric evaluation, hash chain |
| `proofs::proof1` … `proof4` | each rule accepts a legal ballot and rejects an illegal one |
| `proofs::compressed::*` | the same over the compressed argument, for P-256 and P-384 |
| `proofs::amortized::*` | one proof covering many ballots |
| `proofs::tally`, `proofs::compressed::tally` | the tally proof verifies, and is rejected for a wrong tally, a tampered response, a foreign election, or a dropped folding round |
| `instances::*` | full elections: vote, cast-or-challenge, confirmation codes, tally and its proof, under every rule |

## Benchmarks

```
cargo bench --bench benchmark      # prover and verifier time, and proof and record sizes
cargo bench --bench amortized      # the amortized schemes, at 100 / 1 000 / 10 000 ballots
cargo bench --bench time           # per-ballot record generation and verification time
```

`time` measures Π₁ for 10 to 150 candidates over all three groups, next to an ElectionGuard
2.1 baseline (selection encryption, range proofs and their verification) built on the same
finite-field arithmetic. `python3 scripts/time.py` prints the results as a table. Both sides
use the rayon thread pool; set `RAYON_NUM_THREADS=1` to measure on a single thread.

Besides the timings, the benchmarks print the serialized sizes they measure. Each ballot
configuration reports a `proof = ... bytes` line and a `ballot = ... bytes` line (the proof
plus the commitment and the two 32-byte hashes of the record).

Both benchmark files carry constants at the top — the candidate counts, the selection limits
`k`, and the ballot counts — that can be edited to sweep other parameters; the comments there
explain how each knob moves the numbers. A full run takes tens of minutes because Criterion
samples every configuration.


### Amortized proof at election scale

```
scripts/amortized_scale.sh <p256|p384|ff> <candidates> <voters> <stream|memory> [prove-only]
```

runs the amortized proof for the given group and election size and reports prover time,
verifier time, proof size and peak memory. `memory` keeps every ballot's witness resident;
`stream` feeds the witnesses through a fixed-size batch buffer. `prove-only` stops after
proving, so that the peak memory is the prover's. For example, for one million voters and 100
candidates over P-256 (the in-memory run needs about 9 GB of RAM):

```
scripts/amortized_scale.sh p256 100 1000000 memory prove-only
scripts/amortized_scale.sh p256 100 1000000 stream prove-only
```

`scripts/run_benchmarks.sh` runs the `time` and `benchmark` suites and the one-million-voter
amortized runs, and writes their output to a results directory.

## Post-quantum parameters

Check the projected sizes and bounds against the paper and validate the
cached attack estimates using Python 3.9 or later.

```sh
cd lattice-parameters
python3 pq_params.py
python3 -m unittest -v test_pq_params
```

The checker fails if the cache is missing or incomplete. To rerun the
attacks under SageMath and compare the results byte for byte, follow the
[pinned reproduction instructions](lattice-parameters/readme.md).

## Repository layout

```
src/
  group/          the three group instantiations and their generators
  pedersen.rs     Pedersen vector commitment
  polynomial.rs   polynomials in barycentric form
  hash.rs         parameter, base and identifier hashes, confirmation codes
  proofs/
    proof1-4.rs   well-formedness proofs, one per election rule
    tally.rs      tally correctness proof
    compressed/   logarithmic-size variants of the above
    amortized/    one proof for the whole election
  instances/      the election scheme itself: setup, vote, cast, tally, verification
benches/          Criterion benchmarks
examples/         the amortized proof at election scale
scripts/          benchmark drivers and the timing table
lattice-parameters/  post-quantum parameter derivation and checks
```
