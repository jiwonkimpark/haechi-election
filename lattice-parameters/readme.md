# Post-quantum parameters and projections

The paper considers one choose-one contest, 10, 50 or 100 options, and one
million cast ballots. These are projections for the lattice variant. The
Rust election implementation measures the Pedersen variant.

## Verify the published numbers

Run in `lattice-parameters/` with Python 3.9 or later, using only the standard library.

```sh
python3 pq_params.py
python3 -m unittest -v test_pq_params
```

The first command recalculates the widths, norm bounds, challenge sizes,
tree shape and byte counts. It checks the attack estimates against
`estimator-results-sc.json` and exits nonzero if the file is missing,
malformed, incomplete, inconsistent with the parameters or missing the
pinned estimator revision. The tests exercise failure cases as well as
the published sizes. Neither command runs Sage.

## Regenerate and compare all attack estimates

The reference run uses SageMath 10.10, Python 3.14.10 and a clean checkout
of [lattice-estimator](https://github.com/malb/lattice-estimator/tree/67e4e7d7f658b572128c22698a0fb6226e1e8358).
The explicit conda-forge lock includes package hashes for macOS on Apple
Silicon. The following commands use Git and micromamba (tested with 2.10.0).
The temporary directory can be removed after the run.

```sh
work=$(mktemp -d)
git clone https://github.com/malb/lattice-estimator.git "$work/lattice-estimator"
git -C "$work/lattice-estimator" checkout --detach 67e4e7d7f658b572128c22698a0fb6226e1e8358
micromamba create --yes -p "$work/sage" -f conda-osx-arm64.lock
export PATH="$work/sage/bin:$PATH"
export PYTHONPATH="$work/lattice-estimator"
export DOT_SAGE="$work/dot-sage"
python -B run_estimator_sc.py --check
```

The last command reruns **every configured attack** and compares the
generated JSON byte for byte, including version fields. To regenerate the
file in place, omit `--check`, then run `python3 pq_params.py` again. A
failed or incomplete estimator run leaves the previous cache in place.
On other platforms, replace the environment creation command with
`micromamba create --yes -p "$work/sage" -c conda-forge --override-channels sagelib=10.10 python=3.14.10 scipy "setuptools<81"`
where those builds are available. Platform-dependent numerical differences
can affect the last digits. Only the locked platform was tested.

### Interpreting the estimates

Each record includes the exact prime, ranks, challenge weight, arity and
Gaussian widths. The runner expands module dimensions by the ring degree
256 and models the instances as unstructured. For Euclidean SIS the row
and column counts are `nu*N` and `k*N`. The two bounds are
`B_bind = 176*kappa^2*k*N` and `B_agg = B_bind*sqrt(D+1)`. For LWE the
secret dimension is `(k-nu-2*n-2)*N` and the sample count is
`(nu+2*n+2)*N`, with independent uniform ternary secret and errors.

- The paper reports `rough`, the minimum classical log2(rop) over
  `rough_all`. It uses the ADPS16 core-SVP reduction cost. The applicable
  attacks are lattice reduction for SIS and primal uSVP and dual hybrid
  for LWE. An attack can incur costs beyond the block-size term.
- The supplementary fields `full` and `all` retain their original JSON
  names. They use the estimator's default MATZOV model on a selected
  set of attacks. The LWE run excludes `arora-gb` and `bkw` and includes
  uSVP, BDD, both BDD hybrids, dual and dual hybrid. The large-norm SIS
  attack is inapplicable because both bounds are below the modulus.
- These estimates do not cover module-specific attacks. They give no
  security lower bound or NIST category for the election or the compiled
  Fiat–Shamir proofs.

### Projection conventions

- Each modulus is the largest prime congruent to 5 modulo 8 below the
  chosen power of two. The arity is the largest D for which both
  `B_agg < q` and `12*sigma_D < q`. Each challenge set has
  `binom(256,kappa)*2^kappa` elements. The first round excludes n points.
- A ballot contains its commitment and the entire proof, including the
  first messages. Ring coefficients use `ceil(log2(q))` bits. Responses
  use `ceil(log2(12*w+1))` bits for `w = sigma` or `sigma_D`, since both
  endpoints of the norm bound are allowed. With I internal nodes the
  tree accounts for `1,000,000 + 2*I - 1` response blocks and the same
  number of first messages t. Each node also contributes u and a new
  commitment. Totals use unrounded bytes before conversion to KiB.
- These counts omit the root opening, published tally, identifiers,
  confirmation codes, framing, authentication and challenged ballots.
  The classical reference records include 64 bytes for two hashes.
- To isolate the modulus cost, keep all ranks and response widths fixed.
  Compare the minimum coefficient widths admitting a splitting prime
  above each norm bound. This changes only the cast-time packing. The
  smaller widths make no claim about feasible or optimized parameter sets.
  The separately reported cost of publishing the tree is additional.

| Options | Width change | Cast bytes before and after | Increase | Ballot plus tree share (KiB) |
| --- | --- | --- | --- | --- |
| 10 | 32 to 34 | 61,824 to 64,320 | 4.04% | 97.9 |
| 50 | 34 to 36 | 206,528 to 214,272 | 3.75% | 309.7 |
| 100 | 34 to 37 | 386,944 to 408,160 | 5.48% | 583.6 |

### Statistical term

`conditioning_bounds` uses the largest node, with `(D+1)*k` blocks.
The coefficient and block norm tails plus 2^-100 sum to less than 1/2.
Success thus has probability above 1/(2M), so conditioning multiplies
the initial error of 2^-100/M by at most 4M.

`simulation_error_terms` evaluates the statistical part of the aggregation
theorem (iii) for accepted honest-verifier transcripts. Each ballot and
node proof contributes a sampling term of 2^-98. The script reports the
accumulated sampling and norm-tail terms separately. Their sum is about
2^-78 for one million cast ballots in each column. This excludes the
computational hiding and PRF terms and the analysis of Fiat–Shamir.

## Reproduce the external comparison

The [PQKryvos artifact](https://github.com/HicolasNuber/pqkryvos/tree/5fa89cb4036252242ba621ff6070c51a591dca22)
supplies the Goldilocks SingleVote circuit and Ligero prover. This separate
check needs Node.js, Circom 2.2.2 on PATH, and a Goldilocks build of
`ligero`. Use the dependencies in the upstream Dockerfile. With them
installed, run from this directory.

```sh
kwork=$(mktemp -d)
git clone https://github.com/HicolasNuber/pqkryvos.git "$kwork/pqkryvos"
git -C "$kwork/pqkryvos" checkout --detach 5fa89cb4036252242ba621ff6070c51a591dca22
cmake -S "$kwork/pqkryvos/libiop" -B "$kwork/build" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DUSE_ASM=OFF -DWITH_PROCPS=OFF -DCURVE=ALT_BN128
cmake --build "$kwork/build" --target ligero -j 4
python3 pqkryvos_size.py "$kwork/pqkryvos" "$kwork/build/main/ligero" --fast
```

The native macOS run used Apple Clang with `-fdelayed-template-parsing`
and a local standard-header shim for the GNU-only `bits/stdc++.h`.
The upstream build targets Linux. The script checks the revision, chooses
the first of 100 options, generates a deterministic ternary size fixture
and runs both proving and verification. It checks all 3,402 output
coefficients against a direct evaluation of the original circuit loops.
The benchmark's placeholder key and deterministic witness are for measuring
size only.

The tested `--fast` option factors the constant-key convolution into sums
of coefficient intervals in a temporary copy. Circom eliminates the extra
linear constraints with `--O2`. Omitting this option runs the original,
much slower circuit source. The measured circuit had 12,737 constraints
and 13,123 wires. The 7 × 486 public outputs cost 27,216 bytes at eight
bytes each. Ligero reported 668,160 bytes for the verified proof. These
two items together cost 679.1 KiB. This is a single ballot circuit, so the
comparison omits any further trustee or tally material.

## Historical check

The earlier cache had no revision field. Running its original script
from Haechi revision `9ec5708ca904a8eac9306b385c3a8c9f1e617342` against
lattice-estimator `53da5982597709ba0fdf94ea37a84d822310fd84` reproduced
that file exactly. This identifies a compatible revision. With the new
pin, 35 of 36 individual attack costs agree exactly. The default-cost
dual hybrid for 10 options changes from 168.020472 to 168.005425 bits.
All nine rough-mode minima used in the paper are unchanged.
