use ff::Field;
use hmac::Mac;
use rayon::prelude::*;
use crate::errors::HaechiError;
use crate::group::{GroupWrapper, WGroupElement, WScalar};
use crate::proofs::amortized::BallotWitness;

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

/// Fixed, public 32-byte key used to pre-digest the two `Theta(m)`-sized parts of the
/// amortized Fiat-Shamir transcript (the commitment list and the opening list) down to
/// 32 bytes each. This keeps the live transcript O(1) in the number of ballots, so the
/// later rounds do not re-hash tens of megabytes. Same role that `version` plays as the
/// HMAC key in `hash::parameter_hash`.
const TRANSCRIPT_KEY: &[u8; 32] = b"HAECHI-AMORTIZED-TRANSCRIPT-v1\0\0";

/// Domain separators. `0x00`..`0x05` are already taken by `hash.rs` and `Haechi::conf`.
pub const DS_COMS: u8 = 0x06;
pub const DS_OPENINGS: u8 = 0x07;
pub const DS_FOLD: u8 = 0x08;

/// Ballots processed per chunk. Bounds prover scratch memory at `chunk * y_len` scalars
/// while still giving rayon enough work per batch.
pub const DEFAULT_CHUNK: usize = 1024;

/// Incremental HMAC-SHA256 over a stream that is too large to buffer.
pub struct StreamDigest {
    mac: HmacSha256,
}

impl StreamDigest {
    pub fn new(domain: u8, count: usize) -> Self {
        // `unwrap()` is justified: `new_from_slice` only fails on a bad key length and
        // `TRANSCRIPT_KEY` is fixed at 32 bytes.
        #[allow(clippy::unwrap_used)]
        let mut mac = HmacSha256::new_from_slice(TRANSCRIPT_KEY).unwrap();
        mac.update(&[domain]);
        mac.update(&(count as u64).to_le_bytes());
        Self { mac }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.mac.update(bytes);
    }

    pub fn finalize(self) -> Vec<u8> {
        self.mac.finalize().into_bytes().to_vec()
    }
}

/// `H(DS_COMS || m || c_y1 || ... || c_ym)`, streamed. Seeds the amortized transcript.
pub fn commitment_digest<G: GroupWrapper>(coms: &[G::GE]) -> Vec<u8> {
    let mut digest = StreamDigest::new(DS_COMS, coms.len());
    for com in coms {
        digest.update(com.as_bytes().as_slice());
    }
    digest.finalize()
}

/// `H(DS_OPENINGS || m || z1_1 || z2_1 || ... || z1_m || z2_m)`.
pub fn openings_digest<G: GroupWrapper>(openings: &[(G::Scalar, G::Scalar)]) -> Vec<u8> {
    let mut digest = StreamDigest::new(DS_OPENINGS, openings.len());
    for (z1, z2) in openings {
        digest.update(z1.as_bytes().as_slice());
        digest.update(z2.as_bytes().as_slice());
    }
    digest.finalize()
}

/// Lagrange coefficients `l_i(c)` for the nodes `{0, ..., deg}`, so that interpolating at
/// `c` collapses to a dot product.
///
/// `utils::interpolate_with` recomputes `deg + 1` field inversions on every call; the
/// amortized prover evaluates at a *single* shared `c` for all `m` ballots, so the
/// inversions are hoisted out here and paid once instead of `m` times.
pub fn lagrange_coeffs_at<G: GroupWrapper>(
    c: G::Scalar,
    weights: &Vec<G::Scalar>,
    deg: usize,
) -> Vec<G::Scalar> {
    // `c` may coincide with a node: for `h` the nodes run up to `2n` while the challenge
    // guard only excludes `c < n`. Then interpolation is just a selection.
    for i in 0..=deg {
        if c == G::Scalar::from(i as u64) {
            let mut basis = vec![G::Scalar::ZERO; deg + 1];
            basis[i] = G::Scalar::ONE;
            return basis;
        }
    }

    let numerator = (0..=deg)
        .into_par_iter()
        .map(|j| c - G::Scalar::from(j as u64))
        .reduce(|| G::Scalar::ONE, |a, b| a * b);

    (0..=deg)
        .into_par_iter()
        .map(|i| numerator * weights[i] * (c - G::Scalar::from(i as u64)).invert().unwrap())
        .collect()
}

/// Precomputed coefficients that turn a committed `y` into its pair `(f(c), h(c))`.
///
/// Mirrors `proofs::utils::phi_1` / `phi_2` exactly, which is what makes the verifier's
/// `L(z)` check line up with the published openings.
pub struct OpeningCoeffs<G: GroupWrapper> {
    n: usize,
    lagrange_f: Vec<G::Scalar>,
    lagrange_h: Vec<G::Scalar>,
}

impl<G: GroupWrapper> OpeningCoeffs<G> {
    pub fn new(
        c: G::Scalar,
        weights_f: &Vec<G::Scalar>,
        weights_h: &Vec<G::Scalar>,
        n: usize,
    ) -> Self {
        Self {
            n,
            lagrange_f: lagrange_coeffs_at::<G>(c, weights_f, n),
            lagrange_h: lagrange_coeffs_at::<G>(c, weights_h, 2 * n),
        }
    }

    /// `(z1, z2) = (f(c), h(c))` recovered from `y` alone, where
    /// `y = (sigma_1, ..., sigma_n, f(0), h(0), h(n+1), ..., h(2n))`.
    pub fn open(&self, y: &[G::Scalar]) -> (G::Scalar, G::Scalar) {
        let n = self.n;

        // f evaluations on {0, ..., n} are (y[n], y[0], ..., y[n-1]).
        let mut z1 = self.lagrange_f[0] * y[n];
        for i in 1..=n {
            z1 += self.lagrange_f[i] * y[i - 1];
        }

        // h evaluations on {0, ..., 2n} are (y[n+1], 0^n, y[n+2], ..., y[2n+1]);
        // the n zeros in the middle contribute nothing.
        let mut z2 = self.lagrange_h[0] * y[n + 1];
        for j in n + 1..=2 * n {
            z2 += self.lagrange_h[j] * y[j + 1];
        }

        (z1, z2)
    }
}

/// Drain `iter` in batches of at most `chunk`, handing each batch to `f` along with the
/// global index of its first element. Returns the total number of items seen.
///
/// This is the memory bound of the streaming prover: only one batch is ever resident.
pub fn for_each_chunk<T, I, F>(iter: I, chunk: usize, mut f: F) -> Result<usize, HaechiError>
where
    I: Iterator<Item = Result<T, HaechiError>>,
    F: FnMut(usize, &[T]) -> Result<(), HaechiError>,
{
    assert!(chunk > 0, "chunk size must be positive");

    let mut buffer: Vec<T> = Vec::with_capacity(chunk);
    let mut start = 0usize;

    for item in iter {
        buffer.push(item?);
        if buffer.len() == chunk {
            f(start, &buffer)?;
            start += buffer.len();
            buffer.clear();
        }
    }

    if !buffer.is_empty() {
        f(start, &buffer)?;
        start += buffer.len();
    }

    Ok(start)
}

/// The `len` consecutive powers `first, first*d, ..., first*d^(len-1)`, plus the next
/// power `first*d^len` so a caller can carry the running exponent across chunks.
pub fn powers_from<G: GroupWrapper>(
    first: G::Scalar,
    d: G::Scalar,
    len: usize,
) -> (Vec<G::Scalar>, G::Scalar) {
    let mut powers = Vec::with_capacity(len);
    let mut power = first;
    for _ in 0..len {
        powers.push(power);
        power *= d;
    }
    (powers, power)
}

/// One batch of the third-round fold: `(sum_j powers[j] * y_j, sum_j powers[j] * blinder_j)`.
///
/// The rayon `fold`/`reduce` pair keeps at most one `y_len`-sized accumulator per worker,
/// so the batch is processed in parallel without allocating a scaled copy per ballot.
pub fn fold_chunk<G: GroupWrapper>(
    witnesses: &[BallotWitness<G>],
    powers: &[G::Scalar],
    y_len: usize,
) -> Result<(Vec<G::Scalar>, G::Scalar), HaechiError> {
    if witnesses.len() != powers.len() {
        return Err(HaechiError::InitError {
            reason: "the number of witnesses and challenge powers differ".to_string(),
        });
    }
    if let Some(bad) = witnesses.iter().find(|w| w.y.len() != y_len) {
        return Err(HaechiError::InitError {
            reason: format!(
                "a ballot witness has y of length {} but the scheme expects {}",
                bad.y.len(),
                y_len
            ),
        });
    }

    let z = witnesses
        .par_iter()
        .zip(powers.par_iter())
        .fold(
            || vec![G::Scalar::ZERO; y_len],
            |mut acc, (witness, power)| {
                for k in 0..y_len {
                    acc[k] += *power * witness.y[k];
                }
                acc
            },
        )
        .reduce(
            || vec![G::Scalar::ZERO; y_len],
            |mut a, b| {
                for k in 0..y_len {
                    a[k] += b[k];
                }
                a
            },
        );

    let zeta = witnesses
        .par_iter()
        .zip(powers.par_iter())
        .map(|(witness, power)| *power * witness.blinder)
        .reduce(|| G::Scalar::ZERO, |a, b| a + b);

    Ok((z, zeta))
}

/// `sum_i d^i * theta_i` and `prod_i c_yi^(d^i)`, both walked in `chunk`-sized batches so
/// neither the power vector nor an MSM input ever grows with the number of ballots.
pub fn aggregate_openings_and_commitments<G: GroupWrapper>(
    coms: &[G::GE],
    openings: &[(G::Scalar, G::Scalar)],
    d: G::Scalar,
    rho: G::Scalar,
    desired_sum: usize,
    chunk: usize,
) -> Result<(G::Scalar, G::GE), HaechiError> {
    if coms.len() != openings.len() {
        return Err(HaechiError::ProofVerifyError {
            reason: "the number of commitments and openings differ".to_string(),
        });
    }

    let sum_scalar = G::Scalar::from(desired_sum as u64);
    let rho_squared = rho * rho;

    let mut theta_sum = G::Scalar::ZERO;
    let mut com_agg = G::GE::identity();
    let mut next_power = d;
    let mut index = 0usize;

    while index < coms.len() {
        let end = (index + chunk).min(coms.len());
        let (powers, carry) = powers_from::<G>(next_power, d, end - index);
        next_power = carry;

        theta_sum += openings[index..end]
            .par_iter()
            .zip(powers.par_iter())
            .map(|((z1, z2), power)| {
                *power * (sum_scalar + *z1 * rho + *z2 * rho_squared)
            })
            .reduce(|| G::Scalar::ZERO, |a, b| a + b);

        com_agg = G::op_aggregate_commits(&com_agg, &G::msm(&coms[index..end].to_vec(), &powers));

        index = end;
    }

    Ok((theta_sum, com_agg))
}
