use std::marker::PhantomData;

use ff::derive::rand_core::OsRng;
use ff::Field;
use serde::{Deserialize, Serialize};

use crate::errors::HaechiError;
use crate::group::{GroupWrapper, WGroupElement, WScalar};
use crate::pedersen::PedersenCommitment;

/// How the published tally relates to the committed vector of a ballot.
///
/// Every rule commits to `y = (x, aux)` of length `2·|x| + 2`, but what `x` holds — and hence
/// what has to be published and what stays hidden — differs:
///
/// - Π₁ (`σ_i ∈ {0,1}`, `Σσ_i = 1`): `x` is the selection vector, so the tally is its
///   aggregate, a prefix of `y`.
/// - Π₂ (`Σσ_i ≤ k`, dummy options): `x` is `n + k` long, the last `k` entries being dummies.
///   Only the first `n` aggregates are the tally; the dummy aggregates stay hidden with the
///   auxiliary values.
/// - Π₃ (`σ_i ∈ {0,…,k}`, `Σσ_i = k`) and Π₄ (the same with one dummy option): `x` holds
///   `κ = ⌊log k⌋ + 1` bits per option, so no prefix of `y` is the tally — each candidate's
///   total is the weighted sum `Σ_j 2^{j−1} b_{i,j}` of its block. The tally is then a public
///   *linear map* of the committed vector, which the proof handles by folding the
///   `pub_blocks` constraints into one with powers of a random-oracle challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TallyLayout {
    /// The tally is the aggregate of the first `pub_len` entries of `y`.
    Prefix { pub_len: usize, y_len: usize },
    /// The tally is the weighted sum of each of the first `pub_blocks` blocks of `kappa`
    /// consecutive entries of `y`, least significant bit first.
    Bits {
        pub_blocks: usize,
        kappa: usize,
        y_len: usize,
    },
}

impl TallyLayout {
    /// Π₁: `x` is the selection vector itself.
    pub fn pi1(n: usize, _max_choice: usize, _desired_sum: usize) -> Self {
        TallyLayout::Prefix {
            pub_len: n,
            y_len: 2 * n + 2,
        }
    }

    /// Π₂: `k` dummy options follow the `n` real ones (`fill_dummies`).
    pub fn pi2(n: usize, max_choice: usize, desired_sum: usize) -> Self {
        let options = n + desired_sum.div_ceil(max_choice);
        TallyLayout::Prefix {
            pub_len: n,
            y_len: 2 * options + 2,
        }
    }

    /// Π₃: every option is bit-decomposed (`choices_to_bit_vec`).
    pub fn pi3(n: usize, max_choice: usize, _desired_sum: usize) -> Self {
        let kappa = (max_choice.ilog2() + 1) as usize;
        TallyLayout::Bits {
            pub_blocks: n,
            kappa,
            y_len: 2 * n * kappa + 2,
        }
    }

    /// Π₄: one dummy option is appended, then every option is bit-decomposed
    /// (`fill_dummies_and_bit_vec`). The dummy's block is not part of the tally.
    pub fn pi4(n: usize, max_choice: usize, desired_sum: usize) -> Self {
        let options = n + desired_sum.div_ceil(max_choice);
        let kappa = (max_choice.ilog2() + 1) as usize;
        TallyLayout::Bits {
            pub_blocks: n,
            kappa,
            y_len: 2 * options * kappa + 2,
        }
    }

    /// Length of the committed vector `y`, before the zero extension the compressed
    /// instantiation applies.
    pub fn y_len(&self) -> usize {
        match self {
            TallyLayout::Prefix { y_len, .. } => *y_len,
            TallyLayout::Bits { y_len, .. } => *y_len,
        }
    }

    /// Length of the committed vector after the zero extension the compressed instantiation
    /// applies, i.e. `extended_len_of_y(y_len)`. Callers that size the aggregate for an
    /// elliptic-curve instance want this one: the compressed schemes' own `y_len()` is the
    /// raw length under Π₃/Π₄ but the extended one under Π₁/Π₂ (where the extension is
    /// idempotent, so it never mattered).
    pub fn extended_y_len(&self) -> usize {
        let y_len = self.y_len();
        2_usize.pow(y_len.ilog2() + 1) - 1
    }

    /// Number of values the tally publishes.
    pub fn tally_len(&self) -> usize {
        match self {
            TallyLayout::Prefix { pub_len, .. } => *pub_len,
            TallyLayout::Bits { pub_blocks, .. } => *pub_blocks,
        }
    }

    /// The tally implied by an aggregate of committed vectors.
    pub fn tally_of<G: GroupWrapper>(&self, y: &[G::Scalar]) -> Vec<G::Scalar> {
        match self {
            TallyLayout::Prefix { pub_len, .. } => y[..*pub_len].to_vec(),
            TallyLayout::Bits {
                pub_blocks, kappa, ..
            } => (0..*pub_blocks)
                .map(|t| {
                    let mut total = G::Scalar::ZERO;
                    for j in 0..*kappa {
                        total += y[t * kappa + j] * G::Scalar::from(1u64 << j);
                    }
                    total
                })
                .collect(),
        }
    }

    /// Folds the `pub_blocks` tally constraints of a [`TallyLayout::Bits`] layout into the
    /// single linear form `⟨w, α_y⟩ = T`, using powers of `rho`. A prover that gets any
    /// candidate total wrong satisfies the folded form for at most `pub_blocks − 1` values of
    /// `rho`.
    ///
    /// `w` is returned over `len` entries so that it also applies to the zero-extended vector
    /// of the compressed instantiation; entries outside the blocks are zero.
    pub(crate) fn folded_form<G: GroupWrapper>(
        &self,
        rho: G::Scalar,
        tally: &[G::Scalar],
        len: usize,
    ) -> (Vec<G::Scalar>, G::Scalar) {
        let (pub_blocks, kappa) = match self {
            TallyLayout::Bits {
                pub_blocks, kappa, ..
            } => (*pub_blocks, *kappa),
            TallyLayout::Prefix { .. } => unreachable!("the prefix layout needs no linear form"),
        };

        let mut w = vec![G::Scalar::ZERO; len];
        let mut target = G::Scalar::ZERO;
        let mut rho_t = G::Scalar::ONE;

        for t in 0..pub_blocks {
            for j in 0..kappa {
                w[t * kappa + j] = rho_t * G::Scalar::from(1u64 << j);
            }
            target += rho_t * tally[t];
            rho_t *= rho;
        }

        (w, target)
    }
}

/// Transcript prefix shared by every tally proof: the aggregate commitment and the claimed
/// tally. Challenges are drawn from it as the proof proceeds, mirroring how the ballot proofs
/// build their transcripts in `src/proofs/macros.rs`. The compressed variant keeps appending
/// to it, so prover and verifier must build it identically.
pub(crate) fn tally_transcript<G: GroupWrapper>(com: &G::GE, tally: &[G::Scalar]) -> Vec<u8> {
    let mut transcript = com.as_bytes();
    for v in tally {
        transcript.extend_from_slice(v.as_bytes().as_slice());
    }
    transcript
}

pub(crate) fn challenge_from<G: GroupWrapper>(
    transcript: &Vec<u8>,
) -> Result<G::Scalar, HaechiError> {
    let e = G::ro_hash(transcript)?;
    if e == G::Scalar::ZERO {
        return Err(HaechiError::ROHashError);
    }
    Ok(e)
}

pub(crate) fn inner_product<G: GroupWrapper>(w: &[G::Scalar], z: &[G::Scalar]) -> G::Scalar {
    w.iter()
        .zip(z.iter())
        .fold(G::Scalar::ZERO, |acc, (&wi, &zi)| acc + wi * zi)
}

/// Proof that the announced tally is what the aggregate commitment opens to, without
/// revealing the aggregate randomness, the auxiliary values, or — under Π₂/Π₃/Π₄ — the parts
/// of the selection vector that are not the tally.
pub trait TallyProofScheme<G: GroupWrapper> {
    type Proof;
    type SerProof;

    /// Run by the device at the end of the election. `agg` is the running aggregate kept by
    /// `cast`: `agg[0]` is the aggregate randomness `α_σ` and `agg[1..]` the aggregate of the
    /// committed vectors. Returns the tally — the only part that goes on the bulletin board —
    /// together with the proof.
    fn prove(
        pp: &Vec<G::GE>,
        layout: &TallyLayout,
        agg: &Vec<G::Scalar>,
    ) -> Result<(Vec<G::Scalar>, Self::Proof), HaechiError>;

    /// Run by any verifier against `com = ∏ c_y`, folded from the election record.
    fn verify(
        pp: &Vec<G::GE>,
        layout: &TallyLayout,
        com: &G::GE,
        tally: &Vec<G::Scalar>,
        proof: &Self::Proof,
    ) -> Result<(), HaechiError>;

    fn to_serializable(proof: &Self::Proof) -> Self::SerProof;
}

/// Π_Tally (paper Appendix A, Figure 9), Fiat–Shamir transformed.
///
/// Under a [`TallyLayout::Prefix`] this is the protocol of Figure 9: `A` together with
/// `(ζ, z)` covering the hidden suffix of `y`, so `1 G + (|y| − pub_len + 1) Z_q`. Under a
/// [`TallyLayout::Bits`] nothing of `y` is public, so `z` covers all of it and the extra
/// scalar `u` opens the folded linear form: `1 G + (|y| + 2) Z_q`.
pub struct TallyProof<G: GroupWrapper> {
    pub A: G::GE,
    pub zeta: G::Scalar,
    pub z: Vec<G::Scalar>,
    /// `⟨w, a⟩`, present exactly for the [`TallyLayout::Bits`] layouts.
    pub u: Option<G::Scalar>,
}

// derived `Clone` would ask for `G: Clone`, which the group wrappers are not
impl<G: GroupWrapper> Clone for TallyProof<G> {
    fn clone(&self) -> Self {
        Self {
            A: self.A.clone(),
            zeta: self.zeta,
            z: self.z.clone(),
            u: self.u,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SerializableTallyProof<G: GroupWrapper> {
    pub A: G::SerdeGE,
    pub zeta: G::Scalar,
    pub z: Vec<G::Scalar>,
    pub u: Option<G::Scalar>,
}

impl<G: GroupWrapper> SerializableTallyProof<G> {
    pub fn from(p: &TallyProof<G>) -> Self {
        Self {
            A: G::ge_to_serde(&p.A),
            zeta: p.zeta,
            z: p.z.clone(),
            u: p.u,
        }
    }
}

/// Π_Tally over the plain (uncompressed) commitment layout, as used by the finite-field
/// instantiation: the value bases are `pp[0..|y|]` and the randomness base is `pp[|y|]`.
pub struct TallyScheme<G: GroupWrapper> {
    phantom: PhantomData<G>,
}

impl<G: GroupWrapper> TallyProofScheme<G> for TallyScheme<G> {
    type Proof = TallyProof<G>;
    type SerProof = SerializableTallyProof<G>;

    fn prove(
        pp: &Vec<G::GE>,
        layout: &TallyLayout,
        agg: &Vec<G::Scalar>,
    ) -> Result<(Vec<G::Scalar>, Self::Proof), HaechiError> {
        let y_len = layout.y_len();
        if agg.len() != y_len + 1 {
            return Err(HaechiError::InitError {
                reason: "the aggregate does not match the committed vector of this rule"
                    .to_string(),
            });
        }

        let alpha_sigma = agg[0];
        let y = agg[1..].to_vec();
        let tally = layout.tally_of::<G>(&y);

        // C = ∏ c_y, recomputed from the aggregate the device holds. Equal to the product of
        // the ballot commitments by the homomorphism, which is what the verifier folds.
        let com_pp = pp[..y_len + 1].to_vec();
        let com = PedersenCommitment::<G>::commit(&com_pp, &alpha_sigma, &y)?;

        let gamma = G::Scalar::random(&mut OsRng);

        match layout {
            TallyLayout::Prefix { pub_len, .. } => {
                // Only the suffix of y is secret, so mask and answer for it alone:
                // A = ĝ^γ ∏_{k > pub_len} g_k^{a_k}.
                let hidden = y[*pub_len..].to_vec();
                let mask: Vec<G::Scalar> = (0..hidden.len())
                    .map(|_| G::Scalar::random(&mut OsRng))
                    .collect();

                let mut hidden_pp = pp[*pub_len..y_len].to_vec();
                hidden_pp.push(pp[y_len].clone());
                let A = PedersenCommitment::<G>::commit(&hidden_pp, &gamma, &mask)?;

                let mut transcript = tally_transcript::<G>(&com, &tally);
                transcript.extend_from_slice(A.as_bytes().as_slice());
                let e = challenge_from::<G>(&transcript)?;

                let zeta = gamma + e * alpha_sigma;
                let z = mask
                    .iter()
                    .zip(hidden.iter())
                    .map(|(&a, &secret)| a + e * secret)
                    .collect::<Vec<G::Scalar>>();

                Ok((tally, TallyProof { A, zeta, z, u: None }))
            }
            TallyLayout::Bits { .. } => {
                // Nothing of y is public here; the tally is a linear map of it. Fold that map
                // into one form with powers of rho and open the form alongside the opening.
                let mut transcript = tally_transcript::<G>(&com, &tally);
                let rho = challenge_from::<G>(&transcript)?;
                let (w, _) = layout.folded_form::<G>(rho, &tally, y_len);

                let mask: Vec<G::Scalar> = (0..y_len)
                    .map(|_| G::Scalar::random(&mut OsRng))
                    .collect();
                let A = PedersenCommitment::<G>::commit(&com_pp, &gamma, &mask)?;
                let u = inner_product::<G>(&w, &mask);

                transcript.extend_from_slice(A.as_bytes().as_slice());
                transcript.extend_from_slice(u.as_bytes().as_slice());
                let e = challenge_from::<G>(&transcript)?;

                let zeta = gamma + e * alpha_sigma;
                let z = mask
                    .iter()
                    .zip(y.iter())
                    .map(|(&a, &secret)| a + e * secret)
                    .collect::<Vec<G::Scalar>>();

                Ok((
                    tally,
                    TallyProof {
                        A,
                        zeta,
                        z,
                        u: Some(u),
                    },
                ))
            }
        }
    }

    fn verify(
        pp: &Vec<G::GE>,
        layout: &TallyLayout,
        com: &G::GE,
        tally: &Vec<G::Scalar>,
        proof: &Self::Proof,
    ) -> Result<(), HaechiError> {
        let y_len = layout.y_len();
        if tally.len() != layout.tally_len() {
            return Err(HaechiError::TalliedAsCastVerifyError {
                reason: "the tally has the wrong length".to_string(),
            });
        }

        match layout {
            TallyLayout::Prefix { pub_len, .. } => {
                if proof.z.len() != y_len - *pub_len || proof.u.is_some() {
                    return Err(HaechiError::TalliedAsCastVerifyError {
                        reason: "the tally proof has the wrong shape".to_string(),
                    });
                }

                let mut transcript = tally_transcript::<G>(com, tally);
                transcript.extend_from_slice(proof.A.as_bytes().as_slice());
                let e = challenge_from::<G>(&transcript)?;

                // ĝ^ζ ∏_{k > pub_len} g_k^{z_k} · ∏_{i ≤ pub_len} g_i^{e·τ_i} = A · C^e, i.e.
                // the verification of Figure 9 with the public part moved to the left so that
                // no group inversion is needed.
                let mut bases = pp[*pub_len..y_len].to_vec();
                bases.push(pp[y_len].clone());
                bases.extend_from_slice(&pp[..*pub_len]);

                let mut scalars = proof.z.clone();
                scalars.push(proof.zeta);
                scalars.extend(tally.iter().map(|v| e * v));

                let left = G::msm(&bases, &scalars);
                let right = G::op_aggregate_commits(&proof.A, &G::op_commit(&e, com));

                if left != right {
                    return Err(HaechiError::TalliedAsCastVerifyError {
                        reason: "the tally proof does not verify".to_string(),
                    });
                }

                Ok(())
            }
            TallyLayout::Bits { .. } => {
                let u = match (proof.u, proof.z.len() == y_len) {
                    (Some(u), true) => u,
                    _ => {
                        return Err(HaechiError::TalliedAsCastVerifyError {
                            reason: "the tally proof has the wrong shape".to_string(),
                        })
                    }
                };

                let mut transcript = tally_transcript::<G>(com, tally);
                let rho = challenge_from::<G>(&transcript)?;
                let (w, target) = layout.folded_form::<G>(rho, tally, y_len);

                transcript.extend_from_slice(proof.A.as_bytes().as_slice());
                transcript.extend_from_slice(u.as_bytes().as_slice());
                let e = challenge_from::<G>(&transcript)?;

                // Com(ζ, z) = A · C^e ...
                let mut bases = pp[..y_len].to_vec();
                bases.push(pp[y_len].clone());
                let mut scalars = proof.z.clone();
                scalars.push(proof.zeta);

                let left = G::msm(&bases, &scalars);
                let right = G::op_aggregate_commits(&proof.A, &G::op_commit(&e, com));
                if left != right {
                    return Err(HaechiError::TalliedAsCastVerifyError {
                        reason: "the tally proof does not verify".to_string(),
                    });
                }

                // ... and the folded form opens to the announced totals.
                if inner_product::<G>(&w, &proof.z) != u + e * target {
                    return Err(HaechiError::TalliedAsCastVerifyError {
                        reason: "the announced tally does not match the committed vector"
                            .to_string(),
                    });
                }

                Ok(())
            }
        }
    }

    fn to_serializable(proof: &Self::Proof) -> Self::SerProof {
        SerializableTallyProof::from(proof)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use ff::derive::rand_core::OsRng;
    use ff::Field;

    use crate::group::elliptic::{P256, P384};
    use crate::group::integer::EG_Integer;
    use crate::group::{GroupWrapper, WGroupElement};
    use crate::instances::NUM_GENERATORS;
    use crate::pedersen::PedersenCommitment;
    use crate::proofs::tally::{TallyLayout, TallyProofScheme, TallyScheme};

    /// Cast `ballots` random ballots and return the aggregate the device would hold together
    /// with the aggregate commitment a verifier folds from the record. Entries of `y` beyond
    /// `nonzero_len` stay zero, which is how the compressed layout pads the committed vector.
    pub(crate) fn cast_random_ballots<G: GroupWrapper>(
        pp: &Vec<G::GE>,
        y_len: usize,
        nonzero_len: usize,
        ballots: usize,
    ) -> (Vec<G::Scalar>, G::GE) {
        let com_pp = pp[..y_len + 1].to_vec();

        let mut agg = vec![G::Scalar::ZERO; y_len + 1];
        let mut com = G::GE::identity();

        for _ in 0..ballots {
            let r = G::Scalar::random(&mut OsRng);
            let mut y = vec![G::Scalar::ZERO; y_len];
            for i in 0..nonzero_len {
                y[i] = G::Scalar::random(&mut OsRng);
            }

            com = G::op_aggregate_commits(
                &com,
                &PedersenCommitment::<G>::commit(&com_pp, &r, &y).unwrap(),
            );

            agg[0] += r;
            for i in 0..y_len {
                agg[i + 1] += y[i];
            }
        }

        (agg, com)
    }

    /// One layout per rule, at parameters small enough to keep the tests quick.
    pub(crate) fn layouts() -> Vec<(&'static str, TallyLayout)> {
        vec![
            ("Pi_1", TallyLayout::pi1(3, 1, 1)),
            ("Pi_2", TallyLayout::pi2(3, 1, 2)),
            ("Pi_3", TallyLayout::pi3(3, 3, 3)),
            ("Pi_4", TallyLayout::pi4(3, 3, 3)),
        ]
    }

    fn should_verify_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        for (name, layout) in layouts() {
            let y_len = layout.y_len();
            let (agg, com) = cast_random_ballots::<G>(&pp, y_len, y_len, 5);

            let (tally, proof) = TallyScheme::<G>::prove(&pp, &layout, &agg).unwrap();

            assert_eq!(tally.len(), layout.tally_len(), "{}", name);
            assert_eq!(tally, layout.tally_of::<G>(&agg[1..]), "{}", name);
            assert!(
                TallyScheme::<G>::verify(&pp, &layout, &com, &tally, &proof).is_ok(),
                "{}",
                name
            );
        }
    }

    fn should_fail_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        for (name, layout) in layouts() {
            let y_len = layout.y_len();
            let (agg, com) = cast_random_ballots::<G>(&pp, y_len, y_len, 5);
            let (tally, proof) = TallyScheme::<G>::prove(&pp, &layout, &agg).unwrap();

            // a claimed tally that is not the committed one
            let mut wrong = tally.clone();
            wrong[0] += G::Scalar::ONE;
            assert!(
                TallyScheme::<G>::verify(&pp, &layout, &com, &wrong, &proof).is_err(),
                "{}",
                name
            );

            // a tampered response
            let mut tampered = proof.clone();
            tampered.zeta += G::Scalar::ONE;
            assert!(
                TallyScheme::<G>::verify(&pp, &layout, &com, &tally, &tampered).is_err(),
                "{}",
                name
            );

            // the proof of a different election
            let (other_agg, _) = cast_random_ballots::<G>(&pp, y_len, y_len, 5);
            let (other_tally, other_proof) =
                TallyScheme::<G>::prove(&pp, &layout, &other_agg).unwrap();
            assert!(
                TallyScheme::<G>::verify(&pp, &layout, &com, &other_tally, &other_proof).is_err(),
                "{}",
                name
            );
        }
    }

    /// Π₂ publishes the real candidates only, and Π₃/Π₄ publish per-candidate totals rather
    /// than the bits those totals are decomposed into.
    #[test]
    fn layouts_match_the_preprocessing() {
        assert_eq!(
            TallyLayout::pi2(3, 1, 2),
            TallyLayout::Prefix {
                pub_len: 3,
                y_len: 2 * (3 + 2) + 2
            }
        );
        assert_eq!(
            TallyLayout::pi3(3, 3, 3),
            TallyLayout::Bits {
                pub_blocks: 3,
                kappa: 2,
                y_len: 2 * 3 * 2 + 2
            }
        );
        assert_eq!(
            TallyLayout::pi4(3, 3, 3),
            TallyLayout::Bits {
                pub_blocks: 3,
                kappa: 2,
                y_len: 2 * 4 * 2 + 2
            }
        );

        // the bit blocks are little-endian, one per option, as `L_for_bits` reads them
        let y: Vec<<EG_Integer as GroupWrapper>::Scalar> = [1u64, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            0, 0]
            .iter()
            .map(|&v| <EG_Integer as GroupWrapper>::Scalar::from(v))
            .collect();
        let layout = TallyLayout::pi3(3, 3, 3);
        let tally = layout.tally_of::<EG_Integer>(&y);
        for (got, want) in tally.iter().zip([3u64, 1, 2].iter()) {
            assert_eq!(*got, <EG_Integer as GroupWrapper>::Scalar::from(*want));
        }
    }

    #[test]
    fn tally_proof_verifies() {
        should_verify_with::<EG_Integer>();
        should_verify_with::<P256>();
        should_verify_with::<P384>();
    }

    #[test]
    fn tally_proof_rejects_wrong_tally() {
        should_fail_with::<EG_Integer>();
        should_fail_with::<P256>();
        should_fail_with::<P384>();
    }
}
