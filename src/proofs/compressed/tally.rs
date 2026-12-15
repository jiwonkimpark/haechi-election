use std::marker::PhantomData;
use std::rc::Rc;

use ff::derive::rand_core::OsRng;
use ff::Field;
use serde::{Deserialize, Serialize};

use crate::errors::HaechiError;
use crate::group::{GroupWrapper, WGroupElement, WScalar};
use crate::pedersen::PedersenCommitment;
use crate::proofs::compressed::utils::{compress, compress_L_prime, compress_g, extended_len_of_y};
use crate::proofs::compressed::PublicParams;
use crate::proofs::tally::{
    challenge_from, inner_product, tally_transcript, TallyLayout, TallyProofScheme,
};

/// Compressed Π_Tally, Fiat–Shamir transformed.
///
/// The Σ-step is the same as [`crate::proofs::tally::TallyScheme`]; instead of sending the
/// response the prover folds it, so the proof is `A`, one `(A_i, B_i)` pair per folding round
/// and the two surviving scalars — plus, under a [`TallyLayout::Bits`] layout, the opening `u`
/// of the folded tally form.
pub struct CompressedTallyProof<G: GroupWrapper> {
    pub A: G::GE,
    pub u: Option<G::Scalar>,
    pub ABs: Vec<(G::GE, G::GE)>,
    pub z_prime: (G::Scalar, G::Scalar),
}

// derived `Clone` would ask for `G: Clone`, which the group wrappers are not
impl<G: GroupWrapper> Clone for CompressedTallyProof<G> {
    fn clone(&self) -> Self {
        Self {
            A: self.A.clone(),
            u: self.u,
            ABs: self.ABs.clone(),
            z_prime: self.z_prime,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SerializableCompressedTallyProof<G: GroupWrapper> {
    pub A: G::SerdeGE,
    pub u: Option<G::Scalar>,
    pub ABs: Vec<(G::SerdeGE, G::SerdeGE)>,
    pub z_prime: (G::Scalar, G::Scalar),
}

impl<G: GroupWrapper> SerializableCompressedTallyProof<G> {
    pub fn from(p: &CompressedTallyProof<G>) -> Self {
        Self {
            A: G::ge_to_serde(&p.A),
            u: p.u,
            ABs: p
                .ABs
                .iter()
                .map(|(a, b)| (G::ge_to_serde(a), G::ge_to_serde(b)))
                .collect(),
            z_prime: p.z_prime,
        }
    }
}

/// Bases the prefix layout folds over, and how much zero padding they carry.
///
/// The ballot commitments live over `pp[0..E]` with randomness base `pp[E]` and linear-form
/// base `pp[E + 1]`, where `E` is the zero-extended length of `y`. Only `pp[pub_len..|y|]`
/// carry hidden aggregates — the extension is zero in every ballot, hence zero in the
/// aggregate — so the folded vector is those bases, zero padding up to a power of two taken
/// from the unused region past `pp[E + 1]`, and the randomness base last.
fn prefix_bases<G: GroupWrapper>(
    pp: &Vec<G::GE>,
    pub_len: usize,
    y_len: usize,
) -> (Vec<G::GE>, usize) {
    let extended = extended_len_of_y(y_len);
    let hidden_len = y_len - pub_len;

    let padded = extended_len_of_y(hidden_len) + 1;
    let pad = padded - (hidden_len + 1);

    let mut bases = pp[pub_len..y_len].to_vec();
    bases.extend_from_slice(&pp[extended + 2..extended + 2 + pad]);
    bases.push(pp[extended].clone());

    (bases, pad)
}

/// `Q = A · Ĉ^e` where `Ĉ = C / ∏_{i ≤ pub_len} g_i^{τ_i}`, built without a group inversion by
/// negating the scalars instead.
fn prefix_q<G: GroupWrapper>(
    pp: &Vec<G::GE>,
    pub_len: usize,
    com: &G::GE,
    tally: &Vec<G::Scalar>,
    A: &G::GE,
    e: &G::Scalar,
) -> G::GE {
    let neg_tally = tally
        .iter()
        .map(|v| G::Scalar::ZERO - (*e * v))
        .collect::<Vec<G::Scalar>>();
    let neg = G::msm(&pp[..pub_len].to_vec(), &neg_tally);

    G::op_aggregate_commits(&G::op_aggregate_commits(A, &G::op_commit(e, com)), &neg)
}

pub struct CompressedTallyScheme<G: GroupWrapper> {
    phantom: PhantomData<G>,
}

impl<G: GroupWrapper> TallyProofScheme<G> for CompressedTallyScheme<G> {
    type Proof = CompressedTallyProof<G>;
    type SerProof = SerializableCompressedTallyProof<G>;

    fn prove(
        pp: &Vec<G::GE>,
        layout: &TallyLayout,
        agg: &Vec<G::Scalar>,
    ) -> Result<(Vec<G::Scalar>, Self::Proof), HaechiError> {
        let y_len = layout.y_len();
        let extended = extended_len_of_y(y_len);

        if agg.len() != extended + 1 {
            return Err(HaechiError::InitError {
                reason: "the aggregate does not match the compressed layout of this rule"
                    .to_string(),
            });
        }

        let alpha_sigma = agg[0];
        let y = agg[1..].to_vec();
        let tally = layout.tally_of::<G>(&y);

        let com_pp = pp[..extended + 1].to_vec();
        let com = PedersenCommitment::<G>::commit(&com_pp, &alpha_sigma, &y)?;

        let comp_pp = PublicParams::<G>::from(pp, extended);
        let gamma = G::Scalar::random(&mut OsRng);

        match layout {
            TallyLayout::Prefix { pub_len, .. } => {
                // Σ-step, exactly as in the uncompressed scheme.
                let hidden = y[*pub_len..y_len].to_vec();
                let mask: Vec<G::Scalar> = (0..hidden.len())
                    .map(|_| G::Scalar::random(&mut OsRng))
                    .collect();

                let mut hidden_pp = pp[*pub_len..y_len].to_vec();
                hidden_pp.push(pp[extended].clone());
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

                // Fold (z, ζ) instead of sending it. The padding entries are zero, so they
                // leave A and Q unchanged; they only round the length up to a power of two.
                let (bases, pad) = prefix_bases::<G>(pp, *pub_len, y_len);
                let mut w = z;
                w.extend(vec![G::Scalar::ZERO; pad]);
                w.push(zeta);

                let mut q = prefix_q::<G>(pp, *pub_len, &com, &tally, &A, &e);
                let zero_form = Rc::new(|_: &Vec<G::Scalar>| G::Scalar::ZERO);
                let (ABs, z_prime) = compress(
                    &comp_pp,
                    &w,
                    &bases,
                    &mut q,
                    zero_form,
                    &comp_pp.k,
                    &mut transcript,
                )?;

                Ok((
                    tally,
                    CompressedTallyProof {
                        A,
                        u: None,
                        ABs,
                        z_prime: (z_prime.0, z_prime.1),
                    },
                ))
            }
            TallyLayout::Bits { .. } => {
                // Nothing of y is public, so the whole vector is masked and folded, and the
                // tally travels as the opening of one linear form over it.
                let mut transcript = tally_transcript::<G>(&com, &tally);
                let rho = challenge_from::<G>(&transcript)?;
                let (w_form, target) = layout.folded_form::<G>(rho, &tally, extended);

                let mask: Vec<G::Scalar> = (0..extended)
                    .map(|_| G::Scalar::random(&mut OsRng))
                    .collect();
                let A = PedersenCommitment::<G>::commit(&com_pp, &gamma, &mask)?;
                let u = inner_product::<G>(&w_form, &mask);

                transcript.extend_from_slice(A.as_bytes().as_slice());
                transcript.extend_from_slice(u.as_bytes().as_slice());
                let e = challenge_from::<G>(&transcript)?;
                transcript.extend_from_slice(e.as_bytes().as_slice());
                let c1 = challenge_from::<G>(&transcript)?;

                let zeta = gamma + e * alpha_sigma;
                let z = mask
                    .iter()
                    .zip(y.iter())
                    .map(|(&a, &secret)| a + e * secret)
                    .collect::<Vec<G::Scalar>>();

                let mut z_prime = z;
                z_prime.push(zeta);

                let mut bases = comp_pp.g.clone();
                bases.push(comp_pp.h.clone());

                // Com(ζ, z) · k^{c1·⟨w, z⟩} = A · C^e · k^{c1·(u + e·T)}: the two checks of
                // the plain scheme combined into the single equation the folding preserves.
                let mut q = G::op_aggregate_commits(
                    &G::op_aggregate_commits(&A, &G::op_commit(&e, &com)),
                    &G::op_commit(&(c1 * (u + e * target)), &comp_pp.k),
                );

                let form = {
                    let w_form = w_form.clone();
                    Rc::new(move |z_prime: &Vec<G::Scalar>| {
                        let z = z_prime.split_at(z_prime.len() - 1).0.to_vec();
                        c1 * inner_product::<G>(&w_form, &z)
                    })
                };

                let (ABs, z_prime) = compress(
                    &comp_pp,
                    &z_prime,
                    &bases,
                    &mut q,
                    form,
                    &comp_pp.k,
                    &mut transcript,
                )?;

                Ok((
                    tally,
                    CompressedTallyProof {
                        A,
                        u: Some(u),
                        ABs,
                        z_prime: (z_prime.0, z_prime.1),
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
        let extended = extended_len_of_y(y_len);

        if tally.len() != layout.tally_len() {
            return Err(HaechiError::TalliedAsCastVerifyError {
                reason: "the tally has the wrong length".to_string(),
            });
        }

        let comp_pp = PublicParams::<G>::from(pp, extended);

        // Rebuild the bases, the target Q and the linear form the prover folded, then replay
        // the folds from the transcript.
        let (mut transcript, mut g_prime, mut q, mut form): (
            Vec<u8>,
            Vec<G::GE>,
            G::GE,
            Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar>,
        ) = match layout {
            TallyLayout::Prefix { pub_len, .. } => {
                if proof.u.is_some() {
                    return Err(HaechiError::TalliedAsCastVerifyError {
                        reason: "the tally proof has the wrong shape".to_string(),
                    });
                }

                let mut transcript = tally_transcript::<G>(com, tally);
                transcript.extend_from_slice(proof.A.as_bytes().as_slice());
                let e = challenge_from::<G>(&transcript)?;

                let (bases, _) = prefix_bases::<G>(pp, *pub_len, y_len);
                let q = prefix_q::<G>(pp, *pub_len, com, tally, &proof.A, &e);

                (
                    transcript,
                    bases,
                    q,
                    Rc::new(|_: &Vec<G::Scalar>| G::Scalar::ZERO),
                )
            }
            TallyLayout::Bits { .. } => {
                let u = match proof.u {
                    Some(u) => u,
                    None => {
                        return Err(HaechiError::TalliedAsCastVerifyError {
                            reason: "the tally proof has the wrong shape".to_string(),
                        })
                    }
                };

                let mut transcript = tally_transcript::<G>(com, tally);
                let rho = challenge_from::<G>(&transcript)?;
                let (w_form, target) = layout.folded_form::<G>(rho, tally, extended);

                transcript.extend_from_slice(proof.A.as_bytes().as_slice());
                transcript.extend_from_slice(u.as_bytes().as_slice());
                let e = challenge_from::<G>(&transcript)?;
                transcript.extend_from_slice(e.as_bytes().as_slice());
                let c1 = challenge_from::<G>(&transcript)?;

                let mut bases = comp_pp.g.clone();
                bases.push(comp_pp.h.clone());

                let q = G::op_aggregate_commits(
                    &G::op_aggregate_commits(&proof.A, &G::op_commit(&e, com)),
                    &G::op_commit(&(c1 * (u + e * target)), &comp_pp.k),
                );

                let form: Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar> = Rc::new(move |z: &Vec<G::Scalar>| {
                    let z = z.split_at(z.len() - 1).0.to_vec();
                    c1 * inner_product::<G>(&w_form, &z)
                });

                (transcript, bases, q, form)
            }
        };

        for (A, B) in &proof.ABs {
            transcript.extend_from_slice(A.as_bytes().as_slice());
            transcript.extend_from_slice(B.as_bytes().as_slice());
            let c = G::ro_hash(&transcript)?;

            let (g_L, g_R) = g_prime.split_at(g_prime.len() / 2);
            g_prime = compress_g::<G>(&g_L, &g_R, &c);
            q = G::op_aggregate_commits(
                &G::op_aggregate_commits(A, &G::op_commit(&c, &q)),
                &G::op_commit(&(c * c), B),
            );
            form = compress_L_prime::<G>(c, form);
        }

        if g_prime.len() != 2 {
            return Err(HaechiError::TalliedAsCastVerifyError {
                reason: "the tally proof does not carry the right number of folding rounds"
                    .to_string(),
            });
        }

        let z_prime = vec![proof.z_prime.0, proof.z_prime.1];
        let left = G::op_aggregate_commits(
            &G::op_aggregate_commits(
                &G::op_commit(&proof.z_prime.0, &g_prime[0]),
                &G::op_commit(&proof.z_prime.1, &g_prime[1]),
            ),
            &G::op_commit(&form(&z_prime), &comp_pp.k),
        );

        if left != q {
            return Err(HaechiError::TalliedAsCastVerifyError {
                reason: "the tally proof does not verify".to_string(),
            });
        }

        Ok(())
    }

    fn to_serializable(proof: &Self::Proof) -> Self::SerProof {
        SerializableCompressedTallyProof::from(proof)
    }
}

#[cfg(test)]
mod tests {
    use ff::Field;

    use crate::group::elliptic::{P256, P384};
    use crate::group::integer::EG_Integer;
    use crate::group::GroupWrapper;
    use crate::instances::NUM_GENERATORS;
    use crate::proofs::compressed::tally::CompressedTallyScheme;
    use crate::proofs::compressed::utils::extended_len_of_y;
    use crate::proofs::tally::tests::{cast_random_ballots, layouts};
    use crate::proofs::tally::TallyProofScheme;

    fn should_verify_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        for (name, layout) in layouts() {
            let y_len = layout.y_len();
            let extended = extended_len_of_y(y_len);

            // the compressed instantiation commits to a zero-extended y
            let (agg, com) = cast_random_ballots::<G>(&pp, extended, y_len, 5);

            let (tally, proof) = CompressedTallyScheme::<G>::prove(&pp, &layout, &agg).unwrap();

            assert_eq!(tally, layout.tally_of::<G>(&agg[1..]), "{}", name);
            assert!(
                CompressedTallyScheme::<G>::verify(&pp, &layout, &com, &tally, &proof).is_ok(),
                "{}",
                name
            );
        }
    }

    fn should_fail_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        for (name, layout) in layouts() {
            let y_len = layout.y_len();
            let extended = extended_len_of_y(y_len);

            let (agg, com) = cast_random_ballots::<G>(&pp, extended, y_len, 5);
            let (tally, proof) = CompressedTallyScheme::<G>::prove(&pp, &layout, &agg).unwrap();

            let mut wrong = tally.clone();
            wrong[0] += G::Scalar::ONE;
            assert!(
                CompressedTallyScheme::<G>::verify(&pp, &layout, &com, &wrong, &proof).is_err(),
                "{}",
                name
            );

            let mut tampered = proof.clone();
            tampered.z_prime.0 += G::Scalar::ONE;
            assert!(
                CompressedTallyScheme::<G>::verify(&pp, &layout, &com, &tally, &tampered).is_err(),
                "{}",
                name
            );

            let mut dropped = proof.clone();
            dropped.ABs.pop();
            assert!(
                CompressedTallyScheme::<G>::verify(&pp, &layout, &com, &tally, &dropped).is_err(),
                "{}",
                name
            );
        }
    }

    #[test]
    fn compressed_tally_proof_verifies() {
        should_verify_with::<EG_Integer>();
        should_verify_with::<P256>();
        should_verify_with::<P384>();
    }

    #[test]
    fn compressed_tally_proof_rejects_wrong_tally() {
        should_fail_with::<EG_Integer>();
        should_fail_with::<P256>();
        should_fail_with::<P384>();
    }
}
