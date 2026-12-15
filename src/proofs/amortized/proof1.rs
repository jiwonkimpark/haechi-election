use ff::derive::rand_core::OsRng;
use ff::Field;
use rayon::prelude::*;
use crate::errors::HaechiError;
use crate::group::{GroupWrapper, WGroupElement, WScalar};
use crate::pedersen::PedersenCommitment;
use crate::proofs::amortized::traits::AmortizedBallotProofScheme;
use crate::proofs::amortized::utils::{
    aggregate_openings_and_commitments, commitment_digest, fold_chunk, for_each_chunk,
    openings_digest, powers_from, OpeningCoeffs, StreamDigest, DEFAULT_CHUNK, DS_FOLD,
    DS_OPENINGS,
};
use crate::proofs::amortized::{AmortizedProof, BallotWitness};
use crate::proofs::utils::{default_preprocess, f_poly, h_poly, y_from, L};
use crate::utils::barycentric_weights;

/// Amortized version of `ProofScheme1`: each selection is 0 or 1 and the selections sum
/// to 1, proved for all `m` ballots at once by `Pi_1^Am`.
pub struct AmortizedProofScheme1<G: GroupWrapper> {
    n: usize,
    max_choice: usize,
    desired_sum: usize,
    chunk: usize,
    weights_f: Vec<G::Scalar>,
    weights_h: Vec<G::Scalar>,
}

impl<G: GroupWrapper> AmortizedProofScheme1<G> {
    pub fn new(n: usize) -> Self {
        Self {
            n,
            max_choice: 1,
            desired_sum: 1,
            chunk: DEFAULT_CHUNK,
            weights_f: barycentric_weights::<G>(n),
            weights_h: barycentric_weights::<G>(2 * n),
        }
    }

    /// Ballots per streaming batch; bounds prover scratch at `chunk * y_len` scalars.
    pub fn with_chunk(mut self, chunk: usize) -> Self {
        assert!(chunk > 0, "chunk size must be positive");
        self.chunk = chunk;
        self
    }

    pub fn num_candidates(&self) -> usize {
        self.n
    }

    /// Generators consumed: `y_len + 1` for the commitment plus one more for `u`.
    fn split_pp(&self, pp: &Vec<G::GE>) -> Result<(Vec<G::GE>, G::GE), HaechiError> {
        let y_len = self.y_len();
        if pp.len() < y_len + 2 {
            return Err(HaechiError::InitError {
                reason: format!("need {} generators, got {}", y_len + 2, pp.len()),
            });
        }
        Ok((pp[..y_len + 1].to_vec(), pp[y_len + 1].clone()))
    }

    /// Rounds 1-3 of the transcript, shared by prover and verifier: the challenge `c`, the
    /// linearisation challenge `rho`, the fold challenge `d` (the paper's c0) and the challenge
    /// `c1` that scales the u-exponent of the verification equation.
    ///
    /// `c` is bound to the whole commitment list, so it cannot be known at cast time.
    fn replay_transcript(
        &self,
        coms: &[G::GE],
        openings_hash: &[u8],
        t: G::Scalar,
        R: &G::GE,
    ) -> Result<(G::Scalar, G::Scalar, G::Scalar, G::Scalar), HaechiError> {
        let mut transcript = commitment_digest::<G>(coms);
        let c = G::ro_hash(&transcript)?;
        if c < G::Scalar::from(self.n as u64) {
            return Err(HaechiError::ChallengeSpaceError);
        }

        transcript.extend_from_slice(openings_hash);
        let rho = G::ro_hash(&transcript)?;

        transcript.extend_from_slice(t.as_bytes().as_slice());
        transcript.extend_from_slice(R.as_bytes().as_slice());
        let d = G::ro_hash(&transcript)?;
        transcript.push(DS_FOLD);
        let c1 = G::ro_hash(&transcript)?;

        Ok((c, rho, d, c1))
    }
}

impl<G: GroupWrapper> AmortizedBallotProofScheme<G> for AmortizedProofScheme1<G> {
    fn tally_layout(&self) -> crate::proofs::tally::TallyLayout {
        crate::proofs::tally::TallyLayout::pi1(self.n, self.max_choice, self.desired_sum)
    }

    fn preprocess(&self, choices: &Vec<G::Scalar>) -> Vec<G::Scalar> {
        default_preprocess::<G>(choices, self.max_choice, self.desired_sum)
    }

    fn y_len(&self) -> usize {
        2 * self.n + 2
    }

    fn commit(
        &self,
        pp: &Vec<G::GE>,
        choices: &Vec<G::Scalar>,
        randomness: &G::Scalar,
    ) -> Result<(G::GE, Vec<G::Scalar>), HaechiError> {
        let (com_pp, _) = self.split_pp(pp)?;

        let preprocessed = self.preprocess(choices);
        let f = f_poly::<G>(&preprocessed);
        let h = h_poly::<G>(&f, &self.weights_f);
        let y = y_from(&preprocessed, &f, &h);

        let com = PedersenCommitment::<G>::commit(&com_pp, randomness, &y)?;
        Ok((com, y))
    }

    fn prove_all_streaming<F, I>(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        source: F,
    ) -> Result<AmortizedProof<G>, HaechiError>
    where
        F: Fn() -> I,
        I: Iterator<Item = Result<BallotWitness<G>, HaechiError>>,
    {
        let m = coms.len();
        if m == 0 {
            return Err(HaechiError::InitError {
                reason: "there is no ballot to prove about".to_string(),
            });
        }

        let y_len = self.y_len();
        let (com_pp, _) = self.split_pp(pp)?;

        // Round 1: the shared challenge, bound to every commitment in the record.
        let mut transcript = commitment_digest::<G>(coms);
        let c = G::ro_hash(&transcript)?;
        if c < G::Scalar::from(self.n as u64) {
            return Err(HaechiError::ChallengeSpaceError);
        }

        // Pass 1 over the witnesses: the per-ballot openings (z1_i, z2_i) = (f_i(c), h_i(c)).
        let coeffs = OpeningCoeffs::<G>::new(c, &self.weights_f, &self.weights_h, self.n);
        let mut openings: Vec<(G::Scalar, G::Scalar)> = Vec::with_capacity(m);
        let mut digest = StreamDigest::new(DS_OPENINGS, m);
        let seen = for_each_chunk(source(), self.chunk, |_, witnesses: &[BallotWitness<G>]| {
            if let Some(bad) = witnesses.iter().find(|w| w.y.len() != y_len) {
                return Err(HaechiError::InitError {
                    reason: format!(
                        "a ballot witness has y of length {} but the scheme expects {}",
                        bad.y.len(),
                        y_len
                    ),
                });
            }
            let batch: Vec<(G::Scalar, G::Scalar)> =
                witnesses.par_iter().map(|w| coeffs.open(&w.y)).collect();
            for (z1, z2) in batch.iter() {
                digest.update(z1.as_bytes().as_slice());
                digest.update(z2.as_bytes().as_slice());
            }
            openings.extend_from_slice(&batch);
            Ok(())
        })?;
        if seen != m {
            return Err(HaechiError::InitError {
                reason: format!("the witness source yielded {} ballots but there are {} commitments", seen, m),
            });
        }

        transcript.extend_from_slice(digest.finalize().as_slice());
        let rho = G::ro_hash(&transcript)?;

        // Round 2: a single mask vector and its blinder, shared by all ballots.
        let mask: Vec<G::Scalar> = (0..y_len)
            .map(|_| G::Scalar::random(&mut OsRng))
            .collect();
        let t = L::<G>(&mask, c, rho, self.max_choice, self.n, &self.weights_f, &self.weights_h);
        let gamma = G::Scalar::random(&mut OsRng);
        let R = PedersenCommitment::<G>::commit(&com_pp, &gamma, &mask)?;

        transcript.extend_from_slice(t.as_bytes().as_slice());
        transcript.extend_from_slice(R.as_bytes().as_slice());
        let d = G::ro_hash(&transcript)?;

        // Pass 2 over the witnesses: z = sum_i d^i y_i + mask, zeta = sum_i d^i blinder_i + gamma.
        let mut z = mask;
        let mut zeta = gamma;
        let mut next_power = d;
        let folded = for_each_chunk(source(), self.chunk, |_, witnesses: &[BallotWitness<G>]| {
            let (powers, carry) = powers_from::<G>(next_power, d, witnesses.len());
            next_power = carry;

            let (partial_z, partial_zeta) = fold_chunk::<G>(witnesses, &powers, y_len)?;
            for k in 0..y_len {
                z[k] += partial_z[k];
            }
            zeta += partial_zeta;
            Ok(())
        })?;
        if folded != m {
            return Err(HaechiError::InitError {
                reason: "the witness source is not replayable: the two passes disagree".to_string(),
            });
        }

        Ok(AmortizedProof::new(openings, t, R, z, zeta))
    }

    fn verify_all(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        proof: &AmortizedProof<G>,
    ) -> Result<(), HaechiError> {
        let m = coms.len();
        if m == 0 || proof.openings.len() != m {
            return Err(HaechiError::ProofVerifyError {
                reason: "the proof does not cover exactly the commitments in the record".to_string(),
            });
        }

        let y_len = self.y_len();
        if proof.z.len() != y_len {
            return Err(HaechiError::ProofVerifyError {
                reason: "the response vector has the wrong length".to_string(),
            });
        }

        // Per-ballot circuit check: z2_i = z1_i * (1 - z1_i) for every i.
        if proof
            .openings
            .par_iter()
            .any(|(z1, z2)| *z2 != *z1 * (G::Scalar::ONE - *z1))
        {
            return Err(HaechiError::ProofVerifyError {
                reason: "the verification failed. z2 != z1 * (1 - z1) for some ballot.".to_string(),
            });
        }

        let (com_pp, u) = self.split_pp(pp)?;
        let openings_hash = openings_digest::<G>(&proof.openings);
        let (c, rho, d, c1) = self.replay_transcript(coms, &openings_hash, proof.t, &proof.R)?;

        let (theta_sum, com_agg) = aggregate_openings_and_commitments::<G>(
            coms,
            &proof.openings,
            d,
            rho,
            self.desired_sum,
            self.chunk,
        )?;

        let Lz = L::<G>(&proof.z, c, rho, self.max_choice, self.n, &self.weights_f, &self.weights_h);
        let left = G::op_aggregate_commits(
            &PedersenCommitment::<G>::commit(&com_pp, &proof.zeta, &proof.z)?,
            &G::op_commit(&(c1 * Lz), &u),
        );

        let right = G::op_aggregate_commits(
            &G::op_aggregate_commits(&com_agg, &proof.R),
            &G::op_commit(&(c1 * (theta_sum + proof.t)), &u),
        );

        if left != right {
            return Err(HaechiError::ProofVerifyError {
                reason: "the verification failed".to_string(),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ff::derive::rand_core::OsRng;
    use ff::Field;
    use crate::errors::HaechiError;
    use crate::group::GroupWrapper;
    use crate::group::elliptic::{P256, P384};
    use crate::group::integer::EG_Integer;
    use crate::instances::NUM_GENERATORS;
    use crate::proofs::amortized::proof1::AmortizedProofScheme1;
    use crate::proofs::amortized::traits::AmortizedBallotProofScheme;
    use crate::proofs::amortized::BallotWitness;

    const N: usize = 3;

    /// One-hot ballot for candidate `pick`.
    fn ballot<G: GroupWrapper>(pick: usize) -> Vec<G::Scalar> {
        let mut choices = vec![G::Scalar::ZERO; N];
        choices[pick] = G::Scalar::ONE;
        choices
    }

    /// Commits every ballot in `ballots`, returning the commitments and the witnesses.
    fn commit_all<G: GroupWrapper>(
        scheme: &AmortizedProofScheme1<G>,
        pp: &Vec<G::GE>,
        ballots: &[Vec<G::Scalar>],
    ) -> (Vec<G::GE>, Vec<BallotWitness<G>>) {
        let mut coms = Vec::new();
        let mut witnesses = Vec::new();
        for choices in ballots {
            let blinder = G::Scalar::random(&mut OsRng);
            let (com, y) = scheme.commit(pp, choices, &blinder).unwrap();
            coms.push(com);
            witnesses.push(BallotWitness::new(y, blinder));
        }
        (coms, witnesses)
    }

    fn should_succeed_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let scheme = AmortizedProofScheme1::<G>::new(N);

        let ballots: Vec<Vec<G::Scalar>> = (0..5).map(|i| ballot::<G>(i % N)).collect();
        let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);

        let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };

        // 1 group element, 2m + y_len + 2 scalars.
        assert_eq!(proof.num_ballots(), 5);
        assert_eq!(proof.z.len(), scheme.y_len());

        assert!(scheme.verify_all(&pp, &coms, &proof).is_ok());
    }

    /// A single ballot is the degenerate case and must still verify.
    fn single_ballot_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let scheme = AmortizedProofScheme1::<G>::new(N);

        let (coms, witnesses) = commit_all(&scheme, &pp, &[ballot::<G>(1)]);
        let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };
        assert!(scheme.verify_all(&pp, &coms, &proof).is_ok());
    }

    /// `prove_all` must agree with `prove_all_streaming`, at any chunk size.
    fn streaming_matches_batched_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let ballots: Vec<Vec<G::Scalar>> = (0..7).map(|i| ballot::<G>(i % N)).collect();

        let scheme = AmortizedProofScheme1::<G>::new(N);
        let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);

        let batched = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };

        // Chunk sizes that divide, do not divide, and exceed the ballot count.
        for chunk in [1usize, 2, 7, 64] {
            let chunked = AmortizedProofScheme1::<G>::new(N).with_chunk(chunk);
            let streamed = chunked
                .prove_all_streaming(&pp, &coms, || witnesses.iter().cloned().map(Ok))
                .unwrap();

            // `t`, `R`, `mask` and `gamma` are freshly random per call, so only the
            // deterministic, transcript-derived part can be compared directly.
            assert_eq!(streamed.openings, batched.openings, "chunk = {}", chunk);
            assert!(chunked.verify_all(&pp, &coms, &streamed).is_ok(), "chunk = {}", chunk);
            // A proof produced with one chunk size verifies under another.
            assert!(scheme.verify_all(&pp, &coms, &streamed).is_ok(), "chunk = {}", chunk);
        }
    }

    fn should_fail_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let scheme = AmortizedProofScheme1::<G>::new(N);

        // Ballot 2 of 4 is (0, 1, 1): in range, but the sum is 2.
        let mut ballots: Vec<Vec<G::Scalar>> = (0..4).map(|i| ballot::<G>(i % N)).collect();
        ballots[2] = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ONE];
        let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);

        let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };
        assert!(scheme.verify_all(&pp, &coms, &proof).is_err());

        // Ballot 1 of 4 is (0, 2, 0): the sum is right but the selection is out of range.
        ballots[2] = ballot::<G>(2);
        ballots[1] = vec![G::Scalar::ZERO, G::Scalar::ONE + G::Scalar::ONE, G::Scalar::ZERO];
        let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);

        let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };
        assert!(scheme.verify_all(&pp, &coms, &proof).is_err());
    }

    fn tampering_fails_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let scheme = AmortizedProofScheme1::<G>::new(N);

        let ballots: Vec<Vec<G::Scalar>> = (0..5).map(|i| ballot::<G>(i % N)).collect();
        let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);
        let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };
        assert!(scheme.verify_all(&pp, &coms, &proof).is_ok());

        // Flipping one opening breaks the z2 = z1(1 - z1) check.
        let mut tampered = proof.clone();
        tampered.openings[3].0 += G::Scalar::ONE;
        assert!(scheme.verify_all(&pp, &coms, &tampered).is_err());

        // A consistent but wrong pair passes the circuit check and fails the main equation.
        let mut tampered = proof.clone();
        let z1 = proof.openings[3].0 + G::Scalar::ONE;
        tampered.openings[3] = (z1, z1 * (G::Scalar::ONE - z1));
        assert!(scheme.verify_all(&pp, &coms, &tampered).is_err());

        // The proof is bound to the record order.
        let mut permuted = coms.clone();
        permuted.swap(0, 4);
        assert!(scheme.verify_all(&pp, &permuted, &proof).is_err());

        // Dropping a ballot from the record is detected.
        assert!(scheme.verify_all(&pp, &coms[..4].to_vec(), &proof).is_err());

        // So is nudging the response vector or its blinder.
        let mut tampered = proof.clone();
        tampered.z[0] += G::Scalar::ONE;
        assert!(scheme.verify_all(&pp, &coms, &tampered).is_err());

        let mut tampered = proof.clone();
        tampered.zeta += G::Scalar::ONE;
        assert!(scheme.verify_all(&pp, &coms, &tampered).is_err());
    }

    #[test]
    fn test_p256() {
        should_succeed_with::<P256>();
        single_ballot_with::<P256>();
        streaming_matches_batched_with::<P256>();
        should_fail_with::<P256>();
        tampering_fails_with::<P256>();
    }

    #[test]
    fn test_p384() {
        should_succeed_with::<P384>();
        single_ballot_with::<P384>();
        streaming_matches_batched_with::<P384>();
        should_fail_with::<P384>();
        tampering_fails_with::<P384>();
    }

    #[test]
    fn test_integer() {
        should_succeed_with::<EG_Integer>();
        single_ballot_with::<EG_Integer>();
        streaming_matches_batched_with::<EG_Integer>();
        should_fail_with::<EG_Integer>();
        tampering_fails_with::<EG_Integer>();
    }
}
