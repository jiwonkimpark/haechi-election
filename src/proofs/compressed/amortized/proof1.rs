use std::rc::Rc;
use ff::derive::rand_core::OsRng;
use ff::Field;
use rayon::prelude::*;
use crate::errors::HaechiError;
use crate::group::{GroupWrapper, WGroupElement, WScalar};
use crate::pedersen::PedersenCommitment;
use crate::proofs::amortized::utils::{
    aggregate_openings_and_commitments, commitment_digest, fold_chunk, for_each_chunk,
    openings_digest, powers_from, OpeningCoeffs, StreamDigest, DEFAULT_CHUNK, DS_FOLD,
    DS_OPENINGS,
};
use crate::proofs::amortized::BallotWitness;
use crate::proofs::compressed::amortized::traits::AmortizedCompressedBallotProofScheme;
use crate::proofs::compressed::amortized::AmortizedCompressedProof;
use crate::proofs::compressed::utils::{
    compress, compress_L_prime, compress_g, extend_y, extended_len_of_y,
};
use crate::proofs::compressed::PublicParams;
use crate::proofs::utils::{default_preprocess, f_poly, h_poly, y_from, L};
use crate::utils::barycentric_weights;

/// Amortized `Pi_1` with compressed responses: one proof for all `m` ballots, with the
/// third-round response folded by the compressed-Sigma protocol of `proofs::compressed`.
pub struct AmortizedCompressedProofScheme1<G: GroupWrapper> {
    n: usize,
    max_choice: usize,
    desired_sum: usize,
    chunk: usize,
    weights_f: Vec<G::Scalar>,
    weights_h: Vec<G::Scalar>,
}

impl<G: GroupWrapper> AmortizedCompressedProofScheme1<G> {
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

    /// Unpadded length of `y`, i.e. before `extend_y` rounds it up to `2^k - 1`.
    fn raw_y_len(&self) -> usize {
        2 * self.n + 2
    }

    fn params(&self, pp: &Vec<G::GE>) -> Result<PublicParams<G>, HaechiError> {
        let y_len = self.y_len();
        if pp.len() < y_len + 2 {
            return Err(HaechiError::InitError {
                reason: format!("need {} generators, got {}", y_len + 2, pp.len()),
            });
        }
        Ok(PublicParams::<G>::from(pp, y_len))
    }

    /// Generators for the Pedersen commitment to `y`: `g_1..g_ylen` followed by `h`.
    fn com_pp(params: &PublicParams<G>) -> Vec<G::GE> {
        let mut com_pp = params.g.clone();
        com_pp.push(params.h.clone());
        com_pp
    }

    /// The linear form the compressed protocol folds: `L` restricted to the response part
    /// of `z' = (z, zeta)` and scaled by `c1`.
    fn l_prime<'a>(
        &'a self,
        c: G::Scalar,
        rho: G::Scalar,
        c1: G::Scalar,
    ) -> Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar + 'a> {
        Rc::new(move |z_prime: &Vec<G::Scalar>| {
            let z = z_prime.split_at(z_prime.len() - 1).0.to_vec();
            c1 * L::<G>(&z, c, rho, self.max_choice, self.n, &self.weights_f, &self.weights_h)
        })
    }

    /// Rounds 1-3 of the transcript, shared by prover and verifier.
    ///
    /// Unlike `impl_compressed_proof_scheme!`, the Sigma challenge `d` is derived only
    /// after *both* `t` and `R` are bound, as in Figure 1; the compression challenge `c1`
    /// is then separated from it by a domain byte. `transcript` is returned so the caller
    /// can continue feeding it to `compress`.
    fn replay_transcript(
        &self,
        coms: &[G::GE],
        openings_hash: &[u8],
        t: G::Scalar,
        R: &G::GE,
    ) -> Result<(G::Scalar, G::Scalar, G::Scalar, G::Scalar, Vec<u8>), HaechiError> {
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

        Ok((c, rho, d, c1, transcript))
    }
}

impl<G: GroupWrapper> AmortizedCompressedBallotProofScheme<G>
    for AmortizedCompressedProofScheme1<G>
{
    fn tally_layout(&self) -> crate::proofs::tally::TallyLayout {
        crate::proofs::tally::TallyLayout::pi1(self.n, self.max_choice, self.desired_sum)
    }

    fn preprocess(&self, choices: &Vec<G::Scalar>) -> Vec<G::Scalar> {
        default_preprocess::<G>(choices, self.max_choice, self.desired_sum)
    }

    fn y_len(&self) -> usize {
        extended_len_of_y(self.raw_y_len())
    }

    fn commit(
        &self,
        pp: &Vec<G::GE>,
        choices: &Vec<G::Scalar>,
        randomness: &G::Scalar,
    ) -> Result<(G::GE, Vec<G::Scalar>), HaechiError> {
        let params = self.params(pp)?;

        let preprocessed = self.preprocess(choices);
        let f = f_poly::<G>(&preprocessed);
        let h = h_poly::<G>(&f, &self.weights_f);
        let mut y = y_from(&preprocessed, &f, &h);
        extend_y::<G>(&mut y);
        assert_eq!(y.len(), params.g.len());

        let com = PedersenCommitment::<G>::commit(&Self::com_pp(&params), randomness, &y)?;
        Ok((com, y))
    }

    fn prove_all_streaming<F, I>(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        source: F,
    ) -> Result<AmortizedCompressedProof<G>, HaechiError>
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
        let params = self.params(pp)?;
        let com_pp = Self::com_pp(&params);

        // Round 1: the shared challenge, bound to every commitment in the record.
        // The commitment list is digested once and the transcript grows from there, so the
        // later rounds do not walk the (potentially hundreds of megabytes of) commitments
        // again.
        let mut transcript = commitment_digest::<G>(coms);
        let c = G::ro_hash(&transcript)?;
        if c < G::Scalar::from(self.n as u64) {
            return Err(HaechiError::ChallengeSpaceError);
        }

        // Pass 1 over the witnesses: the per-ballot openings (f_i(c), h_i(c)).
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

        // The Sigma challenge `d` is bound to both `t` and `R`, and the compression
        // challenge `c1` is separated from it by a domain byte; see `replay_transcript`.
        transcript.extend_from_slice(t.as_bytes().as_slice());
        transcript.extend_from_slice(R.as_bytes().as_slice());
        let d = G::ro_hash(&transcript)?;
        transcript.push(DS_FOLD);
        let c1 = G::ro_hash(&transcript)?;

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

        // Fold (z, zeta) with the compressed-Sigma protocol. `Q` is the claim the folding
        // argument opens: the single-ballot `c0 * com` becomes `prod_i c_yi^(d^i)`, and
        // `c0 * L(y)` becomes `sum_i d^i theta_i`.
        let (theta_sum, com_agg) = aggregate_openings_and_commitments::<G>(
            coms,
            &openings,
            d,
            rho,
            self.desired_sum,
            self.chunk,
        )?;

        let mut z_prime = vec![z, vec![zeta]].concat();
        let mut g_prime = com_pp;
        let mut Q = G::op_aggregate_commits(
            &G::op_aggregate_commits(&R, &com_agg),
            &G::op_commit(&(c1 * (theta_sum + t)), &params.k),
        );

        let (ABs, z_prime) = compress(
            &params,
            &mut z_prime,
            &mut g_prime,
            &mut Q,
            self.l_prime(c, rho, c1),
            &params.k,
            &mut transcript,
        )?;

        Ok(AmortizedCompressedProof::new(openings, t, R, ABs, (z_prime.0, z_prime.1)))
    }

    fn verify_all(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        proof: &AmortizedCompressedProof<G>,
    ) -> Result<(), HaechiError> {
        let m = coms.len();
        if m == 0 || proof.openings.len() != m {
            return Err(HaechiError::ProofVerifyError {
                reason: "the proof does not cover exactly the commitments in the record".to_string(),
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

        let params = self.params(pp)?;
        let openings_hash = openings_digest::<G>(&proof.openings);
        let (c, rho, d, c1, mut transcript) =
            self.replay_transcript(coms, openings_hash.as_slice(), proof.t, &proof.R)?;

        let (theta_sum, com_agg) = aggregate_openings_and_commitments::<G>(
            coms,
            &proof.openings,
            d,
            rho,
            self.desired_sum,
            self.chunk,
        )?;

        let mut g_prime = Self::com_pp(&params);
        // `z' = (z, zeta)` has length `2^k`, and folding halves it down to 2.
        if proof.ABs.len() != g_prime.len().ilog2() as usize - 1 {
            return Err(HaechiError::ProofVerifyError {
                reason: "the proof has the wrong number of folding rounds".to_string(),
            });
        }

        let mut Q = G::op_aggregate_commits(
            &G::op_aggregate_commits(&proof.R, &com_agg),
            &G::op_commit(&(c1 * (theta_sum + proof.t)), &params.k),
        );

        let mut l_prime: Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar> = self.l_prime(c, rho, c1);

        for (A, B) in &proof.ABs {
            transcript.extend_from_slice(A.as_bytes().as_slice());
            transcript.extend_from_slice(B.as_bytes().as_slice());
            let challenge = G::ro_hash(&transcript)?;

            let (g_L, g_R) = g_prime.split_at(g_prime.len() / 2);
            g_prime = compress_g::<G>(&g_L, &g_R, &challenge);
            Q = G::op_aggregate_commits(
                &G::op_aggregate_commits(&A, &G::op_commit(&challenge, &Q)),
                &G::op_commit(&(challenge * challenge), &B),
            );
            l_prime = compress_L_prime::<G>(challenge, l_prime);
        }

        assert_eq!(g_prime.len(), 2);
        let left = {
            let g_to_z = G::op_aggregate_commits(
                &G::op_commit(&proof.z_prime.0, &g_prime[0]),
                &G::op_commit(&proof.z_prime.1, &g_prime[1]),
            );
            let z_prime = vec![proof.z_prime.0, proof.z_prime.1];
            G::op_aggregate_commits(&g_to_z, &G::op_commit(&l_prime(&z_prime), &params.k))
        };

        if left != Q {
            return Err(HaechiError::ProofVerifyError {
                reason: "left term does not match right term".to_string(),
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
    use crate::proofs::amortized::BallotWitness;
    use crate::proofs::compressed::amortized::proof1::AmortizedCompressedProofScheme1;
    use crate::proofs::compressed::amortized::traits::AmortizedCompressedBallotProofScheme;

    const N: usize = 3;

    fn ballot<G: GroupWrapper>(pick: usize) -> Vec<G::Scalar> {
        let mut choices = vec![G::Scalar::ZERO; N];
        choices[pick] = G::Scalar::ONE;
        choices
    }

    fn commit_all<G: GroupWrapper>(
        scheme: &AmortizedCompressedProofScheme1<G>,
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
        let scheme = AmortizedCompressedProofScheme1::<G>::new(N);

        let ballots: Vec<Vec<G::Scalar>> = (0..5).map(|i| ballot::<G>(i % N)).collect();
        let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);

        let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };

        assert_eq!(proof.num_ballots(), 5);
        // y_len + 1 = 16 responses fold to 2 scalars in 3 rounds.
        assert_eq!(proof.ABs.len(), (scheme.y_len() + 1).ilog2() as usize - 1);

        assert!(scheme.verify_all(&pp, &coms, &proof).is_ok());
    }

    fn single_ballot_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let scheme = AmortizedCompressedProofScheme1::<G>::new(N);

        let (coms, witnesses) = commit_all(&scheme, &pp, &[ballot::<G>(1)]);
        let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };
        assert!(scheme.verify_all(&pp, &coms, &proof).is_ok());
    }

    fn streaming_matches_batched_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let ballots: Vec<Vec<G::Scalar>> = (0..7).map(|i| ballot::<G>(i % N)).collect();

        let scheme = AmortizedCompressedProofScheme1::<G>::new(N);
        let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);

        let batched = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };

        for chunk in [1usize, 2, 7, 64] {
            let chunked = AmortizedCompressedProofScheme1::<G>::new(N).with_chunk(chunk);
            let streamed = chunked
                .prove_all_streaming(&pp, &coms, || witnesses.iter().cloned().map(Ok))
                .unwrap();

            assert_eq!(streamed.openings, batched.openings, "chunk = {}", chunk);
            assert!(chunked.verify_all(&pp, &coms, &streamed).is_ok(), "chunk = {}", chunk);
            assert!(scheme.verify_all(&pp, &coms, &streamed).is_ok(), "chunk = {}", chunk);
        }
    }

    fn should_fail_with<G: GroupWrapper>() {
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let scheme = AmortizedCompressedProofScheme1::<G>::new(N);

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
        let scheme = AmortizedCompressedProofScheme1::<G>::new(N);

        let ballots: Vec<Vec<G::Scalar>> = (0..5).map(|i| ballot::<G>(i % N)).collect();
        let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);
        let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };
        assert!(scheme.verify_all(&pp, &coms, &proof).is_ok());

        let mut tampered = proof.clone();
        tampered.openings[3].0 += G::Scalar::ONE;
        assert!(scheme.verify_all(&pp, &coms, &tampered).is_err());

        let mut tampered = proof.clone();
        let z1 = proof.openings[3].0 + G::Scalar::ONE;
        tampered.openings[3] = (z1, z1 * (G::Scalar::ONE - z1));
        assert!(scheme.verify_all(&pp, &coms, &tampered).is_err());

        let mut permuted = coms.clone();
        permuted.swap(0, 4);
        assert!(scheme.verify_all(&pp, &permuted, &proof).is_err());

        assert!(scheme.verify_all(&pp, &coms[..4].to_vec(), &proof).is_err());

        let mut tampered = proof.clone();
        tampered.z_prime.0 += G::Scalar::ONE;
        assert!(scheme.verify_all(&pp, &coms, &tampered).is_err());

        let mut tampered = proof.clone();
        tampered.ABs.truncate(proof.ABs.len() - 1);
        assert!(scheme.verify_all(&pp, &coms, &tampered).is_err());
    }

    /// The paper's size accounting: the proof is one constant-size compressed proof plus
    /// exactly 2 scalars per voter, independent of the number of candidates.
    fn proof_size_is_linear_with<G: GroupWrapper>() {
        use crate::proofs::compressed::amortized::SerializableAmortizedCompressedProof;

        // How many bytes bincode spends on one extra scalar inside a Vec.
        let one = bincode::serialize(&vec![G::Scalar::ZERO]).unwrap().len();
        let two = bincode::serialize(&vec![G::Scalar::ZERO; 2]).unwrap().len();
        let scalar_len = two - one;

        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let scheme = AmortizedCompressedProofScheme1::<G>::new(N);

        let mut sizes = Vec::new();
        for m in [4usize, 12, 28] {
            let ballots: Vec<Vec<G::Scalar>> = (0..m).map(|i| ballot::<G>(i % N)).collect();
            let (coms, witnesses) = commit_all(&scheme, &pp, &ballots);
            let proof = match scheme.prove_all(&pp, &coms, &witnesses) {
                Err(HaechiError::ChallengeSpaceError) => return,
                other => other.unwrap(),
            };
            let encoded =
                bincode::serialize(&SerializableAmortizedCompressedProof::<G>::from(&proof)).unwrap();
            sizes.push((m, encoded.len()));
        }

        let marginal = |a: (usize, usize), b: (usize, usize)| (b.1 - a.1) / (b.0 - a.0);
        assert_eq!(marginal(sizes[0], sizes[1]), 2 * scalar_len);
        assert_eq!(marginal(sizes[1], sizes[2]), 2 * scalar_len);
    }

    #[test]
    fn test_p256() {
        should_succeed_with::<P256>();
        single_ballot_with::<P256>();
        streaming_matches_batched_with::<P256>();
        should_fail_with::<P256>();
        tampering_fails_with::<P256>();
        proof_size_is_linear_with::<P256>();
    }

    #[test]
    fn test_p384() {
        should_succeed_with::<P384>();
        single_ballot_with::<P384>();
        streaming_matches_batched_with::<P384>();
        should_fail_with::<P384>();
        tampering_fails_with::<P384>();
        proof_size_is_linear_with::<P384>();
    }

    #[test]
    fn test_integer() {
        should_succeed_with::<EG_Integer>();
        single_ballot_with::<EG_Integer>();
        streaming_matches_batched_with::<EG_Integer>();
        should_fail_with::<EG_Integer>();
        tampering_fails_with::<EG_Integer>();
        proof_size_is_linear_with::<EG_Integer>();
    }
}
