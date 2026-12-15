use std::rc::Rc;
use crypto_bigint::rand_core::OsRng;
use ff::Field;
use crate::errors::HaechiError;
use crate::group::{WScalar, GroupWrapper, WGroupElement};
use crate::impl_compressed_proof_scheme;
use crate::pedersen::PedersenCommitment;
use crate::proofs::compressed::{CompressedProof, PublicParams};
use crate::proofs::compressed::traits::CompressedBallotProofScheme;
use crate::proofs::compressed::utils::{compress, extend_y, compress_g, compress_L_prime, extended_len_of_y};
use crate::proofs::utils::{f_poly, fill_dummies, h_poly, y_from, L};
use crate::utils::barycentric_weights;

/// This is a proof scheme where
/// each selection must be either 0 or 1
/// and the sum of selections must be less than or equal to k
/// We can prove this using dummy candidates.
pub struct CompressedProofScheme2<G: GroupWrapper> {
    n: usize,
    max_choice: usize,
    desired_sum: usize,
    weights_f: Vec<G::Scalar>,
    weights_h: Vec<G::Scalar>,
}

impl<G: GroupWrapper> CompressedProofScheme2<G> {
    pub fn new(n: usize, k: usize) -> Self {
        Self {
            n,
            max_choice: 1,
            desired_sum: k,
            weights_f: barycentric_weights::<G>(n + k), // TODO: test
            weights_h: barycentric_weights::<G>(2 * (n + k)), // TODO: test
        }
    }

    pub fn num_candidates(&self) -> usize {
        self.n + self.desired_sum.div_ceil(self.max_choice)
    }

    pub fn y_len(&self) -> usize {
        2_usize.pow((2 * (self.n + self.desired_sum) + 2).ilog2() + 1) - 1
    }
}

impl_compressed_proof_scheme!(CompressedProofScheme2, fill_dummies, L, pi2);

#[cfg(test)]
mod tests {
    use ff::derive::rand_core::OsRng;
    use ff::Field;
    use crate::instances::NUM_GENERATORS;
    use crate::group::GroupWrapper;
    use crate::group::elliptic::{P256, P384};
    use crate::group::integer::EG_Integer;
    use crate::proofs::compressed::proof2::CompressedProofScheme2;
    use crate::proofs::compressed::traits::CompressedBallotProofScheme;

    fn should_succeed_with<G: GroupWrapper>() {
        // sum must be less than or equal to 3
        let desired_sum = 3usize;

        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ZERO];
        let y_len = 2_usize.pow((2 * (choices.len() + desired_sum) + 2).ilog2() + 1) - 1;
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme4 = CompressedProofScheme2::<G>::new(3, desired_sum);
        let (com, proof, _) = proof_scheme4.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme4.verify(&pp, &proof, &com);
        assert!(vf_res.is_ok());
    }

    fn should_fail_with<G: GroupWrapper>() {
        // sum must be less than or equal to 2
        let desired_sum = 2usize;

        let choices = vec![G::Scalar::ONE, G::Scalar::ONE, G::Scalar::ONE];
        let y_len = 2_usize.pow((2 * (choices.len() + desired_sum) + 2).ilog2() + 1) - 1;
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme4 = CompressedProofScheme2::<G>::new(3, desired_sum);
        let (com, proof, _) = proof_scheme4.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme4.verify(&pp, &proof, &com);
        assert!(vf_res.is_err());
    }

    #[test]
    pub fn test() {
        should_succeed_with::<P256>();
        should_fail_with::<P256>();

        should_succeed_with::<P384>();
        should_fail_with::<P384>();

        should_succeed_with::<EG_Integer>();
        should_fail_with::<EG_Integer>();
    }
}