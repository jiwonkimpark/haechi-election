use ff::derive::rand_core::OsRng;
use ff::Field;
use crate::errors::HaechiError;
use crate::group::{WScalar, GroupWrapper, WGroupElement};
use crate::impl_proof_scheme;
use crate::pedersen::PedersenCommitment;
use crate::proofs::Proof;
use crate::proofs::traits::BallotProofScheme;
use crate::proofs::utils::{default_preprocess, f_poly, h_poly, y_from, L};
use rayon::prelude::*;
use crate::utils::barycentric_weights;

/// This is a proof scheme where
/// each selection must be either 0 or 1
/// and the sum of selections must be 1
pub struct ProofScheme1<G: GroupWrapper> {
    n: usize,
    max_choice: usize,
    desired_sum: usize,
    weights_f: Vec<G::Scalar>,
    weights_h: Vec<G::Scalar>,
}

impl<G: GroupWrapper> ProofScheme1<G> {
    pub fn new(n: usize) -> Self {
        Self {
            n,
            max_choice: 1,
            desired_sum: 1,
            weights_f: barycentric_weights::<G>(n),
            weights_h: barycentric_weights::<G>(2 * n),
        }
    }

    pub fn num_candidates(&self) -> usize {
        self.n
    }
}

impl_proof_scheme!(ProofScheme1, default_preprocess, L, pi1);

#[cfg(test)]
mod tests {
    use ff::derive::rand_core::OsRng;
    use ff::Field;
    use crate::group::GroupWrapper;
    use crate::group::elliptic::{P256, P384};
    use crate::group::integer::EG_Integer;
    use crate::instances::NUM_GENERATORS;
    use crate::proofs::proof1::ProofScheme1;
    use crate::proofs::traits::BallotProofScheme;

    fn should_succeed_with<G: GroupWrapper>() {
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ZERO];

        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme1 = ProofScheme1::<G>::new(3);
        let (com, proof, _) = proof_scheme1.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme1.verify(&pp, &proof, &com);
        assert!(vf_res.is_ok());
    }

    fn should_fail_with<G: GroupWrapper>() {
        // (0, 1, 1)
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ONE];

        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme1 = ProofScheme1::<G>::new(3);
        let (com, proof, _) = proof_scheme1.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme1.verify(&pp, &proof, &com);
        assert!(vf_res.is_err());

        // (0, 2, 0)
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE + G::Scalar::ONE, G::Scalar::ZERO];

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme1 = ProofScheme1::<G>::new(3);
        let (com, proof, _) = proof_scheme1.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme1.verify(&pp, &proof, &com);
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