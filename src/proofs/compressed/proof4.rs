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
use crate::proofs::utils::{f_poly, fill_dummies_and_bit_vec, h_poly, y_from, L_for_bits};
use crate::utils::barycentric_weights;

/// This is a proof scheme where
/// each selection must be in range {0, ..., k}
/// and the sum of selections must be less than or equal to k
/// We can prove this using dummy candidates.
pub struct CompressedProofScheme4<G: GroupWrapper> {
    n: usize,
    max_choice: usize,
    desired_sum: usize,
    weights_f: Vec<G::Scalar>,
    weights_h: Vec<G::Scalar>,
}

impl<G: GroupWrapper> CompressedProofScheme4<G> {
    pub fn new(n: usize, k: usize) -> Self {
        let num_candidates = n + k.div_ceil(k);
        let num_bits = (k.ilog2() + 1) as usize;
        Self {
            n,
            max_choice: k,
            desired_sum: k,
            weights_f: barycentric_weights::<G>(num_candidates * num_bits), // TODO: this needs test
            weights_h: barycentric_weights::<G>(2 * num_candidates * num_bits), // TODO: this needs test
        }
    }

    pub fn num_candidates(&self) -> usize {
        self.n + self.desired_sum.div_ceil(self.max_choice)
    }

    pub fn y_len(&self) -> usize {
        2 * (self.n + 1) * (self.max_choice.ilog2() as usize + 1) + 2
    }
}

 impl_compressed_proof_scheme!(CompressedProofScheme4, fill_dummies_and_bit_vec, L_for_bits, pi4);

#[cfg(test)]
mod tests {
    use ff::derive::rand_core::OsRng;
    use ff::Field;
    use crate::instances::NUM_GENERATORS;
    use crate::group::GroupWrapper;
    use crate::group::elliptic::{P256, P384};
    use crate::proofs::compressed::proof4::CompressedProofScheme4;
    use crate::proofs::compressed::traits::CompressedBallotProofScheme;

    fn should_succeed_with<G: GroupWrapper>() {
        // the range is {0, ..., 3} and
        // the sum must be less than or equal to 3
        let desired_sum = 3usize;

        // the choices are (0, 1, 1)
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ONE];
        let y_len = 2_usize.pow((2 * (choices.len() + 1) + 2).ilog2() + 1) - 1;
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme5 = CompressedProofScheme4::<G>::new(3, desired_sum);
        let (com, proof, _) = proof_scheme5.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme5.verify(&pp, &proof, &com);
        assert!(vf_res.is_ok());
    }

    fn should_fail_with<G: GroupWrapper>() {
        // the range is {0, ..., 3} and
        // the sum must be less than or equal to 3
        let desired_sum = 3usize;

        // the choices are (0, 2, 2); sum is greater than 3
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE + G::Scalar::ONE, G::Scalar::ONE + G::Scalar::ONE];
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme5 = CompressedProofScheme4::<G>::new(3, desired_sum);
        let (com, proof, _) = proof_scheme5.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme5.verify(&pp, &proof, &com);
        assert!(vf_res.is_err());
    }

    fn should_panic<G: GroupWrapper>() {
        // the range is {0, ..., 3} and
        // the sum must be less than or equal to 3
        let k = 3usize;

        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        // the choices are (0, 4, 0); an element is out of range
        let choices = vec![G::Scalar::ZERO, G::Scalar::from(4 as u64), G::Scalar::ZERO];

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme5 = CompressedProofScheme4::<G>::new(3, k);
        proof_scheme5.commit_and_prove(&pp, &choices, &r);

    }

    #[test]
    pub fn test() {
        should_succeed_with::<P256>();
        should_fail_with::<P256>();

        should_succeed_with::<P384>();
        should_fail_with::<P384>();
    }

    #[test]
    #[should_panic]
    pub fn test_panic() {
        should_panic::<P256>();
        should_panic::<P384>();
    }
}