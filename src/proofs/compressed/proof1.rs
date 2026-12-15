use ff::Field;
use crypto_bigint::rand_core::OsRng;
use crate::group::{WScalar, GroupWrapper, WGroupElement};
use crate::impl_compressed_proof_scheme;
use crate::proofs::compressed::CompressedBallotProofScheme;
use crate::proofs::compressed::PublicParams;
use crate::proofs::compressed::CompressedProof;
use crate::proofs::utils::{default_preprocess, L};
use crate::errors::HaechiError;
use crate::pedersen::PedersenCommitment;
use crate::proofs::utils::{f_poly, h_poly, y_from};
use crate::proofs::compressed::utils::{compress, extend_y, compress_g, compress_L_prime, extended_len_of_y};
use std::rc::Rc;
use crate::utils::barycentric_weights;

/// This is a proof scheme where
/// each selection must be either 0 or 1
/// and the sum of selections must be 1
pub struct CompressedProofScheme1<G: GroupWrapper> {
    pub n: usize,
    pub max_choice: usize,
    pub desired_sum: usize,
    pub weights_f: Vec<G::Scalar>,
    pub weights_h: Vec<G::Scalar>,
}

impl<G: GroupWrapper> CompressedProofScheme1<G> {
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

    pub fn y_len(&self) -> usize {
        2_usize.pow((2 * self.n + 2).ilog2() + 1) - 1
    }
}

impl_compressed_proof_scheme!(CompressedProofScheme1, default_preprocess, L, pi1);

#[cfg(test)]
mod tests {
    use ff::derive::rand_core::OsRng;
    use ff::Field;
    use crate::instances::NUM_GENERATORS;
    use crate::group::GroupWrapper;
    use crate::group::elliptic::{P256, P384};
    use crate::group::integer::EG_Integer;
    use crate::proofs::compressed::proof1::CompressedProofScheme1;
    use crate::proofs::compressed::traits::CompressedBallotProofScheme;

    fn should_succeed_with<G: GroupWrapper>() {
        // n = 3
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ZERO];
        let y_len = 2_usize.pow((2 * choices.len() + 2).ilog2() + 1) - 1;

        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme1 = CompressedProofScheme1::<G>::new(3);
        let (com, proof, _) = proof_scheme1.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme1.verify(&pp, &proof, &com);
        assert!(vf_res.is_ok());
    }

    fn should_fail_with<G: GroupWrapper>() {
        // (0, 1, 1)
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ONE];
        let y_len = 2_usize.pow((2 * choices.len() + 2).ilog2() + 1) - 1;
        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();

        let r = G::Scalar::random(&mut OsRng);

        let proof_scheme1 = CompressedProofScheme1::<G>::new(3);
        let (com, proof, _) = proof_scheme1.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme1.verify(&pp, &proof, &com);
        assert!(vf_res.is_err());

        // (0, 2, 0)
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE + G::Scalar::ONE, G::Scalar::ZERO];
        let (com, proof, _) = proof_scheme1.commit_and_prove(&pp, &choices, &r).unwrap();

        let vf_res = proof_scheme1.verify(&pp, &proof, &com);
        assert!(vf_res.is_err());
    }

    /// Regression test for the Fiat-Shamir ordering of the final challenges.
    ///
    /// An earlier version derived `c0` from the transcript before `R` had been absorbed. A
    /// prover could then pick the response first and solve for `R` afterwards, which yields
    /// an accepting proof for *any* commitment -- here one to the invalid ballot (0, 1, 1).
    /// The forger below does exactly that; the verifier must reject it because `c0` now
    /// depends on `R`.
    fn forgery_with_late_r_is_rejected_with<G: GroupWrapper>() {
        use std::rc::Rc;
        use crate::group::{WGroupElement, WScalar};
        use crate::pedersen::PedersenCommitment;
        use crate::proofs::compressed::utils::{compress, extended_len_of_y};
        use crate::proofs::compressed::{CompressedProof, PublicParams};
        use crate::proofs::utils::L;

        let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        let scheme = CompressedProofScheme1::<G>::new(3);
        let l = |v: &Vec<G::Scalar>, c: G::Scalar, rho: G::Scalar| {
            L::<G>(v, c, rho, scheme.max_choice, scheme.num_candidates(), &scheme.weights_f, &scheme.weights_h)
        };

        // A commitment to an invalid ballot; its opening is not used below.
        let invalid = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ONE];
        let blinder = G::Scalar::random(&mut OsRng);
        let (com, honest_proof, _) = scheme.commit_and_prove(&pp, &invalid, &blinder).unwrap();
        assert!(scheme.verify(&pp, &honest_proof, &com).is_err());

        let comp_pp = PublicParams::<G>::from(&pp, extended_len_of_y(scheme.y_len()));
        let mut com_pp = comp_pp.g.clone();
        com_pp.push(comp_pp.h.clone());

        // Rounds 1-2 with openings that merely satisfy z2 = z1 (1 - z1).
        let mut transcript = com.as_bytes();
        let c = G::ro_hash(&transcript).unwrap();
        let z1 = G::Scalar::random(&mut OsRng);
        let z2 = z1 * (G::Scalar::ONE - z1);
        transcript.extend_from_slice(z1.as_bytes().as_slice());
        transcript.extend_from_slice(z2.as_bytes().as_slice());
        let rho = G::ro_hash(&transcript).unwrap();

        // The flawed ordering: c0 is fixed by t alone, before R exists.
        let t = G::Scalar::random(&mut OsRng);
        transcript.extend_from_slice(t.as_bytes().as_slice());
        let c0 = G::ro_hash(&transcript).unwrap();

        // Pick any response with L(z) = c0 * theta + t, then solve for R.
        let theta = G::Scalar::ONE + z1 * rho + z2 * rho * rho;
        let target = c0 * theta + t;
        let mut z: Vec<G::Scalar> = (0..comp_pp.g.len()).map(|_| G::Scalar::random(&mut OsRng)).collect();
        let mut unit = vec![G::Scalar::ZERO; z.len()];
        unit[0] = G::Scalar::ONE;
        let slope = l(&unit, c, rho);
        let shift = (target - l(&z, c, rho)) * slope.invert().unwrap();
        z[0] += shift;
        assert!(l(&z, c, rho) == target);

        let zeta = G::Scalar::random(&mut OsRng);
        let R = G::op_aggregate_commits(
            &PedersenCommitment::<G>::commit(&com_pp, &zeta, &z).unwrap(),
            &G::op_commit(&(-c0), &com),
        );
        transcript.extend_from_slice(R.as_bytes().as_slice());
        let c1 = G::ro_hash(&transcript).unwrap();

        // Fold honestly from here on.
        let mut z_prime = vec![z, vec![zeta]].concat();
        let mut g_prime = com_pp;
        let mut Q = G::op_aggregate_commits(
            &G::op_aggregate_commits(&R, &G::op_commit(&c0, &com)),
            &G::op_commit(&(c1 * target), &comp_pp.k),
        );
        let L_prime = |z_prime: &Vec<G::Scalar>| {
            let z = z_prime.split_at(z_prime.len() - 1).0.to_vec();
            c1 * l(&z, c, rho)
        };
        let (ABs, folded) = compress(&comp_pp, &mut z_prime, &mut g_prime, &mut Q, Rc::new(L_prime), &comp_pp.k, &mut transcript).unwrap();
        let forged = CompressedProof::new(z1, z2, t, R, ABs, (folded.0, folded.1));

        assert!(scheme.verify(&pp, &forged, &com).is_err());
    }

    #[test]
    pub fn forgery_with_late_r_is_rejected() {
        forgery_with_late_r_is_rejected_with::<P256>();
        forgery_with_late_r_is_rejected_with::<P384>();
        forgery_with_late_r_is_rejected_with::<EG_Integer>();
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