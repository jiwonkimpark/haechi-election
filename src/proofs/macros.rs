#[macro_export]
macro_rules! impl_proof_scheme {
    ($struct_name:ident, $preprocess:ident, $L_fn:ident, $tally_layout:ident) => {
        impl<G: GroupWrapper> BallotProofScheme<G> for $struct_name<G> {
            fn tally_layout(&self) -> crate::proofs::tally::TallyLayout {
                crate::proofs::tally::TallyLayout::$tally_layout(
                    self.n, self.max_choice, self.desired_sum)
            }

            fn preprocess(&self, choices: &Vec<G::Scalar>) -> Vec<G::Scalar> {
                let preprocessed = $preprocess::<G>(choices, self.max_choice, self.desired_sum);
                preprocessed
            }

            fn commit_and_prove(&self, pp: &Vec<G::GE>, choices: &Vec<G::Scalar>, r: &G::Scalar) -> Result<(G::GE, Proof<G>, Vec<G::Scalar>), HaechiError> {
                let preprocessed = self.preprocess(choices);

                let f = f_poly::<G>(&preprocessed);
                let h = h_poly::<G>(&f, &self.weights_f);
                let y = y_from(&preprocessed, &f, &h);

                let com_pp = pp[..y.len() + 1].to_vec();
                let com = PedersenCommitment::<G>::commit(&com_pp, &r, &y)?;

                // generate proof
                let mut transcript = com.as_bytes();
                let c = G::ro_hash(&transcript)?;
                if c < G::Scalar::from(preprocessed.len() as u64) {
                    return Err(HaechiError::ChallengeSpaceError)
                }

                let z1 = f.eval(c, &self.weights_f);
                let z2 = h.eval(c, &self.weights_h);

                transcript.extend_from_slice(z1.as_bytes().as_slice());
                transcript.extend_from_slice(z2.as_bytes().as_slice());
                let rho = G::ro_hash(&transcript)?;

                let r_vec: Vec<G::Scalar> = (0..y.len())
                    .map(|_| G::Scalar::random(&mut OsRng))
                    .collect::<Vec<G::Scalar>>();

                let t = $L_fn::<G>(&r_vec, c, rho, self.max_choice, self.num_candidates(), &self.weights_f, &self.weights_h);

                let gamma = G::Scalar::random(&mut OsRng);
                let R = PedersenCommitment::<G>::commit(&com_pp, &gamma, &r_vec)?;

                // Both final challenges are drawn only after t and R are fixed. c1 never enters
                // the response: it scales the u-exponent on both sides of the verification
                // equation, and is separated from c0 by a domain byte.
                transcript.extend_from_slice(t.as_bytes().as_slice());
                transcript.extend_from_slice(R.as_bytes().as_slice());
                let c0 = G::ro_hash(&transcript)?;

                let z = y.par_iter()
                 .zip(r_vec.par_iter())
                 .map(|(&y, &r)| c0 * y + r)
                 .collect();

                let zeta = c0 * r + gamma;
                let proof = Proof::new(z1, z2, t, R, z, zeta);

                Ok((com, proof, y))
            }

            fn verify(&self, pp: &Vec<G::GE>, proof: &Proof<G>, com: &G::GE) -> Result<(), HaechiError> {
                if proof.z2 != proof.z1 * (G::Scalar::ONE - proof.z1) {
                    return Err(HaechiError::ProofVerifyError { reason: "the verification failed. z2 != z1 * (1 - z1).".to_string() })
                }

                let com_pp = pp[..proof.z.len() + 1].to_vec();
                let h = &pp[proof.z.len() + 1];

                let mut transcript = com.as_bytes();
                let c = G::ro_hash(&transcript)?;

                transcript.extend_from_slice(proof.z1.as_bytes().as_slice());
                transcript.extend_from_slice(proof.z2.as_bytes().as_slice());
                let rho = G::ro_hash(&transcript)?;

                transcript.extend_from_slice(proof.t.as_bytes().as_slice());
                transcript.extend_from_slice(proof.R.as_bytes().as_slice());
                let c0 = G::ro_hash(&transcript)?;
                transcript.push($crate::proofs::amortized::utils::DS_FOLD);
                let c1 = G::ro_hash(&transcript)?;

                // g^zeta * prod g_i^{z_i} * u^{c1 * L(z)} == c_y^{c0} * R * u^{c1 * (c0 * theta + t)}
                let Lz = $L_fn::<G>(&proof.z, c, rho, self.max_choice, self.num_candidates(), &self.weights_f, &self.weights_h);
                let com_z = PedersenCommitment::<G>::commit(&com_pp, &proof.zeta, &proof.z)?;
                let com_Lz = G::op_commit(&(c1 * Lz), h);
                let left = G::op_aggregate_commits(&com_z, &com_Lz);

                let com_raised = G::op_commit(&c0, com);
                let com_z_right = G::op_aggregate_commits(&com_raised, &proof.R);

                let theta = G::Scalar::from(self.desired_sum as u64) + proof.z1 * rho + proof.z2 * rho * rho;
                let com_Lz_right = G::op_commit(&(c1 * (c0 * theta + proof.t)), h);
                let right = G::op_aggregate_commits(&com_z_right, &com_Lz_right);

                if left != right {
                    return Err(HaechiError::ProofVerifyError { reason: "the verification failed".to_string() })
                }

                Ok(())
            }
        }
    };
}