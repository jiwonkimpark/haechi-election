#[macro_export]
macro_rules! impl_compressed_proof_scheme {
    ($struct_name:ident, $preprocess:ident, $L_fn:ident, $tally_layout:ident) => {
        impl<G: GroupWrapper> CompressedBallotProofScheme<G> for $struct_name<G> {
            fn tally_layout(&self) -> crate::proofs::tally::TallyLayout {
                crate::proofs::tally::TallyLayout::$tally_layout(
                    self.n, self.max_choice, self.desired_sum)
            }

            fn preprocess(&self, choices: &Vec<G::Scalar>) -> Vec<G::Scalar> {
                let preprocessed = $preprocess::<G>(choices, self.max_choice, self.desired_sum);
                preprocessed
            }

            fn commit_and_prove(&self, pp: &Vec<G::GE>, choices: &Vec<G::Scalar>, r: &G::Scalar) -> Result<(G::GE, CompressedProof<G>, Vec<G::Scalar>), HaechiError> {
                let comp_pp = PublicParams::<G>::from(pp, extended_len_of_y(self.y_len()));

                let preprocessed = $preprocess::<G>(choices, self.max_choice, self.desired_sum);

                let f = f_poly::<G>(&preprocessed);
                let h = h_poly::<G>(&f, &self.weights_f);
                let mut y = y_from(&preprocessed, &f, &h);
                let y_len = y.len();

                extend_y::<G>(&mut y);
                assert_eq!(comp_pp.g.len(), y.len());

                // commit to y
                let mut com_pp = comp_pp.g.clone();
                com_pp.push(comp_pp.h.clone());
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

                // c0 and c1 are both drawn after t and R are fixed; a c0 that did not depend on
                // R would let the prover pick R after seeing it. A domain byte separates c1.
                transcript.extend_from_slice(t.as_bytes().as_slice());
                transcript.extend_from_slice(R.as_bytes().as_slice());
                let c0 = G::ro_hash(&transcript)?;
                transcript.push($crate::proofs::amortized::utils::DS_FOLD);
                let c1 = G::ro_hash(&transcript)?;

                let z = y.iter()
                    .zip(r_vec.iter())
                    .map(|(&y, &r)|
                        c0 * y + r
                    ).collect::<Vec<G::Scalar>>();

                let zeta = c0 * r + gamma;
                let mut z_prime = vec![z, vec![zeta]].concat();

                let mut g_prime = com_pp;
                let mut Q = {
                    let L_y = $L_fn::<G>(&y, c, rho, self.max_choice, self.num_candidates(), &self.weights_f, &self.weights_h);
                    let k_exp = c1 * (c0 * L_y + t);
                    G::op_aggregate_commits(&G::op_aggregate_commits(&R, &G::op_commit(&c0, &com)), &G::op_commit(&k_exp, &comp_pp.k))
                };
                let L_prime = move |z_prime: &Vec<G::Scalar>| {
                    let z = z_prime.split_at(z_prime.len() - 1).0.to_vec();
                    c1 * $L_fn::<G>(&z, c, rho, self.max_choice, self.num_candidates(), &self.weights_f, &self.weights_h)
                };
                let (ABs, z_prime) = compress(&comp_pp, &mut z_prime, &mut g_prime, &mut Q, Rc::new(L_prime), &comp_pp.k, &mut transcript)?;
                let proof = CompressedProof::new(z1, z2, t, R, ABs, (z_prime.0, z_prime.1));

                Ok((com, proof, y))
            }

            fn verify(&self, pp: &Vec<G::GE>, proof: &CompressedProof<G>, com: &G::GE) -> Result<(), HaechiError> {
                let comp_pp = PublicParams::<G>::from(pp, extended_len_of_y(self.y_len()));

                if proof.z2 != proof.z1 * (G::Scalar::ONE - proof.z1) {
                    return Err(HaechiError::ProofVerifyError { reason: "the verification failed. z2 != z1 * (1 - z1).".to_string() })
                }

                let mut transcript = com.as_bytes();
                let c = G::ro_hash(&transcript)?;

                transcript.extend_from_slice(proof.z1.as_bytes().as_slice());
                transcript.extend_from_slice(proof.z2.as_bytes().as_slice());
                let rho = G::ro_hash(&transcript)?;

                // c0 and c1 are both drawn after t and R are fixed; a c0 that did not depend on
                // R would let the prover pick R after seeing it. A domain byte separates c1.
                transcript.extend_from_slice(proof.t.as_bytes().as_slice());
                transcript.extend_from_slice(proof.R.as_bytes().as_slice());
                let c0 = G::ro_hash(&transcript)?;
                transcript.push($crate::proofs::amortized::utils::DS_FOLD);
                let c1 = G::ro_hash(&transcript)?;

                let mut g_prime = comp_pp.g.clone();
                g_prime.push(comp_pp.h.clone());

                let mut Q = {
                    let L_y = G::Scalar::from(self.desired_sum as u64) + proof.z1 * rho + proof.z2 * rho * rho;
                    let k_exp = c1 * (c0 * L_y + proof.t);
                    G::op_aggregate_commits(&G::op_aggregate_commits(&proof.R, &G::op_commit(&c0, &com)), &G::op_commit(&k_exp, &comp_pp.k))
                };

                let L_prime = move |z_prime: &Vec<G::Scalar>| {
                    let z = z_prime.split_at(z_prime.len() - 1).0.to_vec();
                    c1 * $L_fn::<G>(&z, c, rho, self.max_choice, self.num_candidates(), &self.weights_f, &self.weights_h)
                };
                let mut L_prime_rc: Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar> = Rc::new(L_prime);

                for (A, B) in &proof.ABs {
                    transcript.extend_from_slice(A.as_bytes().as_slice());
                    transcript.extend_from_slice(B.as_bytes().as_slice());
                    let c = G::ro_hash(&transcript)?;

                    let (g_L, g_R) = g_prime.split_at(g_prime.len() / 2);
                    g_prime = compress_g::<G>(&g_L, &g_R, &c);
                    Q = G::op_aggregate_commits(&G::op_aggregate_commits(&A, &G::op_commit(&c, &Q)), &G::op_commit(&(c * c), &B));
                    L_prime_rc = compress_L_prime::<G>(c, L_prime_rc);
                }

                assert_eq!(g_prime.len(), 2);
                let left_term = {
                    let g_to_z = G::op_aggregate_commits(&G::op_commit(&proof.z_prime.0, &g_prime[0]), &G::op_commit(&proof.z_prime.1, &g_prime[1]));
                    let z_prime = vec![proof.z_prime.0, proof.z_prime.1];
                    let k_to_Lz = {
                        let Lz = L_prime_rc(&z_prime);
                        G::op_commit(&Lz, &comp_pp.k)
                    };
                    G::op_aggregate_commits(&g_to_z, &k_to_Lz)
                };

                let right_term = Q;

                if left_term != right_term {
                    return Err(HaechiError::ProofVerifyError { reason: "left term does not match right term".to_string() });
                }

                Ok(())
            }
        }
    };
}