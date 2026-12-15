#[macro_export]
macro_rules! impl_amortized_haechi {
    ($struct_name:ident, $proof_scheme_trait_name:ident, $proof_type_name:ident, $ser_proof_name:ident, $tally_scheme_name:ident) => {
        pub struct $struct_name<G: GroupWrapper, P: $proof_scheme_trait_name<G>> {
            pub pp: PublicParams<G>,
            pub proof_scheme: P,
        }

        impl<G: GroupWrapper, P: $proof_scheme_trait_name<G>> $struct_name<G, P> {
            pub fn setup(version: &[u8], manifest: &[u8], proof_scheme: P) -> Result<Self, HaechiError> {
                let param_hash = parameter_hash::<G>(version);
                let generators = G::generators(&param_hash, NUM_GENERATORS)?;
                let gen_hash = generator_hash::<G>(&param_hash, &generators);
                let base_hash = base_hash(&gen_hash, manifest);

                let pp = PublicParams { param_hash, gen_hash, base_hash, generators };

                Ok(Self { pp, proof_scheme })
            }
        }

        impl<G: GroupWrapper, P: $proof_scheme_trait_name<G>> HaechiAmortized<G> for $struct_name<G, P> {
            type Commitment = G::GE;
            type Hash = [u8; 32];
            type Proof = $proof_type_name<G>;
            type SerProof = $ser_proof_name<G>;
            type TallyProof = <$tally_scheme_name<G> as TallyProofScheme<G>>::Proof;
            type SerTallyProof = <$tally_scheme_name<G> as TallyProofScheme<G>>::SerProof;
            type Record = AmortizedElectionRecord<Self::Commitment, Self::Hash, Self::Proof, G::Scalar>;
            type SerRecord = SerializableAmortizedElectionRecord<G::SerdeGE, Self::Hash, Self::SerProof>;

            fn commit_ballot(
                &self,
                choices: &Vec<G::Scalar>,
                prev_conf: &Self::Hash,
            ) -> Result<(Self::Commitment, G::Scalar, Self::Hash, Self::Hash, Vec<G::Scalar>), HaechiError> {
                let blinder = G::Scalar::random(&mut OsRng);
                let (com, y) = self.proof_scheme.commit(&self.pp.generators, choices, &blinder)?;

                let id_hash: [u8; 32] = identifier_hash(&self.pp.base_hash)
                    .try_into()
                    .map_err(|_| HaechiError::HashError {
                        reason: "identifier hash is not 32 bytes".into(),
                    })?;

                let conf: [u8; 32] = self.conf(&com, &id_hash, prev_conf)?
                    .try_into()
                    .map_err(|_| HaechiError::HashError {
                        reason: "confirmation code is not 32 bytes".into(),
                    })?;

                Ok((com, blinder, id_hash, conf, y))
            }

            fn conf(&self, com: &G::GE, id_hash: &Self::Hash, conf_prev: &Self::Hash) -> Result<Vec<u8>, HaechiError> {
                let mut v: Vec<u8> = vec![0x05];
                v.extend_from_slice(com.as_bytes().as_ref());
                v.extend_from_slice(conf_prev.as_ref());

                let hash = hash(id_hash.as_ref(), &v);

                Ok(hash)
            }

            fn challenge_prove(&self, choices: &Vec<G::Scalar>, r: G::Scalar, y: &Vec<G::Scalar>) -> (G::Scalar, Vec<G::Scalar>) {
                // From y vector, we need to remove x (the voter's choices)
                // x is encoded in y after preprocessing
                let preprocessed = self.proof_scheme.preprocess(choices);

                let aux = &y[preprocessed.len()..];

                (r, aux.to_vec())
            }

            fn challenge_verify(&self, r: &G::Scalar, aux: &Vec<G::Scalar>, choices: &Vec<G::Scalar>, com: &Self::Commitment, id_hash: &Self::Hash, prev_conf: &Self::Hash, conf: &Self::Hash) -> Result<(), HaechiError> {
                let mut y = self.proof_scheme.preprocess(choices);
                y.extend_from_slice(aux.as_slice());

                let derived = open_commitment::<G>(&self.pp.generators, self.proof_scheme.y_len(), r, y)?;

                if derived != *com {
                    return Err(HaechiError::ChallengeVerifyError { reason: "The reconstructed commitment is different.".to_string() })
                }

                // the code must be the one of the commitment the voter just reconstructed
                if self.conf(&derived, id_hash, prev_conf)? != conf.as_slice() {
                    return Err(HaechiError::ChallengeVerifyError { reason: "The reconstructed confirmation code is different.".to_string() })
                }

                Ok(())
            }

            fn publish(
                &self,
                choices: &Vec<G::Scalar>,
                r: &G::Scalar,
                y: &Vec<G::Scalar>,
                com: &Self::Commitment,
                id_hash: &Self::Hash,
                conf: &Self::Hash,
                record: &mut Self::Record,
            ) -> Result<(), HaechiError> {
                // aux is what follows the (preprocessed) selections, without the zero extension
                let start = self.proof_scheme.preprocess(choices).len();
                let end = self.proof_scheme.tally_layout().y_len();
                if start > end || y.len() < end {
                    return Err(HaechiError::InitError { reason: "The opening does not match the ballot layout.".to_string() })
                }

                let opening = BallotOpening {
                    selections: choices.clone(),
                    aux: y[start..end].to_vec(),
                    randomness: *r,
                };
                record.push_challenged(com.clone(), *id_hash, *conf, opening);

                Ok(())
            }

            fn discard(&self, r: G::Scalar, y: Vec<G::Scalar>) {
                // Takes ownership so the caller can no longer open or cast the ballot. The
                // memory is released, not securely wiped.
                drop((r, y));
            }

            fn cast(
                &self,
                agg: &mut Vec<G::Scalar>,
                rand: &G::Scalar,
                y: &Vec<G::Scalar>,
                com: &Self::Commitment,
                id_hash: &Self::Hash,
                conf: &Self::Hash,
                record: &mut Self::Record,
            ) -> Result<(), HaechiError> {
                assert_eq!(agg.len(), y.len() + 1);

                agg[0] += rand;
                for i in 1..agg.len() {
                    agg[i] += y[i - 1];
                }

                record.push(com.clone(), *id_hash, *conf);

                Ok(())
            }

            fn finalize(
                &self,
                record: &mut Self::Record,
                witnesses: &[BallotWitness<G>],
            ) -> Result<(), HaechiError> {
                let proof = self.proof_scheme.prove_all(&self.pp.generators, &record.coms, witnesses)?;
                record.proof = Some(proof);
                Ok(())
            }

            fn finalize_streaming<F, I>(
                &self,
                record: &mut Self::Record,
                source: F,
            ) -> Result<(), HaechiError>
            where
                F: Fn() -> I,
                I: Iterator<Item = Result<BallotWitness<G>, HaechiError>>,
            {
                let proof = self.proof_scheme.prove_all_streaming(&self.pp.generators, &record.coms, source)?;
                record.proof = Some(proof);
                Ok(())
            }

            fn tally(&self, agg: &Vec<G::Scalar>) -> Result<(Vec<G::Scalar>, Self::TallyProof), HaechiError> {
                <$tally_scheme_name<G> as TallyProofScheme<G>>::prove(
                    &self.pp.generators,
                    &self.proof_scheme.tally_layout(),
                    agg,
                )
            }

            fn ser_tally_proof(&self, proof: &Self::TallyProof) -> Self::SerTallyProof {
                <$tally_scheme_name<G> as TallyProofScheme<G>>::to_serializable(proof)
            }

            fn verify_proof(&self, record: &Self::Record) -> Result<(), HaechiError> {
                let proof = record.proof.as_ref().ok_or(HaechiError::ProofVerifyError {
                    reason: "the election record carries no amortized proof".to_string(),
                })?;

                self.proof_scheme.verify_all(&self.pp.generators, &record.coms, proof)
            }

            fn verify_cast(&self, record: &Self::Record) -> Result<(), HaechiError> {
                let mut prev = INITIAL_CONF;
                for (com, id_hash, conf, _) in record.entries() {
                    if self.conf(com, id_hash, &prev)? != conf.as_slice() {
                        return Err(HaechiError::CastAsIntendedVerifyError { reason: "The reconstructed confirmation code is different.".to_string() })
                    }
                    prev = *conf;
                }

                Ok(())
            }

            fn verify_unique(&self, record: &Self::Record) -> Result<(), HaechiError> {
                let mut seen = std::collections::HashSet::with_capacity(record.len());
                for (_, id_hash, _, _) in record.entries() {
                    if !seen.insert(*id_hash) {
                        return Err(HaechiError::RecordVerifyError { reason: "Two ballot records share an identifier hash.".to_string() })
                    }
                }

                Ok(())
            }

            fn verify_record(&self, record: &Self::Record, num_voters: usize) -> Result<(), HaechiError> {
                if record.len() != num_voters {
                    return Err(HaechiError::RecordVerifyError { reason: format!("The record holds {} cast ballots for {} voters.", record.len(), num_voters) })
                }

                Ok(())
            }

            fn verify_openings(&self, record: &Self::Record) -> Result<(), HaechiError> {
                for ballot in &record.challenged {
                    let mut y = self.proof_scheme.preprocess(&ballot.opening.selections);
                    y.extend_from_slice(ballot.opening.aux.as_slice());

                    let derived = open_commitment::<G>(&self.pp.generators, self.proof_scheme.y_len(), &ballot.opening.randomness, y)?;
                    if derived != ballot.com {
                        return Err(HaechiError::ChallengeVerifyError { reason: "A published challenged ballot does not open to its commitment.".to_string() })
                    }
                }

                Ok(())
            }

            fn verify_conf(&self, conf: &Self::Hash, status: BallotStatus, record: &Self::Record) -> Result<(), HaechiError> {
                let mut prev = INITIAL_CONF;
                for (com, id_hash, entry_conf, entry_status) in record.entries() {
                    if entry_conf == conf && entry_status == status {
                        if self.conf(com, id_hash, &prev)? != conf.as_slice() {
                            return Err(HaechiError::CastAsIntendedVerifyError { reason: "The reconstructed confirmation code is different.".to_string() })
                        }
                        return Ok(())
                    }
                    prev = *entry_conf;
                }

                Err(HaechiError::CastAsIntendedVerifyError { reason: "The presented confirmation code is not in the record under that status".to_string() })
            }

            fn verify_tally(&self, record: &Self::Record, votes: &Vec<G::Scalar>, proof: &Self::TallyProof) -> Result<(), HaechiError> {
                let com = record.coms.iter()
                    .fold(G::GE::identity(), |acc, com| {
                        G::op_aggregate_commits(&acc, com)
                    });

                <$tally_scheme_name<G> as TallyProofScheme<G>>::verify(
                    &self.pp.generators,
                    &self.proof_scheme.tally_layout(),
                    &com,
                    votes,
                    proof,
                )
            }

            fn verify_conf_exists(&self, conf: &Self::Hash, record: &Self::Record) -> Result<(), HaechiError> {
                if record.confs.contains(conf) || record.challenged.iter().any(|c| c.conf == *conf) {
                    return Ok(())
                }

                Err(HaechiError::CastAsIntendedVerifyError { reason: "The presented confirmation code is not in the record".to_string() })
            }
        }
    }
}
