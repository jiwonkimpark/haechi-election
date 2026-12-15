#[macro_export]
macro_rules! impl_haechi {
    ($struct_name:ident, $proof_scheme_trait_name:ident, $proof_type_name:ident, $ser_proof_name:ident, $tally_scheme_name:ident, $committed_len:ident) => {
        pub struct $struct_name<G: GroupWrapper, P: $proof_scheme_trait_name<G>> {
            pub pp: PublicParams<G>,
            pub proof_scheme: P,
        }

        impl<G: GroupWrapper, P: $proof_scheme_trait_name<G>> $struct_name<G, P> {
            pub fn setup(version: &[u8], manifest: &[u8], proof_scheme: P) -> Result<Self, HaechiError> {
                let param_hash = parameter_hash::<G>(version);
                let generators= G::generators(&param_hash, NUM_GENERATORS)?;
                let gen_hash = generator_hash::<G>(&param_hash, &generators);
                let base_hash = base_hash(&gen_hash, manifest);

                let pp = PublicParams {param_hash, gen_hash, base_hash, generators};

                Ok(Self { pp, proof_scheme })
            }
        }

        impl<G: GroupWrapper, P: $proof_scheme_trait_name<G>> Haechi<G> for $struct_name<G, P> {
            type Commitment = G::GE;
            type Hash = [u8; 32];
            type Proof = $proof_type_name<G>;
            type SerProof = $ser_proof_name<G>;
            type TallyProof = <$tally_scheme_name<G> as TallyProofScheme<G>>::Proof;
            type SerTallyProof = <$tally_scheme_name<G> as TallyProofScheme<G>>::SerProof;
            type Record = ElectionRecord<Self::Commitment, Self::Proof, Self::Hash, G::Scalar>;
            type SerRecord = SerializableElectionRecord<G::SerdeGE, Self::SerProof, Self::Hash>;

            fn vote(&self, choices: &Vec<G::Scalar>, prev_conf: &Self::Hash) -> Result<(Self::Commitment, G::Scalar, Self::Proof, Self::Hash, Self::Hash, Vec<G::Scalar>), HaechiError> {
                // get commitment and proof
                let r = G::Scalar::random(&mut OsRng);
                let (com, proof, y) = self.proof_scheme.commit_and_prove(&self.pp.generators, choices, &r)?;

                // identifier hash
                let id_hash: [u8; 32] = identifier_hash(&self.pp.base_hash)
                    .try_into()
                    .map_err(|_| HaechiError::HashError {
                        reason: "identifier hash is not 32 bytes".into(),
                    })?;

                // confirmation code
                let conf: [u8; 32] = self.conf(&com, &id_hash, prev_conf)?
                    .try_into()
                    .map_err(|_| HaechiError::HashError {
                        reason: "confirmation code is not 32 bytes".into(),
                    })?;

                Ok((com, r, proof, id_hash, conf, y))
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

                let committed_len = self.proof_scheme.tally_layout().$committed_len();
                let derived = open_commitment::<G>(&self.pp.generators, committed_len, r, y)?;

                if derived != *com {
                    return Err(HaechiError::ChallengeVerifyError {reason: "The reconstructed commitment is different.".to_string() })
                }

                // the code must be the one of the commitment the voter just reconstructed
                if self.conf(&derived, id_hash, prev_conf)? != conf.as_slice() {
                    return Err(HaechiError::ChallengeVerifyError {reason: "The reconstructed confirmation code is different.".to_string() })
                }

                Ok(())
            }

            fn publish(
                &self,
                choices: &Vec<G::Scalar>,
                r: &G::Scalar,
                y: &Vec<G::Scalar>,
                com: &Self::Commitment,
                proof: Self::Proof,
                id_hash: &Self::Hash,
                conf: &Self::Hash,
                records: &mut Vec<Self::Record>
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
                records.push(Self::Record::new_challenged(com.clone(), proof, *id_hash, *conf, opening));

                Ok(())
            }

            fn discard(&self, r: G::Scalar, y: Vec<G::Scalar>, proof: Self::Proof) {
                // Takes ownership so the caller can no longer open or cast the ballot. The
                // memory is released, not securely wiped.
                drop((r, y, proof));
            }

            fn cast(
                &self,
                agg: &mut Vec<G::Scalar>,
                rand: &G::Scalar,
                y: &Vec<G::Scalar>,
                com: &Self::Commitment,
                proof: Self::Proof,
                id_hash: &Self::Hash,
                conf: &Self::Hash,
                records: &mut Vec<Self::Record>
            ) -> Result<(), HaechiError> {
                assert_eq!(agg.len(), y.len() + 1);

                agg[0] += rand;
                for i in 1..agg.len() {
                    agg[i] += y[i-1];
                }

                records.push(Self::Record::new(com.clone(), proof, *id_hash, *conf));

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

            fn verify_cast(&self, record: &Vec<Self::Record>) -> Result<(), HaechiError> {
                let mut prev = INITIAL_CONF;
                for rec in record {
                    let conf = self.conf(&rec.com, &rec.id_hash, &prev)?;
                    if conf != rec.conf {
                        return Err(HaechiError::CastAsIntendedVerifyError { reason: "The reconstructed confirmation code is different.".to_string() })
                    }
                    prev = rec.conf;
                }

                Ok(())
            }

            fn verify_proof(&self, record: &Vec<Self::Record>) -> Result<(), HaechiError> {
                for rec in record.iter().filter(|rec| rec.status() == BallotStatus::Cast) {
                    self.proof_scheme.verify(&self.pp.generators, &rec.proof, &rec.com)?;
                }

                Ok(())
            }

            fn verify_unique(&self, record: &Vec<Self::Record>) -> Result<(), HaechiError> {
                let mut seen = std::collections::HashSet::with_capacity(record.len());
                for rec in record {
                    if !seen.insert(rec.id_hash) {
                        return Err(HaechiError::RecordVerifyError { reason: "Two ballot records share an identifier hash.".to_string() })
                    }
                }

                Ok(())
            }

            fn verify_record(&self, record: &Vec<Self::Record>, num_voters: usize) -> Result<(), HaechiError> {
                let cast = record.iter().filter(|rec| rec.status() == BallotStatus::Cast).count();
                if cast != num_voters {
                    return Err(HaechiError::RecordVerifyError { reason: format!("The record holds {} cast ballots for {} voters.", cast, num_voters) })
                }

                Ok(())
            }

            fn verify_openings(&self, record: &Vec<Self::Record>) -> Result<(), HaechiError> {
                let committed_len = self.proof_scheme.tally_layout().$committed_len();
                for rec in record {
                    if let Some(opening) = rec.opening() {
                        let mut y = self.proof_scheme.preprocess(&opening.selections);
                        y.extend_from_slice(opening.aux.as_slice());

                        let derived = open_commitment::<G>(&self.pp.generators, committed_len, &opening.randomness, y)?;
                        if derived != rec.com {
                            return Err(HaechiError::ChallengeVerifyError {reason: "A published challenged ballot does not open to its commitment.".to_string() })
                        }
                    }
                }

                Ok(())
            }

            fn verify_tally(&self, record: &Vec<Self::Record>, votes: &Vec<G::Scalar>, proof: &Self::TallyProof) -> Result<(), HaechiError> {
                let com = record.iter()
                    .filter(|rec| rec.status() == BallotStatus::Cast)
                    .fold(G::GE::identity(), |acc, rec| {
                        G::op_aggregate_commits(&acc, &rec.com)
                    });

                <$tally_scheme_name<G> as TallyProofScheme<G>>::verify(
                    &self.pp.generators,
                    &self.proof_scheme.tally_layout(),
                    &com,
                    votes,
                    proof,
                )
            }

            fn verify_conf(&self, conf: &Self::Hash, status: BallotStatus, record: &Vec<Self::Record>) -> Result<(), HaechiError> {
                let i = record.iter()
                    .position(|rec| rec.conf == *conf && rec.status() == status)
                    .ok_or(HaechiError::CastAsIntendedVerifyError { reason: "The presented confirmation code is not in the record under that status".to_string() })?;

                let prev = if i == 0 { INITIAL_CONF } else { record[i - 1].conf };
                if self.conf(&record[i].com, &record[i].id_hash, &prev)? != conf.as_slice() {
                    return Err(HaechiError::CastAsIntendedVerifyError { reason: "The reconstructed confirmation code is different.".to_string() })
                }

                Ok(())
            }

            fn verify_conf_exists(&self, conf: &Self::Hash, record: &Vec<Self::Record>) -> Result<(), HaechiError> {
                let conf_from_record = record.iter().map(|r| r.conf).collect::<Vec<Self::Hash>>();
                if conf_from_record.contains(conf) {
                    return Ok(())
                }

                Err(HaechiError::CastAsIntendedVerifyError { reason: "The presented confirmation code is not in the record".to_string() })
            }
        }
    }
}
