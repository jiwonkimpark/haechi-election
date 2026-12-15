use ff::derive::rand_core::OsRng;
use ff::Field;
use crate::errors::HaechiError;
use crate::group::{GroupWrapper, WGroupElement};
use crate::hash::{base_hash, generator_hash, hash, identifier_hash, parameter_hash};
use crate::impl_amortized_haechi;
use crate::instances::amortized::traits::HaechiAmortized;
use crate::instances::amortized::{AmortizedElectionRecord, SerializableAmortizedElectionRecord};
use crate::instances::{open_commitment, BallotOpening, BallotStatus, PublicParams, INITIAL_CONF, NUM_GENERATORS};
use crate::proofs::amortized::traits::AmortizedBallotProofScheme;
use crate::proofs::tally::{TallyProofScheme, TallyScheme};
use crate::proofs::amortized::{AmortizedProof, BallotWitness, SerializableAmortizedProof};

impl_amortized_haechi!(
    IntegerHaechiAm,
    AmortizedBallotProofScheme,
    AmortizedProof,
    SerializableAmortizedProof,
    TallyScheme
);

#[cfg(test)]
mod tests {
    use ff::Field;
    use crate::errors::HaechiError;
    use crate::group::GroupWrapper;
    use crate::group::integer::EG_Integer;
    use crate::instances::amortized::ff_haechi_am::IntegerHaechiAm;
    use crate::instances::amortized::traits::HaechiAmortized;
    use crate::instances::{BallotStatus, INITIAL_CONF};
    use crate::proofs::amortized::proof1::AmortizedProofScheme1;
    use crate::proofs::amortized::traits::AmortizedBallotProofScheme;
    use crate::proofs::amortized::BallotWitness;

    type Scheme<G> = AmortizedProofScheme1<G>;

    fn integration_test_with<G: GroupWrapper>(stream: bool) {
        let n = 3; // number of candidates
        let v = 5; // number of voters

        let proof_scheme = Scheme::<G>::new(n);
        let agg_len = proof_scheme.y_len() + 1;
        let election = IntegerHaechiAm::<G, Scheme<G>>::setup(
            env!("CARGO_PKG_VERSION").as_bytes(),
            b"manifest",
            proof_scheme,
        )
        .unwrap();

        let mut agg = vec![G::Scalar::ZERO; agg_len];
        let mut record =
            <IntegerHaechiAm<G, Scheme<G>> as HaechiAmortized<G>>::Record::with_capacity(v);
        let mut witnesses: Vec<BallotWitness<G>> = Vec::with_capacity(v);
        let mut confs = Vec::new();
        let mut prev_conf = [0u8; 32];

        for i in 0..v {
            let mut choices = vec![G::Scalar::ZERO; n];
            choices[i / n] = G::Scalar::ONE;

            let (com, blinder, id_hash, conf, y) =
                election.commit_ballot(&choices, &prev_conf).unwrap();
            election
                .cast(&mut agg, &blinder, &y, &com, &id_hash, &conf, &mut record)
                .unwrap();

            witnesses.push(BallotWitness::new(y, blinder));
            confs.push(conf);
            prev_conf = conf;
        }

        assert_eq!(record.len(), v);
        assert!(record.proof.is_none());

        let finalized = if stream {
            election.finalize_streaming(&mut record, || witnesses.iter().cloned().map(Ok))
        } else {
            election.finalize(&mut record, &witnesses)
        };
        if matches!(finalized, Err(HaechiError::ChallengeSpaceError)) {
            println!("Test stopped because of challenge space error");
            return;
        }
        finalized.unwrap();

        assert_eq!(record.proof.as_ref().unwrap().num_ballots(), v);
        assert!(election.verify_proof(&record).is_ok());
        assert!(election.verify_cast(&record).is_ok());

        let (tallied, tally_proof) = election.tally(&agg).unwrap();
        assert!(election.verify_tally(&record, &tallied, &tally_proof).is_ok());

        assert_eq!(tallied[0], G::Scalar::from(3 as u64)); // voters 0, 1, 2
        assert_eq!(tallied[1], G::Scalar::from(2 as u64)); // voters 3, 4

        for conf in confs {
            assert!(election.verify_conf_exists(&conf, &record).is_ok());
        }
        assert!(election.verify_conf_exists(&[0u8; 32], &record).is_err());
    }

    fn malformed_ballot_with<G: GroupWrapper>() {
        let n = 3;
        let v = 4;

        let proof_scheme = Scheme::<G>::new(n);
        let agg_len = proof_scheme.y_len() + 1;
        let election = IntegerHaechiAm::<G, Scheme<G>>::setup(
            env!("CARGO_PKG_VERSION").as_bytes(),
            b"manifest",
            proof_scheme,
        )
        .unwrap();

        let mut agg = vec![G::Scalar::ZERO; agg_len];
        let mut record =
            <IntegerHaechiAm<G, Scheme<G>> as HaechiAmortized<G>>::Record::with_capacity(v);
        let mut witnesses: Vec<BallotWitness<G>> = Vec::with_capacity(v);
        let mut prev_conf = [0u8; 32];

        for i in 0..v {
            let choices = if i == 2 {
                vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ONE]
            } else {
                let mut c = vec![G::Scalar::ZERO; n];
                c[i % n] = G::Scalar::ONE;
                c
            };

            let (com, blinder, id_hash, conf, y) =
                election.commit_ballot(&choices, &prev_conf).unwrap();
            election
                .cast(&mut agg, &blinder, &y, &com, &id_hash, &conf, &mut record)
                .unwrap();

            witnesses.push(BallotWitness::new(y, blinder));
            prev_conf = conf;
        }

        match election.finalize(&mut record, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };

        assert!(election.verify_proof(&record).is_err());
        assert!(election.verify_cast(&record).is_ok());

        let (tallied, tally_proof) = election.tally(&agg).unwrap();
        assert!(election.verify_tally(&record, &tallied, &tally_proof).is_ok());
    }

    #[test]
    fn integration_test() {
        integration_test_with::<EG_Integer>(false);
        integration_test_with::<EG_Integer>(true);
        malformed_ballot_with::<EG_Integer>();
    }

    /// A published challenged ballot sits in the record with its opening, outside the cast
    /// commitments: it is in the confirmation code chain but in neither the amortized proof
    /// nor the tally. A discarded one leaves no trace.
    fn cast_or_challenge_with<G: GroupWrapper>() {
        let n = 3;
        let proof_scheme = Scheme::<G>::new(n);
        let agg_len = proof_scheme.y_len() + 1;
        let election = IntegerHaechiAm::<G, Scheme<G>>::setup(
            env!("CARGO_PKG_VERSION").as_bytes(),
            b"manifest",
            proof_scheme,
        )
        .unwrap();

        let mut agg = vec![G::Scalar::ZERO; agg_len];
        let mut record = <IntegerHaechiAm<G, Scheme<G>> as HaechiAmortized<G>>::Record::new();
        let mut witnesses: Vec<BallotWitness<G>> = Vec::new();
        let mut prev_conf = INITIAL_CONF;
        let x = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ZERO];
        let mut cast_confs = Vec::new();
        let mut chal_confs = Vec::new();

        // cast, challenge + publish, challenge + discard, cast, challenge + publish
        for step in ["cast", "publish", "discard", "cast", "publish"] {
            let (com, blinder, id_hash, conf, y) = election.commit_ballot(&x, &prev_conf).unwrap();
            match step {
                "cast" => {
                    election.cast(&mut agg, &blinder, &y, &com, &id_hash, &conf, &mut record).unwrap();
                    witnesses.push(BallotWitness::new(y, blinder));
                    cast_confs.push(conf);
                    prev_conf = conf;
                }
                "publish" => {
                    election.publish(&x, &blinder, &y, &com, &id_hash, &conf, &mut record).unwrap();
                    chal_confs.push(conf);
                    prev_conf = conf;
                }
                _ => {
                    election.discard(blinder, y);
                    assert!(election.verify_conf_exists(&conf, &record).is_err());
                }
            }
        }

        assert_eq!(record.len(), 2);
        assert_eq!(record.challenged.len(), 2);
        assert_eq!(record.challenged[0].opening.aux.len(), n + 2);
        assert_eq!(record.entries().count(), 4);

        match election.finalize(&mut record, &witnesses) {
            Err(HaechiError::ChallengeSpaceError) => return,
            other => other.unwrap(),
        };

        assert!(election.verify_proof(&record).is_ok());
        assert!(election.verify_cast(&record).is_ok());
        assert!(election.verify_unique(&record).is_ok());
        assert!(election.verify_openings(&record).is_ok());
        assert!(election.verify_record(&record, 2).is_ok());
        assert!(election.verify_record(&record, 4).is_err());

        let (tallied, tally_proof) = election.tally(&agg).unwrap();
        assert_eq!(tallied[1], G::Scalar::from(2u64));
        assert!(election.verify_tally(&record, &tallied, &tally_proof).is_ok());

        for conf in &cast_confs {
            assert!(election.verify_conf(conf, BallotStatus::Cast, &record).is_ok());
            assert!(election.verify_conf(conf, BallotStatus::Challenged, &record).is_err());
        }
        for conf in &chal_confs {
            assert!(election.verify_conf(conf, BallotStatus::Challenged, &record).is_ok());
            assert!(election.verify_conf(conf, BallotStatus::Cast, &record).is_err());
        }

        // a tampered opening is caught, and so is a repeated identifier hash
        record.challenged[0].opening.randomness += G::Scalar::ONE;
        assert!(election.verify_openings(&record).is_err());
        record.challenged[1].id_hash = record.id_hashes[0];
        assert!(election.verify_unique(&record).is_err());
    }

    #[test]
    fn cast_or_challenge() {
        cast_or_challenge_with::<EG_Integer>();
    }
}
