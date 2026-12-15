use ff::derive::rand_core::OsRng;
use ff::Field;
use crate::group::{GroupWrapper, WGroupElement};
use crate::instances::{open_commitment, BallotOpening, BallotStatus, ElectionRecord, PublicParams, SerializableElectionRecord, INITIAL_CONF, NUM_GENERATORS};
use crate::proofs::{Proof, SerializableProof};
use crate::proofs::traits::BallotProofScheme;
use crate::proofs::tally::{TallyProofScheme, TallyScheme};
use crate::errors::HaechiError;
use crate::hash::{hash, parameter_hash, generator_hash, base_hash, identifier_hash};
use crate::traits::Haechi;
use crate::impl_haechi;

impl_haechi!(IntegerHaechi, BallotProofScheme, Proof, SerializableProof, TallyScheme, y_len);

#[cfg(test)]
mod tests {
    use ff::Field;
    use crate::errors::HaechiError::ChallengeSpaceError;
    use crate::group::GroupWrapper;
    use crate::group::integer::EG_Integer;
    use crate::instances::ff_haechi::IntegerHaechi;
    use crate::instances::{pack_selection_bits, BallotStatus, SerializableChallengedRecord, INITIAL_CONF, NUM_GENERATORS};
    use crate::proofs::SerializableProof;
    use crate::proofs::proof1::ProofScheme1;
    use crate::proofs::proof2::ProofScheme2;
    use crate::proofs::proof3::ProofScheme3;
    use crate::proofs::proof4::ProofScheme4;
    use crate::proofs::traits::BallotProofScheme;
    use crate::traits::Haechi;

    fn test_setup_with<G: GroupWrapper>() {
        let n = 3;
        let proof_scheme = ProofScheme1::<G>::new(n);

        let eg = IntegerHaechi::<G, ProofScheme1<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();
        assert_eq!(eg.pp.generators.len(), NUM_GENERATORS);
    }

    #[test]
    fn test_setup() {
        test_setup_with::<EG_Integer>();
    }

    fn test_vote_challenge_with<G: GroupWrapper>() {
        let n = 3;
        let proof_scheme = ProofScheme1::<G>::new(n);

        let eg = IntegerHaechi::<G, ProofScheme1<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        // Proof 1
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ZERO];
        let prev_conf = [0u8; 32];

        let vote_res = eg.vote(&choices, &prev_conf);
        if matches!(vote_res, Err(ChallengeSpaceError)) {
            println!("Test stopped because of challenge space error");
            return;
        }
        let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

        // assume the voter chose to challenge
        let chal_proof_1 = eg.challenge_prove(&choices, r, &y);

        // the voter verifies locally with their choices
        let chal_verify_res = eg.challenge_verify(&chal_proof_1.0, &chal_proof_1.1, &choices, &com, &id_hash, &prev_conf, &conf);
        assert!(chal_verify_res.is_ok());

        // Proof 2
        let proof_scheme = ProofScheme3::<G>::new(n, 3usize);
        let eg = IntegerHaechi::<G, ProofScheme3<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ONE + G::Scalar::ONE];
        let (com, r, proof, id_hash, conf, y) = eg.vote(&choices, &prev_conf).unwrap();

        let chal_proof_2 = eg.challenge_prove(&choices, r, &y);

        let chal_verify_res = eg.challenge_verify(&chal_proof_2.0, &chal_proof_2.1, &choices, &com, &id_hash, &prev_conf, &conf);
        assert!(chal_verify_res.is_ok());

        // should fail; using an invalid proof
        let chal_verify_res = eg.challenge_verify(&chal_proof_1.0, &chal_proof_1.1, &choices, &com, &id_hash, &prev_conf, &conf);
        assert!(chal_verify_res.is_err());
    }

    #[test]
    fn test_vote_challenge() {
        test_vote_challenge_with::<EG_Integer>();
    }

    fn test_vote_with<G: GroupWrapper>() {
        // the simplest case
        let n = 30;
        let proof_scheme = ProofScheme4::<G>::new(n, 2);

        let eg = IntegerHaechi::<G, ProofScheme4<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        // let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ZERO];
        let mut choices = vec![G::Scalar::ONE + G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        let prev_conf = [0u8; 32];

        let res = eg.vote(&choices, &prev_conf);

        assert!(res.is_ok());
        let (com, r, proof, id_hash, conf, y) = res.unwrap();
        let res = eg.proof_scheme.verify(&eg.pp.generators, &proof, &com);
        assert!(res.is_ok());
    }

    fn test_cast_with<G: GroupWrapper>() {
        let n = 3;
        let proof_scheme = ProofScheme1::<G>::new(n);

        let eg = IntegerHaechi::<G, ProofScheme1<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        // first voter: (0, 1, 0)
        let choices = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ZERO];
        let prev_conf = [0u8; 32];
        let vote_res = eg.vote(&choices, &prev_conf);
        if matches!(vote_res, Err(ChallengeSpaceError)) {
            println!("Test stopped because of challenge space error");
            return;
        }
        let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

        let mut agg = vec![G::Scalar::ZERO; 2 * n + 2 + 1];
        let mut records = Vec::new();
        eg.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();

        assert_eq!(agg[0], r);
        assert_eq!(agg[1], G::Scalar::ZERO);
        assert_eq!(agg[2], G::Scalar::ONE);
        assert_eq!(agg[3], G::Scalar::ZERO);

        assert_eq!(records.len(), 1);

        // second voter: (0, 0, 1)
        let choices = vec![G::Scalar::ZERO, G::Scalar::ZERO, G::Scalar::ONE];
        let prev_conf = records[0].conf;
        let vote_res = eg.vote(&choices, &prev_conf);
        if matches!(vote_res, Err(ChallengeSpaceError)) {
            println!("Test stopped because of challenge space error");
            return;
        }
        let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

        eg.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
        assert_eq!(agg[1], G::Scalar::ZERO);
        assert_eq!(agg[2], G::Scalar::ONE);
        assert_eq!(agg[3], G::Scalar::ONE);

        assert_eq!(records.len(), 2);
    }

    #[test]
    fn test_vote() {
        test_vote_with::<EG_Integer>();
        // test_cast_with::<EG_Integer>();
    }

    fn integration_test_with<G: GroupWrapper>() {
        let n = 3; // number of candidates
        let proof_scheme = ProofScheme1::<G>::new(n);

        let eg = IntegerHaechi::<G, ProofScheme1<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        let mut agg = vec![G::Scalar::ZERO; 2 * n + 2 + 1];
        let mut records = Vec::new();

        let v: usize = 5; // number of voters

        let mut prev_conf = [0u8; 32];

        let mut confs = Vec::new();
        for i in 0..v {
            let mut choices = vec![G::Scalar::ZERO, G::Scalar::ZERO, G::Scalar::ZERO];
            choices[i / n] = G::Scalar::ONE;

            let vote_res = eg.vote(&choices, &prev_conf);
            if matches!(vote_res, Err(ChallengeSpaceError)) {
                println!("Test stopped because of challenge space error");
                return;
            }
            let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

            eg.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();

            confs.push(conf);
            prev_conf = conf;
        }

        let (tallied, tally_proof) = eg.tally(&agg).unwrap();
        assert_eq!(tallied.len(), n);
        assert_eq!(tallied[0], G::Scalar::from(3 as u64)); // voter 0, 1, 2
        assert_eq!(tallied[1], G::Scalar::from(2 as u64)); // voter 3, 4

        let tallied_as_cast = eg.verify_tally(&records, &tallied, &tally_proof);
        assert!(tallied_as_cast.is_ok());

        // the aggregate randomness and the auxiliary values are not part of what is
        // published, and a tally that is not the committed one is rejected
        let mut wrong = tallied.clone();
        wrong[0] += G::Scalar::ONE;
        assert!(eg.verify_tally(&records, &wrong, &tally_proof).is_err());

        let cast_as_intended = eg.verify_cast(&records);
        assert!(cast_as_intended.is_ok());

        for conf in confs {
            let conf_exists= eg.verify_conf_exists(&conf, &records);
            assert!(conf_exists.is_ok());
        }

        let not_valid_conf = [0u8; 32];
        let conf_exists= eg.verify_conf_exists(&not_valid_conf, &records);
        assert!(conf_exists.is_err());
    }

    #[test]
    fn integration_test() {
        integration_test_with::<EG_Integer>();
    }

    /// The tally of a rule other than Pi_1: the layout has to line up with what the scheme
    /// actually commits to, so this runs a small election end to end and checks the totals.
    fn tally_of_rule_with<G: GroupWrapper, P: BallotProofScheme<G>>(
        eg: &IntegerHaechi<G, P>,
        ballots: &Vec<Vec<G::Scalar>>,
    ) -> Option<Vec<G::Scalar>> {
        let layout = eg.proof_scheme.tally_layout();

        let mut agg = vec![G::Scalar::ZERO; layout.y_len() + 1];
        let mut records = Vec::new();
        let mut prev_conf = [0u8; 32];

        for choices in ballots {
            let vote_res = eg.vote(choices, &prev_conf);
            if matches!(vote_res, Err(ChallengeSpaceError)) {
                println!("Test stopped because of challenge space error");
                return None;
            }
            let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

            // the committed vector is exactly the length the tally layout assumes
            assert_eq!(y.len(), layout.y_len());

            eg.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
            prev_conf = conf;
        }

        let (tally, tally_proof) = eg.tally(&agg).unwrap();
        assert!(eg.verify_tally(&records, &tally, &tally_proof).is_ok());

        let mut wrong = tally.clone();
        wrong[0] += G::Scalar::ONE;
        assert!(eg.verify_tally(&records, &wrong, &tally_proof).is_err());

        Some(tally)
    }

    fn scalars<G: GroupWrapper>(values: &[u64]) -> Vec<G::Scalar> {
        values.iter().map(|&v| G::Scalar::from(v)).collect()
    }

    fn tally_rules_with<G: GroupWrapper>() {
        let n = 3;

        // Pi_2: select up to k = 2. The k dummy options are committed to but stay hidden.
        let eg = IntegerHaechi::<G, ProofScheme2<G>>::setup(
            env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", ProofScheme2::<G>::new(n, 2)).unwrap();
        let ballots = vec![scalars::<G>(&[1, 1, 0]), scalars::<G>(&[0, 1, 0])];
        if let Some(tally) = tally_of_rule_with(&eg, &ballots) {
            assert_eq!(tally, scalars::<G>(&[1, 2, 0]));
        }

        // Pi_3: cumulative, spend all k = 3. The tally is the per-candidate total, not the
        // bits it is decomposed into.
        let eg = IntegerHaechi::<G, ProofScheme3<G>>::setup(
            env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", ProofScheme3::<G>::new(n, 3)).unwrap();
        let ballots = vec![scalars::<G>(&[3, 0, 0]), scalars::<G>(&[1, 2, 0])];
        if let Some(tally) = tally_of_rule_with(&eg, &ballots) {
            assert_eq!(tally, scalars::<G>(&[4, 2, 0]));
        }

        // Pi_4: cumulative, up to k = 3, so one dummy option absorbs the remainder and is
        // left out of the tally.
        let eg = IntegerHaechi::<G, ProofScheme4<G>>::setup(
            env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", ProofScheme4::<G>::new(n, 3)).unwrap();
        let ballots = vec![scalars::<G>(&[2, 0, 0]), scalars::<G>(&[1, 1, 0])];
        if let Some(tally) = tally_of_rule_with(&eg, &ballots) {
            assert_eq!(tally, scalars::<G>(&[3, 1, 0]));
        }
    }

    #[test]
    fn tally_rules() {
        tally_rules_with::<EG_Integer>();
    }

    /// Cast-or-challenge end to end: a published challenged ballot is in the record with
    /// its opening and is not counted, a discarded one leaves no trace, and the record
    /// verifications accept the honest record and reject tampered ones.
    fn cast_or_challenge_with<G: GroupWrapper>() {
        let n = 3;
        let proof_scheme = ProofScheme1::<G>::new(n);
        let agg_len = 2 * n + 3;
        let eg = IntegerHaechi::<G, ProofScheme1<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        let mut agg = vec![G::Scalar::ZERO; agg_len];
        let mut records = Vec::new();
        let mut prev_conf = INITIAL_CONF;
        let x = vec![G::Scalar::ZERO, G::Scalar::ONE, G::Scalar::ZERO];

        // challenged and published
        let (com, r, proof, id_hash, conf, y) = eg.vote(&x, &prev_conf).unwrap();
        let (sigma, aux) = eg.challenge_prove(&x, r, &y);
        assert!(eg.challenge_verify(&sigma, &aux, &x, &com, &id_hash, &prev_conf, &conf).is_ok());
        // a code that is not the one of this commitment is rejected
        assert!(eg.challenge_verify(&sigma, &aux, &x, &com, &id_hash, &prev_conf, &[7u8; 32]).is_err());
        // so is an opening to other selections
        let other = vec![G::Scalar::ONE, G::Scalar::ZERO, G::Scalar::ZERO];
        assert!(eg.challenge_verify(&sigma, &aux, &other, &com, &id_hash, &prev_conf, &conf).is_err());
        eg.publish(&x, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
        let chal_conf = conf;
        prev_conf = chal_conf;

        // challenged and discarded: the chain continues from the last recorded entry
        let (_, r, proof, _, discarded_conf, y) = eg.vote(&x, &prev_conf).unwrap();
        eg.discard(r, y, proof);

        // two cast ballots
        let mut cast_confs = Vec::new();
        for _ in 0..2 {
            let (com, r, proof, id_hash, conf, y) = eg.vote(&x, &prev_conf).unwrap();
            eg.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
            cast_confs.push(conf);
            prev_conf = conf;
        }

        assert_eq!(records.len(), 3);
        assert_eq!(records[0].status(), BallotStatus::Challenged);
        assert_eq!(records[1].status(), BallotStatus::Cast);
        // the published opening holds the auxiliary values only, without zero extension
        assert_eq!(records[0].opening().unwrap().aux.len(), n + 2);

        assert!(eg.verify_cast(&records).is_ok());
        assert!(eg.verify_proof(&records).is_ok());
        assert!(eg.verify_unique(&records).is_ok());
        assert!(eg.verify_openings(&records).is_ok());
        assert!(eg.verify_record(&records, 2).is_ok());
        assert!(eg.verify_record(&records, 3).is_err());

        // the challenged ballot is not counted
        let (tallied, tally_proof) = eg.tally(&agg).unwrap();
        assert_eq!(tallied[1], G::Scalar::from(2u64));
        assert!(eg.verify_tally(&records, &tallied, &tally_proof).is_ok());

        // confirmation codes are found under the right status only
        assert!(eg.verify_conf(&chal_conf, BallotStatus::Challenged, &records).is_ok());
        assert!(eg.verify_conf(&chal_conf, BallotStatus::Cast, &records).is_err());
        for conf in &cast_confs {
            assert!(eg.verify_conf(conf, BallotStatus::Cast, &records).is_ok());
            assert!(eg.verify_conf(conf, BallotStatus::Challenged, &records).is_err());
        }
        assert!(eg.verify_conf_exists(&discarded_conf, &records).is_err());

        // a tampered opening is caught, and so is a ballot recorded as both challenged
        // and cast, by its repeated identifier hash
        records[0].opening.as_mut().unwrap().randomness += G::Scalar::ONE;
        assert!(eg.verify_openings(&records).is_err());
        records[1].id_hash = records[0].id_hash;
        assert!(eg.verify_unique(&records).is_err());
    }

    #[test]
    fn cast_or_challenge() {
        cast_or_challenge_with::<EG_Integer>();
    }

    /// Serialized size of a published challenged ballot for 100 candidates: the cast
    /// record (7,688 B), bit-packed selections (13 B), n + 2 auxiliary scalars (3,264 B)
    /// and the randomness (32 B), plus two 8-byte length prefixes.
    #[test]
    fn challenged_record_size() {
        type G = EG_Integer;
        let n = 100;
        let eg = IntegerHaechi::<G, ProofScheme1<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", ProofScheme1::<G>::new(n)).unwrap();

        let mut x = vec![<G as GroupWrapper>::Scalar::ZERO; n];
        x[41] = <G as GroupWrapper>::Scalar::ONE;
        let (com, r, proof, id_hash, conf, y) = eg.vote(&x, &INITIAL_CONF).unwrap();

        let mut records = Vec::new();
        eg.publish(&x, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
        assert!(eg.verify_openings(&records).is_ok());

        let rec = &records[0];
        let opening = rec.opening().unwrap();
        let ser = SerializableChallengedRecord::new(
            G::ge_to_serde(&rec.com),
            SerializableProof::<G>::from(&rec.proof),
            rec.id_hash,
            rec.conf,
            pack_selection_bits(&opening.selections).unwrap(),
            opening.aux.clone(),
            opening.randomness,
        );
        assert_eq!(bincode::serialize(&ser).unwrap().len(), 7688 + (8 + 13) + (8 + 102 * 32) + 32);
    }
}
