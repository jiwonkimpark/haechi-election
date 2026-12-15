use criterion::{criterion_group, criterion_main, BenchmarkGroup, Criterion, Throughput};
use haechi::traits::Haechi;
use ff::Field;
use haechi::errors::HaechiError;
use haechi::group::GroupWrapper;
use haechi::group::elliptic::{P256, P384};
use haechi::group::integer::EG_Integer;
use haechi::instances::ec_haechi::ECHaechi;
use haechi::instances::ff_haechi::IntegerHaechi;
use haechi::instances::SerializableElectionRecord;
use haechi::proofs::compressed::proof1::CompressedProofScheme1;
use haechi::proofs::compressed::proof3::CompressedProofScheme3;
use haechi::proofs::compressed::proof2::CompressedProofScheme2;
use haechi::proofs::compressed::proof4::CompressedProofScheme4;
use haechi::proofs::compressed::SerializableCompressedProof;
use haechi::proofs::compressed::traits::CompressedBallotProofScheme;
use haechi::proofs::proof1::ProofScheme1;
use haechi::proofs::proof3::ProofScheme3;
use haechi::proofs::proof2::ProofScheme2;
use haechi::proofs::proof4::ProofScheme4;
use haechi::proofs::SerializableProof;
use haechi::proofs::traits::BallotProofScheme;

const NUM_CANDIDATES: [usize; 1] = [100];

/// Selection limits `k` to measure, for the rules that take one (Pi_2, Pi_3, Pi_4).
/// Pi_1 has no `k`, so it is always measured once.
///
/// EDIT THIS ARRAY to sweep. One entry reproduces the current numbers; several entries run
/// every k-taking rule once per entry:
///
/// ```text
/// const SELECTION_LIMITS: [usize; 1] = [1];          // default
/// const SELECTION_LIMITS: [usize; 4] = [1, 2, 3, 5]; // sweep
/// ```
///
/// `k` is the knob that moves the *compressed* proof size, and it moves it in steps rather
/// than smoothly. The proof carries one pair of group elements per folding round, and the
/// round count is `log2(padded_y_len + 1) - 1`, where the committed vector `y` is zero-
/// padded up to the next `2^j - 1`. At n = 100 and k = 1 all four rules land in the same
/// 255-entry bucket, so they report byte-identical sizes; k = 2 pushes Pi_3 and Pi_4 into
/// the next bucket (+2 group elements), while Pi_2 needs k >= 28 to get there. Sweeping k
/// is the only way to see the rules separate.
const SELECTION_LIMITS: [usize; 1] = [1];

fn bench_elliptic_proof1_prover<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = CompressedProofScheme1::<G>::new(n);

        // for the simplest rule: choose one candidate and give 0 to other candidates
        let mut choices = vec![G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        bench_elliptic_prover_time_and_size(c, n, None, proof_scheme, &choices)
    }
}

fn bench_elliptic_proof2_prover<G: GroupWrapper>(c: &mut Criterion, k: usize) {
    for n in NUM_CANDIDATES {
        if k > n {
            println!("skipping Pi_2: k = {} exceeds the {} candidates", k, n);
            continue;
        }
        let proof_scheme = CompressedProofScheme2::<G>::new(n, k);

        // each selection must be either 0 or 1
        // and the sum of selections must be less than or equal to k,
        // so a voter using their full allowance selects k candidates
        let mut choices = vec![G::Scalar::ONE; k];
        choices.extend(vec![G::Scalar::ZERO; n - k]);
        bench_elliptic_prover_time_and_size(c, n, Some(k), proof_scheme, &choices)
    }
}

fn bench_elliptic_proof3_prover<G: GroupWrapper>(c: &mut Criterion, k: usize) {
    for n in NUM_CANDIDATES {
        let proof_scheme = CompressedProofScheme3::<G>::new(n, k);

        // each selection must be in range {0, ..., k}
        // and the sum of selections must be exactly k, so all k votes go to one candidate
        let mut choices = vec![G::Scalar::from(k as u64)];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        bench_elliptic_prover_time_and_size(c, n, Some(k), proof_scheme, &choices)
    }
}

fn bench_elliptic_proof4_prover<G: GroupWrapper>(c: &mut Criterion, k: usize) {
    for n in NUM_CANDIDATES {
        let proof_scheme = CompressedProofScheme4::<G>::new(n, k);

        // each selection must be in range {0, ..., k}
        // and the sum of selections must be less than or equal to k
        let mut choices = vec![G::Scalar::from(k as u64)];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        bench_elliptic_prover_time_and_size(c, n, Some(k), proof_scheme, &choices)
    }
}

fn bench_integer_proof1_prover<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme1::<G>::new(n);

        // for the simplest rule: choose one candidate and give 0 to other candidates
        let mut choices = vec![G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        bench_integer_prover_time_and_size(c, n, proof_scheme, &choices)
    }
}

fn bench_integer_proof2_prover<G: GroupWrapper>(c: &mut Criterion, k: usize) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme2::<G>::new(n, 1);

        // each selection must be either 0 or 1
        // and the sum of selections must be less than or equal to k
        let mut choices = vec![G::Scalar::ONE; k];
        choices.extend(vec![G::Scalar::ZERO; n - k]);

        bench_integer_prover_time_and_size(c, n, proof_scheme, &choices);
    }
}

fn bench_integer_proof3_prover<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme3::<G>::new(n, 1);
        // Most common rule: you can choose up to 1
        // Meaning, you may choose no candidate
        let choices = vec![G::Scalar::ZERO; n];
        bench_integer_prover_time_and_size(c, n, proof_scheme, &choices)
    }

}

fn bench_integer_proof4_prover<G: GroupWrapper>(c: &mut Criterion, k: usize) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme4::<G>::new(n, k);

        // each selection must be in range {0, ..., k}
        // and the sum of selections must be less than or equal to k
        let mut choices = vec![G::Scalar::from((k) as u64)];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);

        bench_integer_prover_time_and_size(c, n, proof_scheme, &choices);
    }
}


fn bench_elliptic_prover_time_and_size<'a, G, P>(
    c: &mut Criterion,
    n: usize,
    k: Option<usize>,
    proof_scheme: P,
    choices: &Vec<G::Scalar>,
)
where
    G: GroupWrapper,
    P: CompressedBallotProofScheme<G>
{
    // `k` belongs in the benchmark id: without it a sweep reuses one id per scheme, and
    // criterion reads the later runs as re-measurements of the earlier ones.
    let case = match k {
        Some(k) => format!("num cands = {}, k = {}", n, k),
        None => format!("num cands = {}", n),
    };

    let mut group = c.benchmark_group(format!("elliptic curve scheme {} proving {}", std::any::type_name::<G>(), std::any::type_name::<P>()));
    let election = ECHaechi::<G, P>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

    let prev_conf = [0u8; 32];

    // benchmark the prover time
    group.bench_function(&case, |b| {
        b.iter(|| {
            election.vote(choices, &prev_conf)
        })
    });

    let vote_res = election.vote(choices, &prev_conf);
    if matches!(vote_res, Err(HaechiError::ChallengeSpaceError)) {
        println!("Test stopped because of challenge space error");
        return;
    }

    let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

    // get the proof size
    let ser_com = G::ge_to_serde(&com);
    let ser_proof = SerializableCompressedProof::<G>::new_from(&proof);
    let encoded = bincode::serialize(&ser_proof).unwrap();
    let size_in_bytes = encoded.len(); // This is the size of the data
    println!("{}, {}, proof = {} bytes", std::any::type_name::<P>(), case, size_in_bytes);
    let ser_record = SerializableElectionRecord::<G::SerdeGE, SerializableCompressedProof<G>, [u8; 32]>::new(ser_com, ser_proof, id_hash, conf);
    let encoded: Vec<u8> = bincode::serialize(&ser_record).unwrap();
    let size_in_bytes = encoded.len(); // This is the size of the data
    println!("{}, {}, ballot = {} bytes", std::any::type_name::<P>(), case, size_in_bytes);
}

fn bench_integer_prover_time_and_size<'a, G, P>(
    c: &mut Criterion,
    n: usize,
    proof_scheme: P,
    choices: &Vec<G::Scalar>,
)
where
    G: GroupWrapper,
    P: BallotProofScheme<G>
{
    let mut group = c.benchmark_group(format!("elliptic curve scheme {} proving {}", std::any::type_name::<G>(), std::any::type_name::<P>()));
    let election = IntegerHaechi::<G, P>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

    let prev_conf = [0u8; 32];

    // benchmark the prover time
    group.bench_function(&format!("num cands = {}", n), |b| {
        b.iter(|| {
            election.vote(choices, &prev_conf)
        })
    });

    let vote_res = election.vote(choices, &prev_conf);
    if matches!(vote_res, Err(HaechiError::ChallengeSpaceError)) {
        println!("Test stopped because of challenge space error");
        return;
    }

    let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

    // get the proof size
    let ser_com = G::ge_to_serde(&com);
    let ser_proof = SerializableProof::<G>::from(&proof);
    let encoded = bincode::serialize(&ser_proof).unwrap();
    let size_in_bytes = encoded.len(); // This is the size of the data
    println!("{}, n = {}, proof = {} bytes", std::any::type_name::<P>(), n, size_in_bytes);
    let ser_record = SerializableElectionRecord::<G::SerdeGE, SerializableProof<G>, [u8; 32]>::new(ser_com, ser_proof, id_hash, conf);
    let encoded: Vec<u8> = bincode::serialize(&ser_record).unwrap();
    let size_in_bytes = encoded.len(); // This is the size of the data
    println!("{}, n = {}, ballot = {} bytes", std::any::type_name::<P>(), n, size_in_bytes);
}

fn bench_elliptic_proof1_verify<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = CompressedProofScheme1::<G>::new(n);

        // for the simplest rule: choose one candidate and give 0 to other candidates
        let mut choices = vec![G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        let election = ECHaechi::<G, CompressedProofScheme1::<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        bench_elliptic_verify_with(c, election, &choices, n)
    }
}

fn bench_elliptic_proof2_verify<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = CompressedProofScheme2::<G>::new(n, 2);

        let mut choices = vec![G::Scalar::ONE, G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 2]);
        let election = ECHaechi::<G, CompressedProofScheme2::<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        bench_elliptic_verify_with(c, election, &choices, n)
    }
}

fn bench_elliptic_proof3_verify<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = CompressedProofScheme3::<G>::new(n, 1);

        // for the simplest rule: choose one candidate and give 0 to other candidates
        let mut choices = vec![G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        let election = ECHaechi::<G, CompressedProofScheme3::<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        bench_elliptic_verify_with(c, election, &choices, n)
    }
}

fn bench_elliptic_proof4_verify<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = CompressedProofScheme4::<G>::new(n, 3);

        let mut choices = vec![G::Scalar::ONE+ G::Scalar::ONE+ G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        let election = ECHaechi::<G, CompressedProofScheme4::<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        bench_elliptic_verify_with(c, election, &choices, n)
    }
}

fn bench_integer_proof1_verify<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme1::<G>::new(n);

        // for the simplest rule: choose one candidate and give 0 to other candidates
        let mut choices = vec![G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        let election = IntegerHaechi::<G, ProofScheme1::<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        bench_integer_verify_with(c, election, &choices, n)
    }
}

fn bench_integer_proof3_verify<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme3::<G>::new(n, 1);

        // up to 1
        let mut choices = vec![G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        let election = IntegerHaechi::<G, ProofScheme3::<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        bench_integer_verify_with(c, election, &choices, n)
    }
}

fn bench_integer_proof2_verify<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme2::<G>::new(n, 3);

        // up to 1
        let mut choices = vec![G::Scalar::ONE, G::Scalar::ONE, G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 3]);
        let election = IntegerHaechi::<G, ProofScheme2::<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        bench_integer_verify_with(c, election, &choices, n)
    }
}

fn bench_integer_proof4_verify<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme4::<G>::new(n, 3);

        // up to 1
        let mut choices = vec![G::Scalar::ONE + G::Scalar::ONE + G::Scalar::ONE];
        choices.extend(vec![G::Scalar::ZERO; n - 1]);
        let election = IntegerHaechi::<G, ProofScheme4::<G>>::setup(env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        bench_integer_verify_with(c, election, &choices, n)
    }
}

fn bench_elliptic_verify_with<G: GroupWrapper, P: CompressedBallotProofScheme<G>>(c: &mut Criterion, election: ECHaechi<G, P>, choices: &Vec<G::Scalar>, n: usize) {
    let mut group = c.benchmark_group(format!("elliptic curve scheme {} verifying num_cands: {}", std::any::type_name::<G>(), n));

    let prev_conf = [0u8; 32];
    let vote_res =  election.vote(choices, &prev_conf);
    if matches!(vote_res, Err(HaechiError::ChallengeSpaceError)) {
        println!("Test stopped because of challenge space error");
        return;
    }

    let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

    group.bench_function(&format!("num cands = {}", n), |b| {
        b.iter(|| {
            let res = election.proof_scheme.verify(&election.pp.generators, &proof, &com);
            assert!(res.is_ok());
        })
    });
}

fn bench_integer_verify_with<G: GroupWrapper, P: BallotProofScheme<G>>(c: &mut Criterion, election: IntegerHaechi<G, P>, choices: &Vec<G::Scalar>, n: usize) {
    let mut group = c.benchmark_group(format!("elliptic curve scheme {} verifying num_cands: {}", std::any::type_name::<G>(), n));

    let prev_conf = [0u8; 32];
    let vote_res =  election.vote(choices, &prev_conf);
    if matches!(vote_res, Err(HaechiError::ChallengeSpaceError)) {
        println!("Test stopped because of challenge space error");
        return;
    }

    let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();

    group.bench_function(&format!("num cands = {}", n), |b| {
        b.iter(|| {
            let res = election.proof_scheme.verify(&election.pp.generators, &proof, &com);
            assert!(res.is_ok());
        })
    });
}

fn bench_elliptic_prove(c: &mut Criterion) {
    // proof metrics for P256
    bench_elliptic_prove_with::<P256>(c);

    // proof metrics for P384
    bench_elliptic_prove_with::<P384>(c);
}

/// Every rule at every `k` in `SELECTION_LIMITS`. Pi_1 takes no `k`, so it runs once.
fn bench_elliptic_prove_with<G: GroupWrapper>(c: &mut Criterion) {
    bench_elliptic_proof1_prover::<G>(c);

    for k in SELECTION_LIMITS {
        bench_elliptic_proof2_prover::<G>(c, k);
        bench_elliptic_proof3_prover::<G>(c, k);
        bench_elliptic_proof4_prover::<G>(c, k);
    }
}

fn bench_integer_prove(c: &mut Criterion) {
    bench_integer_proof1_prover::<EG_Integer>(c);
    bench_integer_proof2_prover::<EG_Integer>(c, 2);
    bench_integer_proof3_prover::<EG_Integer>(c);
    bench_integer_proof4_prover::<EG_Integer>(c, 2);
}

fn bench_elliptic_verify(c: &mut Criterion) {
    bench_elliptic_proof1_verify::<P256>(c);
    bench_elliptic_proof2_verify::<P256>(c);
    bench_elliptic_proof3_verify::<P256>(c);
    bench_elliptic_proof4_verify::<P256>(c);


    bench_elliptic_proof1_verify::<P384>(c);
    bench_elliptic_proof2_verify::<P384>(c);
    bench_elliptic_proof3_verify::<P384>(c);
    bench_elliptic_proof4_verify::<P384>(c);
}


fn bench_integer_verify(c: &mut Criterion) {
    bench_integer_proof1_verify::<EG_Integer>(c);
    bench_integer_proof2_verify::<EG_Integer>(c);
    bench_integer_proof3_verify::<EG_Integer>(c);
    bench_integer_proof4_verify::<EG_Integer>(c);
}


/// Pi_Tally, the proof that the announced tally opens the aggregate commitment. It replaces
/// the aggregate opening (the aggregate randomness and the auxiliary values) that the device
/// used to publish, and there is exactly one per election, so its size is a fixed cost on top
/// of the record rather than a per-ballot one.
const TALLY_BALLOTS: usize = 10;

fn one_hot<G: GroupWrapper>(n: usize, pick: usize) -> Vec<G::Scalar> {
    let mut choices = vec![G::Scalar::ZERO; n];
    choices[pick % n] = G::Scalar::ONE;
    choices
}

fn bench_elliptic_tally_with<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = CompressedProofScheme1::<G>::new(n);
        let agg_len = proof_scheme.y_len() + 1;
        let election = ECHaechi::<G, CompressedProofScheme1<G>>::setup(
            env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        let mut agg = vec![G::Scalar::ZERO; agg_len];
        let mut records = Vec::new();
        let mut prev_conf = [0u8; 32];

        for i in 0..TALLY_BALLOTS {
            let (com, r, proof, id_hash, conf, y) =
                election.vote(&one_hot::<G>(n, i), &prev_conf).unwrap();
            election.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
            prev_conf = conf;
        }

        let (votes, tally_proof) = election.tally(&agg).unwrap();
        assert!(election.verify_tally(&records, &votes, &tally_proof).is_ok());

        let encoded = bincode::serialize(&election.ser_tally_proof(&tally_proof)).unwrap();
        println!("compressed tally proof, {}, num cands = {}, {} group elements, {} bytes",
                 std::any::type_name::<G>(), n, 1 + 2 * tally_proof.ABs.len(), encoded.len());

        let mut group = c.benchmark_group(
            format!("compressed tally {} num_cands: {}", std::any::type_name::<G>(), n));
        group.bench_function("prove", |b| b.iter(|| election.tally(&agg).unwrap()));
        group.bench_function("verify", |b| {
            b.iter(|| assert!(election.verify_tally(&records, &votes, &tally_proof).is_ok()))
        });
    }
}

fn bench_integer_tally_with<G: GroupWrapper>(c: &mut Criterion) {
    for n in NUM_CANDIDATES {
        let proof_scheme = ProofScheme1::<G>::new(n);
        let election = IntegerHaechi::<G, ProofScheme1<G>>::setup(
            env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", proof_scheme).unwrap();

        let mut agg = vec![G::Scalar::ZERO; 2 * n + 2 + 1];
        let mut records = Vec::new();
        let mut prev_conf = [0u8; 32];

        for i in 0..TALLY_BALLOTS {
            let (com, r, proof, id_hash, conf, y) =
                election.vote(&one_hot::<G>(n, i), &prev_conf).unwrap();
            election.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
            prev_conf = conf;
        }

        let (votes, tally_proof) = election.tally(&agg).unwrap();
        assert!(election.verify_tally(&records, &votes, &tally_proof).is_ok());

        let encoded = bincode::serialize(&election.ser_tally_proof(&tally_proof)).unwrap();
        println!("tally proof, {}, num cands = {}, 1 group element, {} scalars, {} bytes",
                 std::any::type_name::<G>(), n, tally_proof.z.len() + 1, encoded.len());

        let mut group = c.benchmark_group(
            format!("tally {} num_cands: {}", std::any::type_name::<G>(), n));
        group.bench_function("prove", |b| b.iter(|| election.tally(&agg).unwrap()));
        group.bench_function("verify", |b| {
            b.iter(|| assert!(election.verify_tally(&records, &votes, &tally_proof).is_ok()))
        });
    }
}

/// Tally-proof size for the rules other than Pi_1. Under Pi_2 the tally is still a prefix of
/// the committed vector (the dummy options stay hidden), so the proof only answers for the
/// hidden suffix. Under Pi_3/Pi_4 the committed vector holds bits, so nothing of it is public
/// and the proof answers for all of it plus the opening `u` of the folded tally form.
fn report_integer_tally_size<G: GroupWrapper, P: BallotProofScheme<G>>(
    label: &str,
    election: &IntegerHaechi<G, P>,
    choices: &Vec<G::Scalar>,
) {
    let layout = election.proof_scheme.tally_layout();
    let mut agg = vec![G::Scalar::ZERO; layout.y_len() + 1];
    let mut records = Vec::new();
    let mut prev_conf = [0u8; 32];

    for _ in 0..TALLY_BALLOTS {
        let vote_res = election.vote(choices, &prev_conf);
        if matches!(vote_res, Err(HaechiError::ChallengeSpaceError)) {
            println!("{}: skipped, challenge space error", label);
            return;
        }
        let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();
        election.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
        prev_conf = conf;
    }

    let (tally, tally_proof) = election.tally(&agg).unwrap();
    assert!(election.verify_tally(&records, &tally, &tally_proof).is_ok());

    let encoded = bincode::serialize(&election.ser_tally_proof(&tally_proof)).unwrap();
    println!("tally proof, {}, |y| = {}, tally = {} values, 1 group element, {} scalars, {} bytes",
             label, layout.y_len(), tally.len(),
             tally_proof.z.len() + 1 + tally_proof.u.iter().count(), encoded.len());
}

fn report_elliptic_tally_size<G: GroupWrapper, P: CompressedBallotProofScheme<G>>(
    label: &str,
    election: &ECHaechi<G, P>,
    choices: &Vec<G::Scalar>,
) {
    let layout = election.proof_scheme.tally_layout();
    let mut agg = vec![G::Scalar::ZERO; layout.extended_y_len() + 1];
    let mut records = Vec::new();
    let mut prev_conf = [0u8; 32];

    for _ in 0..TALLY_BALLOTS {
        let vote_res = election.vote(choices, &prev_conf);
        if matches!(vote_res, Err(HaechiError::ChallengeSpaceError)) {
            println!("{}: skipped, challenge space error", label);
            return;
        }
        let (com, r, proof, id_hash, conf, y) = vote_res.unwrap();
        election.cast(&mut agg, &r, &y, &com, proof, &id_hash, &conf, &mut records).unwrap();
        prev_conf = conf;
    }

    let (tally, tally_proof) = election.tally(&agg).unwrap();
    assert!(election.verify_tally(&records, &tally, &tally_proof).is_ok());

    let encoded = bincode::serialize(&election.ser_tally_proof(&tally_proof)).unwrap();
    println!("compressed tally proof, {}, |y| = {}, tally = {} values, {} group elements, {} bytes",
             label, layout.y_len(), tally.len(), 1 + 2 * tally_proof.ABs.len(), encoded.len());
}

/// One ballot per rule at `n` candidates: Pi_2 selects `k` candidates, Pi_3 spends all `k` on
/// the first candidate, Pi_4 does the same but may spend less.
fn rule_ballots<G: GroupWrapper>(n: usize, k: usize) -> (Vec<G::Scalar>, Vec<G::Scalar>) {
    let mut approve_k = vec![G::Scalar::ONE; k];
    approve_k.extend(vec![G::Scalar::ZERO; n - k]);

    let mut cumulative = vec![G::Scalar::from(k as u64)];
    cumulative.extend(vec![G::Scalar::ZERO; n - 1]);

    (approve_k, cumulative)
}

fn bench_tally_rules(c: &mut Criterion) {
    let _ = c;
    let n = NUM_CANDIDATES[0];
    let k = 3;
    let (approve_k, cumulative) = rule_ballots::<EG_Integer>(n, k);

    let election = IntegerHaechi::<EG_Integer, ProofScheme2<EG_Integer>>::setup(
        env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", ProofScheme2::new(n, k)).unwrap();
    report_integer_tally_size("EG_Integer Pi_2", &election, &approve_k);

    let election = IntegerHaechi::<EG_Integer, ProofScheme3<EG_Integer>>::setup(
        env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", ProofScheme3::new(n, k)).unwrap();
    report_integer_tally_size("EG_Integer Pi_3", &election, &cumulative);

    let election = IntegerHaechi::<EG_Integer, ProofScheme4<EG_Integer>>::setup(
        env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", ProofScheme4::new(n, k)).unwrap();
    report_integer_tally_size("EG_Integer Pi_4", &election, &cumulative);

    bench_elliptic_tally_rules::<P256>(n, k);
    bench_elliptic_tally_rules::<P384>(n, k);
}

fn bench_elliptic_tally_rules<G: GroupWrapper>(n: usize, k: usize) {
    let (approve_k, cumulative) = rule_ballots::<G>(n, k);
    let name = std::any::type_name::<G>();

    let election = ECHaechi::<G, CompressedProofScheme2<G>>::setup(
        env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", CompressedProofScheme2::new(n, k)).unwrap();
    report_elliptic_tally_size(&format!("{} Pi_2", name), &election, &approve_k);

    let election = ECHaechi::<G, CompressedProofScheme3<G>>::setup(
        env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", CompressedProofScheme3::new(n, k)).unwrap();
    report_elliptic_tally_size(&format!("{} Pi_3", name), &election, &cumulative);

    let election = ECHaechi::<G, CompressedProofScheme4<G>>::setup(
        env!("CARGO_PKG_VERSION").as_bytes(), b"manifest", CompressedProofScheme4::new(n, k)).unwrap();
    report_elliptic_tally_size(&format!("{} Pi_4", name), &election, &cumulative);
}

fn bench_tally(c: &mut Criterion) {
    bench_integer_tally_with::<EG_Integer>(c);
    bench_elliptic_tally_with::<P256>(c);
    bench_elliptic_tally_with::<P384>(c);
    bench_tally_rules(c);
}

criterion_group!(
    benches,
    bench_elliptic_prove,
    bench_integer_prove,
    bench_elliptic_verify,
    bench_integer_verify,
    bench_tally,
);
criterion_main!(benches);
