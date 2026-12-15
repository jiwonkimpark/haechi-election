use criterion::{criterion_group, criterion_main, Criterion};
use ff::derive::rand_core::OsRng;
use ff::Field;
use haechi::errors::HaechiError;
use haechi::group::elliptic::{P256, P384};
use haechi::group::integer::EG_Integer;
use haechi::group::GroupWrapper;
use haechi::instances::NUM_GENERATORS;
use haechi::proofs::amortized::proof1::AmortizedProofScheme1;
use haechi::proofs::amortized::traits::AmortizedBallotProofScheme;
use haechi::proofs::amortized::{BallotWitness, SerializableAmortizedProof};
use haechi::proofs::compressed::amortized::proof1::AmortizedCompressedProofScheme1;
use haechi::proofs::compressed::amortized::traits::AmortizedCompressedBallotProofScheme;
use haechi::proofs::compressed::amortized::SerializableAmortizedCompressedProof;

/// Candidate counts to sweep, matching the per-ballot columns of Table 2.
const NUM_CANDIDATES: [usize; 5] = [10, 30, 50, 100, 150];

/// Ballot counts to measure. Proof size and prover time are both exactly linear in `m`,
/// so the 1M-voter figures in the paper are read off by extrapolation from these.
const NUM_VOTERS: [usize; 3] = [100, 1_000, 10_000];

/// Distinct ballots committed up front. The streaming witness source then cycles through
/// them, so a run at any `m` keeps only `POOL` witnesses resident — which is the point of
/// `prove_all_streaming`, and the only way a 1M-voter run fits in memory at all.
const POOL: usize = 16;

/// One-hot ballot for candidate `pick`.
fn ballot<G: GroupWrapper>(n: usize, pick: usize) -> Vec<G::Scalar> {
    let mut choices = vec![G::Scalar::ZERO; n];
    choices[pick % n] = G::Scalar::ONE;
    choices
}

macro_rules! bench_amortized {
    ($fn_name:ident, $scheme:ident, $scheme_trait:ident, $ser_proof:ident, $label:expr) => {
        fn $fn_name<G: GroupWrapper>(c: &mut Criterion) {
            let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
            for n in NUM_CANDIDATES {
                run::<G>(c, &pp, n);
            }

            fn run<G: GroupWrapper>(c: &mut Criterion, pp: &Vec<G::GE>, n: usize) {
            let scheme = $scheme::<G>::new(n);

            // Phase 1: commit the pool.
            let mut pool_coms = Vec::with_capacity(POOL);
            let mut pool: Vec<BallotWitness<G>> = Vec::with_capacity(POOL);
            for i in 0..POOL {
                let blinder = G::Scalar::random(&mut OsRng);
                let (com, y) = scheme.commit(pp, &ballot::<G>(n, i), &blinder).unwrap();
                pool_coms.push(com);
                pool.push(BallotWitness::new(y, blinder));
            }

            let mut commit_group = c.benchmark_group(format!(
                "{} {} commit (phase 1), n = {}",
                $label,
                std::any::type_name::<G>(),
                n
            ));
            let choices = ballot::<G>(n, 0);
            commit_group.bench_function("per ballot", |b| {
                b.iter(|| {
                    let blinder = G::Scalar::random(&mut OsRng);
                    scheme.commit(pp, &choices, &blinder).unwrap()
                })
            });
            commit_group.finish();

            for m in NUM_VOTERS {
                let coms: Vec<G::GE> = (0..m).map(|i| pool_coms[i % POOL].clone()).collect();
                let source = || (0..m).map(|i| Ok(pool[i % POOL].clone()));

                let proof = match scheme.prove_all_streaming(pp, &coms, source) {
                    Err(HaechiError::ChallengeSpaceError) => {
                        println!("skipped m = {}: challenge space error", m);
                        continue;
                    }
                    other => other.unwrap(),
                };
                assert!(scheme.verify_all(pp, &coms, &proof).is_ok());

                let encoded = bincode::serialize(&$ser_proof::<G>::from(&proof)).unwrap();
                println!(
                    "{} {} m = {}, n = {}: proof = {} bytes ({:.1} bytes/voter marginal)",
                    $label,
                    std::any::type_name::<G>(),
                    m,
                    n,
                    encoded.len(),
                    encoded.len() as f64 / m as f64,
                );

                let mut group = c.benchmark_group(format!(
                    "{} {} amortized proof, n = {}",
                    $label,
                    std::any::type_name::<G>(),
                    n
                ));
                group.sample_size(10);

                group.bench_function(&format!("prove, m = {}", m), |b| {
                    b.iter(|| scheme.prove_all_streaming(pp, &coms, source).unwrap())
                });
                group.bench_function(&format!("verify, m = {}", m), |b| {
                    b.iter(|| assert!(scheme.verify_all(pp, &coms, &proof).is_ok()))
                });
                group.finish();
            }
            }
        }
    };
}

bench_amortized!(
    bench_compressed,
    AmortizedCompressedProofScheme1,
    AmortizedCompressedBallotProofScheme,
    SerializableAmortizedCompressedProof,
    "compressed"
);
bench_amortized!(
    bench_regular,
    AmortizedProofScheme1,
    AmortizedBallotProofScheme,
    SerializableAmortizedProof,
    "regular"
);

fn bench_elliptic_amortized(c: &mut Criterion) {
    bench_compressed::<P256>(c);
    bench_compressed::<P384>(c);
}

fn bench_integer_amortized(c: &mut Criterion) {
    bench_regular::<EG_Integer>(c);
}

criterion_group!(benches, bench_elliptic_amortized, bench_integer_amortized,);
criterion_main!(benches);
