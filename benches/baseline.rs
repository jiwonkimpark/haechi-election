//! Per-ballot baseline for the amortized schemes: the cost of the existing one-proof-per-
//! ballot `Pi_1` / `Pi_1^comp` on this machine, so the `benches/amortized.rs` numbers can
//! be compared against it directly rather than against figures from another machine.

use criterion::{criterion_group, criterion_main, Criterion};
use ff::derive::rand_core::OsRng;
use ff::Field;
use haechi::errors::HaechiError;
use haechi::group::elliptic::{P256, P384};
use haechi::group::integer::EG_Integer;
use haechi::group::GroupWrapper;
use haechi::instances::NUM_GENERATORS;
use haechi::proofs::compressed::proof1::CompressedProofScheme1;
use haechi::proofs::compressed::traits::CompressedBallotProofScheme;
use haechi::proofs::proof1::ProofScheme1;
use haechi::proofs::traits::BallotProofScheme;

const NUM_CANDIDATES: usize = 100;

fn ballot<G: GroupWrapper>() -> Vec<G::Scalar> {
    let mut choices = vec![G::Scalar::ZERO; NUM_CANDIDATES];
    choices[0] = G::Scalar::ONE;
    choices
}

macro_rules! bench_per_ballot {
    ($fn_name:ident, $scheme:ident, $scheme_trait:ident, $label:expr) => {
        fn $fn_name<G: GroupWrapper>(c: &mut Criterion) {
            let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
            let scheme = $scheme::<G>::new(NUM_CANDIDATES);
            let choices = ballot::<G>();
            let blinder = G::Scalar::random(&mut OsRng);

            let (com, proof, _) = match scheme.commit_and_prove(&pp, &choices, &blinder) {
                Err(HaechiError::ChallengeSpaceError) => {
                    println!("skipped: challenge space error");
                    return;
                }
                other => other.unwrap(),
            };
            assert!(scheme.verify(&pp, &proof, &com).is_ok());

            let mut group = c.benchmark_group(format!(
                "{} {} per-ballot Pi_1, n = {}",
                $label,
                std::any::type_name::<G>(),
                NUM_CANDIDATES
            ));
            group.sample_size(10);
            group.bench_function("commit_and_prove", |b| {
                b.iter(|| scheme.commit_and_prove(&pp, &choices, &blinder).unwrap())
            });
            group.bench_function("verify", |b| {
                b.iter(|| assert!(scheme.verify(&pp, &proof, &com).is_ok()))
            });
            group.finish();
        }
    };
}

bench_per_ballot!(
    bench_compressed,
    CompressedProofScheme1,
    CompressedBallotProofScheme,
    "compressed"
);
bench_per_ballot!(bench_regular, ProofScheme1, BallotProofScheme, "regular");

fn bench_elliptic_baseline(c: &mut Criterion) {
    bench_compressed::<P256>(c);
    bench_compressed::<P384>(c);
}

fn bench_integer_baseline(c: &mut Criterion) {
    bench_regular::<EG_Integer>(c);
}

criterion_group!(benches, bench_elliptic_baseline, bench_integer_baseline,);
criterion_main!(benches);
