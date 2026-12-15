//! Runs the amortized well-formedness proof at election scale and reports prover time,
//! verifier time and proof size. Peak memory is read off by the caller, e.g. with
//! `/usr/bin/time -l` (macOS) or `/usr/bin/time -v` (Linux); `scripts/amortized_scale.sh`
//! does that.
//!
//!   cargo run --release --example amortized_scale -- <p256|p384|ff> <candidates> <voters> <stream|memory> [prove-only]
//!
//! With `prove-only` the run stops after proving, so that the peak memory is the prover's.
//!
//! `memory` keeps the witness of every ballot resident, as a prover that simply retains
//! them would; `stream` feeds the witnesses through the fixed-size batch buffer of
//! `prove_all_streaming`. Both produce the same proof.
//!
//! Committing a million ballots is not what is being measured, so a pool of `POOL`
//! distinct ballots is committed once and repeated to fill the record.

use std::time::Instant;

use ff::derive::rand_core::OsRng;
use ff::Field;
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

const POOL: usize = 16;

macro_rules! run {
    ($fn_name:ident, $scheme:ident, $ser_proof:ident) => {
        fn $fn_name<G: GroupWrapper>(n: usize, m: usize, in_memory: bool, prove_only: bool) {
            let pp = G::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
            let scheme = $scheme::<G>::new(n);

            let mut pool_coms = Vec::with_capacity(POOL);
            let mut pool: Vec<BallotWitness<G>> = Vec::with_capacity(POOL);
            for i in 0..POOL {
                let mut choices = vec![G::Scalar::ZERO; n];
                choices[i % n] = G::Scalar::ONE;
                let blinder = G::Scalar::random(&mut OsRng);
                let (com, y) = scheme.commit(&pp, &choices, &blinder).unwrap();
                pool_coms.push(com);
                pool.push(BallotWitness::new(y, blinder));
            }
            let coms: Vec<G::GE> = (0..m).map(|i| pool_coms[i % POOL].clone()).collect();

            let start = Instant::now();
            let proof = if in_memory {
                let witnesses: Vec<BallotWitness<G>> = (0..m).map(|i| pool[i % POOL].clone()).collect();
                scheme.prove_all(&pp, &coms, &witnesses).unwrap()
            } else {
                scheme.prove_all_streaming(&pp, &coms, || (0..m).map(|i| Ok(pool[i % POOL].clone()))).unwrap()
            };
            let prove = start.elapsed();
            println!("prove:  {:.1} s", prove.as_secs_f64());
            if prove_only {
                return;
            }

            let start = Instant::now();
            scheme.verify_all(&pp, &coms, &proof).unwrap();
            let verify = start.elapsed();

            let size = bincode::serialize(&$ser_proof::<G>::from(&proof)).unwrap().len();
            println!("verify: {:.1} s", verify.as_secs_f64());
            println!("proof:  {} bytes", size);
        }
    };
}

run!(compressed, AmortizedCompressedProofScheme1, SerializableAmortizedCompressedProof);
run!(regular, AmortizedProofScheme1, SerializableAmortizedProof);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let prove_only = args.len() == 6 && args[5] == "prove-only";
    if !(args.len() == 5 || prove_only) || !["stream", "memory"].contains(&args[4].as_str()) {
        eprintln!("usage: amortized_scale <p256|p384|ff> <candidates> <voters> <stream|memory> [prove-only]");
        std::process::exit(2);
    }
    let n: usize = args[2].parse().expect("candidates must be a number");
    let m: usize = args[3].parse().expect("voters must be a number");
    let in_memory = args[4] == "memory";

    println!("group = {}, candidates = {}, voters = {}, witnesses = {}", args[1], n, m, args[4]);
    match args[1].as_str() {
        "p256" => compressed::<P256>(n, m, in_memory, prove_only),
        "p384" => compressed::<P384>(n, m, in_memory, prove_only),
        "ff" => regular::<EG_Integer>(n, m, in_memory, prove_only),
        other => {
            eprintln!("unknown group {}", other);
            std::process::exit(2);
        }
    }
}
