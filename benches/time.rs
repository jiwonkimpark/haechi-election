//! Table 3 of the paper: election record generation time and proof verification time per
//! ballot under the basic rule Pi_1, for 10 / 30 / 50 / 100 / 150 candidates, over P-256,
//! P-384 (compressed proof) and the 4096-bit finite field group (uncompressed proof).
//!
//! "Record generation" is everything the device does for one ballot: commit, prove, and
//! derive the identifier hash and the confirmation code (`Haechi::vote`). "Verification" is
//! the well-formedness check a verifier runs per cast ballot.
//!
//! The last row is the ElectionGuard baseline: the selection encryption, the range proof per
//! selection and its verification from the ElectionGuard 2.1 specification, built on the
//! same finite-field arithmetic as the Haechi rows. As in the paper, the baseline processes
//! the selections one after another on a single thread, and leaves out the contest
//! selection-limit proof and the verifier's subgroup membership checks; the constants at the
//! top of `mod electionguard` switch each of these on.
//!
//! `scripts/time.py` turns Criterion's output into the table.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use ff::Field;
use haechi::errors::HaechiError;
use haechi::group::elliptic::{P256, P384};
use haechi::group::integer::EG_Integer;
use haechi::group::GroupWrapper;
use haechi::instances::ec_haechi::ECHaechi;
use haechi::instances::ff_haechi::IntegerHaechi;
use haechi::instances::INITIAL_CONF;
use haechi::proofs::compressed::proof1::CompressedProofScheme1;
use haechi::proofs::compressed::traits::CompressedBallotProofScheme;
use haechi::proofs::proof1::ProofScheme1;
use haechi::proofs::traits::BallotProofScheme;
use haechi::traits::Haechi;

const NUM_CANDIDATES: [usize; 5] = [10, 30, 50, 100, 150];

/// Criterion samples per measurement. 20 keeps the whole table to a few minutes while the
/// confidence intervals stay within a few percent.
const SAMPLES: usize = 20;

fn ballot<G: GroupWrapper>(n: usize) -> Vec<G::Scalar> {
    let mut choices = vec![G::Scalar::ZERO; n];
    choices[0] = G::Scalar::ONE;
    choices
}

macro_rules! time {
    ($fn_name:ident, $instance:ident, $scheme:ident) => {
        fn $fn_name<G: GroupWrapper>(c: &mut Criterion, label: &str) {
            let mut group = c.benchmark_group(format!("time-{}", label));
            group.sample_size(SAMPLES);

            for n in NUM_CANDIDATES {
                let election = $instance::<G, $scheme<G>>::setup(
                    env!("CARGO_PKG_VERSION").as_bytes(),
                    b"manifest",
                    $scheme::<G>::new(n),
                )
                .unwrap();
                let choices = ballot::<G>(n);

                group.bench_function(BenchmarkId::new("generate", n), |b| {
                    b.iter(|| election.vote(&choices, &INITIAL_CONF))
                });

                let (com, _, proof, ..) = match election.vote(&choices, &INITIAL_CONF) {
                    Err(HaechiError::ChallengeSpaceError) => {
                        println!("skipped n = {}: challenge space error", n);
                        continue;
                    }
                    other => other.unwrap(),
                };
                group.bench_function(BenchmarkId::new("verify", n), |b| {
                    b.iter(|| {
                        assert!(election.proof_scheme.verify(&election.pp.generators, &proof, &com).is_ok())
                    })
                });
            }
            group.finish();
        }
    };
}

time!(elliptic, ECHaechi, CompressedProofScheme1);
time!(integer, IntegerHaechi, ProofScheme1);

/// The part of ElectionGuard 2.1 a ballot costs: selection encryption (spec section 3.3.1),
/// the range proof per selection (3.3.7) and its verification (Verification 6); optionally
/// the contest selection-limit proof (3.3.8, Verification 7) and the subgroup membership
/// checks of Verification 6.A. One contest, option selection limit 1, contest selection
/// limit 1, which is the rule Pi_1 proves.
///
/// Nonces are sampled directly instead of being derived from a ballot nonce, and the
/// election public key is a single key rather than a guardian-shared one; neither changes
/// the number of exponentiations. Fixed-base precomputation (spec Note 3.5) is not used, on
/// either side. The verifier computes each product of two powers as one multi-exponentiation,
/// as Haechi's commitments are.
mod electionguard {
    use ff::derive::rand_core::OsRng;
    use ff::Field;
    use haechi::group::integer::EG_Integer;
    use haechi::group::{GroupWrapper, WGroupElement, WScalar};
    use rayon::prelude::*;

    /// Process the selections of a ballot on the rayon thread pool instead of sequentially.
    pub const PARALLEL: bool = true;
    /// Prove and verify the contest selection limit on the aggregate ciphertext.
    pub const LIMIT_PROOF: bool = false;
    /// Have the verifier check that every ciphertext component is in the order-q subgroup.
    pub const MEMBERSHIP_CHECK: bool = false;

    type GE = <EG_Integer as GroupWrapper>::GE;
    type S = <EG_Integer as GroupWrapper>::Scalar;

    fn exp(base: &GE, e: &S) -> GE {
        EG_Integer::op_commit(e, base)
    }

    /// `a^x * b^y` as one multi-exponentiation.
    fn exp2(a: &GE, x: &S, b: &GE, y: &S) -> GE {
        GE::multi_exp(&[a.clone(), b.clone()], &[*x, *y])
    }

    fn mul(a: &GE, b: &GE) -> GE {
        EG_Integer::op_aggregate_commits(a, b)
    }

    /// Disjunctive Chaum-Pedersen range proof: challenges `c_0..c_R` and responses `v_0..v_R`.
    pub struct RangeProof {
        pub c: Vec<S>,
        pub v: Vec<S>,
    }

    pub struct Ballot {
        pub ciphertexts: Vec<(GE, GE)>,
        pub selection_proofs: Vec<RangeProof>,
        pub limit_proof: Option<RangeProof>,
    }

    impl Ballot {
        /// Bytes of ciphertexts and proofs at 512 B per group element and 32 B per scalar.
        pub fn size(&self) -> usize {
            let proofs = self.selection_proofs.iter().chain(&self.limit_proof);
            self.ciphertexts.len() * 2 * 512 + proofs.map(|p| (p.c.len() + p.v.len()) * 32).sum::<usize>()
        }
    }

    /// c = H_q(H_I; 0x24, index, alpha, beta, a_0, b_0, ..., a_R, b_R)
    fn challenge(h_i: &[u8], index: u64, alpha: &GE, beta: &GE, commitments: &[(GE, GE)]) -> S {
        let mut msg = h_i.to_vec();
        msg.push(0x24);
        msg.extend_from_slice(&index.to_be_bytes());
        msg.extend(alpha.as_bytes());
        msg.extend(beta.as_bytes());
        for (a, b) in commitments {
            msg.extend(a.as_bytes());
            msg.extend(b.as_bytes());
        }
        EG_Integer::ro_hash(&msg).unwrap()
    }

    /// Proves that `(alpha, beta) = (g^xi, K^(xi + l))` with `0 <= l <= r`.
    fn prove_range(k: &GE, h_i: &[u8], index: u64, alpha: &GE, beta: &GE, xi: &S, l: u64, r: u64) -> RangeProof {
        let g = EG_Integer::generator();
        let u: Vec<S> = (0..=r).map(|_| S::random(&mut OsRng)).collect();
        let mut c: Vec<S> = (0..=r).map(|_| S::random(&mut OsRng)).collect();

        let commitments: Vec<(GE, GE)> = (0..=r)
            .map(|j| {
                let i = j as usize;
                if j == l {
                    (exp(&g, &u[i]), exp(k, &u[i]))
                } else {
                    let t = u[i] + (S::from(l) - S::from(j)) * c[i];
                    (exp(&g, &u[i]), exp(k, &t))
                }
            })
            .collect();

        let total = challenge(h_i, index, alpha, beta, &commitments);
        let others: S = (0..=r).filter(|j| *j != l).map(|j| c[j as usize]).sum();
        c[l as usize] = total - others;

        let v = (0..=r as usize).map(|j| u[j] - c[j] * xi).collect();
        RangeProof { c, v }
    }

    /// Verification 6 / 7: membership of the ciphertext in the subgroup, recomputation of
    /// the commitments, and the challenge equation.
    fn verify_range(k: &GE, h_i: &[u8], index: u64, alpha: &GE, beta: &GE, proof: &RangeProof, r: u64) -> bool {
        if proof.c.len() != r as usize + 1 || proof.v.len() != r as usize + 1 {
            return false;
        }
        if MEMBERSHIP_CHECK && (!alpha.is_in_subgroup() || !beta.is_in_subgroup()) {
            return false;
        }

        let g = EG_Integer::generator();
        let commitments: Vec<(GE, GE)> = (0..=r)
            .map(|j| {
                let (c, v) = (&proof.c[j as usize], &proof.v[j as usize]);
                let w = *v - S::from(j) * c;
                (exp2(&g, v, alpha, c), exp2(k, &w, beta, c))
            })
            .collect();

        challenge(h_i, index, alpha, beta, &commitments) == proof.c.iter().copied().sum::<S>()
    }

    pub fn keygen() -> GE {
        exp(&EG_Integer::generator(), &S::random(&mut OsRng))
    }

    /// Encrypts every selection and proves the ballot well-formed.
    pub fn encrypt_ballot(k: &GE, h_i: &[u8], selections: &[u64], limit: u64) -> Ballot {
        let g = EG_Integer::generator();

        let encrypt = |(i, sigma): (usize, &u64)| {
            let xi = S::random(&mut OsRng);
            let alpha = exp(&g, &xi);
            let beta = exp(k, &(xi + S::from(*sigma)));
            let proof = prove_range(k, h_i, i as u64 + 1, &alpha, &beta, &xi, *sigma, 1);
            ((alpha, beta), proof, xi)
        };
        let per_selection: Vec<((GE, GE), RangeProof, S)> = if PARALLEL {
            selections.par_iter().enumerate().map(encrypt).collect()
        } else {
            selections.iter().enumerate().map(encrypt).collect()
        };

        let mut ciphertexts = Vec::with_capacity(selections.len());
        let mut selection_proofs = Vec::with_capacity(selections.len());
        let mut xi_sum = S::ZERO;
        for (ct, proof, xi) in per_selection {
            ciphertexts.push(ct);
            selection_proofs.push(proof);
            xi_sum += xi;
        }

        let limit_proof = LIMIT_PROOF.then(|| {
            let (alpha, beta) = aggregate(&ciphertexts);
            // An over-vote has no valid proof; the claimed total is capped so that the prover
            // still outputs one, which verification then rejects.
            let total = selections.iter().sum::<u64>().min(limit);
            prove_range(k, h_i, 0, &alpha, &beta, &xi_sum, total, limit)
        });

        Ballot { ciphertexts, selection_proofs, limit_proof }
    }

    pub fn verify_ballot(k: &GE, h_i: &[u8], ballot: &Ballot, limit: u64) -> bool {
        if ballot.ciphertexts.len() != ballot.selection_proofs.len() || ballot.limit_proof.is_some() != LIMIT_PROOF {
            return false;
        }
        let check = |(i, ((alpha, beta), proof)): (usize, (&(GE, GE), &RangeProof))| {
            verify_range(k, h_i, i as u64 + 1, alpha, beta, proof, 1)
        };
        let selections_ok = if PARALLEL {
            ballot.ciphertexts.par_iter().zip(ballot.selection_proofs.par_iter()).enumerate().all(check)
        } else {
            ballot.ciphertexts.iter().zip(ballot.selection_proofs.iter()).enumerate().all(check)
        };

        selections_ok
            && ballot.limit_proof.as_ref().map_or(true, |proof| {
                let (alpha, beta) = aggregate(&ballot.ciphertexts);
                verify_range(k, h_i, 0, &alpha, &beta, proof, limit)
            })
    }

    fn aggregate(ciphertexts: &[(GE, GE)]) -> (GE, GE) {
        ciphertexts
            .iter()
            .fold((GE::identity(), GE::identity()), |(a, b), (alpha, beta)| (mul(&a, alpha), mul(&b, beta)))
    }
}

fn bench_electionguard(c: &mut Criterion) {
    let mut group = c.benchmark_group("time-ElectionGuard");
    group.sample_size(SAMPLES);

    let k = electionguard::keygen();
    let h_i = [0x5au8; 32];

    for n in NUM_CANDIDATES {
        let mut selections = vec![0u64; n];
        selections[0] = 1;

        let mut ballot = electionguard::encrypt_ballot(&k, &h_i, &selections, 1);
        println!("ElectionGuard, num cands = {}, ballot = {} bytes (ciphertexts and proofs)", n, ballot.size());

        // the baseline accepts well-formed ballots and rejects an over-vote and a tampered proof
        assert!(electionguard::verify_ballot(&k, &h_i, &ballot, 1));
        if n > 1 && electionguard::LIMIT_PROOF {
            let mut over = selections.clone();
            over[1] = 1;
            assert!(!electionguard::verify_ballot(&k, &h_i, &electionguard::encrypt_ballot(&k, &h_i, &over, 1), 1));
        }

        group.bench_function(BenchmarkId::new("generate", n), |b| {
            b.iter(|| electionguard::encrypt_ballot(&k, &h_i, &selections, 1))
        });
        group.bench_function(BenchmarkId::new("verify", n), |b| {
            b.iter(|| assert!(electionguard::verify_ballot(&k, &h_i, &ballot, 1)))
        });

        ballot.selection_proofs[0].v[0] += <EG_Integer as GroupWrapper>::Scalar::ONE;
        assert!(!electionguard::verify_ballot(&k, &h_i, &ballot, 1));
    }
    group.finish();
}

fn bench_haechi(c: &mut Criterion) {
    elliptic::<P256>(c, "P256");
    elliptic::<P384>(c, "P384");
    integer::<EG_Integer>(c, "FiniteField");
}

criterion_group!(benches, bench_haechi, bench_electionguard);
criterion_main!(benches);
