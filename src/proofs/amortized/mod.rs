use serde::{Deserialize, Serialize};
use crate::group::GroupWrapper;

pub mod traits;
pub mod proof1;
pub(crate) mod utils;

/// Per-ballot secret state that has to survive from phase 1 (commit, at cast time)
/// to phase 2 (the single amortized proof, at close of polls).
///
/// `y` is the committed vector and `blinder` is the Pedersen randomness (the paper
/// calls the latter `sigma`). The polynomials `f` and `h` are *not* retained: both are
/// fully recoverable from `y`, which is what [`utils::OpeningCoeffs::open`] does.
pub struct BallotWitness<G: GroupWrapper> {
    pub y: Vec<G::Scalar>,
    pub blinder: G::Scalar,
}

// Derived `Clone` would demand `G: Clone`, which the group markers do not implement.
impl<G: GroupWrapper> Clone for BallotWitness<G> {
    fn clone(&self) -> Self {
        Self { y: self.y.clone(), blinder: self.blinder }
    }
}

impl<G: GroupWrapper> BallotWitness<G> {
    pub fn new(y: Vec<G::Scalar>, blinder: G::Scalar) -> Self {
        Self { y, blinder }
    }
}

pub struct AmortizedProof<G: GroupWrapper> {
    pub openings: Vec<(G::Scalar, G::Scalar)>,
    pub t: G::Scalar,
    pub R: G::GE,
    pub z: Vec<G::Scalar>,
    pub zeta: G::Scalar,
}

impl<G: GroupWrapper> Clone for AmortizedProof<G> {
    fn clone(&self) -> Self {
        Self {
            openings: self.openings.clone(),
            t: self.t,
            R: self.R.clone(),
            z: self.z.clone(),
            zeta: self.zeta,
        }
    }
}

impl<G: GroupWrapper> AmortizedProof<G> {
    pub fn new(
        openings: Vec<(G::Scalar, G::Scalar)>,
        t: G::Scalar,
        R: G::GE,
        z: Vec<G::Scalar>,
        zeta: G::Scalar,
    ) -> Self {
        Self { openings, t, R, z, zeta }
    }

    /// Number of ballots this proof covers.
    pub fn num_ballots(&self) -> usize {
        self.openings.len()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SerializableAmortizedProof<G: GroupWrapper> {
    pub openings: Vec<(G::Scalar, G::Scalar)>,
    pub t: G::Scalar,
    pub R: G::SerdeGE,
    pub z: Vec<G::Scalar>,
    pub zeta: G::Scalar,
}

impl<G: GroupWrapper> SerializableAmortizedProof<G> {
    pub fn from(p: &AmortizedProof<G>) -> Self {
        Self {
            openings: p.openings.clone(),
            t: p.t,
            R: G::ge_to_serde(&p.R),
            z: p.z.clone(),
            zeta: p.zeta,
        }
    }
}
