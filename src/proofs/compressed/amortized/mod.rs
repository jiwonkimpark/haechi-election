use serde::{Deserialize, Serialize};
use crate::group::GroupWrapper;

pub mod traits;
pub mod proof1;

/// `Pi_1^Am` with a compressed third-round response: the `y_len + 1` responses are folded
/// down to two scalars plus `log(y_len + 1)` pairs of group elements, exactly as in
/// `proofs::compressed`. The per-ballot `openings` are untouched by the compression, so
/// the proof is `2m` scalars plus one constant-per-election compressed proof.
pub struct AmortizedCompressedProof<G: GroupWrapper> {
    pub openings: Vec<(G::Scalar, G::Scalar)>,
    pub t: G::Scalar,
    pub R: G::GE,
    pub ABs: Vec<(G::GE, G::GE)>,
    pub z_prime: (G::Scalar, G::Scalar),
}

// Derived `Clone` would demand `G: Clone`, which the group markers do not implement.
impl<G: GroupWrapper> Clone for AmortizedCompressedProof<G> {
    fn clone(&self) -> Self {
        Self {
            openings: self.openings.clone(),
            t: self.t,
            R: self.R.clone(),
            ABs: self.ABs.clone(),
            z_prime: self.z_prime,
        }
    }
}

impl<G: GroupWrapper> AmortizedCompressedProof<G> {
    pub fn new(
        openings: Vec<(G::Scalar, G::Scalar)>,
        t: G::Scalar,
        R: G::GE,
        ABs: Vec<(G::GE, G::GE)>,
        z_prime: (G::Scalar, G::Scalar),
    ) -> Self {
        Self { openings, t, R, ABs, z_prime }
    }

    pub fn num_ballots(&self) -> usize {
        self.openings.len()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SerializableAmortizedCompressedProof<G: GroupWrapper> {
    pub openings: Vec<(G::Scalar, G::Scalar)>,
    pub t: G::Scalar,
    pub R: G::SerdeGE,
    pub ABs: Vec<(G::SerdeGE, G::SerdeGE)>,
    pub z_prime: (G::Scalar, G::Scalar),
}

impl<G: GroupWrapper> SerializableAmortizedCompressedProof<G> {
    pub fn from(p: &AmortizedCompressedProof<G>) -> Self {
        Self {
            openings: p.openings.clone(),
            t: p.t,
            R: G::ge_to_serde(&p.R),
            ABs: p
                .ABs
                .iter()
                .map(|(a, b)| (G::ge_to_serde(a), G::ge_to_serde(b)))
                .collect(),
            z_prime: p.z_prime,
        }
    }
}
