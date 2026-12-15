use serde::{Deserialize, Serialize};
use crate::group::{GroupWrapper};
use crate::proofs::compressed::traits::CompressedBallotProofScheme;

pub mod traits;
pub mod proof1;
pub mod proof3;
pub mod proof2;
pub mod proof4;
mod utils;
mod macros;
pub mod tally;
pub mod amortized;

#[derive(Clone)]
pub struct CompressedProof<G: GroupWrapper> {
    pub z1: G::Scalar,
    pub z2: G::Scalar,
    pub t: G::Scalar,
    pub R: G::GE,
    pub ABs: Vec<(G::GE, G::GE)>,
    pub z_prime: (G::Scalar, G::Scalar),
}

impl<G: GroupWrapper> CompressedProof<G> {
    pub fn new(
        z1: G::Scalar,
        z2: G::Scalar,
        t: G::Scalar,
        R: G::GE,
        ABs: Vec<(G::GE, G::GE)>,
        z_prime: (G::Scalar, G::Scalar),
    ) -> Self {
        Self { z1, z2, t, R, ABs, z_prime }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SerializableCompressedProof<G: GroupWrapper> {
    pub z1: G::Scalar,
    pub z2: G::Scalar,
    pub t: G::Scalar,
    pub R: G::SerdeGE,
    pub ABs: Vec<(G::SerdeGE, G::SerdeGE)>,
    pub z_prime: (G::Scalar, G::Scalar),
}

impl<G: GroupWrapper> SerializableCompressedProof<G> {
    pub fn new_from(p: &CompressedProof<G>) -> Self {
        let serde_R = G::ge_to_serde(&p.R);
        let serde_ABs = p.ABs.iter().map(|(a, b)|
            (G::ge_to_serde(a), G::ge_to_serde(b))
        ).collect::<Vec<(G::SerdeGE, G::SerdeGE)>>();
        Self {
            z1: p.z1, z2: p.z2, t: p.t, R: serde_R, ABs: serde_ABs, z_prime: p.z_prime,
        }
    }
}

pub struct PublicParams<G: GroupWrapper> {
    pub g: Vec<G::GE>,
    pub h: G::GE,
    pub k: G::GE,
}

impl<G: GroupWrapper> PublicParams<G> {
    pub fn new(g: Vec<G::GE>, h: G::GE, k: G::GE) -> Self {
        Self { g, h, k }
    }

    pub fn from(gens: &Vec<G::GE>, y_len: usize) -> Self {
        let g = gens[..y_len].to_vec();
        let h = gens[y_len].clone();
        let k = gens[y_len + 1].clone();

        Self { g, h, k }
    }
}
