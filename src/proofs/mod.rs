use serde::{Deserialize, Serialize};
use crate::group::GroupWrapper;

pub mod traits;
mod utils;
pub mod proof1;
pub mod proof3;
pub mod proof2;
pub mod proof4;
pub mod compressed;
pub mod tally;
pub mod amortized;
mod macros;

#[derive(Clone)]
pub struct Proof<G: GroupWrapper> {
    pub z1: G::Scalar,
    pub z2: G::Scalar,
    pub t: G::Scalar,
    pub R: G::GE,
    pub z: Vec<G::Scalar>,
    pub zeta: G::Scalar,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SerializableProof<G: GroupWrapper> {
    pub z1: G::Scalar,
    pub z2: G::Scalar,
    pub t: G::Scalar,
    pub R: G::SerdeGE,
    pub z: Vec<G::Scalar>,
    pub zeta: G::Scalar,
}

impl<G: GroupWrapper> SerializableProof<G> {
    pub fn from(p: &Proof<G>) -> Self {
        let serde_R = G::ge_to_serde(&p.R);
        Self {
            z1: p.z1, z2: p.z2, t: p.t, R: serde_R, z: p.z.clone(), zeta: p.zeta
        }
    }
}

impl<G: GroupWrapper> Proof<G> {
    pub fn new(
        z1: G::Scalar,
        z2: G::Scalar,
        t: G::Scalar,
        R: G::GE,
        z: Vec<G::Scalar>,
        zeta: G::Scalar,
    ) -> Self {
        Self { z1, z2, t, R, z, zeta }
    }
}