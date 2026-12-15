use std::fmt::Debug;
use std::ops::MulAssign;
use ff::Field;
use serde::Serialize;
use serde::de::DeserializeOwned;
use crate::errors::HaechiError;

pub mod integer;
mod integer_4096;
pub mod elliptic;

pub trait SerializableGroupElement: Serialize + DeserializeOwned + Clone + PartialEq + Debug {
}

// A group element
pub trait WGroupElement: PartialEq + Clone + Debug {
    fn as_bytes(&self) -> Vec<u8>;
    fn identity() -> Self;
}

pub trait WScalar: Clone + Copy + Field + MulAssign + PartialOrd + From<u64> + Serialize + DeserializeOwned {
    fn as_bytes(&self) -> Vec<u8>;
}

/// Define a trait of Group used in Haechi.
/// Can be integer or elliptic curve group.
pub trait GroupWrapper {
    type GE: WGroupElement; // a group element
    type SerdeGE: SerializableGroupElement; // a serializable group element
    type Scalar: WScalar; // a scalar element

    /// p of the group. The modulus of a field element
    fn p() -> &'static str;
    /// q of the group. The order of the group.
    fn q() -> &'static str;

    /// generators for pedersen vector commitment
    fn generators(param_hash: &Vec<u8>, num: usize) -> Result<Vec<Self::GE>, HaechiError>;

    /// random oracle hash
    fn ro_hash(msg: &Vec<u8>) -> Result<Self::Scalar, HaechiError>;

    /// An operation for aggregating commitments to scalars.
    /// In Elliptic curve groups, this will be addition (+)
    /// In integer groups, this will be multiplication (*)
    fn op_aggregate_commits(g0: &Self::GE, g1: &Self::GE) -> Self::GE;

    /// An operation for committing to a single scalar.
    /// In Elliptic curve groups, this will be multiplication (*)
    /// In integer groups, this will be exponentiation (^)
    fn op_commit(exp: &Self::Scalar, g: &Self::GE) -> Self::GE;

    fn generator() -> Self::GE;

    /// This transfers group element to serializable group element.
    fn ge_to_serde(ge: &Self::GE) -> Self::SerdeGE;

    /// Multi-scalar multiplication for elliptic curve groups.
    /// Parallel group exponentiations for integer groups
    fn msm(ge: &Vec<Self::GE>, scalars: &Vec<Self::Scalar>) -> Self::GE;
}
