use crate::errors::HaechiError;
use crate::group::GroupWrapper;
use crate::proofs::Proof;

pub trait BallotProofScheme<G: GroupWrapper> {
    fn commit_and_prove(&self, pp: &Vec<G::GE>, choices: &Vec<G::Scalar>, r: &G::Scalar) -> Result<(G::GE, Proof<G>, Vec<G::Scalar>), HaechiError>;
    fn verify(&self, pp: &Vec<G::GE>, proof: &Proof<G>, com: &G::GE) -> Result<(), HaechiError>;
    fn preprocess(&self, choices: &Vec<G::Scalar>) -> Vec<G::Scalar>;

    /// How the committed vector maps to the published tally under this rule.
    fn tally_layout(&self) -> crate::proofs::tally::TallyLayout;
}

