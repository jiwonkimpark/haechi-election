use crate::errors::HaechiError;
use crate::group::GroupWrapper;
use crate::proofs::compressed::CompressedProof;

pub trait CompressedBallotProofScheme<G: GroupWrapper> {
    fn commit_and_prove(&self, pp: &Vec<G::GE>, choices: &Vec<G::Scalar>, r: &G::Scalar) -> Result<(G::GE, CompressedProof<G>, Vec<G::Scalar>), HaechiError>;
    fn verify(&self, pp: &Vec<G::GE>, proof: &CompressedProof<G>, com: &G::GE) -> Result<(), HaechiError>;
    fn preprocess(&self, choices: &Vec<G::Scalar>) -> Vec<G::Scalar>;

    /// How the committed vector maps to the published tally under this rule.
    fn tally_layout(&self) -> crate::proofs::tally::TallyLayout;
}
