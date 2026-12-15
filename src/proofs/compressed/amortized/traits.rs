use crate::errors::HaechiError;
use crate::group::GroupWrapper;
use crate::proofs::amortized::BallotWitness;
use crate::proofs::compressed::amortized::AmortizedCompressedProof;

/// Compressed counterpart of `proofs::amortized::traits::AmortizedBallotProofScheme`.
/// See that trait for the two-phase contract and the replayability requirement on
/// `source`.
pub trait AmortizedCompressedBallotProofScheme<G: GroupWrapper> {
    fn preprocess(&self, choices: &Vec<G::Scalar>) -> Vec<G::Scalar>;

    /// Length of the committed vector `y` after zero-padding to `2^k - 1`.
    fn y_len(&self) -> usize;

    /// How the committed vector maps to the published tally under this rule.
    fn tally_layout(&self) -> crate::proofs::tally::TallyLayout;

    fn commit(
        &self,
        pp: &Vec<G::GE>,
        choices: &Vec<G::Scalar>,
        randomness: &G::Scalar,
    ) -> Result<(G::GE, Vec<G::Scalar>), HaechiError>;

    fn prove_all_streaming<F, I>(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        source: F,
    ) -> Result<AmortizedCompressedProof<G>, HaechiError>
    where
        F: Fn() -> I,
        I: Iterator<Item = Result<BallotWitness<G>, HaechiError>>;

    fn prove_all(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        witnesses: &[BallotWitness<G>],
    ) -> Result<AmortizedCompressedProof<G>, HaechiError> {
        self.prove_all_streaming(pp, coms, || witnesses.iter().cloned().map(Ok))
    }

    fn verify_all(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        proof: &AmortizedCompressedProof<G>,
    ) -> Result<(), HaechiError>;
}
