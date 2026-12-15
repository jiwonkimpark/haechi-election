use crate::errors::HaechiError;
use crate::group::GroupWrapper;
use crate::proofs::amortized::{AmortizedProof, BallotWitness};

/// Two-phase ballot proof scheme.
///
/// The amortized challenge `c` is derived from *every* commitment in the record, so no
/// per-ballot proof material can be produced at cast time. Phase 1 ([`Self::commit`])
/// only commits; phase 2 ([`Self::prove_all`] / [`Self::prove_all_streaming`]) emits one
/// proof covering all ballots.
pub trait AmortizedBallotProofScheme<G: GroupWrapper> {
    fn preprocess(&self, choices: &Vec<G::Scalar>) -> Vec<G::Scalar>;

    /// Length of the committed vector `y`.
    fn y_len(&self) -> usize;

    /// How the committed vector maps to the published tally under this rule.
    fn tally_layout(&self) -> crate::proofs::tally::TallyLayout;

    /// Phase 1: commit to one ballot. Returns the commitment and the vector `y` the caller
    /// must retain (together with `randomness`) as the phase-2 witness.
    fn commit(
        &self,
        pp: &Vec<G::GE>,
        choices: &Vec<G::Scalar>,
        randomness: &G::Scalar,
    ) -> Result<(G::GE, Vec<G::Scalar>), HaechiError>;

    /// Phase 2, streaming. `source` must yield the witnesses in the same order as `coms`,
    /// and must be replayable: it is called twice (once to derive the openings, once to
    /// fold the responses), because the fold challenge does not exist until every opening
    /// has been absorbed into the transcript.
    ///
    /// Peak memory is `O(chunk * y_len)` on top of `coms` and the returned proof.
    fn prove_all_streaming<F, I>(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        source: F,
    ) -> Result<AmortizedProof<G>, HaechiError>
    where
        F: Fn() -> I,
        I: Iterator<Item = Result<BallotWitness<G>, HaechiError>>;

    /// Phase 2 over an in-memory witness slice. Delegates to
    /// [`Self::prove_all_streaming`], so both paths yield identical proofs.
    fn prove_all(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        witnesses: &[BallotWitness<G>],
    ) -> Result<AmortizedProof<G>, HaechiError> {
        self.prove_all_streaming(pp, coms, || witnesses.iter().cloned().map(Ok))
    }

    fn verify_all(
        &self,
        pp: &Vec<G::GE>,
        coms: &[G::GE],
        proof: &AmortizedProof<G>,
    ) -> Result<(), HaechiError>;
}
