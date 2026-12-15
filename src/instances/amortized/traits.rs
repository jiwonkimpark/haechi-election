use crate::errors::HaechiError;
use crate::group::GroupWrapper;
use crate::instances::BallotStatus;
use crate::proofs::amortized::BallotWitness;

/// Election-level interface for the amortized schemes.
///
/// Differs from [`crate::traits::Haechi`] in that casting a ballot produces no proof:
/// well-formedness is established once for the whole record by [`Self::finalize`], because
/// the shared challenge is bound to every commitment. Everything else — the confirmation
/// code chain, cast-or-challenge, and the aggregate tally check — is unchanged, since none
/// of it touches the ballot proof.
///
/// The device must retain the [`BallotWitness`] of every *cast* ballot until `finalize`.
/// A challenged (spoiled) ballot is opened to its voter instead: it is excluded from the
/// witness list and from the cast commitments, and is either published with its opening
/// ([`Self::publish`]) or erased ([`Self::discard`]).
pub trait HaechiAmortized<G: GroupWrapper> {
    type Commitment;
    type Hash;
    type Proof;
    type SerProof;
    type TallyProof;
    type SerTallyProof;
    type Record;
    type SerRecord;

    /// Phase 1. Returns the commitment, its blinder, the identifier hash, the confirmation
    /// code, and the vector `y` the caller keeps as the phase-2 witness.
    fn commit_ballot(
        &self,
        choices: &Vec<G::Scalar>,
        prev_conf: &Self::Hash,
    ) -> Result<(Self::Commitment, G::Scalar, Self::Hash, Self::Hash, Vec<G::Scalar>), HaechiError>;

    fn conf(
        &self,
        com: &Self::Commitment,
        id_hash: &Self::Hash,
        conf_prev: &Self::Hash,
    ) -> Result<Vec<u8>, HaechiError>;

    fn challenge_prove(
        &self,
        choices: &Vec<G::Scalar>,
        r: G::Scalar,
        y: &Vec<G::Scalar>,
    ) -> (G::Scalar, Vec<G::Scalar>);

    fn challenge_verify(
        &self,
        r: &G::Scalar,
        aux: &Vec<G::Scalar>,
        choices: &Vec<G::Scalar>,
        com: &Self::Commitment,
        id_hash: &Self::Hash,
        prev_conf: &Self::Hash,
        conf: &Self::Hash,
    ) -> Result<(), HaechiError>;

    /// Device.Publish: appends a challenged ballot and its opening to the record, marked
    /// as challenged. It enters neither the aggregate nor the amortized proof.
    fn publish(
        &self,
        choices: &Vec<G::Scalar>,
        r: &G::Scalar,
        y: &Vec<G::Scalar>,
        com: &Self::Commitment,
        id_hash: &Self::Hash,
        conf: &Self::Hash,
        record: &mut Self::Record,
    ) -> Result<(), HaechiError>;

    /// Device.Discard: erases a challenged ballot and its opening.
    fn discard(&self, r: G::Scalar, y: Vec<G::Scalar>);

    fn cast(
        &self,
        agg: &mut Vec<G::Scalar>,
        rand: &G::Scalar,
        y: &Vec<G::Scalar>,
        com: &Self::Commitment,
        id_hash: &Self::Hash,
        conf: &Self::Hash,
        record: &mut Self::Record,
    ) -> Result<(), HaechiError>;

    /// Phase 2 over an in-memory witness slice.
    fn finalize(
        &self,
        record: &mut Self::Record,
        witnesses: &[BallotWitness<G>],
    ) -> Result<(), HaechiError>;

    /// Phase 2 over a replayable witness stream. Peak memory is independent of the number
    /// of ballots apart from the record and the proof themselves; see
    /// [`crate::proofs::amortized::traits::AmortizedBallotProofScheme::prove_all_streaming`].
    fn finalize_streaming<F, I>(
        &self,
        record: &mut Self::Record,
        source: F,
    ) -> Result<(), HaechiError>
    where
        F: Fn() -> I,
        I: Iterator<Item = Result<BallotWitness<G>, HaechiError>>;

    /// Outputs the tally result together with a proof that it opens the aggregate
    /// commitment; the aggregate randomness and auxiliary values stay with the device.
    fn tally(&self, agg: &Vec<G::Scalar>) -> Result<(Vec<G::Scalar>, Self::TallyProof), HaechiError>;

    fn ser_tally_proof(&self, proof: &Self::TallyProof) -> Self::SerTallyProof;

    /// Verifies the single amortized well-formedness proof against the whole record.
    fn verify_proof(&self, record: &Self::Record) -> Result<(), HaechiError>;

    /// Verifies the confirmation code chain over cast and challenged entries alike.
    fn verify_cast(&self, record: &Self::Record) -> Result<(), HaechiError>;

    /// VerifyUnique: no two entries of the record share an identifier hash.
    fn verify_unique(&self, record: &Self::Record) -> Result<(), HaechiError>;

    /// VerifyRecord: the number of cast ballots equals the number of voters who cast.
    fn verify_record(&self, record: &Self::Record, num_voters: usize) -> Result<(), HaechiError>;

    /// Verifies that every published challenged ballot opens to its commitment.
    fn verify_openings(&self, record: &Self::Record) -> Result<(), HaechiError>;

    /// VerifyConf: the code is in the record under the given status and is the code of the
    /// commitment and identifier hash recorded with it.
    fn verify_conf(
        &self,
        conf: &Self::Hash,
        status: BallotStatus,
        record: &Self::Record,
    ) -> Result<(), HaechiError>;

    fn verify_tally(
        &self,
        record: &Self::Record,
        votes: &Vec<G::Scalar>,
        proof: &Self::TallyProof,
    ) -> Result<(), HaechiError>;

    fn verify_conf_exists(
        &self,
        conf: &Self::Hash,
        record: &Self::Record,
    ) -> Result<(), HaechiError>;
}
