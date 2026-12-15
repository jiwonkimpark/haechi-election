use crate::errors::HaechiError;
use crate::group::GroupWrapper;
use crate::instances::BallotStatus;

pub trait Haechi<G: GroupWrapper> {
    /// An alias for the type of a commitment; it will be a group element of the choice of a group
    type Commitment;

    /// An alias for the type of a hash
    type Hash;

    /// An alias for the type of a proof. This will contain a group element and multiple scalars.
    type Proof;

    type SerProof;

    /// An alias for the type of the tally proof: the proof that the announced tally opens
    /// the aggregate commitment, replacing the aggregate opening that used to be published.
    type TallyProof;

    type SerTallyProof;

    /// An alias for the type of an election record.
    type Record;

    /// An alias for the type of a serializable election record.
    type SerRecord;

    /// gets the voter's choices and returns the commitment, proof, and a confirmation code.
    fn vote(&self, choices: &Vec<G::Scalar>, prev_conf: &Self::Hash) -> Result<(Self::Commitment, G::Scalar, Self::Proof, Self::Hash, Self::Hash, Vec<G::Scalar>), HaechiError>;

    /// generates a confirmation code using the commitment and the previous confirmation code
    fn conf(&self, com: &Self::Commitment, id_hash: &Self::Hash, conf_prev: &Self::Hash) -> Result<Vec<u8>, HaechiError>;

    /// When challenged, output the proof of correctness of commitment
    fn challenge_prove(&self, choices: &Vec<G::Scalar>, r: G::Scalar, y: &Vec<G::Scalar>) -> (G::Scalar, Vec<G::Scalar>);

    /// Voter.Chal: run by the voter with their own selections. Recomputes the commitment
    /// from the opening and the confirmation code from the recomputed commitment, and
    /// compares both with what the device handed out before the voter chose to challenge.
    /// `prev_conf` is the code the ballot is chained to.
    fn challenge_verify(&self, r: &G::Scalar, aux: &Vec<G::Scalar>, choices: &Vec<G::Scalar>, com: &Self::Commitment, id_hash: &Self::Hash, prev_conf: &Self::Hash, conf: &Self::Hash) -> Result<(), HaechiError>;

    /// Device.Publish: appends a challenged ballot together with its opening to the
    /// election record, marked as challenged. It is not added to the aggregate.
    fn publish(&self, choices: &Vec<G::Scalar>, r: &G::Scalar, y: &Vec<G::Scalar>, com: &Self::Commitment, proof: Self::Proof, id_hash: &Self::Hash, conf: &Self::Hash, records: &mut Vec<Self::Record>) -> Result<(), HaechiError>;

    /// Device.Discard: erases a challenged ballot and its opening. Nothing about it
    /// appears in the election record.
    fn discard(&self, r: G::Scalar, y: Vec<G::Scalar>, proof: Self::Proof);

    /// When cast, updates the raw aggregates and the election record
    fn cast(&self, agg: &mut Vec<G::Scalar>, rand: &G::Scalar, choices: &Vec<G::Scalar>, com: &Self::Commitment, proof: Self::Proof, id_hash: &Self::Hash, conf: &Self::Hash, records: &mut Vec<Self::Record>) -> Result<(), HaechiError>;

    /// Outputs the tally result together with a proof that it is the selection part of the
    /// opening of the aggregate commitment. The aggregate randomness and the aggregate
    /// auxiliary values stay with the device and are never published.
    fn tally(&self, agg: &Vec<G::Scalar>) -> Result<(Vec<G::Scalar>, Self::TallyProof), HaechiError>;

    /// Serializes a tally proof, for publication and for measuring its size.
    fn ser_tally_proof(&self, proof: &Self::TallyProof) -> Self::SerTallyProof;

    /// verifies the confirmation code chain over the whole record, cast and challenged
    /// entries alike; run by any verifier.
    fn verify_cast(&self, record: &Vec<Self::Record>) -> Result<(), HaechiError>;

    /// VerifyProof: verifies the well-formedness proof of every cast ballot.
    fn verify_proof(&self, record: &Vec<Self::Record>) -> Result<(), HaechiError>;

    /// VerifyUnique: no two entries of the record share an identifier hash, so no ballot
    /// is duplicated and none is both cast and challenged.
    fn verify_unique(&self, record: &Vec<Self::Record>) -> Result<(), HaechiError>;

    /// VerifyRecord: the number of cast ballots equals the number of voters who cast.
    fn verify_record(&self, record: &Vec<Self::Record>, num_voters: usize) -> Result<(), HaechiError>;

    /// Verifies that every published challenged ballot opens to its commitment; run by
    /// anyone, in particular by voters who verify their challenge after the record is public.
    fn verify_openings(&self, record: &Vec<Self::Record>) -> Result<(), HaechiError>;

    /// verifies tallied-as-cast verifiability; run by any verifier.
    /// Only cast ballots enter the aggregate.
    fn verify_tally(&self, record: &Vec<Self::Record>, votes: &Vec<G::Scalar>, proof: &Self::TallyProof) -> Result<(), HaechiError>;

    /// VerifyConf: the confirmation code is in the record under the given status, and it
    /// is the code of the commitment and identifier hash recorded with it; run by the voter.
    fn verify_conf(&self, conf: &Self::Hash, status: BallotStatus, record: &Vec<Self::Record>) -> Result<(), HaechiError>;

    /// verifies if a specific confirmation code exists in the record; run by the voter (owner of conf)
    fn verify_conf_exists(&self, conf: &Self::Hash, record: &Vec<Self::Record>) -> Result<(), HaechiError>;
}