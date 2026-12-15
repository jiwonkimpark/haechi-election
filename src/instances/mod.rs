use serde::{Deserialize, Serialize};
use ff::Field;
use crate::errors::HaechiError;
use crate::group::GroupWrapper;
use crate::pedersen::PedersenCommitment;

pub mod ec_haechi;
pub mod ff_haechi;
pub mod amortized;
mod r#macro;

/// Chain value the first ballot of an election is chained to. The confirmation code of
/// every later ballot is chained to the code of the entry before it in the record.
pub const INITIAL_CONF: [u8; 32] = [0u8; 32];

/// Whether an entry of the election record is a cast ballot or a published challenged
/// ("spoiled") ballot. Challenged ballots are never counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BallotStatus {
    Cast,
    Challenged,
}

/// The opening of a published challenged ballot: `(x, aux, sigma)`.
///
/// `aux` holds the auxiliary values only, without the zero extension the compressed
/// instantiation commits to; verifiers re-apply the extension.
#[derive(Clone, Debug, PartialEq)]
pub struct BallotOpening<S> {
    pub selections: Vec<S>,
    pub aux: Vec<S>,
    pub randomness: S,
}

/// One entry of the election record. A cast ballot carries no opening; a published
/// challenged ballot carries the opening of its commitment and is marked as such.
pub struct ElectionRecord<C, P, H, S> {
    pub(crate) com: C,
    pub(crate) proof: P,
    pub(crate) id_hash: H,
    pub(crate) conf: H,
    pub(crate) opening: Option<BallotOpening<S>>,
}

impl<C, P, H, S> ElectionRecord<C, P, H, S> {
    /// A cast ballot.
    pub fn new(com: C, proof: P, id_hash: H, conf: H) -> Self {
        Self { com, proof, id_hash, conf, opening: None }
    }

    /// A published challenged ballot.
    pub fn new_challenged(com: C, proof: P, id_hash: H, conf: H, opening: BallotOpening<S>) -> Self {
        Self { com, proof, id_hash, conf, opening: Some(opening) }
    }

    pub fn status(&self) -> BallotStatus {
        match self.opening {
            None => BallotStatus::Cast,
            Some(_) => BallotStatus::Challenged,
        }
    }

    pub fn opening(&self) -> Option<&BallotOpening<S>> {
        self.opening.as_ref()
    }

    pub fn conf(&self) -> &H {
        &self.conf
    }

    pub fn id_hash(&self) -> &H {
        &self.id_hash
    }
}

/// Serialized form of a cast ballot record.
#[derive(Serialize, Deserialize)]
pub struct SerializableElectionRecord<C, P, H> {
    pub(crate) com: C,
    pub(crate) proof: P,
    pub(crate) id_hash: H,
    pub(crate) conf: H,
}

impl<C, P, H> SerializableElectionRecord<C, P, H> {
    pub fn new(com: C, proof: P, id_hash: H, conf: H) -> Self {
        Self{ com, proof, id_hash, conf }
    }
}

/// Serialized form of a published challenged ballot record: the ballot record plus its
/// opening. `selections` is whatever compact encoding the election rule admits; for 0/1
/// selections use [`pack_selection_bits`].
#[derive(Serialize, Deserialize)]
pub struct SerializableChallengedRecord<C, P, H, S> {
    pub(crate) com: C,
    pub(crate) proof: P,
    pub(crate) id_hash: H,
    pub(crate) conf: H,
    pub(crate) selections: Vec<u8>,
    pub(crate) aux: Vec<S>,
    pub(crate) randomness: S,
}

impl<C, P, H, S> SerializableChallengedRecord<C, P, H, S> {
    pub fn new(com: C, proof: P, id_hash: H, conf: H, selections: Vec<u8>, aux: Vec<S>, randomness: S) -> Self {
        Self { com, proof, id_hash, conf, selections, aux, randomness }
    }
}

/// Packs 0/1 selections into bits, least significant bit first. Returns `None` if a
/// selection is neither 0 nor 1.
pub fn pack_selection_bits<S: Field>(selections: &[S]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; selections.len().div_ceil(8)];
    for (i, s) in selections.iter().enumerate() {
        if *s == S::ONE {
            out[i / 8] |= 1 << (i % 8);
        } else if *s != S::ZERO {
            return None;
        }
    }
    Some(out)
}

/// Recomputes the commitment of an opened ballot. `y` may be given with or without the
/// zero extension; it is extended to `committed_len` before committing.
pub(crate) fn open_commitment<G: GroupWrapper>(
    generators: &[G::GE],
    committed_len: usize,
    randomness: &G::Scalar,
    mut y: Vec<G::Scalar>,
) -> Result<G::GE, HaechiError> {
    if y.len() > committed_len || generators.len() < committed_len + 1 {
        return Err(HaechiError::ChallengeVerifyError {
            reason: "The opening is longer than the committed vector.".to_string(),
        });
    }
    y.resize(committed_len, G::Scalar::ZERO);

    PedersenCommitment::<G>::commit(&generators[..committed_len + 1].to_vec(), randomness, &y)
}

pub struct PublicParams<G: GroupWrapper> {
    pub param_hash: Vec<u8>,
    pub gen_hash: Vec<u8>,
    pub base_hash: Vec<u8>,
    pub generators: Vec<G::GE>,
}

pub const NUM_GENERATORS: usize = 65536;