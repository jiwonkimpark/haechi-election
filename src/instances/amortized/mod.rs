use serde::{Deserialize, Serialize};
use crate::instances::{BallotOpening, BallotStatus};

pub mod traits;
mod r#macro;
pub mod ec_haechi_am;
pub mod ff_haechi_am;

/// A published challenged ("spoiled") ballot of an amortized record: the commitment, its
/// identifier hash and confirmation code, and the opening. It has no proof of its own, is
/// not covered by the amortized proof, and is never counted.
pub struct ChallengedBallot<C, H, S> {
    pub com: C,
    pub id_hash: H,
    pub conf: H,
    pub opening: BallotOpening<S>,
    /// Number of cast ballots that precede it, i.e. its place in the confirmation code chain.
    pub after_cast: usize,
}

/// Election record for the amortized schemes.
///
/// Laid out as parallel arrays rather than a vector of per-ballot structs so that the
/// commitment list can be handed to the prover and verifier as a `&[C]` with no copy —
/// at a million ballots that copy would be hundreds of megabytes. For the same reason the
/// published challenged ballots are kept apart in `challenged`: `coms` holds cast ballots
/// only.
///
/// `proof` is `None` while voting is open and holds the single `Pi_1^Am` proof for the
/// whole record after `finalize`.
pub struct AmortizedElectionRecord<C, H, P, S> {
    pub coms: Vec<C>,
    pub id_hashes: Vec<H>,
    pub confs: Vec<H>,
    pub challenged: Vec<ChallengedBallot<C, H, S>>,
    pub proof: Option<P>,
}

impl<C, H, P, S> AmortizedElectionRecord<C, H, P, S> {
    pub fn new() -> Self {
        Self { coms: Vec::new(), id_hashes: Vec::new(), confs: Vec::new(), challenged: Vec::new(), proof: None }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            coms: Vec::with_capacity(capacity),
            id_hashes: Vec::with_capacity(capacity),
            confs: Vec::with_capacity(capacity),
            challenged: Vec::new(),
            proof: None,
        }
    }

    pub fn push(&mut self, com: C, id_hash: H, conf: H) {
        self.coms.push(com);
        self.id_hashes.push(id_hash);
        self.confs.push(conf);
    }

    /// Appends a published challenged ballot at the current end of the record.
    pub fn push_challenged(&mut self, com: C, id_hash: H, conf: H, opening: BallotOpening<S>) {
        let after_cast = self.coms.len();
        self.challenged.push(ChallengedBallot { com, id_hash, conf, opening, after_cast });
    }

    /// Number of cast ballots.
    pub fn len(&self) -> usize {
        self.coms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.coms.is_empty()
    }

    /// Every entry, cast and challenged, in the order it was appended.
    pub fn entries(&self) -> impl Iterator<Item = (&C, &H, &H, BallotStatus)> + '_ {
        let mut challenged = self.challenged.iter().peekable();
        let mut cast = 0;
        std::iter::from_fn(move || {
            if let Some(c) = challenged.next_if(|c| c.after_cast <= cast) {
                return Some((&c.com, &c.id_hash, &c.conf, BallotStatus::Challenged));
            }
            if cast < self.coms.len() {
                cast += 1;
                return Some((&self.coms[cast - 1], &self.id_hashes[cast - 1], &self.confs[cast - 1], BallotStatus::Cast));
            }
            None
        })
    }
}

impl<C, H, P, S> Default for AmortizedElectionRecord<C, H, P, S> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Serialize, Deserialize)]
pub struct SerializableAmortizedElectionRecord<C, H, P> {
    pub coms: Vec<C>,
    pub id_hashes: Vec<H>,
    pub confs: Vec<H>,
    pub proof: Option<P>,
}

impl<C, H, P> SerializableAmortizedElectionRecord<C, H, P> {
    pub fn new(coms: Vec<C>, id_hashes: Vec<H>, confs: Vec<H>, proof: Option<P>) -> Self {
        Self { coms, id_hashes, confs, proof }
    }
}
