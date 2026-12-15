#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HaechiError {
    ForbiddenChoiceError {
        reason: String,
    },
    CastAsIntendedVerifyError{
        reason: String,
    },
    TalliedAsCastVerifyError{
        reason: String,
    },
    ChallengeVerifyError {
        reason: String,
    },
    RecordVerifyError {
        reason: String,
    },
    InitError {
        reason: String,
    },
    ProofVerifyError {
        reason: String,
    },
    ForbiddenVotingRuleError,
    GeneratorError {
        reason: String,
    },
    ROHashError,
    HashError {
        reason: String,
    },
    ChallengeSpaceError,
}