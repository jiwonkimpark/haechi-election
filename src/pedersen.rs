use std::marker::PhantomData;
use crate::errors::HaechiError;
use crate::errors::HaechiError::InitError;
use crate::group::{GroupWrapper};

pub struct PedersenCommitment<G: GroupWrapper> {
    phantom_data: PhantomData<G>
}

impl<G: GroupWrapper> PedersenCommitment<G> {
    pub fn commit(pp: &Vec<G::GE>, rand: &G::Scalar, values: &Vec<G::Scalar>) -> Result<G::GE, HaechiError> {
        if pp.len() != values.len() + 1 {
            return Err(InitError { reason: "The number of Pedersen generators does not match with vector length".to_string() })
        }

        let mut scalars = values.clone();
        scalars.extend_from_slice(vec![rand.clone()].as_slice());
        let res = G::msm(pp, &scalars);
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use ff::Field;
    use crate::group::{GroupWrapper, WGroupElement};
    use crate::group::elliptic::{P256, P384};
    use crate::group::integer::EG_Integer;
    use crate::pedersen::{PedersenCommitment};

    fn test_pedersen_with<G: GroupWrapper>() {
        let pp = vec![G::generator(), G::GE::identity()];

        let one = G::Scalar::ONE;
        let zero = G::Scalar::ZERO;
        let com = PedersenCommitment::<G>::commit(&pp, &zero, &vec![one]).unwrap();

        assert_eq!(com, G::generator());
    }

    #[test]
    fn test_pedersen() {
        test_pedersen_with::<P256>();
        test_pedersen_with::<P384>();
        test_pedersen_with::<EG_Integer>();
    }
}