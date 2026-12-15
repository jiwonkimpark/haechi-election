use crate::group::GroupWrapper;
use crate::utils::interpolate_with;

pub struct Polynomial<G: GroupWrapper> {
    pub evals: Vec<G::Scalar>, // for a poly f, store f(0), f(1), ..., f(d) (d is the degree)
}

impl<G: GroupWrapper> Polynomial<G> {
    pub fn new(evals: &Vec<G::Scalar>) -> Polynomial<G> {
        Polynomial { evals: evals.clone() }
    }

    pub fn degree(&self) -> usize {
        self.evals.len() - 1
    }

    // evaluation with lagrange polynomial
    pub fn eval(&self, x: G::Scalar, weights: &Vec<G::Scalar>) -> G::Scalar {
        interpolate_with::<G>(x, &self.evals, weights, self.degree())
    }

}

#[cfg(test)]
mod tests {
    use crate::group::GroupWrapper;
    use crate::group::elliptic::P256;
    use crate::polynomial::Polynomial;
    use crate::utils::barycentric_weights;

    fn test_polynomial_with<G: GroupWrapper>() {
        // f(x) = (x+1)(x+2)
        // f(0) = 2, f(1) = 6, f(2) = 12
        let weights_f = barycentric_weights::<G>(2);
        let two = G::Scalar::from(2);
        let six = G::Scalar::from(6);
        let twelve = G::Scalar::from(12);

        let f = Polynomial::<G>::new(&vec![two, six, twelve]);

        assert_eq!(f.degree(), 2);

        let should_be_twenty = f.eval(G::Scalar::from(3), &weights_f);
        assert_eq!(should_be_twenty, G::Scalar::from(20));

        let should_be_thirty = f.eval(G::Scalar::from(4), &weights_f);
        assert_eq!(should_be_thirty, G::Scalar::from(30));

    }

    #[test]
    fn test_polynomial() {
        test_polynomial_with::<P256>()
    }
}