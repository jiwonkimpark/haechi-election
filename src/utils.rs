use std::path::Path;
use ff::Field;
use rayon::prelude::*;
use crate::group::{GroupWrapper, WScalar};

/// Lagrange interpolation where the nodes are {0, 1, 2, ..., d}
/// and the corresponding y values {y[0], y[1], ..., y[d]}
pub fn interpolate_with<G: GroupWrapper>(
    x: G::Scalar,
    y: &Vec<G::Scalar>,
    weights: &Vec<G::Scalar>,
    deg: usize
) -> G::Scalar {
    for i in 0..=deg {
        if x == G::Scalar::from(i as u64) {
            return y[i];
        }
    }

    // Compute numerator product Π(x - j)
    let numerator = (0..=deg)
        .into_par_iter()
        .map(|j| x - G::Scalar::from(j as u64))
        .reduce(|| G::Scalar::ONE, |a, b| a * b);

    // Compute sum Σ y_i * w_i / (x - i)
    let sum = (0..=deg)
        .into_par_iter()
        .filter(|&i| y[i] != G::Scalar::ZERO)
        .map(|i| {
            y[i] * weights[i] * (x - G::Scalar::from(i as u64)).invert().unwrap()
        })
        .reduce(|| G::Scalar::ZERO, |a, b| a + b);

    numerator * sum
}

fn lagrange_basis<G: GroupWrapper>(x: G::Scalar, i: usize, deg: usize) -> G::Scalar {
    let mut basis = G::Scalar::ONE;

    for j in 0..=deg {
        if j == i { continue; }
        basis *= (x - G::Scalar::from(j as u64)) * (G::Scalar::from(i as u64) - G::Scalar::from(j as u64)).invert().unwrap();
        // we can use unwrap() because i - j does not become 0
    }

    basis
}

pub fn scalar_to_bits<G: GroupWrapper>(s: &G::Scalar, len: usize) -> Vec<G::Scalar> {
    let bytes = s.as_bytes();
    let bits: Vec<G::Scalar> = bytes
        .iter().rev() // change to little endian
        .flat_map(|&byte| (0..8).map(move |i| (byte >> i) & 1 == 1))
        .take(len)
        .map(|bit| if bit { G::Scalar::ONE } else { G::Scalar::ZERO })
        .collect();

    bits
}

pub fn barycentric_weights<G: GroupWrapper>(deg: usize) -> Vec<G::Scalar> {
    let mut w = vec![G::Scalar::ONE; deg + 1];

    for i in 0..=deg {
        let mut denom = G::Scalar::ONE;
        let xi = G::Scalar::from(i as u64);

        for j in 0..=deg {
            if i != j {
                denom *= xi - G::Scalar::from(j as u64);
            }
        }
        w[i] = denom.invert().unwrap();
    }

    w
}

pub fn root_abs_path() -> String {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let abs_path = Path::new(manifest_dir);
    abs_path.to_str().unwrap().to_owned()
}