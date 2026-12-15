use std::iter::{once, repeat};
use ff::derive::rand_core::OsRng;
use ff::Field;
use rayon::prelude::*;
use crate::group::GroupWrapper;
use crate::polynomial::Polynomial;
use crate::utils::{interpolate_with, scalar_to_bits};

pub fn f_poly<G: GroupWrapper>(x_vals: &Vec<G::Scalar>) -> Polynomial<G> {
    let f_0 = G::Scalar::random(&mut OsRng);
    let f_evals = once(f_0.clone()).chain(x_vals.clone()).collect();

    Polynomial::<G>::new(&f_evals)
}

/// h(x) = f(x) * (1 - f(x))
pub fn h_poly<G: GroupWrapper>(f: &Polynomial<G>, weights_f: &Vec<G::Scalar>) -> Polynomial<G> {
    let n = f.degree();

    let mut h_evals = f.evals.iter().map(
        |fi| *fi - *fi * *fi
    ).collect::<Vec<G::Scalar>>();

    (n + 1..=2 * n).into_iter().for_each(|i| {
        let fi = f.eval(G::Scalar::from(i as u64), weights_f);
        h_evals.push(fi - fi * fi);
    });

    Polynomial::<G>::new(&h_evals)
}

pub fn y_from<G: GroupWrapper>(choices: &Vec<G::Scalar>, f: &Polynomial<G>, h: &Polynomial<G>) -> Vec<G::Scalar> {
    let deg_f = f.degree();
    assert_eq!(choices.len(), deg_f);

    let mut y = choices.clone();
    y.extend_from_slice(&[f.evals[0]]);
    y.extend_from_slice(&[h.evals[0]]);
    y.extend_from_slice(&h.evals.split_at(deg_f + 1).1); // don't need to commit to h(1), ..., h(deg_f)
    assert_eq!(y.len(), 2 * deg_f + 2);

    y
}

pub fn choices_to_bit_vec<G: GroupWrapper>(choices: &Vec<G::Scalar>, max_choice: usize, _desired_sum: usize) -> Vec<G::Scalar> {
    let num_bits = max_choice.ilog2() + 1;
    choices
        .iter()
        .flat_map(|c| {
            if *c >= G::Scalar::from((1usize << num_bits) as u64) {
                panic!("A choice is bigger than available bits")
            }
            scalar_to_bits::<G>(c, num_bits as usize)
        })
        .collect::<Vec<G::Scalar>>()
}

pub fn L<G: GroupWrapper>(
    y: &Vec<G::Scalar>,
    c: G::Scalar,
    rho: G::Scalar,
    _max_choice: usize,
    x_len: usize,
    weights_f: &Vec<G::Scalar>,
    weights_h: &Vec<G::Scalar>,
) -> G::Scalar {
    let (term_1, (term_2, term_3)) = rayon::join(
        || {
            // Parallel sum
            y.par_iter()
                .take(x_len)
                .copied()
                .reduce(|| G::Scalar::ZERO, |a, b| a + b)
        },
        || {
            // Compute both phi terms in parallel
            rayon::join(
                || phi_1::<G>(y, c, x_len, weights_f) * rho,
                || phi_2::<G>(y, c, x_len, weights_h) * rho * rho,
            )
        },
    );

    term_1 + term_2 + term_3
}

pub fn L_for_bits<G: GroupWrapper>(
    y: &Vec<G::Scalar>,
    c: G::Scalar,
    rho: G::Scalar,
    max_choice: usize,
    num_candidates: usize,
    weights_f: &Vec<G::Scalar>,
    weights_h: &Vec<G::Scalar>,
) -> G::Scalar {
    let num_choice_bits = (max_choice.ilog2() + 1) as usize;
    let mut sum = G::Scalar::ZERO;
    for i in 0..num_candidates {
        for j in 0..num_choice_bits {
            let pow = (2 as u32).pow(j as u32);
            sum += y[i * num_choice_bits + j] * G::Scalar::from(pow as u64);
        }
    }
    let term_1 = sum;

    let x_len = num_choice_bits * num_candidates;
    let term_2 = phi_1::<G>(y, c, x_len, weights_f) * rho;
    let term_3 = phi_2::<G>(y, c, x_len, weights_h) * rho * rho;

    term_1 + term_2 + term_3
}

fn phi_1<G: GroupWrapper>(
    y: &Vec<G::Scalar>,
    c: G::Scalar,
    x_len: usize,
    weights_f: &Vec<G::Scalar>,
) -> G::Scalar {
    // Same as running f lagrange interpolation
    // but replace f(0) with y[n] and
    // f(1), ..., f(n) with y[0], ..., y[n-1]
    let deg_f = x_len;

    let inputs = once(y[x_len].clone())
        .chain(y[..x_len].iter().cloned())
        .collect::<Vec<G::Scalar>>();

    interpolate_with::<G>(c, &inputs, weights_f, deg_f)
}

fn phi_2<G: GroupWrapper>(
    y: &Vec<G::Scalar>,
    c: G::Scalar,
    x_len: usize,
    weights_h: &Vec<G::Scalar>,
) -> G::Scalar {
    // Same as running h lagrange interpolation
    // but replace h(0) with y[n+1] and
    // h(1), ..., h(n) with 0
    // h(n+1), ..., h(2n) with y[n+2], ..., y[2n+1]
    let deg_h = 2 * x_len;

    let inputs = once(y[x_len + 1].clone())
        .chain(repeat(G::Scalar::ZERO).take(x_len))
        .chain(y[x_len + 2..2 * x_len + 2].iter().cloned())
        .collect::<Vec<G::Scalar>>();

    interpolate_with::<G>(c, &inputs, weights_h, deg_h)
}

pub fn fill_dummies_and_bit_vec<G: GroupWrapper>(choices: &Vec<G::Scalar>, max_choice: usize, desired_sum: usize) -> Vec<G::Scalar> {
    let choices_with_dummies = fill_dummies::<G>(choices, max_choice, desired_sum);
    choices_to_bit_vec::<G>(&choices_with_dummies, max_choice, desired_sum)
}


pub fn fill_dummies<G: GroupWrapper>(choices: &Vec<G::Scalar>, max_choice: usize, desired_sum: usize) -> Vec<G::Scalar> {
    let num_dummies = desired_sum.div_ceil(max_choice);
    let mut dummies: Vec<G::Scalar> = Vec::with_capacity(num_dummies);

    let mut choices_sum = choices.iter().fold(
        G::Scalar::ZERO, |acc, c|
            acc + c
    );

    let desired_sum_scalar = G::Scalar::from(desired_sum as u64);
    let k_scalar = G::Scalar::from(max_choice as u64);

    for _ in 0..num_dummies {
        let dummy_val = if desired_sum_scalar - choices_sum >= k_scalar {
            k_scalar
        } else {
            desired_sum_scalar - choices_sum
        };

        dummies.push(dummy_val);
        choices_sum += dummy_val;
    }

    let mut ret = choices.clone();
    ret.append(&mut dummies);

    assert_eq!(ret.len(), choices.len() + num_dummies);

    ret
}

pub fn default_preprocess<G: GroupWrapper>(choices: &Vec<G::Scalar>, _max_choice: usize, _desired_sum: usize) -> Vec<G::Scalar> {
    choices.clone()
}