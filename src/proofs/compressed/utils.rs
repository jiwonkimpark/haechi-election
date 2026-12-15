use std::rc::Rc;
use ff::Field;
use rayon::prelude::*;
use crate::errors::HaechiError;
use crate::group::{GroupWrapper, WGroupElement};
use crate::pedersen::PedersenCommitment;
use crate::proofs::compressed::PublicParams;

pub fn extended_len_of_y(curr_len: usize) -> usize {
    2_usize.pow(curr_len.ilog2() + 1) - 1
}

pub fn extend_y<G: GroupWrapper>(y: &mut Vec<G::Scalar>) {
    let extended_len = extended_len_of_y(y.len());
    while y.len() < extended_len {
        y.push(G::Scalar::ZERO);
    }
}

pub fn commit_to_y<G: GroupWrapper>(pp: &PublicParams<G>, r: &G::Scalar, y: &Vec<G::Scalar>) -> Result<G::GE, HaechiError> {
    let mut generators = pp.g.clone();
    generators.push(pp.h.clone());

    PedersenCommitment::<G>::commit(&generators, &r, &y)
}

pub fn compress_g<G: GroupWrapper>(g_L: &[G::GE], g_R: &[G::GE], c: &G::Scalar) -> Vec<G::GE> {
    assert_eq!(g_L.len(), g_R.len());

    let mut compressed = Vec::new();
    for i in 0..g_L.len() {
        let l = &g_L[i];
        let r = &g_R[i];
        compressed.push(G::op_aggregate_commits(&G::op_commit(&c, l), r));
    }
    compressed
}

pub fn extend_inputs<G: GroupWrapper>(x: &Vec<G::Scalar>, left: bool) -> Vec<G::Scalar> {
    let n = x.len();
    if left {
        [x.clone(), vec![G::Scalar::ZERO; n]].concat()
    } else {
        [vec![G::Scalar::ZERO; n], x.clone()].concat()
    }
}

pub fn compress_L_prime<'a, G: GroupWrapper>(
    c: G::Scalar,
    L_prime: Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar + 'a>,
) -> Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar + 'a> {
    let L_prime_for_R = Rc::clone(&L_prime);
    let L_prime_for_L = Rc::clone(&L_prime);

    Rc::new(move |x: &Vec<G::Scalar>| {
        let l_val = L_prime_for_L(&extend_inputs::<G>(x, true));
        let r_val = L_prime_for_R(&extend_inputs::<G>(x, false));

        (c * l_val) + r_val
    })
}

pub fn first_round_message<'a, G: GroupWrapper>(
    g: &[G::GE],
    z: &[G::Scalar],
    L_prime: Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar + 'a>,
    k: &G::GE,
    is_A: bool
) -> G::GE {
    let L: Box<dyn Fn(&Vec<G::Scalar>) -> G::Scalar> = if is_A {
        Box::new(|x: &Vec<G::Scalar>| L_prime(&extend_inputs::<G>(x, false)))
    } else {
        Box::new(|x: &Vec<G::Scalar>| L_prime(&extend_inputs::<G>(x, true)))
    };

    // let g_to_z = g.iter().zip(z.iter()).fold(
    //     G::GE::identity(), |acc, (g, z)| {
    //         G::op_aggregate_commits(&acc, &G::op_commit(z, g))
    //     });
    let g_to_z = G::msm(&g.to_vec(), &z.to_vec());

    let L_res = L(&z.to_vec());
    let k_to_L = G::op_commit(&L_res, &k);
    G::op_aggregate_commits(&g_to_z, &k_to_L)
}

fn recursive<'a, G: GroupWrapper>(
    pp: &PublicParams<G>,
    L_prime: Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar + 'a>,
    z_prime: &Vec<G::Scalar>,
    g_prime: &Vec<G::GE>,
    Q: &G::GE,
    k: &G::GE,
    prover_msgs: &mut Vec<(G::GE, G::GE)>,
    transcripts: &mut Vec<u8>,
) -> Result<(G::Scalar, G::Scalar), HaechiError> {
    if z_prime.len() == 2 {
        return Ok((z_prime[0], z_prime[1]));
    }

    let (g_L, g_R) = g_prime.split_at(g_prime.len() / 2);
    let (z_L, z_R) = z_prime.split_at(z_prime.len() / 2);

    let A = first_round_message::<G>(&g_R, &z_L, Rc::clone(&L_prime), &k, true);
    let B = first_round_message::<G>(&g_L, &z_R, Rc::clone(&L_prime), &k, false);

    prover_msgs.push((A.clone(), B.clone()));

    transcripts.extend_from_slice(A.as_bytes().as_slice());
    transcripts.extend_from_slice(B.as_bytes().as_slice());
    let c = G::ro_hash(&transcripts)?;

    let new_g_prime = compress_g::<G>(&g_L, &g_R, &c);
    let new_Q = G::op_aggregate_commits(&G::op_aggregate_commits(&A, &G::op_commit(&c, &Q)), &G::op_commit(&(c * c), &B));
    let new_L_prime = compress_L_prime::<G>(c.clone(), L_prime);

    // let new_z_prime = z_L.iter().zip(z_R.iter()).map(
    //     |(&l, &r)| l + c * r
    // ).collect::<Vec<G::Scalar>>();

    let new_z_prime: Vec<G::Scalar> = z_L.par_iter()
        .zip(z_R.par_iter())
        .map(|(&l, &r)| l + c * r)
        .collect();

    recursive(pp, new_L_prime, &new_z_prime, &new_g_prime, &new_Q, k, prover_msgs, transcripts)
}

pub fn compress<'a, G: GroupWrapper>(
    pp: &PublicParams<G>,
    z_prime: &Vec<G::Scalar>,
    g_prime: &Vec<G::GE>,
    Q: &mut G::GE,
    tilde_L: Rc<dyn Fn(&Vec<G::Scalar>) -> G::Scalar + 'a>,
    k: &G::GE,
    transcripts: &mut Vec<u8>,
) -> Result<(Vec<(G::GE, G::GE)>, (G::Scalar, G::Scalar)), HaechiError>
where
{
    assert_eq!(z_prime.len(), g_prime.len());

    let mut prover_msgs = Vec::new();
    let (z_0, z_1) = recursive(pp, Rc::clone(&tilde_L), z_prime, g_prime, Q, k, &mut prover_msgs, transcripts)?;

    Ok((prover_msgs, (z_0, z_1)))
}