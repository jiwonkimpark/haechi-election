use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use crypto_bigint::{ArrayEncoding, U4096};
use hash2curve::{hash_to_field, ExpandMsgXmd};
use sha2_v0_9::Sha256;
use crate::errors::HaechiError;
use crate::group::integer_4096::{GroupElement, Scalar, P_HEX, Q_HEX};
use crate::group::{GroupWrapper, WGroupElement, WScalar, SerializableGroupElement};
use crate::utils::root_abs_path;
use rayon::prelude::*;

pub struct EG_Integer;

pub const EG4096_DST: &[u8] = b"EG4096_XMD:SHA-256_RO_";

/// Fewest bases a thread takes in [`GroupWrapper::msm`]; below this, splitting further costs
/// more in lost bucket sharing than the extra thread gains.
const MSM_MIN_SHARE: usize = 16;

impl WGroupElement for GroupElement {
    fn as_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }

    fn identity() -> Self {
        Self::IDENTITY
    }
}

impl SerializableGroupElement for GroupElement {
}

impl WScalar for Scalar {
    fn as_bytes(&self) -> Vec<u8> {
        self.value().to_be_byte_array().to_vec()
    }
}

impl GroupWrapper for EG_Integer {
    type GE = GroupElement;
    type SerdeGE = GroupElement;
    type Scalar = Scalar;

    fn p() -> &'static str {
        P_HEX
    }

    fn q() -> &'static str {
        Q_HEX
    }

    fn generators(param_hash: &Vec<u8>, num: usize) -> Result<Vec<Self::GE>, HaechiError> {
        const EXP_HEX: &str = "000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000bcb17217f7d1cf79abc9e3b39803f2f6af40f343267298b62d8a0d175b8bab857ae8f428165418806c62b0ea36355a3a73e0c741985bf6a0e3130179bf2f0b43e33ad862923861b8c9f768c4169519600bad06093f964b27e02d86831231a9160de48f4da53d8ab5e69e386b694bec1ae722d47579249d5424767c5c33b9151e07c5c11d106ac446d330b47db59d352e47a53157de04461900f6fe360db897df5316d87c94ae71dad0be84b647c4bcf818c23a2d4ebb53c702a5c8062d19f5e9b5033a94f7ff732f54129712869d97b8c96c412921a9d8679770f499a041c297cff79d4c9149eb6caf67b9ea3dc563d965f3aad1377ff22de9c3e62068dd0ed6151c37b4f74634c2bd09da912fd599f4333a8d2cc005627dca37bad43e64a3963119c0bfe34810a21ee7cfc421d53398cbc7a95b3bf585e5a04b790e2fe1fe9bc264fda8109f6454a082f5efb2f37ea237aa29df320d6ea860c41a9054ccd24876c6253f667bfb0139b5531ff30189961202fd2b0d55a75272c7fd73343f7899bca0b36a4c470a64a009244c84e77cebc92417d5bb13bf18167d8033eb6c4dd7879fd4a7f529fd4a7f529fd4a7f529fd4a7f529fd4a7f529fd4a7f529fd4a7f52a";
        const EXP: U4096 = U4096::from_be_hex(EXP_HEX);
        const GE_LEN_BYTES: usize = 512;

        // try to read generators from file
        let path = format!("{}/{}_generators", root_abs_path(), "integer4096");
        let open_res = File::open(&path);

        if open_res.is_ok() {
            let file = open_res.unwrap();
            let mut reader = BufReader::new(file);

            let mut generators: Vec<Self::GE> = Vec::new();

            for _ in 0..num {
                // Read the vector
                let mut buf = vec![0u8; GE_LEN_BYTES];
                reader.read_exact(&mut buf).expect("Unable to read from file");

                generators.push(GroupElement(U4096::from_be_slice(buf.as_slice())));
            }

            return Ok(generators);
        }

        // Each generator is an independent hash followed by one exponentiation by the
        // 3840-bit cofactor, so derive them on all threads; `collect` keeps index order.
        let generators: Vec<Self::GE> = (0..num)
            .into_par_iter()
            .map(|i| {
                let cnt_byte = i.to_le_bytes();
                let mut msg = Vec::with_capacity(param_hash.len() + cnt_byte.len());
                msg.extend_from_slice(param_hash.as_slice());
                msg.extend_from_slice(&cnt_byte);

                let u = hash_to_field::<GroupElement, ExpandMsgXmd<Sha256>, &[u8], &[u8]>(msg.as_slice(), EG4096_DST, 1);
                assert_eq!(u.len(), 1);

                u[0].exp_group_element(&GroupElement(EXP))
            })
            .collect();

        // Write to a temporary file and rename it, so an interrupted run never leaves a
        // truncated cache behind.
        let tmp_path = format!("{}.tmp", path);
        let mut writer = BufWriter::new(File::create(&tmp_path).expect("Unable to create file"));
        for g in &generators {
            writer.write_all(&g.to_bytes()).expect("Unable to write to file");
        }
        writer.flush().expect("Unable to write to file");
        drop(writer);
        std::fs::rename(&tmp_path, &path).expect("Unable to move generators file");

        Ok(generators)
    }

    fn ro_hash(msg: &Vec<u8>) -> Result<Self::Scalar, HaechiError> {
        let res = hash_to_field::<Scalar, ExpandMsgXmd<Sha256>, &[u8], &[u8]>(msg.as_slice(), EG4096_DST, 1);

        Ok(res[0])
    }

    fn op_aggregate_commits(g0: &Self::GE, g1: &Self::GE) -> Self::GE {
        g0.mul(g1)
    }

    fn op_commit(exp: &Self::Scalar, g: &Self::GE) -> Self::GE {
        g.exp(exp)
    }

    fn generator() -> Self::GE {
        Self::GE::GENERATOR
    }

    fn ge_to_serde(ge: &Self::GE) -> Self::SerdeGE {
        Self::SerdeGE { 0: ge.0.clone() } 
    }

    fn msm(ge: &Vec<Self::GE>, scalars: &Vec<Self::Scalar>) -> Self::GE {
        if ge.is_empty() {
            return Self::GE::IDENTITY;
        }

        // One Pippenger multi-exponentiation per thread, on an equal share of the bases.
        let share = ge.len().div_ceil(rayon::current_num_threads()).max(MSM_MIN_SHARE);
        ge.par_chunks(share)
            .zip(scalars.par_chunks(share))
            .map(|(points, scalars)| GroupElement::multi_exp(points, scalars))
            .reduce(|| Self::GE::IDENTITY, |acc, val| acc.mul(&val))
    }
}

#[cfg(test)]
mod tests {
    use crate::group::GroupWrapper;
    use crate::group::integer::EG_Integer;

    /// `msm` agrees with multiplying separate exponentiations, including for zero, one and
    /// small exponents and for lengths around the per-thread share.
    #[test]
    fn msm_matches_separate_exponentiations() {
        use ff::derive::rand_core::OsRng;
        use ff::Field;
        type S = <EG_Integer as GroupWrapper>::Scalar;

        let g = EG_Integer::generator();
        for len in [1usize, 2, 15, 16, 17, 100, 203] {
            let bases: Vec<_> = (0..len).map(|_| EG_Integer::op_commit(&S::random(&mut OsRng), &g)).collect();
            let scalars: Vec<S> = (0..len)
                .map(|i| match i % 4 {
                    0 => S::ZERO,
                    1 => S::ONE,
                    2 => -S::ONE,
                    _ => S::random(&mut OsRng),
                })
                .collect();

            let expected = bases
                .iter()
                .zip(scalars.iter())
                .map(|(b, s)| EG_Integer::op_commit(s, b))
                .fold(EG_Integer::op_commit(&S::ZERO, &g), |acc, v| EG_Integer::op_aggregate_commits(&acc, &v));
            assert_eq!(EG_Integer::msm(&bases, &scalars), expected);
        }
        assert_eq!(EG_Integer::msm(&vec![EG_Integer::generator()], &vec![S::ZERO]), EG_Integer::op_commit(&S::ZERO, &g));
    }

    #[test]
    fn generators() {
        let param_hash = b"example_param_hash".to_vec();
        let new_generators = EG_Integer::generators(&param_hash, 65536).unwrap();
        assert_eq!(new_generators.len(), 65536);
    }
}