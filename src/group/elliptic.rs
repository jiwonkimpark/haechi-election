use serde::{Serialize, Deserialize, Serializer, Deserializer};
use crate::group::{WGroupElement, WScalar, GroupWrapper, SerializableGroupElement};
use ff::PrimeField;
use p256::NistP256;
use p384::NistP384;
use sha2::{Sha256, Sha384};
use crate::group::HaechiError;
use crate::errors::HaechiError::{GeneratorError, ROHashError};
use crate::utils::root_abs_path;
use std::fs::File;
use std::io::{Read, Write};
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{BigInteger, BigInteger256, BigInteger384, PrimeField as ArkPrimeField, Zero};
use elliptic_curve::hash2curve::{GroupDigest, ExpandMsgXmd};
use elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use elliptic_curve::hash2curve::hash_to_field;

macro_rules! impl_elliptic_eg_group {
    ($mod_name:ident, $struct_name:ident, $point:ty, $sha:ty, $dst:expr, $ge_size:literal, $serializable_ge:ident, $num_scalar_bits:literal, $ark_affine:ty, $ark_fr:ty, $ark_projective:ty, $ark_fq:ty, $big_integer:ty) => {
        #[derive(Debug, Clone, PartialEq)]
        pub struct $serializable_ge(pub $mod_name::ProjectivePoint);

        impl Serialize for $serializable_ge {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where S: Serializer {
                let generic_array = $mod_name::elliptic_curve::group::GroupEncoding::to_bytes(&self.0);
                let mut bytes = [0u8; $ge_size];
                bytes.copy_from_slice(generic_array.as_slice());

                use serde::ser::SerializeTuple;
                let mut tup = serializer.serialize_tuple($ge_size)?;
                for byte in &bytes {
                    tup.serialize_element(byte)?;
                }
                tup.end()
            }
        }

        impl<'de> Deserialize<'de> for $serializable_ge {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where D: Deserializer<'de> {
                let bytes = Vec::<u8>::deserialize(deserializer)?;
                let bytes_slice = bytes.as_slice();
                let generic_array = $mod_name::elliptic_curve::generic_array::GenericArray::from_slice(&bytes_slice);

                let point = $mod_name::elliptic_curve::group::GroupEncoding::from_bytes(
                    generic_array
                ).unwrap();

                Ok($serializable_ge(point))
            }
        }

        impl SerializableGroupElement for $serializable_ge {
        }

        pub struct $struct_name;

        impl WGroupElement for $mod_name::ProjectivePoint {
            fn as_bytes(&self) -> Vec<u8> {
                $mod_name::elliptic_curve::group::GroupEncoding::to_bytes(self).to_vec()
            }

            fn identity() -> Self {
                Self::IDENTITY
            }
        }

        impl WScalar for $mod_name::Scalar {
            fn as_bytes(&self) -> Vec<u8> {
                self.to_bytes().to_vec()
            }
        }

        impl GroupWrapper for $struct_name {
            type GE = $mod_name::ProjectivePoint;
            type SerdeGE = $serializable_ge;
            type Scalar = $mod_name::Scalar;

            fn p() -> &'static str {
                $mod_name::FieldElement::MODULUS
            }

            fn q() -> &'static str {
                $mod_name::Scalar::MODULUS
            }

            fn generators(param_hash: &Vec<u8>, num: usize) -> Result<Vec<Self::GE>, HaechiError> {
                // try to read generators from file
                let path = format!("{}/{}_generators", root_abs_path(), stringify!($mod_name));
                let open_res = File::open(&path);
                if open_res.is_ok() {
                    let mut file = open_res.unwrap();
                    let mut data = Vec::new();
                    file.read_to_end(&mut data).expect("fail to read the file");

                    if data.len() % $ge_size != 0 {
                        return Err(GeneratorError { reason: "invalid data length".to_string() });
                    }

                    let mut generators = Vec::new();
                    for chunk in data.chunks($ge_size) {
                        let encoded = $mod_name::EncodedPoint::from_bytes(chunk)
                            .map_err(|_| HaechiError::GeneratorError { reason: "invalid encoding".to_string() })?;
                        let generator = Self::GE::from_encoded_point(&encoded);
                        if generator.is_none().into() {
                            return Err(GeneratorError { reason: "invalid point data".to_string() });
                        }
                        generators.push(generator.unwrap());
                    }

                    assert_eq!(generators.len(), num);
                    return Ok(generators);
                }

                // generators have already been generated
                // read the generators from the file
                let mut file = File::create(path).expect("create generators file failed");
                let mut generators: Vec<Self::GE> = Vec::new();

                let mut cnt = 0 as usize;
                while cnt < num {
                    let cnt_byte = cnt.to_le_bytes();
                    let mut msg = Vec::with_capacity(param_hash.len() + cnt_byte.len());
                    msg.extend_from_slice(param_hash.as_slice());
                    msg.extend_from_slice(&cnt_byte);

                    let mut domain_separator = Vec::with_capacity($dst.len() + COM_EG_DST.len());
                    domain_separator.extend_from_slice($dst);
                    domain_separator.extend_from_slice(COM_EG_DST);

                    let point = <$point>::hash_from_bytes::<ExpandMsgXmd<$sha>>(&[msg.as_slice()], &[domain_separator.as_slice()]).expect("hash to curve failed");

                    let encoded: $mod_name::EncodedPoint = point.to_affine().to_encoded_point(true);
                    file.write_all(encoded.as_bytes()).expect("write to generators file failed");
                    let generator = Self::GE::from_encoded_point(&encoded);
                    if generator.is_none().into() {
                        return Err(GeneratorError { reason: "invalid point data".to_string() });
                    }

                    generators.push(generator.unwrap());
                    cnt += 1;
                }

                Ok(generators)
            }

            fn ro_hash(msg: &Vec<u8>) -> Result<Self::Scalar, HaechiError> {
                let mut u = [Self::Scalar::ZERO];

                let mut domain_separator = Vec::with_capacity($dst.len() + COM_EG_DST.len());
                domain_separator.extend_from_slice($dst);
                domain_separator.extend_from_slice(COM_EG_DST);

                let res = hash_to_field::<ExpandMsgXmd<$sha>, $mod_name::Scalar>(
                    &[msg.as_slice()],
                    &[domain_separator.as_slice()],
                    &mut u,
                );
                if res.is_err() {
                    return Err(ROHashError)
                }

                Ok(u[0])
            }

            fn op_aggregate_commits(g0: &Self::GE, g1: &Self::GE) -> Self::GE {
                g0 + g1
            }

            fn op_commit(exp: &Self::Scalar, g: &Self::GE) -> Self::GE {
                g * exp
            }

            fn generator() -> Self::GE {
                Self::GE::GENERATOR
            }

            fn ge_to_serde(ge: &Self::GE) -> Self::SerdeGE {
                Self::SerdeGE { 0: ge.clone() }
            }

            fn msm(ge: &Vec<Self::GE>, scalars: &Vec<Self::Scalar>) -> Self::GE {
                if ge.is_empty() {
                    return Self::GE::IDENTITY; 
                }

                // Convert points and scalars to Arkworks
                let ark_points: Vec<$ark_affine> = ge.iter().map(|g| Self::eg_to_ark_affine(g)).collect();
                let ark_scalars: Vec<$ark_fr> = scalars.iter().map(|s| Self::eg_scalar_to_fr(s)).collect();

                // Fast MSM
                let ark_res: $ark_projective = Self::fast_msm(&ark_points, &ark_scalars);

                // Convert back to $mod_name GE
                Self::ark_to_eg(&ark_res)
            }
        }

        impl $struct_name {
            fn eg_scalar_to_fr(s: &<Self as GroupWrapper>::Scalar) -> $ark_fr {
                let bytes = s.to_bytes();
                <$ark_fr>::from_be_bytes_mod_order(&bytes)
            }

            fn eg_to_ark_affine(point: &<Self as GroupWrapper>::GE) -> $ark_affine {
                let affine = $mod_name::AffinePoint::from(point);

                if bool::from(affine.is_identity()) {
                    return <$ark_affine>::zero();
                }

                let encoded = affine.to_encoded_point(false);
                let x_bytes = encoded.x().unwrap();
                let y_bytes = encoded.y().unwrap();

                // Convert bytes to BigInteger in little-endian u64 limbs
                fn bytes_to_bigint_le(bytes: &[u8]) -> $big_integer {
                    const n: usize = <$big_integer>::NUM_LIMBS;
                    let mut limbs = [0u64; n];
                    for i in 0..n {
                        let chunk = &bytes[(n - 1 - i) * 8..(n - i) * 8];
                        limbs[i] = u64::from_be_bytes(chunk.try_into().unwrap());
                    }
                    // Return correct BigInteger type per N (specialized via $ark_affine)
                    <$big_integer>::new(limbs)
                }

                let ark_x = <$ark_fq>::from(bytes_to_bigint_le(x_bytes));
                let ark_y = <$ark_fq>::from(bytes_to_bigint_le(y_bytes));

                <$ark_affine>::new(ark_x, ark_y)
            }

            fn fast_msm(points: &[$ark_affine], scalars: &[$ark_fr]) -> $ark_projective {
                assert_eq!(points.len(), scalars.len());
                <$ark_projective>::msm(points, scalars).expect("MSM failed")
            }

            fn ark_to_eg(ark_point: &$ark_projective) -> <Self as GroupWrapper>::GE {
                if ark_point.is_zero() {
                    return <Self as GroupWrapper>::GE::IDENTITY;
                }

                let affine: $ark_affine = ark_point.into_affine();

                let x_be = affine.x.into_bigint().to_bytes_be();
                let y_be = affine.y.into_bigint().to_bytes_be();

                let mut x_bytes = [0u8; $ge_size - 1];
                let mut y_bytes = [0u8; $ge_size - 1];
                x_bytes[($ge_size - 1 - x_be.len())..].copy_from_slice(&x_be);
                y_bytes[($ge_size - 1 - y_be.len())..].copy_from_slice(&y_be);

                let encoded = $mod_name::EncodedPoint::from_affine_coordinates(
                    &$mod_name::FieldBytes::from(x_bytes),
                    &$mod_name::FieldBytes::from(y_bytes),
                    false,
                );

                let projective = $mod_name::ProjectivePoint::from_encoded_point(&encoded).expect("valid point");
                projective.into()
            }
        }
    };
}

const P256_DST: &[u8] = b"P256_XMD:SHA-256_SSWU_RO_";
const P384_DST: &[u8] = b"P384_XMD:SHA-384_SSWU_RO_";
const COM_EG_DST: &[u8] = b"COM_EG_V0.1.0"; // TODO: change the protocol name and version

impl_elliptic_eg_group!(
    p256,
    P256,
    NistP256,
    Sha256,
    P256_DST,
    33,
    P256SerializablePoint,
    256,
    ark_secp256r1::Affine,
    ark_secp256r1::Fr,
    ark_secp256r1::Projective,
    ark_secp256r1::Fq,
    BigInteger256
);

impl_elliptic_eg_group!(
    p384,
    P384,
    NistP384,
    Sha384,
    P384_DST,
    49,
    P384SerializablePoint,
    384,
    ark_secp384r1::Affine,
    ark_secp384r1::Fr,
    ark_secp384r1::Projective,
    ark_secp384r1::Fq,
    BigInteger384
);

#[cfg(test)]
mod tests {
    use crate::group::GroupWrapper;
    use crate::group::elliptic::{P256, P384};
    use crate::instances::NUM_GENERATORS;

    #[test]
    fn generators() {
        P256::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
        P384::generators(&b"param_hash".to_vec(), NUM_GENERATORS).unwrap();
    }
}