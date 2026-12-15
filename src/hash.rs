use hex::decode;
use hmac::Mac;
use rand::Rng;
use crate::group::{GroupWrapper, WGroupElement};

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

// "In ElectionGuard, all inputs that are used as the HMAC key, i.e. all inputs to the first
// argument of H have a fixed length of exactly 32 bytes."
pub const HVALUE_BYTE_LEN: usize = 32;

/// ElectionGuard `H` hash function.
pub fn hash(key: &[u8], data: &[u8]) -> Vec<u8> {
    // `unwrap()` is justified here because `HmacSha256::new_from_slice()` seems
    // to only fail on slice of incorrect size.
    #[allow(clippy::unwrap_used)]
    let mut hmac_sha256 = HmacSha256::new_from_slice(key.as_ref()).unwrap();

    hmac_sha256.update(data);
    let result = hmac_sha256.finalize();

    result.into_bytes().to_vec()
}

/// Hash of common parameters across the elections
/// H_P = H(ver || 0x00, p, q)
pub fn parameter_hash<G: GroupWrapper>(version: &[u8]) -> Vec<u8> {
    let key = version;
    let mut val: Vec<u8> = vec![0x00]; // domain separator
    let mut p_bytes: Vec<u8> = decode(G::p()).expect("p: invalid hex string");
    let mut q_bytes: Vec<u8> = decode(G::q()).expect("q: invalid hex string");
    val.append(&mut p_bytes);
    val.append(&mut q_bytes);

    hash(key, val.as_ref())
}

/// Hash of generators used for commitments
/// H_G = H(H_P || 0x01, g_0, g_1, …)
pub fn generator_hash<G: GroupWrapper>(param_hash: &Vec<u8>, generators: &Vec<G::GE>) -> Vec<u8> {
    let key = param_hash.as_slice();

    let mut val: Vec<u8> = vec![0x01]; // domain separator
    for g in generators {
        let mut g_bytes = g.as_bytes();
        val.append(&mut g_bytes);
    }

    hash(key, val.as_ref())
}

/// Base hash specific for each election
/// H_B = H(H_G || 0x02, manifest)
pub fn base_hash(gen_hash: &Vec<u8>, manifest: &[u8]) -> Vec<u8> {
    let key = gen_hash.as_slice();

    let mut val: Vec<u8> = vec![0x02];
    val.append(&mut manifest.to_vec());

    hash(key, val.as_ref())
}

/// Base hash specific for each instances
/// H_I = H(H_B || 0x03, identifier)
pub fn identifier_hash(base_hash: &Vec<u8>) -> Vec<u8> {
    let key = base_hash.as_slice();

    let mut val: Vec<u8> = vec![0x03];

    let mut rng = rand::rng();
    let mut identifier = [0u8; 32];
    rng.fill(&mut identifier);
    val.extend_from_slice(identifier.as_ref());

    hash(key.as_ref(), &val)
}

#[cfg(test)]
mod tests {
    use ff::Field;
    use crate::group::{GroupWrapper, WGroupElement, WScalar};
    use crate::group::elliptic::{P256, P384};
    use crate::group::integer::EG_Integer;
    use crate::hash::hash;

    fn test_hash_with<G: GroupWrapper>() {
        let key = G::Scalar::ZERO.as_bytes();
        let val = G::GE::identity();

        let mut v: Vec<u8> = vec![0x01]; // domain separator
        v.extend_from_slice(val.as_bytes().as_ref());

        let hash = hash(key.as_ref(), &v);
        println!("hash: {:?}", hash);
    }

    #[test]
    fn test_hash() {
        test_hash_with::<P256>();
        test_hash_with::<P384>();
        test_hash_with::<EG_Integer>();
    }
}