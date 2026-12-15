#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::manual_assert)]

use std::iter::{Product, Sum};
use std::fmt;
use std::ops::{Add, AddAssign, Deref, Mul, MulAssign, Neg, Sub, SubAssign};
use crypto_bigint::{ArrayEncoding, Encoding, NonZero, Zero, U256, U4096};
use crypto_bigint::consts::{U48, U528};
use crypto_bigint::generic_array::GenericArray;
use crypto_bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use crypto_bigint::subtle::ConstantTimeLess;
use ff::derive::rand_core::RngCore;
use ff::derive::subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use ff::Field;
use hash2curve::FromRO;
use lazy_static::lazy_static;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde::ser::SerializeTuple;

/// A an element of field `Z_q` as defined by [`ScalarField`].
#[derive(Clone, PartialEq, PartialOrd, Eq, Hash)]
pub struct Scalar(
    U256,
);

pub const P_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFB17217F7D1CF79ABC9E3B39803F2F6AF40F343267298B62D8A0D175B8BAAFA2BE7B876206DEBAC98559552FB4AFA1B10ED2EAE35C138214427573B291169B8253E96CA16224AE8C51ACBDA11317C387EB9EA9BC3B136603B256FA0EC7657F74B72CE87B19D6548CAF5DFA6BD38303248655FA1872F20E3A2DA2D97C50F3FD5C607F4CA11FB5BFB90610D30F88FE551A2EE569D6DFC1EFA157D2E23DE1400B39617460775DB8990E5C943E732B479CD33CCCC4E659393514C4C1A1E0BD1D6095D25669B333564A3376A9C7F8A5E148E82074DB6015CFE7AA30C480A5417350D2C955D5179B1E17B9DAE313CDB6C606CB1078F735D1B2DB31B5F50B5185064C18B4D162DB3B365853D7598A1951AE273EE5570B6C68F96983496D4E6D330AF889B44A02554731CDC8EA17293D1228A4EF98D6F5177FBCF0755268A5C1F9538B98261AFFD446B1CA3CF5E9222B88C66D3C5422183EDC99421090BBB16FAF3D949F236E02B20CEE886B905C128D53D0BD2F9621363196AF503020060E49908391A0C57339BA2BEBA7D052AC5B61CC4E9207CEF2F0CE2D7373958D762265890445744FB5F2DA4B751005892D356890DEFE9CAD9B9D4B713E06162A2D8FDD0DF2FD608FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
pub const P: U4096 = U4096::from_be_hex(P_HEX);
pub const Q_HEX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff43";
const Q: U256 = U256::from_be_hex(Q_HEX);
const G_HEX: &str = "36036FED214F3B50DC566D3A312FE4131FEE1C2BCE6D02EA39B477AC05F7F885F38CFE77A7E45ACF4029114C4D7A9BFE058BF2F995D2479D3DDA618FFD910D3C4236AB2CFDD783A5016F7465CF59BBF45D24A22F130F2D04FE93B2D58BB9C1D1D27FC9A17D2AF49A779F3FFBDCA22900C14202EE6C99616034BE35CBCDD3E7BB7996ADFE534B63CCA41E21FF5DC778EBB1B86C53BFBE99987D7AEA0756237FB40922139F90A62F2AA8D9AD34DFF799E33C857A6468D001ACF3B681DB87DC4242755E2AC5A5027DB81984F033C4D178371F273DBB4FCEA1E628C23E52759BC7765728035CEA26B44C49A65666889820A45C33DD37EA4A1D00CB62305CD541BE1E8A92685A07012B1A20A746C3591A2DB3815000D2AACCFE43DC49E828C1ED7387466AFD8E4BF1935593B2A442EEC271C50AD39F733797A1EA11802A2557916534662A6B7E9A9E449A24C8CFF809E79A4D806EB681119330E6C57985E39B200B4893639FDFDEA49F76AD1ACD997EBA13657541E79EC57437E504EDA9DD011061516C643FB30D6D58AFCCD28B73FEDA29EC12B01A5EB86399A593A9D5F450DE39CB92962C5EC6925348DB54D128FD99C14B457F883EC20112A75A6A0581D3D80A3B4EF09EC86F9552FFDA1653F133AA2534983A6F31B0EE4697935A6B1EA2F75B85E7EBA151BA486094D68722B054633FEC51CA3F29B31E77E317B178B6B9D8AE0F";
const G: U4096 = U4096::from_be_hex(G_HEX);
const SCALAR_BYTE_SIZE: usize = 32;
// impl_modulus!(ModulusP, U4096, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFB17217F7D1CF79ABC9E3B39803F2F6AF40F343267298B62D8A0D175B8BAAFA2BE7B876206DEBAC98559552FB4AFA1B10ED2EAE35C138214427573B291169B8253E96CA16224AE8C51ACBDA11317C387EB9EA9BC3B136603B256FA0EC7657F74B72CE87B19D6548CAF5DFA6BD38303248655FA1872F20E3A2DA2D97C50F3FD5C607F4CA11FB5BFB90610D30F88FE551A2EE569D6DFC1EFA157D2E23DE1400B39617460775DB8990E5C943E732B479CD33CCCC4E659393514C4C1A1E0BD1D6095D25669B333564A3376A9C7F8A5E148E82074DB6015CFE7AA30C480A5417350D2C955D5179B1E17B9DAE313CDB6C606CB1078F735D1B2DB31B5F50B5185064C18B4D162DB3B365853D7598A1951AE273EE5570B6C68F96983496D4E6D330AF889B44A02554731CDC8EA17293D1228A4EF98D6F5177FBCF0755268A5C1F9538B98261AFFD446B1CA3CF5E9222B88C66D3C5422183EDC99421090BBB16FAF3D949F236E02B20CEE886B905C128D53D0BD2F9621363196AF503020060E49908391A0C57339BA2BEBA7D052AC5B61CC4E9207CEF2F0CE2D7373958D762265890445744FB5F2DA4B751005892D356890DEFE9CAD9B9D4B713E06162A2D8FDD0DF2FD608FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

lazy_static! {
    static ref MODULUS_NZ: NonZero<U4096> = NonZero::from_be_bytes(P.to_be_bytes()).unwrap();
    static ref PARAMS: DynResidueParams<64> = DynResidueParams::new(&MODULUS_NZ);
    static ref SCALAR_PARAMS: DynResidueParams<4> = DynResidueParams::new(&NonZero::new(Q).unwrap());
}

impl Copy for Scalar {}

impl Default for Scalar {
    fn default() -> Self {
        Self(U256::ZERO)
    }
}

impl ConditionallySelectable for Scalar {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(U256::conditional_select(&a.0, &b.0, choice))
    }
}

impl ConstantTimeEq for Scalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl Add<Scalar> for Scalar {
    type Output = Scalar;

    fn add(self, rhs: Self) -> Self::Output {
        Scalar::add(&self, &rhs)
    }
}

impl Add<&Scalar> for Scalar {
    type Output = Scalar;

    fn add(self, rhs: &Scalar) -> Self::Output {
        Scalar::add(&self, rhs)
    }
}

impl Sub<Scalar> for Scalar {
    type Output = Scalar;

    fn sub(self, rhs: Self) -> Self::Output {
        Scalar::sub(&self, &rhs)
    }
}

impl Sub<&Scalar> for Scalar {
    type Output = Scalar;

    fn sub(self, rhs: &Scalar) -> Self::Output {
        Scalar::sub(&self, rhs)
    }
}

impl Mul<Scalar> for Scalar {
    type Output = Scalar;

    fn mul(self, rhs: Self) -> Self::Output {
        Scalar::mul(&self, &rhs)
    }
}

impl Mul<&Scalar> for Scalar {
    type Output = Scalar;

    fn mul(self, rhs: &Scalar) -> Self::Output {
        Scalar::mul(&self, rhs)
    }
}

impl Sum for Scalar {
    fn sum<I: Iterator<Item=Self>>(iter: I) -> Self {
        iter.reduce(core::ops::Add::add).unwrap_or(Self::ZERO)
    }
}

impl<'a> Sum<&'a Scalar> for Scalar {
    fn sum<I: Iterator<Item = &'a Scalar>>(iter: I) -> Self {
        iter.copied().sum()
    }
}

impl Product for Scalar {
    fn product<I: Iterator<Item=Self>>(iter: I) -> Self {
        iter.reduce(core::ops::Mul::mul).unwrap_or(Self::ONE)
    }
}

impl<'a> Product<&'a Scalar> for Scalar {
    fn product<I: Iterator<Item = &'a Scalar>>(iter: I) -> Self {
        iter.copied().product()
    }
}

impl AddAssign for Scalar {
    fn add_assign(&mut self, rhs: Self) {
        *self = Scalar::add(self, &rhs)
    }
}

impl SubAssign for Scalar {
    fn sub_assign(&mut self, rhs: Self) {
        *self = Scalar::sub(self, &rhs)
    }
}

impl MulAssign for Scalar {
    fn mul_assign(&mut self, rhs: Self) {
        *self = Scalar::mul(self, &rhs)
    }
}

impl AddAssign<&Scalar> for Scalar {
    fn add_assign(&mut self, rhs: &Scalar) {
        *self = Scalar::add(self, rhs)
    }
}

impl SubAssign<&Scalar> for Scalar {
    fn sub_assign(&mut self, rhs: &Scalar) {
        *self = Scalar::sub(self, rhs)
    }
}

impl MulAssign<&Scalar> for Scalar {
    fn mul_assign(&mut self, rhs: &Scalar) {
        *self = Scalar::mul(self, rhs)
    }
}

impl Neg for Scalar {
    type Output = Scalar;

    fn neg(self) -> Self::Output {
        Scalar::ZERO.sub(&self)
    }
}

impl Field for Scalar {
    const ZERO: Self = Self(U256::ZERO);
    const ONE: Self = Self(U256::ONE);

    fn random(mut rng: impl RngCore) -> Self {
        let mut bytes: [u8; 32] = [0u8; 32];

        loop {
            rng.fill_bytes(&mut bytes);
            if let Some(scalar) = Scalar::from_repr(&bytes).into() {
                return scalar;
            }
        }
    }

    fn square(&self) -> Self {
        self.mul(&self)
    }

    fn double(&self) -> Self {
        self.add(self)
    }

    fn invert(&self) -> CtOption<Self> {
        CtOption::new(self.invert_unchecked(), !U256::is_zero(&self.0))
    }

    fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
        todo!()
    }
}

impl From<u64> for Scalar {
    fn from(value: u64) -> Self {
        Self(U256::from(value))
    }
}

impl Scalar {
    /// The numeric value of the field element. Guaranteed to be `< q`.
    pub fn value(&self) -> &U256 {
        &self.0
    }

    /// Performs scalar addition.
    ///
    /// That is the function computes `(self + other) % q` where `q` is the scalar order.
    pub fn add(&self, other: &Scalar) -> Self {
        Self(self.0.add_mod(&other.0, &Q))
    }

    /// Performs scalar subtraction.
    ///
    /// That is the function computes `(self - other) % q` where `q` is the scalar order.
    pub fn sub(&self, other: &Scalar) -> Self {
        Self(self.0.sub_mod(&other.0, &Q))
    }

    /// Performs scalar multiplication.
    ///
    /// That is the function computes `(self * other) % q` where `q` is the scalar order.
    pub fn mul(&self, other: &Scalar) -> Self {
        // Montgomery multiplication; both operands are reduced mod q, as every scalar is.
        let a = DynResidue::new(&self.0, *SCALAR_PARAMS);
        let b = DynResidue::new(&other.0, *SCALAR_PARAMS);
        Self(a.mul(&b).retrieve())
    }

    pub fn invert_unchecked(&self) -> Self {
        //    a^p         ≡ a mod p
        //    a^(p-1)     ≡ 1 mod p
        //    a^(p-2) * a ≡ 1 mod p
        //
        // Thus inversion can be implemented with a single exponentiation.
        //
        // This is `n - 2`, so the top right two digits are `41` instead of `43`.
        self.pow_vartime(&[
            0xffff_ffff_ffff_ff41,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
        ])
    }

    /// Exponentiates `self` by `exp`, where `exp` is a little-endian order integer
    /// exponent.
    pub fn pow_vartime(&self, exp: &[u64]) -> Self {
        let mut res = Self::ONE;

        let mut i = exp.len();
        while i > 0 {
            i -= 1;

            let mut j = 64;
            while j > 0 {
                j -= 1;
                res = res.square();

                if ((exp[i] >> j) & 1) == 1 {
                    res = res.mul(self);
                }
            }
        }

        res
    }

    /// Creates a scalar element from a bytes vector.
    ///
    /// Bytes interpreted as an big-endian encoded integer that is NOT reduced modulo order `q`.
    pub fn from_be_bytes(field_bytes: &[u8]) -> Self {
        debug_assert!(field_bytes.len() <= SCALAR_BYTE_SIZE);

        let mut byte_array: [u8; 32] = [0u8; 32];

        let offset = SCALAR_BYTE_SIZE.saturating_sub(field_bytes.len());
        byte_array[offset..].copy_from_slice(field_bytes);
        Scalar(U256::from_be_slice(&byte_array))
    }

    /// Creates a scalar element from a bytes vector.
    ///
    /// Bytes interpreted as an big-endian encoded integer that IS reduced modulo order `q`.
    pub fn from_repr(bytes: &[u8]) -> CtOption<Self> {
        let scalar = Self::from_be_bytes(bytes);
        CtOption::new(scalar, scalar.0.ct_lt(&Q))
    }
}

impl Deref for Scalar {
    type Target = U256;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Scalar(0x{:X})", &self.0)
    }
}

impl fmt::Display for Scalar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        <Self as fmt::Debug>::fmt(self, f)
    }
}

impl FromRO for Scalar {
    type Length = U48;

    fn from_ro(okm: &GenericArray<u8, <Self as FromRO>::Length>) -> Self {
        const F_2_192: Scalar = Scalar(U256::from_be_hex(
            "0000000000000001000000000000000000000000000000000000000000000000",
        ));

        let mut d0 = GenericArray::default();
        d0[8..].copy_from_slice(&okm[0..24]);
        let d0 = Scalar(U256::from_be_byte_array(d0));

        let mut d1 = GenericArray::default();
        d1[8..].copy_from_slice(&okm[24..]);
        let d1 = Scalar(U256::from_be_byte_array(d1));

        d0.mul(&F_2_192) + d1
    }
}

impl Serialize for Scalar {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where S: Serializer {
        let bytes: [u8; 32] = self.0.to_be_bytes();

        let mut tup = serializer.serialize_tuple(32)?;
        for byte in &bytes {
            tup.serialize_element(byte)?;
        }
        tup.end()
    }
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;

        // Note: crypto-bigint uses ArrayEncoding for to_be_bytes/from_be_slice
        let val = U256::from_be_slice(&bytes);
        Ok(Scalar(val))
    }
}

/// An element of the multiplicative group `Z_p^r` as defined by [`Group`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GroupElement(
    pub U4096,
);

impl Serialize for GroupElement {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where S: Serializer {
        let bytes = self.0.to_be_bytes();
        let mut tup = serializer.serialize_tuple(512)?;
        for byte in &bytes {
            tup.serialize_element(byte)?;
        }
        tup.end()
    }
}

impl<'de> Deserialize<'de> for GroupElement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;

        // Note: crypto-bigint uses ArrayEncoding for to_be_bytes/from_be_slice
        let val = U4096::from_be_slice(&bytes);
        Ok(GroupElement(val))
    }
}

impl GroupElement {
    pub const IDENTITY: Self = Self(U4096::ONE);

    pub const GENERATOR: Self = Self(G);

    /// Adds a group element with another group element
    /// (self + other) mod p
    pub fn add(&self, other: &GroupElement) -> Self {
        Self(self.0.add_mod(&other.0, &P))
    }

    /// Multiplies the group element with another group element.
    ///
    /// That is the function computes `(self * other) mod p` where `p` is the group modulus.
    pub fn mul(&self, other: &GroupElement) -> GroupElement {
        // Montgomery multiplication with the parameters `exp` uses; both operands are
        // reduced mod p, as every group element is.
        let a = DynResidue::new(&self.0, *PARAMS);
        let b = DynResidue::new(&other.0, *PARAMS);
        GroupElement(a.mul(&b).retrieve())
    }

    /// Performs modular exponentiation of the group element with a given scalar.
    ///
    /// This defines an action of the field over the group.
    pub fn exp(&self, exponent: &Scalar) -> GroupElement {
        let base = DynResidue::new(&self.0, *PARAMS);
        let res = base.pow(exponent);
        GroupElement(res.retrieve())
    }

    /// Up to this many bases, a table per base beats sharing buckets across bases.
    const STRAUS_MAX_LEN: usize = 16;

    /// Straus' method with 4-bit windows: the 15 small powers of every base are tabulated,
    /// and all exponents are scanned together so that the squarings are paid once.
    fn multi_exp_straus(bases: &[GroupElement], scalars: &[Scalar]) -> GroupElement {
        const W: usize = 4;
        let tables: Vec<[DynResidue<64>; 15]> = bases
            .iter()
            .map(|b| {
                let base = DynResidue::new(&b.0, *PARAMS);
                let mut table = [base; 15];
                for i in 1..15 {
                    table[i] = table[i - 1].mul(&base);
                }
                table
            })
            .collect();
        let words: Vec<[u64; 4]> = scalars.iter().map(|s| s.0.to_words()).collect();

        let mut acc: Option<DynResidue<64>> = None;
        for window in (0..256 / W).rev() {
            if let Some(a) = acc.as_mut() {
                for _ in 0..W {
                    *a = a.square();
                }
            }
            for (table, w) in tables.iter().zip(words.iter()) {
                let d = ((w[window * W / 64] >> (window * W % 64)) & 0xf) as usize;
                if d != 0 {
                    acc = Some(match acc {
                        Some(a) => a.mul(&table[d - 1]),
                        None => table[d - 1],
                    });
                }
            }
        }

        acc.map_or(Self::IDENTITY, |a| GroupElement(a.retrieve()))
    }

    /// Multi-exponentiation `prod bases[i]^scalars[i]`: Straus' interleaved windows for a
    /// handful of bases, Pippenger's bucket method otherwise.
    ///
    /// For Pippenger the exponents are cut into `c`-bit windows. In each window every base is multiplied
    /// into the bucket of its digit, and the buckets are combined with running products, so a
    /// window costs about `len + 2^(c+1)` multiplications instead of the `len * c` squarings
    /// separate exponentiations would spend on it.
    ///
    /// Unlike [`Self::exp`], the running time depends on the exponents.
    pub fn multi_exp(bases: &[GroupElement], scalars: &[Scalar]) -> GroupElement {
        assert_eq!(bases.len(), scalars.len());
        const SCALAR_BITS: usize = 256;

        let len = bases.len();
        if len == 0 {
            return Self::IDENTITY;
        }
        if len <= Self::STRAUS_MAX_LEN {
            return Self::multi_exp_straus(bases, scalars);
        }

        // window width minimizing the estimated number of multiplications
        let cost = |c: usize| SCALAR_BITS.div_ceil(c) * (len + (2usize << c));
        let c = (1..=16).min_by_key(|c| cost(*c)).unwrap();
        let windows = SCALAR_BITS.div_ceil(c);

        let bases: Vec<DynResidue<64>> = bases.iter().map(|b| DynResidue::new(&b.0, *PARAMS)).collect();
        let words: Vec<[u64; 4]> = scalars.iter().map(|s| s.0.to_words()).collect();
        let digit = |w: &[u64; 4], window: usize| -> usize {
            let lo = window * c;
            let (limb, shift) = (lo / 64, lo % 64);
            let mut v = w[limb] >> shift;
            if shift + c > 64 && limb + 1 < 4 {
                v |= w[limb + 1] << (64 - shift);
            }
            (v & ((1u64 << c) - 1)) as usize
        };
        let mul_into = |acc: &mut Option<DynResidue<64>>, x: &DynResidue<64>| {
            *acc = Some(match acc {
                Some(a) => a.mul(x),
                None => *x,
            });
        };

        let mut acc: Option<DynResidue<64>> = None;
        let mut buckets: Vec<Option<DynResidue<64>>> = vec![None; (1 << c) - 1];
        for window in (0..windows).rev() {
            if let Some(a) = acc.as_mut() {
                for _ in 0..c {
                    *a = a.square();
                }
            }

            buckets.iter_mut().for_each(|b| *b = None);
            for (base, w) in bases.iter().zip(words.iter()) {
                let d = digit(w, window);
                if d != 0 {
                    mul_into(&mut buckets[d - 1], base);
                }
            }

            // sum_d d * bucket_d as a product of running products, from the top digit down
            let mut running: Option<DynResidue<64>> = None;
            for bucket in buckets.iter().rev() {
                if let Some(b) = bucket {
                    mul_into(&mut running, b);
                }
                if let Some(r) = running {
                    mul_into(&mut acc, &r);
                }
            }
        }

        acc.map_or(Self::IDENTITY, |a| GroupElement(a.retrieve()))
    }

    /// Performs modular exponentiation of the group element with a given group element.
    ///
    /// This defines an action of the field over the group.
    pub fn exp_group_element(&self, exponent: &GroupElement) -> GroupElement {
        let modulus_nz = NonZero::from_be_bytes(P.to_be_bytes()).expect("modulus must be non-zero");
        let params = DynResidueParams::new(&modulus_nz);
        let base = DynResidue::new(&self.0, params);
        let res = base.pow(&exponent.0);
        GroupElement(res.retrieve())
    }

    /// Whether the element lies in the order-`q` subgroup `Z_p^r`: `0 < x < p` and
    /// `x^q mod p = 1`. This is the membership check ElectionGuard verifiers run on every
    /// ciphertext component.
    pub fn is_in_subgroup(&self) -> bool {
        if self.0 >= P || self.0 == U4096::ZERO {
            return false;
        }
        DynResidue::new(&self.0, *PARAMS).pow(&Q).retrieve() == U4096::ONE
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }
}

impl From<u64> for GroupElement {
    fn from(value: u64) -> Self {
        Self(U4096::from(value))
    }
}

impl Add for GroupElement {
    type Output = GroupElement;

    fn add(self, rhs: Self) -> Self::Output {
        GroupElement::add(&self, &rhs)
    }
}

impl FromRO for GroupElement {
    type Length = U528;

    fn from_ro(okm: &GenericArray<u8, <Self as FromRO>::Length>) -> Self {
        const F_2_2112: GroupElement = GroupElement(U4096::from_be_hex(
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        ));

        let mut d0 = GenericArray::default();
        d0[248..].copy_from_slice(&okm[0..264]);
        let d0 = GroupElement(U4096::from_be_byte_array(d0));

        let mut d1 = GenericArray::default();
        d1[248..].copy_from_slice(&okm[264..]);
        let d1 = GroupElement(U4096::from_be_byte_array(d1));

        d0.mul(&F_2_2112) + d1
    }
}

#[cfg(test)]
mod tests {
    use ff::Field;
    use crate::group::integer_4096::{GroupElement, Scalar};

    /// `mul` agrees with multiplying as integers and reducing the double-width product,
    /// for scalars and for group elements.
    #[test]
    fn test_mul_matches_wide_reduction() {
        use crypto_bigint::{Encoding, NonZero, U512, U8192};
        use ff::derive::rand_core::OsRng;

        let mut q_wide = [0u8; 64];
        q_wide[32..].copy_from_slice(&super::Q.to_be_bytes());
        let q_wide: NonZero<U512> = NonZero::from_be_bytes(q_wide).unwrap();
        let mut p_wide = [0u8; 1024];
        p_wide[512..].copy_from_slice(&super::P.to_be_bytes());
        let p_wide: NonZero<U8192> = NonZero::from_be_bytes(p_wide).unwrap();

        for _ in 0..8 {
            let (x, y) = (Scalar::random(&mut OsRng), Scalar::random(&mut OsRng));
            let wide: U512 = x.0.mul(&y.0);
            let expected = wide.rem(&q_wide).to_be_bytes();
            assert_eq!(&(x * y).0.to_be_bytes()[..], &expected[32..]);
            assert_eq!(x * x.invert().unwrap(), Scalar::ONE);

            let (a, b) = (GroupElement::GENERATOR.exp(&x), GroupElement::GENERATOR.exp(&y));
            let wide: U8192 = a.0.mul(&b.0);
            let expected = wide.rem(&p_wide).to_be_bytes();
            assert_eq!(a.mul(&b).to_bytes(), expected[512..].to_vec());
            assert_eq!(a.mul(&GroupElement::IDENTITY), a);
        }
    }

    #[test]
    fn test_scalar_arithmetic() {
        // add
        let one = Scalar::from(1 as u64);
        let two = Scalar::from(2 as u64);
        let three = Scalar::from(3 as u64);
        assert_eq!(one + two, three);

        // sub
        assert_eq!(three - two, one);

        // mul
        let six = Scalar::from(6 as u64);
        assert_eq!(two * three, six);

        // inv
        let two_inv = two.invert().unwrap();
        let should_be_one = two_inv * two;
        assert_eq!(should_be_one, one);
    }

    #[test]
    fn test_group_element_arithmetic() {
        // mul
        let twenty = GroupElement::from(20 as u64);
        let three_hundred = GroupElement::from(300 as u64);
        let six_thousand = GroupElement::from(6000 as u64);
        assert_eq!(twenty.mul(&three_hundred), six_thousand);

        // exp
        let three =  GroupElement::from(3 as u64);
        let eighteen = Scalar::from(18 as u64);
        let exp_should_be = GroupElement::from(387420489 as u64);
        assert_eq!(three.exp(&eighteen), exp_should_be);

        // exp_group_element
        let eighteen = GroupElement::from(18 as u64);
        let exp_group_element_res = three.exp_group_element(&eighteen);
        assert_eq!(exp_group_element_res, exp_should_be);
    }
}

