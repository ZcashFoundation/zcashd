//! ZIP 333 post-quantum transparent key derivation for the zcashd wallet.
//!
//! The wallet derives each PQ key from its mnemonic seed with ZIP 32 registered key
//! derivation, then hands the first 60 bytes to Common's Bonsai key generation. Every
//! secret stays inside this module: C++ receives only the public key, the single-key body
//! and its commitment.
//!
//! Use the same Bonsai version as Common so key derivation matches consensus.

use transparent::pq::{
    bonsai::{KeyMode, SigningKey, PUBLIC_KEY_BYTES, SEED_BYTES},
    single_key, ParameterSet,
};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zeroize::{Zeroize, Zeroizing};
use zip32::{
    registered::{cryptovalue_from_subpath, PathElement},
    ChildIndex,
};

use crate::bridge::ffi::PqDerivedKey;

/// The ZIP 333 context string for ZIP 32 registered derivation.
pub(crate) const CONTEXT_STRING: &[u8] = b"Zcash PQ transparent keys";

/// The ZIP number that roots the registered subtree.
pub(crate) const ZIP_NUMBER: u16 = 333;

/// The external scope, the only scope that ZIP 333 enables at launch.
pub(crate) const EXTERNAL_SCOPE: u32 = 0;

/// The mode byte of a regular key (ZIP 274 "Parameters").
pub(crate) const MODE_REGULAR: u8 = 0;
/// The mode byte of a high-volume key, which Common calls `KeyMode::Custody`.
pub(crate) const MODE_HIGH_VOLUME: u8 = 1;

/// The largest index that a hardened ZIP 32 child index can hold.
const MAX_INDEX: u32 = (1 << 31) - 1;

/// Why the wallet refuses to derive a PQ key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PqKeyError {
    /// ZIP 333 enables only the external scope (0) at launch.
    Scope(u32),
    /// A ZIP 32 hardened index must be below 2^31.
    Account(u32),
    /// A ZIP 32 hardened index must be below 2^31.
    Index(u32),
    /// The mode byte is neither 0 (regular) nor 1 (high-volume).
    Mode(u8),
    /// The network string is not "main", "test" or "regtest".
    Network,
    /// ZIP 32 refused the seed, which must hold 32 to 252 bytes.
    Seed(zip32::registered::DerivationError),
    /// The body is not the single-key body of the public key.
    NotSingleKeyBody,
    /// `zcash_script::pq::check_body` refused the body.
    Body(String),
}

impl std::fmt::Display for PqKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PqKeyError::Scope(scope) => {
                write!(f, "ZIP 333 permits only the external scope 0, not {scope}")
            }
            PqKeyError::Account(account) => {
                write!(f, "account {account} is not below 2^31")
            }
            PqKeyError::Index(index) => write!(f, "index {index} is not below 2^31"),
            PqKeyError::Mode(mode) => write!(f, "mode byte {mode} is neither 0 nor 1"),
            PqKeyError::Network => write!(f, "unknown network"),
            PqKeyError::Seed(e) => write!(f, "ZIP 32 registered derivation failed: {e}"),
            PqKeyError::NotSingleKeyBody => {
                write!(f, "the body is not the single-key body of the public key")
            }
            PqKeyError::Body(e) => write!(f, "the body cannot be spent: {e}"),
        }
    }
}

impl std::error::Error for PqKeyError {}

pub(crate) fn network_type(network: &str) -> Result<NetworkType, PqKeyError> {
    match network {
        "main" => Ok(NetworkType::Main),
        "test" => Ok(NetworkType::Test),
        "regtest" => Ok(NetworkType::Regtest),
        _ => Err(PqKeyError::Network),
    }
}

pub(crate) fn key_mode(mode: u8) -> Result<KeyMode, PqKeyError> {
    match mode {
        MODE_REGULAR => Ok(KeyMode::Regular),
        MODE_HIGH_VOLUME => Ok(KeyMode::Custody),
        _ => Err(PqKeyError::Mode(mode)),
    }
}

/// Derives the 60 Bonsai key-generation bytes `secret ‖ pk_seed` at
/// `333' / coin_type' / account' / scope' / index'[scheme, mode]`.
///
/// The bytes are zeroized on drop. The 64-byte cryptovalue is zeroized before return, so
/// its last four bytes, which ZIP 333 discards, never leave this function.
pub(crate) fn key_material(
    network: NetworkType,
    seed: &[u8],
    account: u32,
    scope: u32,
    index: u32,
    mode: u8,
) -> Result<Zeroizing<[u8; SEED_BYTES]>, PqKeyError> {
    if scope != EXTERNAL_SCOPE {
        return Err(PqKeyError::Scope(scope));
    }
    if account > MAX_INDEX {
        return Err(PqKeyError::Account(account));
    }
    if index > MAX_INDEX {
        return Err(PqKeyError::Index(index));
    }
    key_mode(mode)?;

    let tag = [ParameterSet::Bonsai.scheme(), mode];
    let path = [
        PathElement::new(ChildIndex::hardened(network.coin_type()), &[]),
        PathElement::new(ChildIndex::hardened(account), &[]),
        PathElement::new(ChildIndex::hardened(scope), &[]),
        PathElement::new(ChildIndex::hardened(index), &tag),
    ];
    let mut cryptovalue = cryptovalue_from_subpath(CONTEXT_STRING, seed, ZIP_NUMBER, &path)
        .map_err(PqKeyError::Seed)?;
    let mut material = Zeroizing::new([0; SEED_BYTES]);
    material.copy_from_slice(&cryptovalue[..SEED_BYTES]);
    cryptovalue.zeroize();
    Ok(material)
}

/// Returns the commitment of `body` if it is the single-key body of `public_key` and
/// `zcash_script::pq::check_body` accepts it.
///
/// The wallet commits to no other body: a custom body (a threshold, a timelock) is one
/// it cannot restore from its seed, and a body that `check_body` refuses can never be
/// spent.
pub(crate) fn single_key_commitment(
    public_key: &[u8],
    body: &[u8],
) -> Result<[u8; 32], PqKeyError> {
    let expected = single_key::body(ParameterSet::Bonsai, public_key)
        .map_err(|_| PqKeyError::NotSingleKeyBody)?;
    if expected.0 != body {
        return Err(PqKeyError::NotSingleKeyBody);
    }
    zcash_script::pq::check_body(&expected).map_err(|e| PqKeyError::Body(format!("{e:?}")))?;
    single_key::commitment(ParameterSet::Bonsai, public_key)
        .map_err(|_| PqKeyError::NotSingleKeyBody)
}

/// Derives the PQ key at the given origin and returns its public key and single-key body.
///
/// The seed, the derived material and the signing key are zeroized before return.
pub(crate) fn derive(
    network: NetworkType,
    seed: &[u8],
    account: u32,
    scope: u32,
    index: u32,
    mode: u8,
) -> Result<([u8; PUBLIC_KEY_BYTES], Vec<u8>), PqKeyError> {
    let key = signing_key(network, seed, account, scope, index, mode)?;
    let public_key = key.public_key();
    let body = single_key::body(ParameterSet::Bonsai, &public_key)
        .map_err(|_| PqKeyError::NotSingleKeyBody)?;
    Ok((public_key, body.0))
}

/// The Bonsai signing key at the given origin.
pub(crate) fn signing_key(
    network: NetworkType,
    seed: &[u8],
    account: u32,
    scope: u32,
    index: u32,
    mode: u8,
) -> Result<SigningKey, PqKeyError> {
    let material = key_material(network, seed, account, scope, index, mode)?;
    Ok(SigningKey::from_seed(key_mode(mode)?, &material))
}

/// cxx entry point for [`derive`].
pub(crate) fn derive_pq_key(
    network: &str,
    seed: &[u8],
    account: u32,
    scope: u32,
    index: u32,
    mode: u8,
) -> Result<PqDerivedKey, PqKeyError> {
    let (public_key, body) = derive(network_type(network)?, seed, account, scope, index, mode)?;
    Ok(PqDerivedKey { public_key, body })
}

/// cxx entry point for [`single_key_commitment`].
pub(crate) fn pq_single_key_commitment(
    public_key: &[u8],
    body: &[u8],
) -> Result<[u8; 32], PqKeyError> {
    single_key_commitment(public_key, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// wallet-libraries `test_seed(0)`: the bytes 0 to 31.
    fn seed() -> Vec<u8> {
        (0..32).collect()
    }

    // Pin the final receiver as well as the ZIP 333 material. A change to Bonsai
    // key generation can change the receiver while preserving the material.
    #[test]
    fn receiver_commitments() {
        let seed: Vec<u8> = (0..64).collect();
        // External index zero. The reference calculation
        // hashes the public key push and OP_CHECKPQSIG with ZcashIP273Script.
        for (network, account, mode, expected) in [
            (
                "main",
                0,
                MODE_REGULAR,
                "d659741335dd6f4491b300291140f389c6217afb82d7f4c4d5a764a282160074",
            ),
            (
                "main",
                0,
                MODE_HIGH_VOLUME,
                "5a8d260af05020612f500a7027dde3309805310a7cedafed8c7e8cc12021937f",
            ),
            (
                "regtest",
                0,
                MODE_REGULAR,
                "e6ed87317402c185b53480d7c8733b0b2afc658132067ec37f52f271a2fcdd7a",
            ),
            (
                "regtest",
                0,
                MODE_HIGH_VOLUME,
                "e513163c38d9e606a3b04249b8245e8234b2e45cb3f1d3b4790f1d67a3ccb534",
            ),
            (
                "regtest",
                1,
                MODE_REGULAR,
                "f3baf03c1236f253a94e240a93b36c5c28f4c299e0831b5d151864084ef89990",
            ),
            (
                "regtest",
                1,
                MODE_HIGH_VOLUME,
                "a8401a73319a82bb3f92340fbcca98fe1b943811f6882d9f1489e51aa98e1197",
            ),
        ] {
            let key = derive_pq_key(network, &seed, account, 0, 0, mode).unwrap();
            let commitment = pq_single_key_commitment(&key.public_key, &key.body).unwrap();
            assert_eq!(
                hex::encode(commitment),
                expected,
                "{network}, account {account}, mode {mode}"
            );
        }
    }

    /// Compare the BLAKE2b-256 fingerprints in wallet-libraries' pq-keys vectors for
    /// 333' / coin_type' / 3' / 0' / 9' with tag [1, 0]. Mainnet uses coin type 133.
    #[test]
    fn matches_zakura_pq_keys_vector() {
        let main = "18e82520bec669bad757ca697a3cd0dbac45263135ff5a8ebc40a23e6e29e927";
        let test = "9fdafed532c0836a9cf98429187ec4d91c56148e4e9a7fa210bc5f2f9f4739d6";
        for (network, expected) in [
            (NetworkType::Main, main),
            (NetworkType::Test, test),
            (NetworkType::Regtest, test),
        ] {
            let material = key_material(network, &seed(), 3, 0, 9, MODE_REGULAR).unwrap();
            let fingerprint = blake2b_simd::Params::new()
                .hash_length(32)
                .hash(&material[..]);
            assert_eq!(fingerprint.to_hex().as_str(), expected, "{network:?}");
        }
    }

    #[test]
    fn refuses_invalid_origins() {
        let net = NetworkType::Main;
        assert_eq!(
            key_material(net, &[0; 31], 0, 0, 0, MODE_REGULAR).unwrap_err(),
            PqKeyError::Seed(zip32::registered::DerivationError::SeedInvalid)
        );
        assert_eq!(
            key_material(net, &[0; 253], 0, 0, 0, MODE_REGULAR).unwrap_err(),
            PqKeyError::Seed(zip32::registered::DerivationError::SeedInvalid)
        );
        assert!(key_material(net, &[0; 32], 0, 0, 0, MODE_REGULAR).is_ok());
        assert!(key_material(net, &[0; 252], 0, 0, 0, MODE_REGULAR).is_ok());
        assert_eq!(
            key_material(net, &seed(), 0, 0, 1 << 31, MODE_REGULAR).unwrap_err(),
            PqKeyError::Index(1 << 31)
        );
        assert!(key_material(net, &seed(), 0, 0, MAX_INDEX, MODE_REGULAR).is_ok());
        assert_eq!(
            key_material(net, &seed(), 1 << 31, 0, 0, MODE_REGULAR).unwrap_err(),
            PqKeyError::Account(1 << 31)
        );
        assert_eq!(
            key_material(net, &seed(), 0, 1, 0, MODE_REGULAR).unwrap_err(),
            PqKeyError::Scope(1)
        );
        assert_eq!(
            key_material(net, &seed(), 0, 0, 0, 2).unwrap_err(),
            PqKeyError::Mode(2)
        );
        assert!(derive_pq_key("other", &seed(), 0, 0, 0, MODE_REGULAR).is_err());
    }

    /// The public key is Common's `SigningKey::from_seed`, and the
    /// commitment is Common's `single_key::commitment` of it.
    #[test]
    fn commitment_matches_common() {
        for mode in [MODE_REGULAR, MODE_HIGH_VOLUME] {
            let material = key_material(NetworkType::Test, &seed(), 3, 0, 9, mode).unwrap();
            let expected_pk =
                SigningKey::from_seed(key_mode(mode).unwrap(), &material).public_key();
            let key = derive_pq_key("test", &seed(), 3, 0, 9, mode).unwrap();
            assert_eq!(key.public_key, expected_pk);
            assert_eq!(
                pq_single_key_commitment(&key.public_key, &key.body).unwrap(),
                single_key::commitment(ParameterSet::Bonsai, &expected_pk).unwrap()
            );
        }
    }

    /// The two modes give different keys from one seed, and origins that differ in
    /// account, index or mode give different material in each 20-byte part.
    #[test]
    fn origin_fields_change_every_part() {
        let net = NetworkType::Test;
        let all = [
            key_material(net, &seed(), 1, 0, 4, MODE_REGULAR).unwrap(),
            key_material(net, &seed(), 2, 0, 4, MODE_REGULAR).unwrap(),
            key_material(net, &seed(), 1, 0, 5, MODE_REGULAR).unwrap(),
            key_material(net, &seed(), 1, 0, 4, MODE_HIGH_VOLUME).unwrap(),
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                for part in 0..3 {
                    let bytes = part * 20..(part + 1) * 20;
                    assert_ne!(a[bytes.clone()], b[bytes]);
                }
            }
        }
        let regular = derive_pq_key("test", &seed(), 0, 0, 0, MODE_REGULAR).unwrap();
        let high_volume = derive_pq_key("test", &seed(), 0, 0, 0, MODE_HIGH_VOLUME).unwrap();
        assert_ne!(regular.public_key, high_volume.public_key);
        let regtest = derive_pq_key("regtest", &seed(), 0, 0, 0, MODE_REGULAR).unwrap();
        assert_eq!(regular.public_key, regtest.public_key);
    }

    /// case-164: the wallet commits only to the single-key body of its own key.
    #[test]
    fn commits_only_single_key_bodies() {
        let key = derive_pq_key("test", &seed(), 0, 0, 0, MODE_REGULAR).unwrap();
        let other = derive_pq_key("test", &seed(), 0, 0, 1, MODE_REGULAR).unwrap();

        // `check_body` refuses OP_CHECKSIG anywhere in a PQ script.
        let mut legacy = key.body.clone();
        *legacy.last_mut().unwrap() = 0xac;
        assert!(pq_single_key_commitment(&key.public_key, &legacy).is_err());
        assert!(zcash_script::pq::check_body(&zcash_script::script::Code(legacy)).is_err());

        // A two-key threshold body: both keys must sign.
        let mut threshold = key.body.clone();
        threshold.pop();
        threshold.push(0xbb); // OP_CHECKPQSIGVERIFY
        threshold.extend_from_slice(&other.body);
        assert!(pq_single_key_commitment(&key.public_key, &threshold).is_err());

        // Another key's body.
        assert_eq!(
            pq_single_key_commitment(&key.public_key, &other.body).unwrap_err(),
            PqKeyError::NotSingleKeyBody
        );
        assert!(pq_single_key_commitment(&key.public_key, &key.body).is_ok());
    }
}
