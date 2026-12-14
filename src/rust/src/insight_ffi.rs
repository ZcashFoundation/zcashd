//! PQ lookup strings for the insight explorer address RPCs (nu8-338).
//!
//! `getaddressbalance`, `getaddressutxos` and `getaddresstxids` accept a post-quantum (PQ)
//! address beside transparent addresses, as Zakura does (zakura #2916): a ZIP 316
//! Revision 2 `tu` Unified Address whose only data item is one PQ receiver. Common's
//! `zcash_address::unified::pq_lookup` defines the rule and the canonical encoding. The
//! node indexes each PQ coin under its 34-byte lookup key, `format || scheme ||
//! commitment`, which is the script that the coin stores.
//!
//! Both functions run under the bridge panic guard (decision D-16).

use std::convert::TryInto;

use zcash_address::{
    constants::{mainnet, regtest, testnet},
    unified::{pq_lookup, PqReceiver, PqScheme},
};
use zcash_primitives::transaction::v7::{pq_parameters, PQ_FORMAT_0};
use zcash_protocol::consensus::NetworkType;

use crate::{bridge::ffi::PqLookupKey, ffi_guard::guard_result};

fn network_type(network: &str) -> Result<NetworkType, String> {
    match network {
        "main" => Ok(NetworkType::Main),
        "test" => Ok(NetworkType::Test),
        "regtest" => Ok(NetworkType::Regtest),
        _ => Err(format!("unknown network {:?}", network)),
    }
}

/// Returns true if the human-readable part of `s`, the text before its last `1`, is the
/// Revision 2 `tu` prefix of any network, in either case (Zakura `has_pq_prefix`).
fn has_pq_prefix(s: &str) -> bool {
    let Some((prefix, _)) = s.rsplit_once('1') else {
        return false;
    };
    [
        mainnet::HRP_UNIFIED_ADDRESS_R2_TI,
        testnet::HRP_UNIFIED_ADDRESS_R2_TI,
        regtest::HRP_UNIFIED_ADDRESS_R2_TI,
    ]
    .iter()
    .any(|pq_prefix| prefix.eq_ignore_ascii_case(pq_prefix))
}

/// Parses `s` as a PQ address for `network` ("main", "test" or "regtest").
///
/// Returns `is_pq_address` false for a string without a `tu` prefix, which the caller
/// parses as a transparent address. Returns an error for a `tu` string that is not a PQ
/// address on `network`. `has_lock` is false for a receiver whose scheme consensus does
/// not define: no coin can carry it, so the address names no coins (Zakura
/// `PqAddress::lock`).
pub(crate) fn parse_pq_lookup(network: &str, s: &str) -> Result<PqLookupKey, String> {
    guard_result("insight::parse_pq_lookup", || -> Result<_, String> {
        let network = network_type(network)?;
        if !has_pq_prefix(s) {
            return Ok(PqLookupKey {
                is_pq_address: false,
                has_lock: false,
                key: [0; 34],
            });
        }
        let lookup = pq_lookup::parse(s, network).map_err(|e| e.to_string())?;
        let receiver = lookup.receiver();
        let mut key = [0; 34];
        key[0] = PQ_FORMAT_0;
        key[1..].copy_from_slice(receiver.as_bytes());
        Ok(PqLookupKey {
            is_pq_address: true,
            has_lock: pq_parameters(PQ_FORMAT_0, receiver.scheme().byte()).is_some(),
            key,
        })
    })
}

/// Returns the canonical PQ address on `network` of the PQ coin script `key`,
/// `format || scheme || commitment`.
pub(crate) fn encode_pq_lookup(network: &str, key: &[u8; 34]) -> Result<String, String> {
    guard_result("insight::encode_pq_lookup", || -> Result<_, String> {
        let network = network_type(network)?;
        if key[0] != PQ_FORMAT_0 {
            return Err(format!("PQ format {} has no lookup string", key[0]));
        }
        let commitment: [u8; 32] = key[2..].try_into().expect("the key has 34 bytes");
        Ok(pq_lookup::encode(
            network,
            PqReceiver::new(PqScheme::from_byte(key[1]), commitment),
        ))
    })
}
