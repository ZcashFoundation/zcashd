use libc::c_char;
use std::ffi::{CStr, CString};
use tracing::error;

use transparent::keys::AccountPubKey;
use zcash_address::unified::{
    Container, Encoding, Fvk, Ivk, Revision, Ufvk, Uitem, Uivk, PQ_FORMAT_0_TYPECODE,
};

use crate::address_ffi::network_from_cstr;
use crate::ffi_guard::guard;

#[no_mangle]
pub extern "C" fn unified_full_viewing_key_free(key: *mut Ufvk) {
    if !key.is_null() {
        drop(unsafe { Box::from_raw(key) });
    }
}

#[no_mangle]
pub extern "C" fn unified_full_viewing_key_clone(key: *const Ufvk) -> *mut Ufvk {
    unsafe { key.as_ref() }
        .map(|key| Box::into_raw(Box::new(key.clone())))
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn unified_full_viewing_key_parse(
    network: *const c_char,
    encoded: *const c_char,
) -> *mut Ufvk {
    let network = match network_from_cstr(network) {
        Some(n) => n,
        None => {
            return std::ptr::null_mut();
        }
    };

    match unsafe { CStr::from_ptr(encoded) }.to_str() {
        Ok(encoded) => match Ufvk::decode(encoded) {
            Ok((parsed_network, Revision::R0, fvk)) if parsed_network == network => {
                // ZIP 316: Consumers MUST reject Unified Addresses/Viewing Keys in which
                // any constituent Item does not meet the validation requirements of its
                // encoding.
                for item in fvk.items() {
                    match item {
                        Fvk::Orchard(data) => {
                            if orchard::keys::FullViewingKey::from_bytes(&data).is_none() {
                                error!("Unified FVK contains invalid Orchard FVK");
                                return std::ptr::null_mut();
                            }
                        }
                        Fvk::Sapling(data) => {
                            // The last 32 bytes is the diversifier key, which is opaque.
                            // The remaining 96 bytes should be a valid Sapling FVK.
                            if sapling::keys::FullViewingKey::read(&data[..96]).is_err() {
                                error!("Unified FVK contains invalid Sapling FVK");
                                return std::ptr::null_mut();
                            }
                        }
                        Fvk::P2pkh(data) => {
                            // The first 32 bytes is the chaincode, which is opaque.
                            // The remaining 33 bytes should be the compressed encoding of
                            // a secp256k1 point.
                            if let Err(e) = secp256k1::PublicKey::from_slice(&data[32..]) {
                                error!("Unified FVK contains invalid transparent FVK: {}", e);
                                return std::ptr::null_mut();
                            }
                        }
                        // Only Revision 2 keys carry P2SH viewing key items, and the
                        // match above refused them.
                        Fvk::P2sh(_) => {
                            error!("Unified FVK contains a P2SH viewing key item");
                            return std::ptr::null_mut();
                        }
                        // Can't check anything for unknown typecodes.
                        Fvk::Unknown { .. } => (),
                    }
                }
                Box::into_raw(Box::new(fvk))
            }
            // The C++ wallet stores UFVKs as Revision 0 encodings. Refuse non-R0 keys
            // until the wallet supports them, as zcashd did before Common decoded them.
            Ok((parsed_network, rev, _)) if parsed_network == network => {
                error!(
                    "Revision {} unified full viewing keys are not supported",
                    rev
                );
                std::ptr::null_mut()
            }
            Ok((parsed_network, _, _)) => {
                error!(
                    "Key was encoded for a different network ({:?}) than what was requested ({:?})",
                    parsed_network, network,
                );
                std::ptr::null_mut()
            }
            Err(e) => {
                error!("Failure decoding unified full viewing key: {}", e);
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            error!("Failure reading bytes of unified full viewing key: {}", e);
            std::ptr::null_mut()
        }
    }
}

/// The kind and ZIP 316 revision of a unified viewing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UnifiedViewingKeyInfo {
    is_full: bool,
    revision: u8,
    has_pq_item: bool,
}

/// Decodes `encoded` with Common as a UFVK, then as a UIVK, for `network`. Returns `None`
/// if Common decodes it as neither.
fn inspect_unified_viewing_key(
    network: zcash_protocol::consensus::NetworkType,
    encoded: &str,
) -> Option<UnifiedViewingKeyInfo> {
    let revision = |r: Revision| r.number() as u8;
    match Ufvk::decode(encoded) {
        // Common refuses a PQ item (typecode 0x04) in a UFVK (ZIP 316 with ZIP 273).
        Ok((n, r, _)) if n == network => {
            return Some(UnifiedViewingKeyInfo {
                is_full: true,
                revision: revision(r),
                has_pq_item: false,
            })
        }
        _ => (),
    }
    match Uivk::decode(encoded) {
        Ok((n, r, ivk)) if n == network => Some(UnifiedViewingKeyInfo {
            is_full: false,
            revision: revision(r),
            // Common reads a PQ item in a UIVK as an unknown item (wd-14).
            has_pq_item: ivk.items().iter().any(|item| {
                matches!(item, Ivk::Unknown { typecode, .. } if *typecode == PQ_FORMAT_0_TYPECODE)
            }),
        }),
        _ => None,
    }
}

/// Reports the kind and ZIP 316 revision of a unified viewing key that Common decodes
/// for `network`, so that an RPC that refuses the key can name its revision (wd-15).
/// `unified_full_viewing_key_parse` returns no key for a Revision 2 UFVK, and nothing in
/// zcashd parses a UIVK.
///
/// Returns `false` if any pointer argument is null. Otherwise, `network` and `encoded`
/// must point to valid NUL-terminated C strings, and `is_full_ret`, `revision_ret`, and
/// `has_pq_item_ret` must be valid, aligned, writable pointers.
#[no_mangle]
pub extern "C" fn unified_viewing_key_inspect(
    network: *const c_char,
    encoded: *const c_char,
    is_full_ret: *mut bool,
    revision_ret: *mut u8,
    has_pq_item_ret: *mut bool,
) -> bool {
    if network.is_null()
        || encoded.is_null()
        || is_full_ret.is_null()
        || revision_ret.is_null()
        || has_pq_item_ret.is_null()
    {
        return false;
    }
    let result = guard("unified_viewing_key_inspect", || {
        let network = network_from_cstr(network)?;
        let encoded = unsafe { CStr::from_ptr(encoded) }.to_str().ok()?;
        inspect_unified_viewing_key(network, encoded)
    });
    match result {
        Ok(Some(info)) => {
            unsafe {
                *is_full_ret = info.is_full;
                *revision_ret = info.revision;
                *has_pq_item_ret = info.has_pq_item;
            }
            true
        }
        Ok(None) => false,
        Err(e) => {
            error!("{}", e);
            false
        }
    }
}

#[no_mangle]
pub extern "C" fn unified_full_viewing_key_serialize(
    network: *const c_char,
    key: *const Ufvk,
) -> *mut c_char {
    let key = unsafe { key.as_ref() }.expect("Unified full viewing key pointer may not be null.");
    match network_from_cstr(network) {
        Some(n) => CString::new(key.encode(&n)).unwrap().into_raw(),
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn unified_full_viewing_key_read_transparent(
    key: *const Ufvk,
    out: *mut [u8; 65],
) -> bool {
    let key = unsafe { key.as_ref() }.expect("Unified full viewing key pointer may not be null.");
    let out = unsafe { &mut *out };

    for r in &key.items() {
        if let Fvk::P2pkh(data) = r {
            *out = *data;
            return true;
        }
    }

    false
}

#[no_mangle]
pub extern "C" fn unified_full_viewing_key_read_sapling(
    key: *const Ufvk,
    out: *mut [u8; 128],
) -> bool {
    let key = unsafe { key.as_ref() }.expect("Unified full viewing key pointer may not be null.");
    let out = unsafe { &mut *out };

    for r in &key.items() {
        if let Fvk::Sapling(data) = r {
            *out = *data;
            return true;
        }
    }

    false
}

#[no_mangle]
pub extern "C" fn unified_full_viewing_key_read_orchard(
    key: *const Ufvk,
    out: *mut [u8; 96],
) -> bool {
    let key = unsafe { key.as_ref() }.expect("Unified full viewing key pointer may not be null.");
    let out = unsafe { &mut *out };

    for r in &key.items() {
        if let Fvk::Orchard(data) = r {
            *out = *data;
            return true;
        }
    }

    false
}

#[no_mangle]
pub extern "C" fn unified_full_viewing_key_from_components(
    t_key: *const [u8; 65],
    sapling_key: *const [u8; 128],
    orchard_key: *const [u8; 96],
) -> *mut Ufvk {
    let t_key = unsafe { t_key.as_ref() };
    let sapling_key = unsafe { sapling_key.as_ref() };
    let orchard_key = unsafe { orchard_key.as_ref() };

    let mut items = vec![];
    if let Some(t_bytes) = t_key {
        items.push(Fvk::P2pkh(*t_bytes));
    }
    if let Some(sapling_bytes) = sapling_key {
        items.push(Fvk::Sapling(*sapling_bytes));
    }
    if let Some(orchard_bytes) = orchard_key {
        items.push(Fvk::Orchard(*orchard_bytes));
    }

    match Ufvk::try_from_items(Revision::R0, items.into_iter().map(Uitem::Data).collect()) {
        Ok(ufvk) => Box::into_raw(Box::new(ufvk)),
        Err(e) => {
            error!(
                "An error occurred constructing the unified full viewing key: {:?}",
                e
            );
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn transparent_key_ovks(
    t_key: *const [u8; 65],
    internal_ovk_ret: *mut [u8; 32],
    external_ovk_ret: *mut [u8; 32],
) -> bool {
    let key_bytes = unsafe { t_key.as_ref() }.expect("Transparent FVK pointer may not be null.");
    let internal_ovk = unsafe { &mut *internal_ovk_ret };
    let external_ovk = unsafe { &mut *external_ovk_ret };
    match AccountPubKey::deserialize(key_bytes) {
        Ok(epubkey) => {
            let (internal, external) = epubkey.ovks_for_shielding();
            *internal_ovk = internal.as_bytes();
            *external_ovk = external.as_bytes();
            true
        }
        Err(e) => {
            error!(
                "An error occurred parsing the transparent full viewing key: {:?}",
                e
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::ptr;

    use zcash_address::unified::{
        Encoding, Fvk, Ivk, MetadataItem, Revision, Ufvk, Uitem, Uivk, PQ_FORMAT_0_TYPECODE,
    };
    use zcash_protocol::consensus::NetworkType;

    use super::{inspect_unified_viewing_key, unified_viewing_key_inspect, UnifiedViewingKeyInfo};

    const P2PKH_KEY: [u8; 65] = [7; 65];

    fn uivk(revision: Revision, pq: bool, expiry: bool) -> String {
        let mut items = vec![Uitem::Data(if pq {
            Ivk::Orchard([3; 64])
        } else {
            Ivk::P2pkh(P2PKH_KEY)
        })];
        if revision == Revision::R0 {
            // Revision 0 needs a shielded item; Common checks only its length.
            items.push(Uitem::Data(Ivk::Sapling([3; 64])));
        }
        if pq {
            items.push(Uitem::Data(Ivk::Unknown {
                typecode: PQ_FORMAT_0_TYPECODE,
                data: [&[1u8][..], &[0x11; 32][..]].concat(),
            }));
        }
        if expiry {
            items.push(Uitem::Metadata(MetadataItem::ExpiryHeight(1_000_000)));
            items.push(Uitem::Metadata(MetadataItem::ExpiryTime(2_000_000_000)));
        }
        Uivk::try_from_items(revision, items)
            .unwrap()
            .encode(&NetworkType::Regtest)
    }

    fn ufvk(revision: Revision) -> String {
        let mut items = vec![Uitem::Data(Fvk::P2pkh(P2PKH_KEY))];
        if revision == Revision::R0 {
            items.push(Uitem::Data(Fvk::Sapling([3; 128])));
        }
        Ufvk::try_from_items(revision, items)
            .unwrap()
            .encode(&NetworkType::Regtest)
    }

    fn info(is_full: bool, revision: u8, has_pq_item: bool) -> Option<UnifiedViewingKeyInfo> {
        Some(UnifiedViewingKeyInfo {
            is_full,
            revision,
            has_pq_item,
        })
    }

    // case-215: Common names the kind and revision of every unified viewing key that
    // z_importviewingkey refuses.
    #[test]
    fn names_the_revision_of_each_unified_viewing_key() {
        let regtest = NetworkType::Regtest;
        for (pq, expiry) in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(
                inspect_unified_viewing_key(regtest, &uivk(Revision::R2, pq, expiry)),
                info(false, 2, pq),
                "R2 UIVK, pq {pq}, expiry {expiry}",
            );
        }
        assert_eq!(
            inspect_unified_viewing_key(regtest, &uivk(Revision::R0, false, false)),
            info(false, 0, false),
        );
        assert_eq!(
            inspect_unified_viewing_key(regtest, &ufvk(Revision::R2)),
            info(true, 2, false),
        );
        assert_eq!(
            inspect_unified_viewing_key(regtest, &ufvk(Revision::R0)),
            info(true, 0, false),
        );
    }

    #[test]
    fn refuses_other_networks_and_other_strings() {
        let key = uivk(Revision::R2, true, false);
        assert_eq!(inspect_unified_viewing_key(NetworkType::Test, &key), None);
        assert_eq!(
            inspect_unified_viewing_key(NetworkType::Regtest, "not a key"),
            None
        );
    }

    #[test]
    fn ffi_inspect_rejects_null_pointers() {
        let net = CString::new("regtest").unwrap();
        let key = CString::new(uivk(Revision::R2, true, false)).unwrap();

        let mut is_full = true;
        let mut revision = 99u8;
        let mut has_pq_item = false;

        assert!(!unified_viewing_key_inspect(
            ptr::null(),
            key.as_ptr(),
            &mut is_full,
            &mut revision,
            &mut has_pq_item,
        ));
        assert!(!unified_viewing_key_inspect(
            net.as_ptr(),
            ptr::null(),
            &mut is_full,
            &mut revision,
            &mut has_pq_item,
        ));
        assert!(!unified_viewing_key_inspect(
            net.as_ptr(),
            key.as_ptr(),
            ptr::null_mut(),
            &mut revision,
            &mut has_pq_item,
        ));
        assert!(!unified_viewing_key_inspect(
            net.as_ptr(),
            key.as_ptr(),
            &mut is_full,
            ptr::null_mut(),
            &mut has_pq_item,
        ));
        assert!(!unified_viewing_key_inspect(
            net.as_ptr(),
            key.as_ptr(),
            &mut is_full,
            &mut revision,
            ptr::null_mut(),
        ));
        assert!(is_full);
        assert_eq!(revision, 99);
        assert!(!has_pq_item);

        assert!(unified_viewing_key_inspect(
            net.as_ptr(),
            key.as_ptr(),
            &mut is_full,
            &mut revision,
            &mut has_pq_item,
        ));
        assert!(!is_full);
        assert_eq!(revision, 2);
        assert!(has_pq_item);
    }
}
