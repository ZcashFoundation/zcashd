#[cfg(test)]
use std::collections::HashSet;
#[cfg(test)]
use std::sync::Mutex;
use std::{
    convert::TryInto,
    sync::{Once, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use rand_core::{OsRng, RngCore};

#[cfg(not(test))]
use crate::bridge::ffi;

pub(crate) struct CacheEntry([u8; 32]);

pub(crate) enum CacheEntries {
    Storing(Vec<CacheEntry>),
    NotStoring,
}

impl CacheEntries {
    pub(crate) fn new(cache_store: bool) -> Self {
        if cache_store {
            CacheEntries::Storing(vec![])
        } else {
            CacheEntries::NotStoring
        }
    }
}

pub(crate) struct BundleValidityCache {
    hasher: blake2b_simd::State,
    #[cfg(not(test))]
    cache: cxx::UniquePtr<ffi::BundleValidityCache>,
    #[cfg(test)]
    cache: Mutex<HashSet<[u8; 32]>>,
}

impl BundleValidityCache {
    fn new(kind: &'static str, personalization: &[u8; 16], cache_bytes: usize) -> Self {
        #[cfg(test)]
        let _ = kind;

        // Use BLAKE2b to produce entries from bundles. It has a block size of 128 bytes,
        // into which we put:
        // - 32 byte nonce
        // - 64 bytes of bundle commitments
        // - 32 byte sighash
        // A v7 bundle adds 32 bytes for each signature digest after the first
        // (`compute_entry`).
        let mut hasher = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(personalization)
            .to_state();

        // Pre-load the hasher with a per-instance nonce. This ensures that cache entries
        // are deterministic but also unique per node.
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        hasher.update(&nonce);

        Self {
            hasher,
            #[cfg(not(test))]
            cache: ffi::NewBundleValidityCache(kind, cache_bytes),
            #[cfg(test)]
            cache: Mutex::new(HashSet::with_capacity(cache_bytes / 32)),
        }
    }

    /// Computes the cache entry of a bundle from its commitments and `sighashes`, the
    /// digests that its signatures sign.
    ///
    /// A v5 or v6 bundle passes the one sighash that all its signatures share. A v7 bundle
    /// passes the digest of each spend authorization signature in order, then the digest of
    /// its binding signature (ZIP 248). Those digests commit to the coins that the
    /// transaction spends, legacy and PQ, which the bundle commitments do not, so an entry
    /// for one set of spent coins never matches a check under another. The commitments fix
    /// the number of spends or actions, so the list needs no length.
    pub(crate) fn compute_entry(
        &self,
        bundle_commitment: &[u8; 32],
        bundle_authorizing_commitment: &[u8; 32],
        sighashes: &[[u8; 32]],
    ) -> CacheEntry {
        let mut hasher = self.hasher.clone();
        hasher
            .update(bundle_commitment)
            .update(bundle_authorizing_commitment);
        for sighash in sighashes {
            hasher.update(sighash);
        }
        hasher
            .finalize()
            .as_bytes()
            .try_into()
            .map(CacheEntry)
            .expect("BLAKE2b configured with hash length of 32 so conversion cannot fail")
    }

    pub(crate) fn insert(&mut self, queued_entries: CacheEntries) {
        if let CacheEntries::Storing(cache_entries) = queued_entries {
            for cache_entry in cache_entries {
                #[cfg(not(test))]
                self.cache.pin_mut().insert(cache_entry.0);
                #[cfg(test)]
                self.cache.lock().unwrap().insert(cache_entry.0);
            }
        }
    }

    pub(crate) fn contains(&self, entry: CacheEntry, queued_entries: &mut CacheEntries) -> bool {
        let cache_hit = {
            #[cfg(not(test))]
            {
                self.cache
                    .contains(&entry.0, matches!(queued_entries, CacheEntries::NotStoring))
            }
            #[cfg(test)]
            {
                let mut cache = self.cache.lock().unwrap();
                if matches!(queued_entries, CacheEntries::NotStoring) {
                    cache.remove(&entry.0)
                } else {
                    cache.contains(&entry.0)
                }
            }
        };

        if cache_hit {
            true
        } else {
            if let CacheEntries::Storing(cache_entries) = queued_entries {
                cache_entries.push(entry);
            }
            false
        }
    }
}

// The batch validators read and write these caches inside the bridge panic guard
// (`ffi_guard`). A caught panic can poison a lock, so the accessors recover the guard: a
// cache holds only entries for bundles that already validated, so it stays correct.
static BUNDLE_CACHES_LOADED: Once = Once::new();
static mut SAPLING_BUNDLE_VALIDITY_CACHE: Option<RwLock<BundleValidityCache>> = None;
static mut ORCHARD_BUNDLE_VALIDITY_CACHE: Option<RwLock<BundleValidityCache>> = None;

pub(crate) fn init(cache_bytes: usize) {
    BUNDLE_CACHES_LOADED.call_once(|| unsafe {
        SAPLING_BUNDLE_VALIDITY_CACHE = Some(RwLock::new(BundleValidityCache::new(
            "Sapling",
            b"SaplingVeriCache",
            cache_bytes,
        )));
        ORCHARD_BUNDLE_VALIDITY_CACHE = Some(RwLock::new(BundleValidityCache::new(
            "Orchard",
            b"OrchardVeriCache",
            cache_bytes,
        )));
    });
}

#[allow(static_mut_refs)]
pub(crate) fn sapling_bundle_validity_cache() -> RwLockReadGuard<'static, BundleValidityCache> {
    unsafe { SAPLING_BUNDLE_VALIDITY_CACHE.as_ref() }
        .expect("bundlecache::init() should have been called")
        .read()
        .unwrap_or_else(PoisonError::into_inner)
}

#[allow(static_mut_refs)]
pub(crate) fn sapling_bundle_validity_cache_mut() -> RwLockWriteGuard<'static, BundleValidityCache>
{
    unsafe { SAPLING_BUNDLE_VALIDITY_CACHE.as_mut() }
        .expect("bundlecache::init() should have been called")
        .write()
        .unwrap_or_else(PoisonError::into_inner)
}

#[allow(static_mut_refs)]
pub(crate) fn orchard_bundle_validity_cache() -> RwLockReadGuard<'static, BundleValidityCache> {
    unsafe { ORCHARD_BUNDLE_VALIDITY_CACHE.as_ref() }
        .expect("bundlecache::init() should have been called")
        .read()
        .unwrap_or_else(PoisonError::into_inner)
}

#[allow(static_mut_refs)]
pub(crate) fn orchard_bundle_validity_cache_mut() -> RwLockWriteGuard<'static, BundleValidityCache>
{
    unsafe { ORCHARD_BUNDLE_VALIDITY_CACHE.as_mut() }
        .expect("bundlecache::init() should have been called")
        .write()
        .unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::{BundleValidityCache, CacheEntries};

    /// A v7 bundle's entry hashes every signature digest, so a check whose digests differ
    /// in one signature misses the entry of another (ZIP 248). One digest gives the entry
    /// of a v5 or v6 bundle, as before.
    #[test]
    fn entry_hashes_every_signature_digest() {
        let cache = BundleValidityCache::new("test", b"TestVeriCache___", 1 << 10);
        let (bc, abc) = ([1; 32], [2; 32]);
        let entry = |digests: &[[u8; 32]]| cache.compute_entry(&bc, &abc, digests).0;

        let single = cache
            .hasher
            .clone()
            .update(&bc)
            .update(&abc)
            .update(&[3; 32])
            .finalize();
        assert_eq!(entry(&[[3; 32]]), single.as_bytes());

        let signed = [[3; 32], [4; 32], [5; 32]];
        for index in 0..signed.len() {
            let mut other = signed;
            other[index][0] ^= 1;
            assert_ne!(entry(&signed), entry(&other));
        }
        assert_ne!(entry(&signed), entry(&signed[..2]));

        let mut queued = CacheEntries::new(true);
        let mut cache = cache;
        assert!(!cache.contains(cache.compute_entry(&bc, &abc, &signed), &mut queued));
        cache.insert(queued);
        let mut queued = CacheEntries::new(true);
        assert!(cache.contains(cache.compute_entry(&bc, &abc, &signed), &mut queued));
        let mut other = signed;
        other[2][31] ^= 0x80;
        assert!(!cache.contains(cache.compute_entry(&bc, &abc, &other), &mut queued));
    }
}
