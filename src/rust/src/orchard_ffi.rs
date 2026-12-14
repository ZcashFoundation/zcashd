use std::convert::TryInto;

use rand_10::rngs::SysRng;
use rand_core_10::UnwrapErr;
use tracing::{debug, error};

use crate::{
    bundlecache::{orchard_bundle_validity_cache, orchard_bundle_validity_cache_mut, CacheEntries},
    ffi_guard::{guard, guard_result},
    orchard_bundle::Bundle,
};

struct BatchValidatorInner {
    // The lifetime here applies to a reference to a static VerifyingKey
    validator: orchard::bundle::BatchValidator<'static>,
    queued_entries: CacheEntries,
    valid: bool,
}

pub(crate) struct BatchValidator(Option<BatchValidatorInner>);

/// Creates an Orchard bundle batch validation context for the circuit in force at the height
/// of the block being validated: the NU6.2 fixed circuit if `nu6_2_active`, else the pre-NU6.2
/// circuit.
pub(crate) fn orchard_batch_validation_init(
    cache_store: bool,
    circuit_version: crate::bridge::ffi::OrchardCircuitVersion,
) -> Result<Box<BatchValidator>, String> {
    guard_result("orchard::init_batch_validator", || {
        // NOTE(azmr): we convert back to the real type ASAP to try to catch future enum variants
        let circuit_version = match circuit_version {
            crate::bridge::ffi::OrchardCircuitVersion::PostNu6_3 => {
                orchard::circuit::OrchardCircuitVersion::PostNu6_3
            }
            crate::bridge::ffi::OrchardCircuitVersion::FixedPostNu6_2 => {
                orchard::circuit::OrchardCircuitVersion::FixedPostNu6_2
            }
            crate::bridge::ffi::OrchardCircuitVersion::InsecurePreNu6_2 => {
                orchard::circuit::OrchardCircuitVersion::InsecurePreNu6_2
            }
            _ => {
                return Err(format!(
                    "invalid orchard circuit version enum value: {}",
                    circuit_version.repr
                ));
            }
        };
        let vk: &'static orchard::circuit::VerifyingKey = match circuit_version {
            orchard::circuit::OrchardCircuitVersion::PostNu6_3 => &crate::ORCHARD_VK_NU6_3,
            orchard::circuit::OrchardCircuitVersion::FixedPostNu6_2 => &crate::ORCHARD_VK_FIXED,
            orchard::circuit::OrchardCircuitVersion::InsecurePreNu6_2 => {
                &crate::ORCHARD_VK_INSECURE
            }
        };
        Ok(Box::new(BatchValidator(Some(BatchValidatorInner {
            validator: orchard::bundle::BatchValidator::new(vk),
            queued_entries: CacheEntries::new(cache_store),
            valid: true,
        }))))
    })
}

impl BatchValidatorInner {
    fn poison(&mut self, error_msg: &str) {
        error!("{}", error_msg);
        self.valid = false;
    }
}

impl BatchValidator {
    /// Adds an Orchard bundle to this batch.
    ///
    /// Returns an error if adding the bundle panics.
    pub(crate) fn add_bundle(
        &mut self,
        bundle: Box<Bundle>,
        sighash: [u8; 32],
    ) -> Result<(), String> {
        guard("orchard::BatchValidator::add_bundle", || {
            self.add_bundle_inner(bundle, sighash)
        })
    }

    fn add_bundle_inner(&mut self, bundle: Box<Bundle>, sighash: [u8; 32]) {
        // Every signature of a v5 or v6 bundle signs the one sighash.
        let _ = self.queue_bundle(bundle, || Ok((vec![sighash], sighash.into())));
    }

    /// Adds `bundle` to this batch unless the bundle validity cache already holds it.
    ///
    /// For a present bundle, `digests` returns the digests that its signatures sign, and
    /// the list of digests that its cache entry hashes (`BundleValidityCache::compute_entry`).
    /// Returns its error unchanged, and adds nothing.
    #[allow(clippy::boxed_local)]
    pub(crate) fn queue_bundle(
        &mut self,
        bundle: Box<Bundle>,
        digests: impl FnOnce() -> Result<(Vec<[u8; 32]>, orchard::bundle::SignatureDigests), String>,
    ) -> Result<(), String> {
        let batch = self.0.as_mut();
        let bundle = bundle.inner();

        match (batch, bundle) {
            (Some(batch), Some(bundle)) => {
                let (entry_digests, digests) = digests()?;
                let cache = orchard_bundle_validity_cache();

                // Intentionally use V5/V6 (not V7) even for v7 bundles: `Bundle::commitment(TxVersion::V7)`
                // omits `value_balance` (relying on v7's value-pool delta map instead), whereas V5/V6
                // commit directly to actions, flags, `value_balance`, anchor, proof, and signatures.
                let tx_version = match bundle.bundle_version().note_version() {
                    orchard::NoteVersion::V2 => orchard::bundle::TxVersion::V5,
                    orchard::NoteVersion::V3 => orchard::bundle::TxVersion::V6,
                };

                // Compute the cache entry for this bundle.
                let cache_entry = {
                    let bundle_commitment = match bundle.commitment(tx_version) {
                        Ok(bundle_commitment) => bundle_commitment,
                        Err(e) => {
                            batch.poison(&format!(
                                "bundle commitment must be computable for its transaction version: {}",
                                e
                            ));
                            return Ok(());
                        }
                    };
                    let bundle_authorizing_commitment = match bundle
                        .authorizing_commitment(tx_version)
                    {
                        Ok(bundle_authorizing_commitment) => bundle_authorizing_commitment,
                        Err(e) => {
                            batch.poison(&format!(
                                "bundle authorizing commitment must be computable for its transaction version: {}",
                                e
                            ));
                            return Ok(());
                        }
                    };
                    let Ok(bundle_commitment) = bundle_commitment.0.as_bytes().try_into() else {
                        batch.poison("bundle commitment has invalid length");
                        return Ok(());
                    };
                    let Ok(bundle_authorizing_commitment) =
                        bundle_authorizing_commitment.0.as_bytes().try_into()
                    else {
                        batch.poison("bundle authorizing commitment has invalid length");
                        return Ok(());
                    };
                    cache.compute_entry(
                        bundle_commitment,
                        bundle_authorizing_commitment,
                        &entry_digests,
                    )
                };

                // Check if this bundle's validation result exists in the cache.
                if !cache.contains(cache_entry, &mut batch.queued_entries) {
                    // The bundle has been added to `inner.queued_entries` because it was not
                    // in the cache. We now add its authorization to the validation batch.
                    // Digests of another pool or action count make the bundle invalid.
                    if let Err(e) = batch.validator.add_bundle(bundle, digests) {
                        batch.poison(&format!("invalid bundle: {}", e));
                    }
                }
            }
            (Some(_), None) => debug!("Tx has no Orchard component"),
            (None, _) => error!("orchard::BatchValidator has already been used"),
        }
        Ok(())
    }

    /// Validates this batch.
    ///
    /// - Returns `true` if `batch` is null.
    /// - Returns `false` if any item in the batch is invalid.
    ///
    /// The batch validation context is freed by this function.
    ///
    /// ## Consensus rules
    ///
    /// [§4.6](https://zips.z.cash/protocol/protocol.pdf#actiondesc):
    /// - Canonical element encodings are enforced by [`orchard_bundle_parse`].
    /// - SpendAuthSig^Orchard validity is enforced here.
    /// - Proof validity is enforced here.
    ///
    /// [§7.1](https://zips.z.cash/protocol/protocol.pdf#txnencodingandconsensus):
    /// - `bindingSigOrchard` validity is enforced here.
    ///
    /// Returns an error if the validation panics.
    pub(crate) fn validate(&mut self) -> Result<bool, String> {
        guard("orchard::BatchValidator::validate", || {
            self.validate_inner()
        })
    }

    fn validate_inner(&mut self) -> bool {
        if let Some(inner) = self.0.take() {
            if !inner.valid {
                return false;
            }

            // The verifying key for this batch's circuit was fixed at construction
            // (`orchard_batch_validation_init`).
            if inner.validator.validate(UnwrapErr(SysRng)) {
                // `BatchValidator::validate()` is only called if every
                // `BatchValidator::check_bundle()` returned `true`, so at this point
                // every bundle that was added to `inner.queued_entries` has valid
                // authorization.
                orchard_bundle_validity_cache_mut().insert(inner.queued_entries);
                true
            } else {
                false
            }
        } else {
            error!("orchard::BatchValidator has already been used");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::orchard_bundle::none_orchard_bundle;

    fn batch_validator(valid: bool) -> BatchValidator {
        BatchValidator(Some(BatchValidatorInner {
            validator: orchard::bundle::BatchValidator::new(&crate::ORCHARD_VK_INSECURE),
            queued_entries: CacheEntries::new(false),
            valid,
        }))
    }

    #[test]
    fn absent_bundle_does_not_poison_batch() {
        let mut batch = batch_validator(true);

        batch.add_bundle(none_orchard_bundle(), [0; 32]).unwrap();

        assert!(batch.0.as_ref().unwrap().valid);
    }

    #[test]
    fn poisoned_batch_validation_fails_without_using_cache() {
        let mut batch = batch_validator(true);
        batch.0.as_mut().unwrap().poison("test poison");

        // The bundle cache is intentionally not initialized in this test. If a
        // poisoned batch tried to populate the cache, validation would panic.
        assert_eq!(batch.validate(), Ok(false));
        assert!(batch.0.is_none());
    }
}
