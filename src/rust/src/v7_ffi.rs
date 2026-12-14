//! The bridge surface for v7 transactions (ZIP 248 v7, NU8).
//!
//! `bridge.rs` declares these functions in the cxx namespace `v7`, beside the Sapling and
//! Orchard types they share: cxx cannot use one Rust type across two bridges
//! (dtolnay/cxx#496). A function that no lane has filled in yet is a stub that returns an
//! error (`impl-plan.md` "Bridge surface owners"):
//!
//! - `codec-1`: `parse`, `Tx::write`, `Tx::box_clone`, `Tx::shape`, and the bundle
//!   accessors.
//! - `rules-1`: `Tx::check_rules`.
//! - `rpc-1`: `Tx::rpc_fields`.
//! - `digests-1`: `precompute` and the per-signature shielded checks.
//! - `scripts-1`: `Precomputed::verify_legacy_input`, `Precomputed::verify_pq_input`, and
//!   `pq_sigops`.
//!
//! Common #871 signs every PQ spend under the fixed context `ZcashT`, so `precompute` and
//! `verify_pq_input` take no network.
//!
//! Every function runs under the bridge panic guard (decision D-16). A lane that fills one
//! in keeps the guard.

use std::convert::TryFrom;
use std::io::{self, Cursor, Read, Write};
use std::mem;
use std::sync::Arc;

use transparent::{bundle::TxOut, pq::ParameterSet, sighash::SighashType};
use zcash_encoding::Vector;
use zcash_primitives::transaction::{
    pq::{PqInputError, PreparedPqInputs},
    sighash::{SignableInput, V7ShieldedSighashes, V7SignatureHashes},
    v7::{BundleId, PqTxOut, ShieldedBundleType, TransactionRuleError},
    Transaction, TransactionData, TxVersion,
};
use zcash_protocol::{
    consensus::BranchId,
    constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
};
use zcash_script::{
    interpreter::{CallbackTransactionSignatureChecker, Flags},
    script::{self, Code},
    signature::HashType,
};

use crate::{
    bridge::ffi::{
        LockboxDeposit, MinerSignal, PqInput, PqInputScript, PqOutput, RuleCode, V7RpcFields,
        V7Shape, V7TestDigest, ValuePool as OrchardValuePool, ValuePoolDeltaEntry,
    },
    ffi_guard::guard_result,
    orchard_bundle::Bundle as OrchardBundle,
    orchard_ffi::BatchValidator as OrchardBatchValidator,
    sapling::{BatchValidator as SaplingBatchValidator, Bundle as SaplingBundle},
    streams::CppStream,
    transaction_ffi::{MapTransparent, PrecomputedAuth},
};

/// The header of every v7 transaction: `fOverwintered` set and version 7.
pub(crate) const V7_HEADER: u32 = (1 << 31) | V7_TX_VERSION;

/// A v7 transaction that Common parsed.
///
/// A parsed transaction never changes, so copies share it.
pub(crate) struct Tx(Arc<Transaction>);

/// The signature digests and prepared PQ inputs of one v7 transaction ([ZIP 248] sighash
/// variant 0), computed once from the coins that the transaction spends.
///
/// Every digest commits to the amount and script of each legacy input's coin and to each
/// PQ coin (S.3, S.4 and S.4b), so one value serves every signature of the transaction:
/// legacy, PQ, Sapling, Orchard and Ironwood. It owns only digests and the prepared PQ
/// inputs, so `CCheckQueue` workers can share it (spike-send-sync).
///
/// The digests are unavailable when the coins do not describe the inputs: a coin count
/// that differs from the input count, or a PQ input whose coin is not a PQ coin. The coin
/// checks of `Consensus::CheckTxInputs` reject such a transaction, and they run before
/// anything reads the digests. Zakura leaves the digests undefined in the same case
/// (`zakura-chain/src/transaction/v7/sighash.rs`, `V7SighashCache::new`).
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
pub(crate) struct Precomputed(Result<V7Digests, String>);

/// The digests of a [`Precomputed`] transaction whose coins describe its inputs.
pub(crate) struct V7Digests {
    /// The digest that the signatures of each legacy input sign, in input order. Variant 0
    /// signs `SIGHASH_ALL` only, so each input has one digest. `None` if the input's
    /// position does not fit in two bytes.
    legacy: Vec<Option<[u8; 32]>>,
    /// The digest that the signatures of each PQ input sign, in PQ input order. `None` if
    /// the input's position does not fit in two bytes.
    pq: Vec<Option<[u8; 32]>>,
    /// The digests of each shielded bundle's signatures, or `None` if the bundle is absent
    /// or has more spends or actions than a two-byte position counts.
    sapling: Option<V7ShieldedSighashes>,
    orchard: Option<V7ShieldedSighashes>,
    ironwood: Option<V7ShieldedSighashes>,
    /// The transaction's PQ inputs, prepared for verification, or `None` if it has none.
    pq_inputs: Option<Result<PreparedPqInputs, PqInputError>>,
}

// `CCheckQueue` workers read one `Precomputed` from several threads.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Precomputed>();
};

/// Returns the error of an entry point that no lane has filled in yet. Every entry point is
/// filled in once the NU8 lanes merge, so only the panic-guard test still uses it.
#[cfg(test)]
fn stub<T>(entry: &'static str) -> Result<T, String> {
    guard_result(entry, || {
        Err(format!(
            "{} is not implemented: v7 transactions are not supported yet",
            entry
        ))
    })
}

/// Parses a v7 transaction whose header C++ has already read.
///
/// C++ calls this after it has read the 4-byte header and the 4-byte version group ID,
/// and only for the v7 pair. Common's `Transaction::read` reads the whole transaction,
/// so this puts both fields back in front of the rest of the stream. The branch
/// argument of `Transaction::read` applies only to v1 to v4; a v7 transaction states its
/// own branch, which decoding checks.
pub(crate) fn v7_parse(header: u32, stream: &mut CppStream<'_>) -> Result<Box<Tx>, String> {
    guard_result("v7::parse", || {
        parse_after_header(header, stream).map(Box::new)
    })
}

/// Parses a v7 transaction from `rest`, the bytes that follow its header and version group
/// ID.
pub(crate) fn parse_after_header<R: Read>(header: u32, rest: R) -> Result<Tx, String> {
    if header != V7_HEADER {
        return Err(format!("{:#010x} is not the v7 transaction header", header));
    }
    let mut prefix = [0; 8];
    prefix[..4].copy_from_slice(&header.to_le_bytes());
    prefix[4..].copy_from_slice(&V7_VERSION_GROUP_ID.to_le_bytes());
    let tx = Transaction::read((&prefix[..]).chain(rest), BranchId::Nu8)
        .map_err(|e| format!("Failed to parse v7 transaction: {}", e))?;
    if tx.version() != TxVersion::V7 {
        return Err("Failed to parse v7 transaction: not a v7 transaction".into());
    }
    Ok(Tx(Arc::new(tx)))
}

impl Tx {
    /// The transaction that Common parsed.
    pub(crate) fn inner(&self) -> &Transaction {
        &self.0
    }

    /// Writes the transaction after its header and version group ID, which C++ writes,
    /// so that it is the inverse of [`v7_parse`].
    pub(crate) fn write(&self, stream: &mut CppStream<'_>) -> Result<(), String> {
        guard_result("v7::Tx::write", || self.write_after_header(stream))
    }

    pub(crate) fn write_after_header<W: Write>(&self, mut writer: W) -> Result<(), String> {
        let mut bytes = Vec::new();
        self.0
            .write(&mut bytes)
            .map_err(|e| format!("Failed to write v7 transaction: {}", e))?;
        // Common writes the header and version group ID first, as it read them.
        let body = bytes
            .get(8..)
            .ok_or_else(|| "Failed to write v7 transaction: missing header".to_string())?;
        writer
            .write_all(body)
            .map_err(|e| format!("Failed to write v7 transaction: {}", e))
    }

    pub(crate) fn box_clone(&self) -> Result<Box<Tx>, String> {
        guard_result("v7::Tx::box_clone", || {
            Ok::<_, String>(Box::new(Tx(self.0.clone())))
        })
    }

    /// Returns an estimate of the dynamically-allocated Rust heap memory used by this
    /// parsed v7 transaction (the `Box<Tx>`, `Arc<Transaction>`, and the heap buffers
    /// inside its transparent, PQ, shielded, and coinbase bundles).
    ///
    /// Infallible memory-usage estimate mirroring `sapling::Bundle::recursive_dynamic_usage`
    /// and `orchard_bundle::Bundle::recursive_dynamic_usage`.
    pub(crate) fn recursive_dynamic_usage(&self) -> usize {
        let tx = self.inner();
        let mut usage = mem::size_of::<Self>()
            .saturating_add(2 * mem::size_of::<usize>())
            .saturating_add(mem::size_of::<Transaction>());

        if let Some(bundle) = tx.transparent_bundle() {
            usage = usage.saturating_add(bundle.vin.capacity().saturating_mul(mem::size_of::<
                transparent::bundle::TxIn<transparent::bundle::Authorized>,
            >()));
            for input in &bundle.vin {
                usage = usage.saturating_add(input.script_sig().0 .0.capacity());
            }
            usage = usage.saturating_add(
                bundle
                    .vout
                    .capacity()
                    .saturating_mul(mem::size_of::<transparent::bundle::TxOut>()),
            );
            for output in &bundle.vout {
                usage = usage.saturating_add(output.script_pubkey().0 .0.capacity());
            }
        }

        if let Some(pq) = tx.pq_parts() {
            usage = usage.saturating_add(mem::size_of_val(pq.inputs()));
            for input in pq.inputs() {
                usage = usage.saturating_add(input.script_sig().0 .0.capacity());
            }
            usage = usage.saturating_add(mem::size_of_val(pq.outputs()));
        }

        if let Some(bundle) = tx.sapling_bundle() {
            usage = usage.saturating_add(crate::sapling::bundle_heap_usage(bundle));
        }
        if let Some(bundle) = tx.orchard_bundle() {
            usage = usage.saturating_add(crate::orchard_bundle::bundle_heap_usage(bundle));
        }
        if let Some(bundle) = tx.ironwood_bundle() {
            usage = usage.saturating_add(crate::orchard_bundle::bundle_heap_usage(bundle));
        }

        if let Some(cb) = tx.coinbase_bundle() {
            usage = usage.saturating_add(mem::size_of_val(cb.lockbox_deposits()));
            usage = usage.saturating_add(cb.coinbase_data().len());
            if let Some(poll) = cb.miner_poll() {
                usage = usage.saturating_add(mem::size_of_val(poll.signals()));
            }
        }

        usage
    }

    /// Returns the fields that C++ copies into `V7Data`.
    pub(crate) fn shape(&self) -> Result<V7Shape, String> {
        guard_result("v7::Tx::shape", || self.shape_inner())
    }

    fn shape_inner(&self) -> Result<V7Shape, String> {
        let tx = self.inner();
        let pq = tx.pq_parts();
        let pq_inputs = pq
            .map(|pq| {
                pq.inputs()
                    .iter()
                    .map(|input| PqInput {
                        prevout_hash: *input.prevout().hash(),
                        prevout_n: input.prevout().n(),
                        sequence: input.sequence(),
                        script_size: u32::try_from(input.script_sig().0 .0.len())
                            .expect("a decoded input script is far below 4 GiB"),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let pq_outputs = pq
            .map(|pq| {
                pq.outputs()
                    .iter()
                    .map(|output| {
                        let mut script = [0; 34];
                        script[0] = output.format();
                        script[1] = output.scheme();
                        script[2..].copy_from_slice(output.commitment());
                        PqOutput {
                            value: i64::try_from(output.value().into_u64())
                                .expect("a PQ output value is at most MAX_MONEY"),
                            script,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let deltas = tx
            .value_pool_deltas()
            .ok_or("Failed to read v7 transaction: not a v7 transaction")?;
        let delta = |bundle: BundleId| {
            deltas
                .iter()
                .find(|d| d.bundle == bundle)
                .map_or(0, |d| d.value.get())
        };

        let coinbase = tx.coinbase_bundle();
        Ok(V7Shape {
            consensus_branch_id: u32::from(tx.consensus_branch_id()),
            lock_time: tx.lock_time(),
            expiry_height: u32::from(tx.expiry_height()),
            is_coinbase: tx.is_coinbase(),
            pq_inputs,
            pq_outputs,
            transparent_delta: delta(BundleId::TRANSPARENT),
            coinbase_delta: delta(BundleId::COINBASE),
            sapling_delta: delta(BundleId::SAPLING),
            orchard_delta: delta(BundleId::ORCHARD),
            ironwood_delta: delta(BundleId::IRONWOOD),
            fee_delta: delta(BundleId::FEE),
            nsm_delta: delta(BundleId::NSM),
            block_height: coinbase.map_or(0, |c| u32::from(c.block_height())),
            block_subsidy: coinbase.map_or(0, |c| {
                i64::try_from(c.block_subsidy().into_u64())
                    .expect("a block subsidy is at most MAX_MONEY")
            }),
            lockbox_deposits: coinbase
                .map(|c| {
                    c.lockbox_deposits()
                        .iter()
                        .map(|d| LockboxDeposit {
                            lockbox_id: d.lockbox_id.id(),
                            value: i64::try_from(d.value.into_u64())
                                .expect("a deposit is at most MAX_MONEY"),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// Returns the fields that the verbose transaction RPCs show beyond the shape.
    pub(crate) fn rpc_fields(&self) -> Result<V7RpcFields, String> {
        guard_result("v7::Tx::rpc_fields", || self.rpc_fields_inner())
    }

    fn rpc_fields_inner(&self) -> Result<V7RpcFields, String> {
        let tx = self.inner();
        let pq = tx.pq_parts();
        let pq_input_scripts = pq
            .map(|pq| {
                pq.inputs()
                    .iter()
                    .map(|input| PqInputScript {
                        script: input.script_sig().0 .0.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Zakura names each parameter set (`PqOutput::from_output`).
        let pq_output_parameter_sets = pq
            .map(|pq| {
                pq.outputs()
                    .iter()
                    .map(|output| match output.parameters() {
                        ParameterSet::Bonsai => "bonsai".to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let value_pool_deltas = tx
            .value_pool_deltas()
            .ok_or("Failed to read v7 transaction: not a v7 transaction")?
            .iter()
            .map(|d| ValuePoolDeltaEntry {
                bundle_type: d.bundle.bundle_type.id(),
                bundle_variant: d.bundle.variant.id(),
                value: d.value.get(),
            })
            .collect();

        let coinbase = tx.coinbase_bundle();
        let poll = coinbase.and_then(|c| c.miner_poll());
        Ok(V7RpcFields {
            pq_input_scripts,
            pq_output_parameter_sets,
            value_pool_deltas,
            coinbase_data: coinbase
                .map(|c| c.coinbase_data().to_vec())
                .unwrap_or_default(),
            has_miner_poll: poll.is_some(),
            poll_digest: poll.map_or([0; 16], |p| *p.poll_digest()),
            miner_signals: poll
                .map(|p| {
                    p.signals()
                        .iter()
                        .map(|s| MinerSignal {
                            signal_code: s.signal_code,
                            level_of_support: s.level_of_support,
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// Returns the legacy inputs and outputs, encoded as zcashd encodes `vin` and `vout`:
    /// a `compactSize` count and the inputs, then a `compactSize` count and the outputs.
    /// The PQ inputs and outputs are not among them.
    pub(crate) fn legacy_transparent(&self) -> Result<Vec<u8>, String> {
        guard_result("v7::Tx::legacy_transparent", || {
            let mut bytes = Vec::new();
            write_legacy_transparent(self.inner(), &mut bytes)
                .map_err(|e| format!("Failed to write v7 legacy transparent fields: {}", e))?;
            Ok::<_, String>(bytes)
        })
    }

    pub(crate) fn sapling_bundle(&self) -> Result<Box<SaplingBundle>, String> {
        guard_result("v7::Tx::sapling_bundle", || {
            Ok::<_, String>(Box::new(SaplingBundle(
                self.inner().sapling_bundle().cloned(),
            )))
        })
    }

    pub(crate) fn orchard_bundle(&self) -> Result<Box<OrchardBundle>, String> {
        guard_result("v7::Tx::orchard_bundle", || {
            Ok::<_, String>(Box::new(OrchardBundle(
                self.inner().orchard_bundle().cloned(),
            )))
        })
    }

    pub(crate) fn ironwood_bundle(&self) -> Result<Box<OrchardBundle>, String> {
        guard_result("v7::Tx::ironwood_bundle", || {
            Ok::<_, String>(Box::new(OrchardBundle(
                self.inner().ironwood_bundle().cloned(),
            )))
        })
    }

    /// Runs Common's local v7 rules and returns the `RuleCode` of the first rule that the
    /// transaction breaks, or `RuleCode::Valid`.
    ///
    /// The rules run on the `Authorized` transaction that `Transaction::read` returned, so
    /// they include Common #870's PQ input script size, which other authorization states
    /// skip. They need neither the block nor the spent coins.
    pub(crate) fn check_rules(&self) -> Result<u32, String> {
        guard_result("v7::Tx::check_rules", || {
            let code = match self.inner().check_v7_transaction_rules() {
                Ok(()) => RuleCode::Valid,
                Err(error) => rule_code(error),
            };
            Ok::<_, String>(code.repr)
        })
    }
}

/// Returns the code of the rule that `error` reports.
fn rule_code(error: TransactionRuleError) -> RuleCode {
    use TransactionRuleError as E;
    match error {
        E::CoinbaseFeeNegative => RuleCode::CoinbaseFeeNegative,
        E::FeePositive => RuleCode::FeePositive,
        E::CoinbaseDeltaMismatch => RuleCode::CoinbaseDeltaMismatch,
        E::UnassignedLockbox(_) => RuleCode::UnassignedLockbox,
        E::CoinbaseExpiryMismatch => RuleCode::CoinbaseExpiryMismatch,
        E::CoinbaseOrchardActions => RuleCode::CoinbaseOrchardActions,
        E::CoinbaseSaplingOutputs => RuleCode::CoinbaseSaplingOutputs,
        E::NoSpendsOrOutputs(_) => RuleCode::NoSpendsOrOutputs,
        E::OrchardBalanceNegative => RuleCode::OrchardBalanceNegative,
        E::SaplingBalanceNegative => RuleCode::SaplingBalanceNegative,
        E::NsmDeltaPositive => RuleCode::NsmDeltaPositive,
        E::TooManyInputs => RuleCode::TooManyInputs,
        E::PqInputScriptTooLarge(_) => RuleCode::PqInputScriptTooLarge,
        E::NullPrevout => RuleCode::NullPrevout,
        E::DuplicatePrevout => RuleCode::DuplicatePrevout,
        E::TransparentOutputTotalTooLarge => RuleCode::TransparentOutputTotalTooLarge,
        E::TransparentDeltaMismatch => RuleCode::TransparentDeltaMismatch,
        E::NoInputs => RuleCode::NoInputs,
        E::NoOutputs => RuleCode::NoOutputs,
        E::Unbalanced => RuleCode::Unbalanced,
        // A rule that a later Common adds. Moving the Common pin enforces it, as in
        // Zakura (`zakura-consensus/src/transaction/zip248.rs` `rule_error`).
        _ => RuleCode::Other,
    }
}

/// Writes the legacy inputs and outputs of `tx` in zcashd's `vin` and `vout` encoding.
fn write_legacy_transparent<W: Write>(tx: &Transaction, mut writer: W) -> io::Result<()> {
    let (vin, vout) = tx
        .transparent_bundle()
        .map_or((&[][..], &[][..]), |b| (&b.vin[..], &b.vout[..]));
    Vector::write(&mut writer, vin, |w, input| input.write(w))?;
    Vector::write(&mut writer, vout, |w, output| output.write(w))
}

/// Computes the signature digests of `tx` and prepares its PQ inputs.
///
/// `legacy_spent` holds the coin of each legacy input, and `pq_spent` the coin of each PQ
/// input, each in input order and encoded as zcashd encodes a `std::vector<CTxOut>`. A PQ
/// coin is a `CTxOut` whose script is the 34 bytes format ‖ scheme ‖ commitment
/// (decision D-10). Common's `V7SignatureHashes::new` computes the digests and
/// `prepare_pq_inputs` prepares the inputs; the network is not an input (Common #871).
///
/// Returns an error only if an encoding does not parse. Coins that do not describe the
/// inputs leave the digests unavailable instead (see [`Precomputed`]).
pub(crate) fn v7_precompute(
    tx: &Tx,
    legacy_spent: &[u8],
    pq_spent: &[u8],
) -> Result<Box<Precomputed>, String> {
    guard_result("v7::precompute", || {
        Precomputed::new(tx.inner(), legacy_spent, pq_spent).map(Box::new)
    })
}

/// Reads a `std::vector<CTxOut>` that zcashd serialized.
pub(crate) fn read_outputs(bytes: &[u8], what: &str) -> Result<Vec<TxOut>, String> {
    let mut cursor = Cursor::new(bytes);
    let outputs =
        Vector::read(&mut cursor, TxOut::read).map_err(|e| format!("Invalid {}: {}", what, e))?;
    if cursor.position() as usize != bytes.len() {
        return Err(format!("{} has trailing data", what));
    }
    Ok(outputs)
}

/// The PQ coin that zcashd stores as `out`, or `None` if `out` is not a PQ coin.
pub(crate) fn pq_coin(out: &TxOut) -> Option<PqTxOut> {
    let script = &out.script_pubkey().0 .0;
    if script.len() != PqTxOut::SERIALIZED_SIZE - 8 {
        return None;
    }
    let mut encoded = [0u8; PqTxOut::SERIALIZED_SIZE];
    encoded[..8].copy_from_slice(&out.value().to_i64_le_bytes());
    encoded[8..].copy_from_slice(script);
    PqTxOut::read(&encoded[..]).ok()
}

impl Precomputed {
    fn new(tx: &Transaction, legacy_spent: &[u8], pq_spent: &[u8]) -> Result<Self, String> {
        if tx.version() != TxVersion::V7 {
            return Err("v7::precompute: not a v7 transaction".into());
        }
        let legacy_spent = read_outputs(legacy_spent, "legacy_spent")?;
        let pq_spent = read_outputs(pq_spent, "pq_spent")?;
        Ok(Self(V7Digests::new(tx, legacy_spent, &pq_spent)))
    }

    /// The digests, or the reason that they are unavailable.
    pub(crate) fn digests(&self) -> Result<&V7Digests, String> {
        self.0.as_ref().map_err(Clone::clone)
    }

    /// The digests of the signatures of the shielded bundle `bundle_type`.
    fn shielded(&self, bundle_type: ShieldedBundleType) -> Result<V7ShieldedSighashes, String> {
        let digests = self.digests()?;
        match bundle_type {
            ShieldedBundleType::Sapling => &digests.sapling,
            ShieldedBundleType::Orchard => &digests.orchard,
            ShieldedBundleType::Ironwood => &digests.ironwood,
        }
        .clone()
        .ok_or_else(|| format!("the v7 {:?} signature digests are unavailable", bundle_type))
    }
}

impl V7Digests {
    fn new(tx: &Transaction, legacy_spent: Vec<TxOut>, pq_spent: &[TxOut]) -> Result<Self, String> {
        let legacy_inputs = tx.transparent_bundle().map_or(0, |b| b.vin.len());
        if legacy_spent.len() != legacy_inputs {
            return Err(format!(
                "No v7 signature digests: expected {} legacy coins, got {}",
                legacy_inputs,
                legacy_spent.len(),
            ));
        }
        let pq_input_count = tx.pq_parts().map_or(0, |p| p.inputs().len());
        if pq_spent.len() != pq_input_count {
            return Err(format!(
                "No v7 signature digests: expected {} PQ coins, got {}",
                pq_input_count,
                pq_spent.len(),
            ));
        }

        let pq_spent = pq_spent
            .iter()
            .enumerate()
            .map(|(index, out)| {
                pq_coin(out)
                    .ok_or_else(|| format!("the coin of PQ input {} is not a PQ coin", index))
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Common reads the legacy coins from the transparent authorization, as it does
        // for a signer.
        let data: TransactionData<PrecomputedAuth> = tx.clone().into_data().map_authorization(
            MapTransparent::new(legacy_spent.clone()),
            (),
            (),
        );
        let hashes = V7SignatureHashes::new(&data, &pq_spent)
            .map_err(|e| format!("No v7 signature digests: {}", e))?;

        let legacy = data.transparent_bundle().map_or_else(Vec::new, |bundle| {
            legacy_spent
                .iter()
                .enumerate()
                .map(|(index, coin)| {
                    let input = transparent::sighash::SignableInput::from_parts(
                        bundle,
                        SighashType::ALL,
                        index,
                        // Variant 0 commits to the coin's script, never to a script code.
                        coin.script_pubkey(),
                        coin.script_pubkey(),
                        coin.value(),
                    )
                    .ok()?;
                    hashes
                        .signature_hash(&SignableInput::Transparent(input))
                        .ok()
                        .map(|digest| *digest.as_ref())
                })
                .collect()
        });
        let pq = (0..pq_spent.len())
            .map(|index| {
                hashes
                    .pq_signature_hash(index)
                    .ok()
                    .map(|digest| *digest.as_ref())
            })
            .collect();
        let shielded = |bundle_type| hashes.shielded_sighashes(bundle_type).ok();

        // Only a transaction with PQ inputs prepares them, as in Zakura's script verifier
        // (`zakura-script/src/lib.rs`, `CachedFfiTransaction::new_for_network`).
        let pq_inputs = tx
            .pq_parts()
            .filter(|parts| !parts.inputs().is_empty())
            .map(|_| tx.prepare_pq_inputs(&legacy_spent, &pq_spent));

        Ok(Self {
            legacy,
            pq,
            sapling: shielded(ShieldedBundleType::Sapling),
            orchard: shielded(ShieldedBundleType::Orchard),
            ironwood: shielded(ShieldedBundleType::Ironwood),
            pq_inputs,
        })
    }

    /// The digest that the signatures of the legacy input at `index` sign.
    pub(crate) fn legacy_sighash(&self, index: usize) -> Option<[u8; 32]> {
        self.legacy.get(index).copied().flatten()
    }

    /// The digest that the signatures of the PQ input at `index` sign.
    pub(crate) fn pq_sighash(&self, index: usize) -> Option<[u8; 32]> {
        self.pq.get(index).copied().flatten()
    }

    /// The transaction's PQ inputs, prepared for `PreparedPqInputs::verify`, or `None`
    /// if it has none.
    pub(crate) fn pq_inputs(&self) -> Option<&Result<PreparedPqInputs, PqInputError>> {
        self.pq_inputs.as_ref()
    }
}

/// The digests that the cache entry of a v7 shielded bundle hashes: each spend
/// authorization digest, then the binding digest.
fn cache_entry_digests(sighashes: &V7ShieldedSighashes) -> Vec<[u8; 32]> {
    let mut digests = sighashes.spend_auth().to_vec();
    digests.push(sighashes.binding());
    digests
}

/// Returns every defined signature digest of `precomputed`, labelled `t <input>` for a
/// legacy input, `pq <input>` for a PQ input, and `s <bundle type> <index>` or
/// `s <bundle type> b` for a spend authorization or binding signature of a shielded
/// bundle. Tests compare them with the test vectors and across coin descriptions.
pub(crate) fn test_only_v7_signature_digests(
    precomputed: &Precomputed,
) -> Result<Vec<V7TestDigest>, String> {
    guard_result("v7_test::signature_digests", || {
        let digests = precomputed.digests()?;
        let mut out = vec![];
        let mut push = |label: String, digest: Option<[u8; 32]>| {
            if let Some(digest) = digest {
                out.push(V7TestDigest { label, digest });
            }
        };
        for index in 0..digests.legacy.len() {
            push(format!("t {}", index), digests.legacy_sighash(index));
        }
        for index in 0..digests.pq.len() {
            push(format!("pq {}", index), digests.pq_sighash(index));
        }
        for (bundle_type, sighashes) in [
            (2, &digests.sapling),
            (3, &digests.orchard),
            (4, &digests.ironwood),
        ] {
            if let Some(sighashes) = sighashes {
                for (index, digest) in sighashes.spend_auth().iter().enumerate() {
                    push(format!("s {} {}", bundle_type, index), Some(*digest));
                }
                push(format!("s {} b", bundle_type), Some(sighashes.binding()));
            }
        }
        Ok::<_, String>(out)
    })
}

/// Counts the signature operations of the PQ inputs of `tx`, whose coins `pq_spent` holds
/// in PQ input order, encoded as for [`v7_precompute`].
///
/// Each PQ input counts the PQ checking opcodes of the script that its coin commits to, or
/// the checks that its input's size pays for, whichever is fewer ([ZIP 273] "Signature
/// operation count"). An input that does not reveal the committed script counts 0, and
/// verification rejects it. This is Zakura's `pq_sigop_count`
/// (`zakura-script/src/lib.rs`); PQ outputs count nothing.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273
pub(crate) fn v7_pq_sigops(tx: &Tx, pq_spent: &[u8]) -> Result<u32, String> {
    guard_result("v7::pq_sigops", || {
        let pq_spent = read_outputs(pq_spent, "pq_spent")?;
        let inputs = tx
            .inner()
            .pq_parts()
            .map_or(&[][..], |parts| parts.inputs());
        Ok::<_, String>(
            inputs
                .iter()
                .zip(&pq_spent)
                .map(|(input, coin)| {
                    pq_coin(coin).map_or(0, |coin| {
                        coin.pq_output()
                            .authenticate_spend(&input.script_sig().0 .0)
                            .map_or(0, |spend| spend.sig_op_count())
                    })
                })
                .fold(0, u32::saturating_add),
        )
    })
}

/// The interpreter flags of every legacy input of a v7 transaction, in blocks and in the
/// mempool: Zakura's flags for every version, and `SigHashAllOnly` for v7
/// (`zakura-script/src/lib.rs`, `CachedFfiTransaction::is_valid`). [ZIP 248]
/// "Bundle-local rules" allows only `SIGHASH_ALL` (`0x01`) on a nonempty signature of a
/// sighash variant 0 input.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
fn v7_legacy_flags() -> Flags {
    Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY | Flags::SigHashAllOnly
}

impl Precomputed {
    /// Verifies the legacy input at `index`, which reveals `script_sig` and spends a coin
    /// locked by `script_pubkey`, in Common's interpreter (decision D-9). Returns a
    /// `ScriptError` code, 0 when the input verifies.
    ///
    /// `lock_time` is the transaction's lock time and `is_final` whether the input's
    /// sequence number is final, for `OP_CHECKLOCKTIMEVERIFY`. Every signature check signs
    /// the input's variant 0 digest. Returns an error if the digests are unavailable or
    /// the transaction has no legacy input at `index`.
    pub(crate) fn verify_legacy_input(
        &self,
        index: u32,
        script_sig: &[u8],
        script_pubkey: &[u8],
        lock_time: u32,
        is_final: bool,
    ) -> Result<u32, String> {
        guard_result("v7::Precomputed::verify_legacy_input", || {
            let digests = self.digests()?;
            let index = usize::try_from(index).map_err(|e| e.to_string())?;
            if index >= digests.legacy.len() {
                return Err(format!("the v7 transaction has no legacy input {}", index));
            }
            let digest = digests.legacy_sighash(index);
            // The interpreter refuses every other hash type under `SigHashAllOnly` before it
            // asks, and variant 0 has no digest for one. `None` fails only this signature
            // check, as Zakura's callback does.
            let sighash = |_: &Code, hash_type: &HashType| {
                if hash_type.raw_bits() == i32::from(SighashType::ALL.encode()) {
                    digest
                } else {
                    None
                }
            };
            let checker = CallbackTransactionSignatureChecker {
                sighash: &sighash,
                lock_time: i64::from(lock_time),
                is_final,
            };
            let script = script::Raw::from_raw_parts(script_sig.to_vec(), script_pubkey.to_vec());
            Ok(match script.eval(v7_legacy_flags(), &checker) {
                Ok(true) => script_error::OK,
                Ok(false) => script_error::EVAL_FALSE,
                Err((_, error)) => script_error::of_script(&error),
            })
        })
    }

    /// Verifies the PQ input at `index` with Common's `PreparedPqInputs::verify`
    /// ([ZIP 273] "Spending a PQ output"). Returns a `ScriptError` code, 0 when the input
    /// verifies.
    ///
    /// PQ evaluation takes no flags and no network: every PQ spend signs under the fixed
    /// context `ZcashT` (Common #871). Returns an error if the digests are unavailable or
    /// the transaction has no PQ input at `index`.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    pub(crate) fn verify_pq_input(&self, index: u32) -> Result<u32, String> {
        guard_result("v7::Precomputed::verify_pq_input", || {
            let index = usize::try_from(index).map_err(|e| e.to_string())?;
            let prepared = match self.digests()?.pq_inputs() {
                None => return Err("the v7 transaction has no PQ inputs".into()),
                Some(Err(error)) => return script_error::of_pq_input(error),
                Some(Ok(prepared)) => prepared,
            };
            match prepared.verify(index) {
                Ok(()) => Ok(script_error::OK),
                Err(error) => script_error::of_pq_input(&error),
            }
        })
    }
}

/// The `ScriptError` codes (`src/script/script_error.h`) that the v7 input checks return.
/// C++ reads each code as a `ScriptError`, so each constant equals its enum value.
mod script_error {
    use transparent::pq::output::Error as OutputError;
    use zcash_primitives::transaction::pq::PqInputError;
    use zcash_script::{
        interpreter::Error as Interpreter, opcode::Error as Opcode, pq::Error as Pq,
        script::Error as Script, signature::Error as Signature,
    };

    pub(super) const OK: u32 = 0;
    const UNKNOWN_ERROR: u32 = 1;
    pub(super) const EVAL_FALSE: u32 = 2;
    const OP_RETURN: u32 = 3;
    const SCRIPT_SIZE: u32 = 4;
    const PUSH_SIZE: u32 = 5;
    const OP_COUNT: u32 = 6;
    const STACK_SIZE: u32 = 7;
    const SIG_COUNT: u32 = 8;
    const PUBKEY_COUNT: u32 = 9;
    const VERIFY: u32 = 10;
    const BAD_OPCODE: u32 = 15;
    const DISABLED_OPCODE: u32 = 16;
    const INVALID_STACK_OPERATION: u32 = 17;
    const UNBALANCED_CONDITIONAL: u32 = 19;
    const NEGATIVE_LOCKTIME: u32 = 20;
    const UNSATISFIED_LOCKTIME: u32 = 21;
    const SIG_HASHTYPE: u32 = 22;
    const SIG_DER: u32 = 23;
    const MINIMALDATA: u32 = 24;
    const SIG_PUSHONLY: u32 = 25;
    const SIG_HIGH_S: u32 = 26;
    const SIG_NULLDUMMY: u32 = 27;
    const PUBKEYTYPE: u32 = 28;
    const CLEANSTACK: u32 = 29;
    const DISCOURAGE_UPGRADABLE_NOPS: u32 = 30;
    const PQ_COMMITMENT: u32 = 31;
    const PQ_NO_BODY: u32 = 32;
    const PQ_SIG_SIZE: u32 = 33;
    const PQ_NULLFAIL: u32 = 34;
    const PQ_CHECK_BUDGET: u32 = 35;
    const PQ_REFUSED_OPCODE: u32 = 36;
    const PQ_OPERAND_SIZE: u32 = 37;
    const PQ_MINIMALIF: u32 = 38;
    const STACK_BYTES: u32 = 39;

    /// The code of a failed PQ input, or an error if the input could not be checked: the
    /// transaction has no PQ input at the index, or the coins do not number one per input.
    pub(super) fn of_pq_input(error: &PqInputError) -> Result<u32, String> {
        match error {
            PqInputError::MissingInput | PqInputError::PreviousOutputCount => {
                Err(format!("the PQ input cannot be verified: {}", error))
            }
            // `Consensus::CheckTxInputs` rejects this first.
            PqInputError::TransparentDeltaMismatch => Ok(UNKNOWN_ERROR),
            PqInputError::ScriptFalse => Ok(EVAL_FALSE),
            PqInputError::Output(OutputError::CommitmentMismatch) => Ok(PQ_COMMITMENT),
            PqInputError::Output(OutputError::Pq(error)) => Ok(of_pq(error)),
        }
    }

    fn of_pq(error: &Pq) -> u32 {
        match error {
            Pq::InputSize => SCRIPT_SIZE,
            Pq::PushSize => PUSH_SIZE,
            Pq::PushEncoding => MINIMALDATA,
            Pq::TruncatedPush => BAD_OPCODE,
            Pq::NotPushOnly => SIG_PUSHONLY,
            Pq::MissingBody => PQ_NO_BODY,
            Pq::Script(error) => of_script(error),
        }
    }

    pub(super) fn of_script(error: &Script) -> u32 {
        match error {
            Script::ScriptSize(_) => SCRIPT_SIZE,
            Script::Opcode(Opcode::Disabled(_)) => DISABLED_OPCODE,
            Script::Opcode(Opcode::PushSize(_)) => PUSH_SIZE,
            Script::Opcode(_) => BAD_OPCODE,
            Script::SigPushOnly => SIG_PUSHONLY,
            Script::Interpreter(_, error) => of_interpreter(error),
            Script::ExternalError(_) => UNKNOWN_ERROR,
            Script::UnclosedConditional(_) => UNBALANCED_CONDITIONAL,
            Script::MissingRedeemScript => EVAL_FALSE,
            Script::CleanStack => CLEANSTACK,
        }
    }

    fn of_interpreter(error: &Interpreter) -> u32 {
        match error {
            Interpreter::OpReturn => OP_RETURN,
            Interpreter::OpCount => OP_COUNT,
            Interpreter::StackSize(_) => STACK_SIZE,
            Interpreter::SigCount(_) => SIG_COUNT,
            Interpreter::PubKeyCount(_) => PUBKEY_COUNT,
            Interpreter::Verify => VERIFY,
            Interpreter::BadOpcode => BAD_OPCODE,
            Interpreter::InvalidStackOperation(_) => INVALID_STACK_OPERATION,
            Interpreter::UnbalancedConditional => UNBALANCED_CONDITIONAL,
            Interpreter::NegativeLockTime => NEGATIVE_LOCKTIME,
            Interpreter::UnsatisfiedLockTime => UNSATISFIED_LOCKTIME,
            Interpreter::SignatureEncoding(Signature::SigHighS) => SIG_HIGH_S,
            Interpreter::SignatureEncoding(Signature::SigHashType(_)) => SIG_HASHTYPE,
            Interpreter::SignatureEncoding(_) => SIG_DER,
            Interpreter::MinimalData => MINIMALDATA,
            Interpreter::SigNullDummy => SIG_NULLDUMMY,
            Interpreter::PubKeyType => PUBKEYTYPE,
            Interpreter::PqSignatureSize => PQ_SIG_SIZE,
            Interpreter::StackBytes => STACK_BYTES,
            Interpreter::PqLegacyCheckSig
            | Interpreter::PqMultisig
            | Interpreter::Pq160BitHash
            | Interpreter::PqCopyOpcode => PQ_REFUSED_OPCODE,
            Interpreter::PqDupSize | Interpreter::PqOperandSize => PQ_OPERAND_SIZE,
            Interpreter::PqCheckBudget => PQ_CHECK_BUDGET,
            Interpreter::PqNullFail => PQ_NULLFAIL,
            Interpreter::PqMinimalIf => PQ_MINIMALIF,
            Interpreter::DiscourageUpgradableNOPs => DISCOURAGE_UPGRADABLE_NOPS,
            Interpreter::SigHashNotAll => SIG_HASHTYPE,
            // C++ reports a `scriptnum_error` as an unknown error.
            Interpreter::Num(_) => UNKNOWN_ERROR,
        }
    }
}

impl SaplingBatchValidator {
    /// Checks the Sapling bundle of a v7 transaction against the Sapling-specific
    /// consensus rules, and queues its authorization for validation, with each signature
    /// checked against its own digest in `precomputed` (ZIP 248).
    ///
    /// Returns `false` if the bundle breaks a checked rule, as `check_bundle` does. Returns
    /// an error if the bundle is present but its digests are unavailable, or if the check
    /// panics; the caller treats either as a local failure, not as an invalid bundle.
    pub(crate) fn check_bundle_digests(
        &mut self,
        bundle: Box<SaplingBundle>,
        precomputed: &Precomputed,
    ) -> Result<bool, String> {
        guard_result("sapling::BatchValidator::check_bundle_digests", || {
            self.queue_bundle(bundle, || {
                let sighashes = precomputed.shielded(ShieldedBundleType::Sapling)?;
                let entry = cache_entry_digests(&sighashes);
                let digests = sighashes
                    .into_sapling_digests()
                    .map_err(|e| e.to_string())?;
                Ok((entry, digests))
            })
        })
    }
}

impl OrchardBatchValidator {
    /// Adds the Orchard or Ironwood bundle of a v7 transaction to this batch, with each
    /// signature checked against its own digest in `precomputed` (ZIP 248). `pool` names
    /// the bundle. The digests carry their pool, so the bundle of the other pool fails
    /// the batch.
    ///
    /// Returns an error if the bundle is present but its digests are unavailable, or if
    /// adding it panics; the caller treats either as a local failure.
    pub(crate) fn add_bundle_digests(
        &mut self,
        bundle: Box<OrchardBundle>,
        precomputed: &Precomputed,
        pool: OrchardValuePool,
    ) -> Result<(), String> {
        guard_result("orchard::BatchValidator::add_bundle_digests", || {
            let (bundle_type, pool) = match pool {
                OrchardValuePool::Orchard => {
                    (ShieldedBundleType::Orchard, orchard::ValuePool::Orchard)
                }
                OrchardValuePool::Ironwood => {
                    (ShieldedBundleType::Ironwood, orchard::ValuePool::Ironwood)
                }
                _ => return Err(format!("invalid Orchard value pool {}", pool.repr)),
            };
            self.queue_bundle(bundle, || {
                let sighashes = precomputed.shielded(bundle_type)?;
                let entry = cache_entry_digests(&sighashes);
                let digests = sighashes
                    .into_orchard_digests(pool)
                    .map_err(|e| e.to_string())?;
                Ok((entry, digests))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use transparent::{
        address::Script,
        bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    };
    use zcash_primitives::transaction::{
        v7::{V7Fields, PQ_FORMAT_0},
        TransactionData,
    };
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::{ZatBalance, Zatoshis},
    };

    use std::sync::Arc;

    use zcash_encoding::Vector;

    use super::{parse_after_header, rule_code, stub, v7_precompute, Tx, V7_HEADER};
    use crate::{
        bridge::ffi::RuleCode,
        ffi_guard::{ArmedPanicGuard, PANIC_PREFIX},
        test_harness_ffi::test_only_v7_builder,
    };

    fn script(bytes: &[u8]) -> Script {
        let mut encoded = vec![bytes.len() as u8];
        encoded.extend_from_slice(bytes);
        Script::read(&encoded[..]).unwrap()
    }

    /// A legacy coin of `value` locked to `OP_TRUE`.
    fn coin(value: u64) -> TxOut {
        TxOut::new(Zatoshis::from_u64(value).unwrap(), script(&[0x51]))
    }

    /// The `CTxOut` form of a Bonsai PQ coin of `value` (decision D-10).
    fn pq_coin(value: u64, commitment: u8) -> TxOut {
        let mut locking = vec![PQ_FORMAT_0, 1];
        locking.extend_from_slice(&[commitment; 32]);
        TxOut::new(Zatoshis::from_u64(value).unwrap(), script(&locking))
    }

    /// Encodes `outputs` as zcashd encodes a `std::vector<CTxOut>`.
    fn encode(outputs: &[TxOut]) -> Vec<u8> {
        let mut bytes = vec![];
        Vector::write(&mut bytes, outputs, |w, out| out.write(w)).unwrap();
        bytes
    }

    /// A v7 transaction with one legacy input and one legacy output, and its encoding.
    fn legacy_v7() -> (Tx, Vec<u8>) {
        let mut fields = V7Fields::default();
        fields.value_deltas.transparent = ZatBalance::from_i64(1000).unwrap();
        fields.value_deltas.fee = ZatBalance::from_i64(-1000).unwrap();
        let data = TransactionData::from_parts_v7(
            BranchId::Nu8,
            7,
            BlockHeight::from_u32(100),
            Some(Bundle {
                vin: vec![TxIn::from_parts(
                    OutPoint::new([1; 32], 2),
                    script(&[0x51]),
                    0,
                )],
                vout: vec![TxOut::new(
                    Zatoshis::from_u64(4000).unwrap(),
                    script(&[0x51]),
                )],
                authorization: Authorized,
            }),
            None,
            None,
            None,
            fields,
        )
        .unwrap();
        let tx = data.freeze().unwrap();
        let mut bytes = vec![];
        tx.write(&mut bytes).unwrap();
        let parsed = parse_after_header(V7_HEADER, &bytes[8..]).unwrap();
        (parsed, bytes)
    }

    #[test]
    fn parse_and_write_round_trip() {
        let (tx, bytes) = legacy_v7();
        let mut written = bytes[..8].to_vec();
        tx.write_after_header(&mut written).unwrap();
        assert_eq!(written, bytes);

        let shape = tx.shape().unwrap();
        assert_eq!(shape.consensus_branch_id, u32::from(BranchId::Nu8));
        assert_eq!(shape.lock_time, 7);
        assert_eq!(shape.expiry_height, 100);
        assert!(!shape.is_coinbase);
        assert_eq!(shape.transparent_delta, 1000);
        assert_eq!(shape.fee_delta, -1000);
        assert_eq!(shape.sapling_delta, 0);

        // One input and one output, each behind a compactSize count of 1.
        let legacy = tx.legacy_transparent().unwrap();
        assert_eq!(legacy[0], 1);
        assert_eq!(&legacy[1..33], &[1; 32]);
    }

    #[test]
    fn parse_rejects_other_headers_and_trailing_garbage_is_left_unread() {
        let (_, bytes) = legacy_v7();
        assert!(parse_after_header(0x8000_0006, &bytes[8..]).is_err());
        // A truncated transaction does not parse.
        assert!(parse_after_header(V7_HEADER, &bytes[8..bytes.len() - 1]).is_err());
        // The parser reads exactly the transaction, so bytes after it stay in the stream
        // for the caller.
        let mut extended = bytes[8..].to_vec();
        extended.push(0xff);
        let mut reader = &extended[..];
        parse_after_header(V7_HEADER, &mut reader).unwrap();
        assert_eq!(reader, &[0xff]);
    }

    #[test]
    fn check_rules_accepts_a_valid_transaction() {
        let (tx, _) = legacy_v7();
        assert_eq!(tx.check_rules().unwrap(), RuleCode::Valid.repr);
    }

    /// Each rule of `check_v7_transaction_rules` maps to its own code, so C++ can give
    /// each its own reject reason.
    #[test]
    fn every_rule_has_its_own_code() {
        use std::collections::BTreeSet;
        use zcash_primitives::transaction::v7::{BundleType, LockboxId, TransactionRuleError as E};

        let errors = [
            E::CoinbaseFeeNegative,
            E::FeePositive,
            E::CoinbaseDeltaMismatch,
            E::UnassignedLockbox(LockboxId::new(7).unwrap()),
            E::CoinbaseExpiryMismatch,
            E::CoinbaseOrchardActions,
            E::CoinbaseSaplingOutputs,
            E::NoSpendsOrOutputs(BundleType::ORCHARD),
            E::OrchardBalanceNegative,
            E::SaplingBalanceNegative,
            E::NsmDeltaPositive,
            E::TooManyInputs,
            E::PqInputScriptTooLarge(0),
            E::NullPrevout,
            E::DuplicatePrevout,
            E::TransparentOutputTotalTooLarge,
            E::TransparentDeltaMismatch,
            E::NoInputs,
            E::NoOutputs,
            E::Unbalanced,
        ];
        let codes: BTreeSet<u32> = errors.iter().map(|e| rule_code(*e).repr).collect();
        assert_eq!(codes.len(), errors.len());
        assert!(!codes.contains(&RuleCode::Valid.repr));
        assert!(!codes.contains(&RuleCode::Other.repr));
        // Both payloads of a variant share its code.
        assert_eq!(
            rule_code(E::NoSpendsOrOutputs(BundleType::IRONWOOD)).repr,
            RuleCode::NoSpendsOrOutputs.repr
        );
    }

    /// nu8-382 (Common #870): the rules check the PQ input script size of a parsed
    /// transaction, whose authorization is `Authorized`, without the spent coins.
    #[test]
    fn check_rules_limits_the_pq_input_script_size() {
        const MAX_INPUT_SCRIPT_BYTES: usize = 174_080;
        let code = |script_len: usize| {
            let mut builder = test_only_v7_builder();
            builder.add_legacy_input([1; 32], 0, &[0x51], 0xffff_ffff, 2000);
            builder.add_pq_input([2; 32], 0, &vec![0x51; script_len], 0xffff_ffff, 1000);
            builder.add_legacy_output(3000, &[0x51]);
            let bytes = builder.build().unwrap();
            parse_after_header(V7_HEADER, &bytes[8..])
                .unwrap()
                .check_rules()
                .unwrap()
        };
        assert_eq!(code(MAX_INPUT_SCRIPT_BYTES), RuleCode::Valid.repr);
        assert_eq!(
            code(MAX_INPUT_SCRIPT_BYTES + 1),
            RuleCode::PqInputScriptTooLarge.repr
        );
    }

    #[test]
    fn rpc_fields_reports_miner_poll() {
        let digest = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let mut builder = test_only_v7_builder();
        builder.set_coinbase(106, 1000, &[], &[], 0, &[0xaa, 0xbb]);
        builder.set_miner_poll(digest, &[1, 7], &[2, 9]);
        builder.add_legacy_output(1000, &[0x51]);
        let bytes = builder.build().unwrap();
        let tx = parse_after_header(V7_HEADER, &bytes[8..]).unwrap();
        let fields = tx.rpc_fields().unwrap();
        assert_eq!(fields.coinbase_data, vec![0xaa, 0xbb]);
        assert!(fields.has_miner_poll);
        assert_eq!(fields.poll_digest, digest);
        assert_eq!(fields.miner_signals.len(), 2);
        assert_eq!(fields.miner_signals[0].signal_code, 1);
        assert_eq!(fields.miner_signals[0].level_of_support, 2);
        assert_eq!(fields.miner_signals[1].signal_code, 7);
        assert_eq!(fields.miner_signals[1].level_of_support, 9);
    }

    /// An input that the transaction does not have cannot be verified: the caller gets an
    /// error, not a script error code.
    #[test]
    fn verification_needs_an_input_at_the_index() {
        let (tx, _) = legacy_v7();
        let precomputed = v7_precompute(&tx, &encode(&[coin(5000)]), &encode(&[])).unwrap();
        assert!(precomputed.verify_pq_input(0).is_err());
        assert!(precomputed
            .verify_legacy_input(1, &[], &[0x51], 0, true)
            .is_err());
        // The coin is locked to OP_TRUE, which an empty scriptSig spends.
        assert_eq!(
            precomputed.verify_legacy_input(0, &[], &[0x51], 0, true),
            Ok(0)
        );
        // OP_FALSE leaves false on the stack.
        assert_eq!(
            precomputed.verify_legacy_input(0, &[], &[0x00], 0, true),
            Ok(super::script_error::EVAL_FALSE)
        );
    }

    /// Coins that do not describe the inputs leave nothing to verify against.
    #[test]
    fn verification_needs_the_digests() {
        let (tx, _) = legacy_v7();
        let precomputed = v7_precompute(&tx, &encode(&[]), &encode(&[])).unwrap();
        assert!(precomputed
            .verify_legacy_input(0, &[], &[0x51], 0, true)
            .is_err());
    }

    /// Precompute fails only on an encoding that does not parse. Coins that do not
    /// describe the inputs leave the digests unavailable, for `CheckTxInputs` to reject.
    #[test]
    fn digests_need_coins_that_describe_the_inputs() {
        let (tx, _) = legacy_v7();
        let digest = |legacy: &[TxOut], pq: &[TxOut]| {
            v7_precompute(&tx, &encode(legacy), &encode(pq))
                .unwrap()
                .digests()
                .map(|digests| digests.legacy_sighash(0).unwrap())
        };
        let signed = digest(&[coin(5000)], &[]).unwrap();
        assert_ne!(digest(&[coin(5001)], &[]).unwrap(), signed);
        let relocked = TxOut::new(Zatoshis::from_u64(5000).unwrap(), script(&[0x52]));
        assert_ne!(digest(&[relocked], &[]).unwrap(), signed);

        assert!(digest(&[], &[]).is_err());
        assert!(digest(&[coin(5000), coin(5000)], &[]).is_err());
        assert!(digest(&[coin(5000)], &[pq_coin(1, 0x33)]).is_err());

        let mut trailing = encode(&[coin(5000)]);
        trailing.push(0);
        assert!(v7_precompute(&tx, &trailing, &encode(&[])).is_err());
        assert!(v7_precompute(&tx, &encode(&[coin(5000)]), &[1]).is_err());
    }

    /// A PQ input must spend a PQ coin: a legacy coin, or a coin of an undefined format
    /// and scheme, leaves the digests unavailable.
    #[test]
    fn pq_inputs_need_pq_coins() {
        let mut builder = test_only_v7_builder();
        builder.add_pq_input([7; 32], 0, &[0x51], u32::MAX, 1000);
        builder.add_legacy_output(1000, &[0x51]);
        let bytes = builder.build().unwrap();
        let tx = parse_after_header(V7_HEADER, &bytes[8..]).unwrap();
        let available = |pq: TxOut| {
            v7_precompute(&tx, &encode(&[]), &encode(&[pq]))
                .unwrap()
                .digests()
                .is_ok()
        };
        assert!(available(pq_coin(1000, 0x33)));
        assert!(!available(coin(1000)));
        let mut undefined = vec![PQ_FORMAT_0, 2];
        undefined.extend_from_slice(&[0x33; 32]);
        assert!(!available(TxOut::new(
            Zatoshis::from_u64(1000).unwrap(),
            script(&undefined)
        )));
    }

    /// When a v7 transaction omits `transparent_bundle` (no legacy inputs or outputs),
    /// passing a non-empty `legacy_spent` still leaves the digests unavailable rather than
    /// being silently ignored.
    #[test]
    fn non_empty_legacy_spent_rejected_without_transparent_bundle() {
        // PQ-only v7 transaction: 1 PQ input, 1 PQ output, no legacy transparent bundle.
        let mut pq_only = test_only_v7_builder();
        pq_only.add_pq_input([7; 32], 0, &[0x51], u32::MAX, 1000);
        pq_only.add_pq_output(1000, [0x44; 32]);
        let bytes = pq_only.build().unwrap();
        let tx = parse_after_header(V7_HEADER, &bytes[8..]).unwrap();
        assert!(tx.inner().transparent_bundle().is_none());

        assert!(
            v7_precompute(&tx, &encode(&[]), &encode(&[pq_coin(1000, 0x33)]))
                .unwrap()
                .digests()
                .is_ok()
        );
        assert!(
            v7_precompute(&tx, &encode(&[coin(1000)]), &encode(&[pq_coin(1000, 0x33)]))
                .unwrap()
                .digests()
                .is_err()
        );
        assert!(v7_precompute(&tx, &encode(&[]), &encode(&[]))
            .unwrap()
            .digests()
            .is_err());

        // Shielded-only v7 transaction: no legacy bundle and no PQ inputs.
        let mut shielded_only = test_only_v7_builder();
        shielded_only.set_sapling(1, 1, 0);
        let bytes = shielded_only.build().unwrap();
        let tx = parse_after_header(V7_HEADER, &bytes[8..]).unwrap();
        assert!(tx.inner().transparent_bundle().is_none());

        assert!(v7_precompute(&tx, &encode(&[]), &encode(&[]))
            .unwrap()
            .digests()
            .is_ok());
        assert!(v7_precompute(&tx, &encode(&[coin(1000)]), &encode(&[]))
            .unwrap()
            .digests()
            .is_err());
        assert!(
            v7_precompute(&tx, &encode(&[]), &encode(&[pq_coin(1000, 0x33)]))
                .unwrap()
                .digests()
                .is_err()
        );
    }

    /// case-79: the position of a PQ input in its digest takes two bytes, so input 65,535
    /// has a digest and input 65,536 has none (`SighashError::IndexOutOfRange`). The input
    /// caps keep a valid transaction far below either.
    #[test]
    fn pq_input_position_takes_two_bytes() {
        const INPUTS: u32 = 65_537;
        let mut builder = test_only_v7_builder();
        for n in 0..INPUTS {
            builder.add_pq_input([7; 32], n, &[0x51], u32::MAX, 1);
        }
        builder.add_legacy_output(u64::from(INPUTS), &[0x51]);
        // Parsing refuses more than 65,536 inputs.
        let tx = Tx(Arc::new(builder.build_transaction().unwrap()));
        let coins = vec![pq_coin(1, 0x33); INPUTS as usize];
        let precomputed = v7_precompute(&tx, &encode(&[]), &encode(&coins)).unwrap();
        let digests = precomputed.digests().unwrap();
        assert!(digests.pq_sighash(65_535).is_some());
        assert!(digests.pq_sighash(65_536).is_none());
    }

    #[test]
    fn stubs_run_under_the_guard() {
        let _armed = ArmedPanicGuard::arm("v7::test_stub");
        let err = stub::<()>("v7::test_stub").unwrap_err();
        assert!(err.starts_with(PANIC_PREFIX));
    }

    #[test]
    fn recursive_dynamic_usage_tracks_pq_payload() {
        use transparent::pq::ParameterSet;
        use zcash_primitives::transaction::v7::{PqParts, PqTxIn, PqTxOut};

        let make_pq = |sig_len: usize| {
            let mut fields = V7Fields::default();
            fields.value_deltas.transparent = ZatBalance::from_i64(1000).unwrap();
            fields.value_deltas.fee = ZatBalance::from_i64(-1000).unwrap();
            let mut encoded_script = Vec::new();
            zcash_encoding::Vector::write(&mut encoded_script, &vec![0x51u8; sig_len], |w, b| {
                std::io::Write::write_all(w, &[*b])
            })
            .unwrap();
            let pq_script = Script::read(&encoded_script[..]).unwrap();
            let data = TransactionData::from_parts_v7_with_pq(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                None,
                None,
                None,
                None,
                fields,
                Some(PqParts::from_parts(
                    vec![PqTxIn::from_parts(OutPoint::new([2; 32], 0), pq_script, 0)],
                    vec![PqTxOut::new(
                        Zatoshis::from_u64(5000).unwrap(),
                        ParameterSet::from_scheme(1).unwrap(),
                        [3; 32],
                    )],
                )),
            )
            .unwrap();
            let tx = data.freeze().unwrap();
            let mut bytes = Vec::new();
            tx.write(&mut bytes).unwrap();
            let parsed = parse_after_header(V7_HEADER, &bytes[8..]).unwrap();
            (parsed, bytes.len())
        };

        let (small, small_wire) = make_pq(32);
        let (large, large_wire) = make_pq(16_384);
        assert!(small.recursive_dynamic_usage() >= small_wire);
        assert!(large.recursive_dynamic_usage() >= large_wire);
        assert!(large.recursive_dynamic_usage() - small.recursive_dynamic_usage() >= 16_384 - 32);
    }
}
