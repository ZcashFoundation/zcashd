use std::convert::{TryFrom, TryInto};

use group::{ff::Field, Group, GroupEncoding};
use rand_10::{rng as thread_rng, RngExt};
use sapling::value::ValueCommitment;
use zcash_note_encryption::EphemeralKeyBytes;
use zcash_protocol::value::ZatBalance;

pub(crate) fn test_only_invalid_sapling_bundle(
    spends: usize,
    outputs: usize,
    value_balance: i64,
) -> Box<crate::sapling::Bundle> {
    let mut rng = thread_rng();

    fn gen_array<R: RngExt, const N: usize>(mut rng: R) -> [u8; N] {
        let mut tmp = [0; N];
        rng.fill(&mut tmp[..]);
        tmp
    }

    let spends = (0..spends)
        .map(|_| {
            let cv = ValueCommitment::from_bytes_not_small_order(
                &jubjub::ExtendedPoint::random(&mut rng).to_bytes(),
            )
            .unwrap();
            let anchor = jubjub::Base::random(&mut rng);
            let nullifier = sapling::Nullifier(rng.random());
            let rk = redjubjub::VerificationKey::try_from(
                jubjub::ExtendedPoint::random(&mut rng).to_bytes(),
            )
            .unwrap();
            let zkproof = gen_array(&mut rng);
            let spend_auth_sig = {
                let tmp = gen_array::<_, 64>(&mut rng);
                redjubjub::Signature::from(tmp)
            };

            sapling::bundle::SpendDescription::from_parts(
                cv,
                anchor,
                nullifier,
                rk,
                zkproof,
                spend_auth_sig,
            )
        })
        .collect();

    let outputs = (0..outputs)
        .map(|_| {
            let cv = ValueCommitment::from_bytes_not_small_order(
                &jubjub::ExtendedPoint::random(&mut rng).to_bytes(),
            )
            .unwrap();
            let cmu = sapling::note::ExtractedNoteCommitment::from_bytes(
                &jubjub::Base::random(&mut rng).to_bytes(),
            )
            .unwrap();
            let ephemeral_key =
                EphemeralKeyBytes(jubjub::ExtendedPoint::random(&mut rng).to_bytes());
            let enc_ciphertext = gen_array(&mut rng);
            let out_ciphertext = gen_array(&mut rng);
            let zkproof = gen_array(&mut rng);

            sapling::bundle::OutputDescription::from_parts(
                cv,
                cmu,
                ephemeral_key,
                enc_ciphertext,
                out_ciphertext,
                zkproof,
            )
        })
        .collect();

    let binding_sig = {
        let tmp = gen_array::<_, 64>(&mut rng);
        redjubjub::Signature::from(tmp)
    };

    let bundle = sapling::Bundle::from_parts(
        spends,
        outputs,
        ZatBalance::from_i64(value_balance).unwrap(),
        sapling::bundle::Authorized { binding_sig },
    );
    Box::new(crate::sapling::Bundle(bundle))
}

pub(crate) fn test_only_replace_sapling_nullifier(
    bundle: &mut crate::sapling::Bundle,
    spend_index: usize,
    nullifier: [u8; 32],
) {
    if let Some(bundle) = bundle.0.as_mut() {
        *bundle = sapling::Bundle::from_parts(
            bundle
                .shielded_spends()
                .iter()
                .enumerate()
                .map(|(i, spend)| {
                    if i == spend_index {
                        sapling::bundle::SpendDescription::from_parts(
                            spend.cv().clone(),
                            *spend.anchor(),
                            sapling::Nullifier(nullifier),
                            *spend.rk(),
                            *spend.zkproof(),
                            *spend.spend_auth_sig(),
                        )
                    } else {
                        spend.clone()
                    }
                })
                .collect(),
            bundle.shielded_outputs().to_vec(),
            *bundle.value_balance(),
            *bundle.authorization(),
        )
        .expect("Prior bundle was valid");
    }
}

pub(crate) fn test_only_replace_sapling_output_parts(
    bundle: &mut crate::sapling::Bundle,
    output_index: usize,
    cmu: [u8; 32],
    enc_ciphertext: [u8; 580],
    out_ciphertext: [u8; 80],
) {
    if let Some(bundle) = bundle.0.as_mut() {
        *bundle = sapling::Bundle::from_parts(
            bundle.shielded_spends().to_vec(),
            bundle
                .shielded_outputs()
                .iter()
                .enumerate()
                .map(|(i, output)| {
                    if i == output_index {
                        sapling::bundle::OutputDescription::from_parts(
                            output.cv().clone(),
                            sapling::note::ExtractedNoteCommitment::from_bytes(&cmu).unwrap(),
                            output.ephemeral_key().clone(),
                            enc_ciphertext,
                            out_ciphertext,
                            *output.zkproof(),
                        )
                    } else {
                        output.clone()
                    }
                })
                .collect(),
            *bundle.value_balance(),
            *bundle.authorization(),
        )
        .expect("Prior bundle was valid");
    }
}

/// Builds v7 transactions (ZIP 248) for tests from their parts, through Common's
/// `TransactionData::from_parts_v7_with_pq`, and returns their encoding.
///
/// Every value pool delta follows from the parts, as Common's builder derives it: the
/// transparent delta is the value of the spent legacy and PQ coins less the legacy and
/// PQ outputs, the fee delta is the negated fee, and the NSM delta is the negated ZIP 233
/// amount. A v7 coinbase transaction's coinbase delta is its subsidy less its deposits
/// and the ZIP 235 contribution, its fee delta is the fees it collects, and `set_coinbase`
/// sets `expiry_height` to its block height (a later `set_header` overrides it, for
/// invalid cases). `set_delta` and `set_bundle_flags` override deltas and Orchard-protocol
/// flags, for invalid cases.
///
/// Scripts are given as bytes, so a test can spend coins whose scripts need no
/// signature. Shielded bundles have valid encodings and random contents: they parse,
/// but their proofs and signatures do not verify. Combine this with
/// `test_only_v7_mutate` for transactions that do not parse.
pub(crate) struct V7TestBuilder {
    consensus_branch_id: u32,
    expiry_height: u32,
    lock_time: u32,
    legacy_inputs: Vec<(transparent::bundle::OutPoint, Vec<u8>, u32, u64)>,
    legacy_outputs: Vec<(u64, Vec<u8>)>,
    pq_inputs: Vec<(transparent::bundle::OutPoint, Vec<u8>, u32, u64)>,
    pq_outputs: Vec<(u64, [u8; 32])>,
    fee: u64,
    zip233_amount: u64,
    sapling: Option<(usize, usize, i64)>,
    signed_sapling: Option<V7TestSignedSapling>,
    orchard: Option<(usize, i64)>,
    signed_orchard: Option<V7TestSignedOrchard>,
    ironwood: Option<(usize, i64)>,
    ironwood_outputs: Option<(Vec<u64>, bool)>,
    signed_ironwood: Option<V7TestSignedOrchard>,
    coinbase: Option<V7TestCoinbase>,
    miner_poll: Option<([u8; 16], Vec<u8>, Vec<u8>)>,
    delta_overrides: Vec<(u32, i64)>,
    sapling_copy: Option<sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>,
    ironwood_copy: Option<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>>,
    flag_overrides: Vec<(u32, u8)>,
}

/// A Sapling bundle whose proofs and signatures verify under ZIP 248.
struct V7TestSignedSapling {
    spends: usize,
    spend_value: u64,
    outputs: usize,
    output_value: u64,
    /// The coins that the signatures' digests describe, encoded as for `v7::precompute`.
    legacy_spent: Vec<u8>,
    pq_spent: Vec<u8>,
}

/// An Orchard or Ironwood bundle whose proof and signatures verify under ZIP 248.
struct V7TestSignedOrchard {
    outputs: usize,
    value: u64,
    /// The coins that the signatures' digests describe, encoded as for `v7::precompute`.
    legacy_spent: Vec<u8>,
    pq_spent: Vec<u8>,
}

struct V7TestCoinbase {
    block_height: u32,
    block_subsidy: u64,
    deposits: Vec<(u32, u64)>,
    fees: u64,
    coinbase_data: Vec<u8>,
}

pub(crate) fn test_only_v7_builder() -> Box<V7TestBuilder> {
    Box::new(V7TestBuilder {
        consensus_branch_id: u32::from(zcash_protocol::consensus::BranchId::Nu8),
        expiry_height: 0,
        lock_time: 0,
        legacy_inputs: vec![],
        legacy_outputs: vec![],
        pq_inputs: vec![],
        pq_outputs: vec![],
        fee: 0,
        zip233_amount: 0,
        sapling: None,
        signed_sapling: None,
        orchard: None,
        signed_orchard: None,
        ironwood: None,
        ironwood_outputs: None,
        signed_ironwood: None,
        coinbase: None,
        miner_poll: None,
        delta_overrides: vec![],
        sapling_copy: None,
        ironwood_copy: None,
        flag_overrides: vec![],
    })
}

/// Returns the commitment of the single-key PQ script of the Bonsai test key `index`.
pub(crate) fn test_only_v7_pq_commitment(index: u32) -> [u8; 32] {
    use transparent::pq::{single_key, ParameterSet};
    let key = test_pq_signing_key(&test_only_v7_pq_seed(index), false)
        .expect("a test seed has the seed length");
    single_key::commitment(ParameterSet::Bonsai, &key.public_key())
        .expect("a Bonsai public key has the Bonsai length")
}

/// The seed of the Bonsai test key `index`: a 40-byte secret, then a 20-byte public seed.
pub(crate) fn test_only_v7_pq_seed(index: u32) -> [u8; 60] {
    use transparent::pq::bonsai::SEED_BYTES;
    let mut seed = [0x5a; SEED_BYTES];
    seed[..4].copy_from_slice(&index.to_le_bytes());
    // The public seed, the last 20 bytes, differs for each key.
    seed[SEED_BYTES - 4..].copy_from_slice(&index.to_le_bytes());
    seed
}

/// The Bonsai key of `seed`, in custody mode if `custody` is set and in regular mode
/// otherwise. Deriving a key builds part of its top tree, so each key is derived once.
fn test_pq_signing_key(
    seed: &[u8],
    custody: bool,
) -> Result<std::sync::Arc<transparent::pq::bonsai::SigningKey>, String> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    use transparent::pq::bonsai::{KeyMode, SigningKey, SEED_BYTES};

    type Keys = HashMap<(Vec<u8>, bool), Arc<SigningKey>>;
    static KEYS: OnceLock<Mutex<Keys>> = OnceLock::new();

    let seed: &[u8; SEED_BYTES] = seed
        .try_into()
        .map_err(|_| format!("a Bonsai seed has {} bytes", SEED_BYTES))?;
    let mut keys = KEYS
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| "the test key cache is poisoned".to_string())?;
    Ok(keys
        .entry((seed.to_vec(), custody))
        .or_insert_with(|| {
            let mode = if custody {
                KeyMode::Custody
            } else {
                KeyMode::Regular
            };
            Arc::new(SigningKey::from_seed(mode, seed))
        })
        .clone())
}

/// The public key of the Bonsai key of `seed` (see [`test_pq_signing_key`]).
pub(crate) fn test_only_v7_pq_public_key(seed: &[u8], custody: bool) -> Result<[u8; 40], String> {
    crate::ffi_guard::guard_result("v7_test::pq_public_key", || {
        test_pq_signing_key(seed, custody).map(|key| key.public_key())
    })
}

/// Signs `message` under `context` with the Bonsai key of `seed`. A PQ spend signs its
/// input's digest under `test_only_v7_pq_signing_context`.
pub(crate) fn test_only_v7_pq_sign(
    seed: &[u8],
    custody: bool,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, String> {
    crate::ffi_guard::guard_result("v7_test::pq_sign", || {
        test_pq_signing_key(seed, custody)?
            .sign(message, context)
            .map_err(|_| "Bonsai refused to sign".to_string())
    })
}

/// Whether `signature` is a Bonsai signature of `message` under `context` by
/// `public_key`.
pub(crate) fn test_only_v7_pq_verify(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    transparent::pq::bonsai::verify(public_key, message, context, signature).is_ok()
}

/// The context under which every PQ spend signs (Common #871).
pub(crate) fn test_only_v7_pq_signing_context() -> Vec<u8> {
    transparent::pq::output::SIGNING_CONTEXT.to_vec()
}

/// Signs `message` under the PQ spend context with the wallet key that ZIP 333 derives
/// from `seed` on `network` at the external scope, `account`, `index` and `mode`
/// (`wallet_pq_keys`). A test spends a wallet's PQ coin with it.
pub(crate) fn test_only_wallet_pq_sign(
    network: &str,
    seed: &[u8],
    account: u32,
    index: u32,
    mode: u8,
    message: &[u8],
) -> Result<Vec<u8>, String> {
    use crate::wallet_pq_keys::{network_type, signing_key, EXTERNAL_SCOPE};
    crate::ffi_guard::guard_result("v7_test::wallet_pq_sign", || {
        let network = network_type(network).map_err(|e| e.to_string())?;
        signing_key(network, seed, account, EXTERNAL_SCOPE, index, mode)
            .map_err(|e| e.to_string())?
            .sign(message, transparent::pq::output::SIGNING_CONTEXT)
            .map_err(|_| "Bonsai refused to sign".to_string())
    })
}

/// The format 0 commitment to the PQ script `body` ([ZIP 273] "PQ outputs").
///
/// [ZIP 273]: https://zips.z.cash/zip-0273
pub(crate) fn test_only_v7_pq_commitment_to(body: &[u8]) -> [u8; 32] {
    transparent::pq::output::commitment_to(body)
}

/// Returns the encoded v7 transaction `tx` with the `scriptSig` of its legacy input
/// `index`, or of its PQ input `index` if `pq` is set, replaced by `script_sig`. No
/// signature digest commits to a `scriptSig`, so a test signs a transaction and then
/// writes its signatures into it.
pub(crate) fn test_only_v7_set_script_sig(
    tx: &[u8],
    pq: bool,
    index: u32,
    script_sig: &[u8],
) -> Result<Vec<u8>, String> {
    crate::ffi_guard::guard_result("v7_test::set_script_sig", || {
        use transparent::{address::Script, bundle::TxIn};
        use zcash_primitives::transaction::Transaction;

        let tx = Transaction::read(tx, zcash_protocol::consensus::BranchId::Nu8)
            .map_err(|e| e.to_string())?;
        let index = usize::try_from(index).map_err(|e| e.to_string())?;
        let count = if pq {
            tx.pq_parts().map_or(0, |parts| parts.inputs().len())
        } else {
            tx.transparent_bundle().map_or(0, |bundle| bundle.vin.len())
        };
        if index >= count {
            return Err(format!("the transaction has {} such inputs", count));
        }
        let script = Script(zcash_script::script::Code(script_sig.to_vec()));
        let data = tx.into_data().map_bundles(
            |bundle| {
                bundle.map(|mut bundle| {
                    if !pq {
                        let input = &bundle.vin[index];
                        bundle.vin[index] = TxIn::from_parts(
                            input.prevout().clone(),
                            script.clone(),
                            input.sequence(),
                        );
                    }
                    bundle
                })
            },
            |sapling| sapling,
            |orchard| orchard,
            |parts| {
                parts.map(|parts| {
                    let mut position = 0;
                    parts.map_script_sigs(|old| {
                        let new = if pq && position == index {
                            script.clone()
                        } else {
                            old
                        };
                        position += 1;
                        new
                    })
                })
            },
        );
        let mut bytes = vec![];
        data.freeze()
            .and_then(|tx| tx.write(&mut bytes))
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(bytes)
    })
}

/// The seed of Common's published Bonsai test key, `pq/test_vectors/bonsai_ledger.seed` at
/// Common `38ce631413`: a 40-byte secret, then the 20-byte public seed. The key is a
/// regular key, and its public key is `pq/test_vectors/bonsai_ledger.pk.hex`.
const KAT_SEED: &str = "c5d8ff92b1546b0e2dc0e7fa99bc53761528cfe2c6dbfc91b257680d2ec3e4f9\
                        9abf5075162bcce1c7dafd90b356690c2fc2e5f89bbe5174172acde0";

fn kat_signing_key() -> transparent::pq::bonsai::SigningKey {
    use std::convert::TryInto;
    use transparent::pq::bonsai::{KeyMode, SigningKey, SEED_BYTES};
    let seed: [u8; SEED_BYTES] = hex::decode(KAT_SEED)
        .expect("the seed is hex")
        .try_into()
        .expect("the seed has SEED_BYTES bytes");
    SigningKey::from_seed(KeyMode::Regular, &seed)
}

/// Returns the public key of the known-answer key (case-64).
pub(crate) fn test_only_kat_public_key() -> Vec<u8> {
    kat_signing_key().public_key().to_vec()
}

/// Signs `message` under `context` with the known-answer key, through Common's
/// `SigningKey::sign`, which is deterministic (case-64).
pub(crate) fn test_only_kat_sign(message: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
    crate::ffi_guard::guard_result("v7_test::kat_sign", || {
        kat_signing_key()
            .sign(message, context)
            .map_err(|_| "Bonsai signing failed".to_string())
    })
}

impl V7TestBuilder {
    pub(crate) fn set_header(&mut self, consensus_branch_id: u32, expiry_height: u32) {
        self.consensus_branch_id = consensus_branch_id;
        self.expiry_height = expiry_height;
    }

    pub(crate) fn set_lock_time(&mut self, lock_time: u32) {
        self.lock_time = lock_time;
    }

    pub(crate) fn add_legacy_input(
        &mut self,
        prevout_hash: [u8; 32],
        prevout_n: u32,
        script_sig: &[u8],
        sequence: u32,
        coin_value: u64,
    ) {
        self.legacy_inputs.push((
            transparent::bundle::OutPoint::new(prevout_hash, prevout_n),
            script_sig.to_vec(),
            sequence,
            coin_value,
        ));
    }

    pub(crate) fn add_legacy_output(&mut self, value: u64, script_pubkey: &[u8]) {
        self.legacy_outputs.push((value, script_pubkey.to_vec()));
    }

    pub(crate) fn add_pq_input(
        &mut self,
        prevout_hash: [u8; 32],
        prevout_n: u32,
        script_sig: &[u8],
        sequence: u32,
        coin_value: u64,
    ) {
        self.pq_inputs.push((
            transparent::bundle::OutPoint::new(prevout_hash, prevout_n),
            script_sig.to_vec(),
            sequence,
            coin_value,
        ));
    }

    /// Adds a Bonsai PQ output that commits to `commitment`.
    pub(crate) fn add_pq_output(&mut self, value: u64, commitment: [u8; 32]) {
        self.pq_outputs.push((value, commitment));
    }

    pub(crate) fn set_fee(&mut self, fee: u64) {
        self.fee = fee;
    }

    pub(crate) fn set_zip233_amount(&mut self, amount: u64) {
        self.zip233_amount = amount;
    }

    /// Adds a Sapling bundle with random contents, whose spends share one anchor.
    pub(crate) fn set_sapling(&mut self, spends: usize, outputs: usize, value_balance: i64) {
        self.sapling = Some((spends, outputs, value_balance));
    }

    /// Adds a Sapling bundle of `outputs` outputs of `value` each, padded as a wallet pads
    /// it, whose proofs and binding signature verify. The binding signature signs the
    /// ZIP 248 digest that the coins `legacy_spent` and `pq_spent` give, encoded as for
    /// `v7::precompute`. Building it needs the Sapling proving parameters.
    pub(crate) fn set_signed_sapling_outputs(
        &mut self,
        outputs: usize,
        value: u64,
        legacy_spent: &[u8],
        pq_spent: &[u8],
    ) {
        self.set_signed_sapling(0, 0, outputs, value, legacy_spent, pq_spent);
    }

    /// Adds a Sapling bundle with `spends` real spends of `spend_value` each and `outputs`
    /// outputs of `output_value` each whose proofs, per-spend authorization signatures, and
    /// binding signature verify under the ZIP 248 digests that `legacy_spent` and `pq_spent`
    /// give. Building it needs the Sapling proving parameters.
    pub(crate) fn set_signed_sapling(
        &mut self,
        spends: usize,
        spend_value: u64,
        outputs: usize,
        output_value: u64,
        legacy_spent: &[u8],
        pq_spent: &[u8],
    ) {
        self.signed_sapling = Some(V7TestSignedSapling {
            spends,
            spend_value,
            outputs,
            output_value,
            legacy_spent: legacy_spent.to_vec(),
            pq_spent: pq_spent.to_vec(),
        });
    }

    /// Adds an Orchard bundle with random contents and `actions` actions.
    pub(crate) fn set_orchard(&mut self, actions: usize, value_balance: i64) {
        self.orchard = Some((actions, value_balance));
    }

    /// Adds a real proven and signed v7 Orchard bundle (`orchard_v3`) of `outputs`
    /// wallet-controlled change outputs of `value` each, whose Halo 2 proof, per-action
    /// spend authorization signatures, and binding signature verify under the ZIP 248
    /// digests that `legacy_spent` and `pq_spent` give. Building it needs `ORCHARD_PK_NU6_3`.
    pub(crate) fn set_signed_orchard(
        &mut self,
        outputs: usize,
        value: u64,
        legacy_spent: &[u8],
        pq_spent: &[u8],
    ) {
        self.signed_orchard = Some(V7TestSignedOrchard {
            outputs,
            value,
            legacy_spent: legacy_spent.to_vec(),
            pq_spent: pq_spent.to_vec(),
        });
    }

    /// Adds an Ironwood bundle with random contents and `actions` actions, in place of any
    /// `set_ironwood_outputs` bundle.
    pub(crate) fn set_ironwood(&mut self, actions: usize, value_balance: i64) {
        self.ironwood = Some((actions, value_balance));
        self.ironwood_outputs = None;
    }

    /// Adds an Ironwood bundle that pays `values` to random addresses with spends disabled,
    /// as a coinbase transaction's bundle does, in place of any `set_ironwood` bundle. The
    /// all-zero outgoing viewing key recovers each output when `recoverable` (ZIP 213), and
    /// a random one does otherwise. The notes are real; the proof and signatures are not.
    /// `set_delta` cannot change this bundle's balance, and `build` fails if it tries.
    pub(crate) fn set_ironwood_outputs(&mut self, values: &[u64], recoverable: bool) {
        self.ironwood_outputs = Some((values.to_vec(), recoverable));
        self.ironwood = None;
    }

    /// Adds a real proven and signed v7 Ironwood bundle (`ironwood_v3`) of `outputs` outputs
    /// of `value` each, whose Halo 2 proof, per-action spend authorization signatures, and
    /// binding signature verify under the ZIP 248 digests that `legacy_spent` and `pq_spent`
    /// give. Building it needs `ORCHARD_PK_NU6_3`.
    pub(crate) fn set_signed_ironwood(
        &mut self,
        outputs: usize,
        value: u64,
        legacy_spent: &[u8],
        pq_spent: &[u8],
    ) {
        self.signed_ironwood = Some(V7TestSignedOrchard {
            outputs,
            value,
            legacy_spent: legacy_spent.to_vec(),
            pq_spent: pq_spent.to_vec(),
        });
    }

    /// Makes the transaction a v7 coinbase transaction for the block at `block_height`,
    /// which collects `fees` and deposits `deposit_values[i]` into lockbox
    /// `deposit_ids[i]`. Also sets `expiry_height` to `block_height`.
    pub(crate) fn set_coinbase(
        &mut self,
        block_height: u32,
        block_subsidy: u64,
        deposit_ids: &[u32],
        deposit_values: &[u64],
        fees: u64,
        coinbase_data: &[u8],
    ) {
        self.expiry_height = block_height;
        self.coinbase = Some(V7TestCoinbase {
            block_height,
            block_subsidy,
            deposits: deposit_ids
                .iter()
                .copied()
                .zip(deposit_values.iter().copied())
                .collect(),
            fees,
            coinbase_data: coinbase_data.to_vec(),
        });
    }

    /// Uses the Sapling and Ironwood bundles of the encoded v5 or v6 transaction `tx`, so
    /// that a wallet can decrypt the outputs of the v7 transaction. Their value balances
    /// become the bundles' deltas. Their signatures do not verify in the v7 transaction.
    pub(crate) fn copy_shielded_bundles(&mut self, tx: &[u8]) -> Result<(), String> {
        crate::ffi_guard::guard_result("v7_test::copy_shielded_bundles", || {
            let tx = zcash_primitives::transaction::Transaction::read(
                tx,
                zcash_protocol::consensus::BranchId::Nu8,
            )
            .map_err(|e| e.to_string())?;
            self.sapling_copy = tx.sapling_bundle().cloned();
            self.ironwood_copy = tx.ironwood_bundle().cloned();
            self.sapling = None;
            self.ironwood = None;
            Ok::<(), String>(())
        })
    }

    /// Attaches a miner poll response to the coinbase bundle.
    pub(crate) fn set_miner_poll(
        &mut self,
        poll_digest: [u8; 16],
        signal_codes: &[u8],
        levels_of_support: &[u8],
    ) {
        self.miner_poll = Some((
            poll_digest,
            signal_codes.to_vec(),
            levels_of_support.to_vec(),
        ));
    }

    /// Sets the Orchard-protocol flags byte of `bundle_type` (3 = Orchard, 4 = Ironwood),
    /// overriding the default `0b011` (spends and outputs enabled).
    pub(crate) fn set_bundle_flags(&mut self, bundle_type: u32, flags: u8) {
        self.flag_overrides.push((bundle_type, flags));
    }

    /// Sets `mValuePoolDeltas[bundle_type]` to `value`, which 0 removes.
    pub(crate) fn set_delta(&mut self, bundle_type: u32, value: i64) {
        self.delta_overrides.push((bundle_type, value));
    }

    /// Returns the encoding of the transaction, or an error if Common refuses its parts.
    pub(crate) fn build(&self) -> Result<Vec<u8>, String> {
        crate::ffi_guard::guard_result("v7_test::build", || self.build_inner())
    }

    fn build_inner(&self) -> Result<Vec<u8>, String> {
        let tx = self.build_transaction()?;
        let mut bytes = vec![];
        tx.write(&mut bytes).map_err(|e| e.to_string())?;
        Ok(bytes)
    }

    /// Returns the transaction, which may break limits that parsing enforces.
    pub(crate) fn build_transaction(
        &self,
    ) -> Result<zcash_primitives::transaction::Transaction, String> {
        use transparent::{
            address::Script,
            bundle::{Authorized, Bundle, TxIn, TxOut},
            pq::ParameterSet,
        };
        use zcash_primitives::transaction::{
            components::orchard as orchard_serialization,
            v7::{
                CoinbaseBundle, LockboxDeposit, LockboxId, MinerPoll, MinerSignal, PqParts, PqTxIn,
                PqTxOut, V7Fields,
            },
            TransactionData,
        };
        use zcash_protocol::{
            consensus::{BlockHeight, BranchId},
            value::Zatoshis,
        };

        let zats = |v: u64| Zatoshis::from_u64(v).map_err(|_| format!("{} is not an amount", v));
        let bal = |v: i64| ZatBalance::from_i64(v).map_err(|_| format!("{} is not a balance", v));
        let script = |bytes: &[u8]| {
            let mut encoded = vec![];
            zcash_encoding::Vector::write(&mut encoded, bytes, |w, b| {
                std::io::Write::write_all(w, &[*b])
            })
            .expect("writing to a Vec cannot fail");
            Script::read(&encoded[..]).expect("a length-prefixed script reads back")
        };

        let branch = BranchId::try_from(self.consensus_branch_id)
            .map_err(|_| format!("unknown branch ID {:#010x}", self.consensus_branch_id))?;

        let vin = self
            .legacy_inputs
            .iter()
            .map(|(prevout, sig, seq, _)| TxIn::from_parts(prevout.clone(), script(sig), *seq))
            .collect::<Vec<_>>();
        let vout = self
            .legacy_outputs
            .iter()
            .map(|(value, spk)| Ok(TxOut::new(zats(*value)?, script(spk))))
            .collect::<Result<Vec<_>, String>>()?;
        let transparent_bundle = Some(Bundle {
            vin,
            vout,
            authorization: Authorized,
        });
        let pq = PqParts::from_parts(
            self.pq_inputs
                .iter()
                .map(|(prevout, sig, seq, _)| {
                    PqTxIn::from_parts(prevout.clone(), script(sig), *seq)
                })
                .collect(),
            self.pq_outputs
                .iter()
                .map(|(value, commitment)| {
                    Ok(PqTxOut::new(
                        zats(*value)?,
                        ParameterSet::Bonsai,
                        *commitment,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?,
        );

        let spent: u64 = self
            .legacy_inputs
            .iter()
            .chain(self.pq_inputs.iter())
            .map(|i| i.3)
            .sum();
        let created: u64 = self
            .legacy_outputs
            .iter()
            .map(|o| o.0)
            .chain(self.pq_outputs.iter().map(|o| o.0))
            .sum();
        let mut fields = V7Fields::default();
        fields.value_deltas.transparent = bal(spent as i64 - created as i64)?;
        fields.value_deltas.nsm = bal(-(self.zip233_amount as i64))?;
        let expiry_height = self.expiry_height;
        if let Some(cb) = &self.coinbase {
            let deposits = cb
                .deposits
                .iter()
                .map(|(id, value)| {
                    Ok(LockboxDeposit {
                        lockbox_id: LockboxId::new(*id).ok_or("lockbox ID out of range")?,
                        value: zats(*value)?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let miner_poll = match &self.miner_poll {
                Some((poll_digest, codes, levels)) => {
                    if codes.len() != levels.len() {
                        return Err(
                            "signal_codes and levels_of_support must have the same length".into(),
                        );
                    }
                    let signals = codes
                        .iter()
                        .copied()
                        .zip(levels.iter().copied())
                        .map(|(signal_code, level_of_support)| MinerSignal {
                            signal_code,
                            level_of_support,
                        })
                        .collect();
                    Some(MinerPoll::new(signals, *poll_digest).map_err(|e| format!("{:?}", e))?)
                }
                None => None,
            };
            let deposited: u64 = cb.deposits.iter().map(|d| d.1).sum();
            fields.coinbase_bundle = Some(
                CoinbaseBundle::new(
                    BlockHeight::from_u32(cb.block_height),
                    zats(cb.block_subsidy)?,
                    deposits,
                    cb.coinbase_data.clone(),
                    miner_poll,
                )
                .map_err(|e| e.to_string())?,
            );
            // ZIP 235 removes 60% of the collected fees, rounded down.
            let contribution = cb.fees * 6 / 10;
            fields.value_deltas.coinbase =
                bal(cb.block_subsidy as i64 - deposited as i64 - contribution as i64)?;
            fields.value_deltas.fee = bal(cb.fees as i64)?;
        } else {
            fields.value_deltas.fee = bal(-(self.fee as i64))?;
        }

        // The shielded bundles carry their deltas as their value balances.
        let mut balances = [
            self.sapling.map(|s| s.2),
            self.orchard.map(|o| o.1),
            self.ironwood.map(|i| i.1),
        ];
        for (bundle_type, value) in &self.delta_overrides {
            match *bundle_type {
                0 => fields.value_deltas.transparent = bal(*value)?,
                1 => fields.value_deltas.coinbase = bal(*value)?,
                2..=4 => {
                    if *bundle_type == 4 && self.ironwood_outputs.is_some() {
                        return Err(
                            "cannot override delta for bundle type 4 set via set_ironwood_outputs"
                                .into(),
                        );
                    }
                    let balance = &mut balances[*bundle_type as usize - 2];
                    if balance.is_none() {
                        return Err(format!("bundle type {} has no bundle", bundle_type));
                    }
                    *balance = Some(*value);
                }
                5 => fields.value_deltas.fee = bal(*value)?,
                6 => fields.value_deltas.nsm = bal(*value)?,
                _ => {
                    return Err(format!(
                        "no value pool delta for bundle type {}",
                        bundle_type
                    ))
                }
            }
        }

        let mut flags = [0b011u8, 0b011u8];
        for (bundle_type, value) in &self.flag_overrides {
            match *bundle_type {
                3 => {
                    if self.orchard.is_none() {
                        return Err("bundle type 3 has no bundle".into());
                    }
                    flags[0] = *value;
                }
                4 => {
                    if self.ironwood_outputs.is_some() {
                        return Err(
                            "cannot override flags for bundle type 4 set via set_ironwood_outputs"
                                .into(),
                        );
                    }
                    if self.ironwood.is_none() {
                        return Err("bundle type 4 has no bundle".into());
                    }
                    flags[1] = *value;
                }
                _ => {
                    return Err(format!(
                        "bundle type {} has no Orchard-protocol flags",
                        bundle_type
                    ))
                }
            }
        }

        let mut rng = thread_rng();
        let sapling_bundle = self
            .sapling
            .zip(balances[0])
            .and_then(|((spends, outputs, _), value_balance)| {
                test_only_invalid_sapling_bundle(spends, outputs, value_balance).0
            })
            .map(share_first_anchor)
            .or_else(|| self.sapling_copy.clone());
        let orchard_version = |pool| {
            orchard_serialization::bundle_version_for_branch(branch, pool)
                .ok_or("the Orchard-protocol pool is not active in this branch")
        };
        let orchard_bundle = self
            .orchard
            .zip(balances[1])
            .map(|((actions, _), v)| {
                random_orchard_bundle(
                    &mut rng,
                    actions,
                    v,
                    flags[0],
                    orchard_version(orchard::ValuePool::Orchard)?,
                )
            })
            .transpose()?;
        let ironwood_bundle = match &self.ironwood_outputs {
            Some((values, recoverable)) => Some(ironwood_output_bundle(
                &mut rng,
                values,
                *recoverable,
                orchard_version(orchard::ValuePool::Ironwood)?,
            )?),
            None => self
                .ironwood
                .zip(balances[2])
                .map(|((actions, _), v)| {
                    random_orchard_bundle(
                        &mut rng,
                        actions,
                        v,
                        flags[1],
                        orchard_version(orchard::ValuePool::Ironwood)?,
                    )
                })
                .transpose()?
                .or_else(|| self.ironwood_copy.clone()),
        };

        let has_signed = self.signed_sapling.is_some()
            || self.signed_orchard.is_some()
            || self.signed_ironwood.is_some();
        let data = if !has_signed {
            TransactionData::from_parts_v7_with_pq(
                branch,
                self.lock_time,
                BlockHeight::from_u32(expiry_height),
                transparent_bundle,
                sapling_bundle,
                orchard_bundle,
                ironwood_bundle,
                fields,
                Some(pq),
            )
            .map_err(|e| e.to_string())?
        } else {
            if self.signed_sapling.is_some() && self.sapling.is_some() {
                return Err("set_sapling and set_signed_sapling conflict".into());
            }
            if self.signed_orchard.is_some() && self.orchard.is_some() {
                return Err("set_orchard and set_signed_orchard conflict".into());
            }
            if self.signed_ironwood.is_some() && self.ironwood.is_some() {
                return Err("set_ironwood and set_signed_ironwood conflict".into());
            }
            if (self.signed_orchard.is_some() && self.ironwood.is_some())
                || (self.signed_ironwood.is_some() && self.orchard.is_some())
            {
                return Err(
                    "cannot combine a signed Orchard/Ironwood bundle with a random peer bundle"
                        .into(),
                );
            }
            sign_v7_shielded_bundles(
                branch,
                self.lock_time,
                BlockHeight::from_u32(expiry_height),
                transparent_bundle,
                sapling_bundle,
                orchard_bundle,
                ironwood_bundle,
                fields,
                pq,
                self.signed_sapling.as_ref(),
                self.signed_orchard.as_ref(),
                self.signed_ironwood.as_ref(),
                self.coinbase.is_some(),
            )?
        };
        data.freeze().map_err(|e| e.to_string())
    }
}

type ProvenSaplingBundle = sapling::Bundle<
    sapling::builder::InProgress<sapling::builder::Proven, sapling::builder::Unsigned>,
    ZatBalance,
>;

type ProvenOrchardBundle = orchard::Bundle<
    orchard::builder::InProgress<orchard::Proof, orchard::builder::Unauthorized>,
    ZatBalance,
>;

/// Builds a proven, unsigned Sapling bundle according to `spec`, returning the bundle and
/// its spend authorizing keys.
fn build_proven_sapling(
    spec: &V7TestSignedSapling,
    is_coinbase: bool,
) -> Result<(ProvenSaplingBundle, Vec<sapling::keys::SpendAuthorizingKey>), String> {
    use rand_10::rngs::SysRng;
    use rand_core_10::UnwrapErr;
    use sapling::{
        builder::{Builder, BundleType},
        keys::OutgoingViewingKey,
        note_encryption::Zip212Enforcement,
        value::NoteValue,
        zip32::ExtendedSpendingKey,
        Anchor, CommitmentTree, IncrementalWitness, Node, Rseed,
    };

    use crate::sapling::StaticTxProver;

    let rng = UnwrapErr(SysRng);
    let (bundle_type, ovk) = if is_coinbase {
        if spec.spends > 0 {
            return Err("a coinbase Sapling bundle cannot have spends".into());
        }
        (BundleType::Coinbase, Some(OutgoingViewingKey([0u8; 32])))
    } else {
        (BundleType::DEFAULT, None)
    };

    let mut extsks = Vec::with_capacity(spec.spends);
    let mut notes = Vec::with_capacity(spec.spends);
    let mut tree = CommitmentTree::empty();
    let mut witnesses: Vec<IncrementalWitness> = Vec::with_capacity(spec.spends);
    for i in 0..spec.spends {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&((i as u64) + 1).to_le_bytes());
        let extsk = ExtendedSpendingKey::master(&seed);
        let (_, addr) = extsk.default_address();
        let mut rseed = [0u8; 32];
        rseed[..8].copy_from_slice(&((i as u64) + 1).to_le_bytes());
        let note = addr.create_note(
            NoteValue::from_raw(spec.spend_value),
            Rseed::AfterZip212(rseed),
        );
        let node = Node::from_cmu(&note.cmu());
        tree.append(node).map_err(|_| "Sapling note tree full")?;
        for w in &mut witnesses {
            w.append(node).map_err(|_| "Sapling witness tree full")?;
        }
        witnesses.push(
            IncrementalWitness::from_tree(tree.clone())
                .ok_or("failed to create Sapling witness")?,
        );
        extsks.push(extsk);
        notes.push(note);
    }

    let anchor = if spec.spends > 0 {
        tree.root().into()
    } else {
        Anchor::empty_tree()
    };
    let mut builder = Builder::new(Zip212Enforcement::On, bundle_type, anchor);
    for ((extsk, note), witness) in extsks.iter().zip(notes).zip(witnesses) {
        let fvk = extsk.to_diversifiable_full_viewing_key().fvk().clone();
        let path = witness.path().ok_or("Sapling witness has no path")?;
        builder
            .add_spend(fvk, note, path)
            .map_err(|e| e.to_string())?;
    }

    let (_, address) = ExtendedSpendingKey::master(&[0; 32]).default_address();
    for _ in 0..spec.outputs {
        builder
            .add_output(
                ovk,
                address,
                NoteValue::from_raw(spec.output_value),
                zcash_protocol::memo::MemoBytes::empty().into_bytes(),
            )
            .map_err(|e| e.to_string())?;
    }
    let prover = StaticTxProver;
    let unsigned = builder
        .build::<StaticTxProver, StaticTxProver, _, ZatBalance>(&extsks, rng)
        .map_err(|e| e.to_string())?
        .ok_or("the Sapling bundle has no spends or outputs")?
        .0
        .create_proofs(&prover, &prover, rng, ());
    let signing_keys = extsks.into_iter().map(|extsk| extsk.expsk.ask).collect();
    Ok((unsigned, signing_keys))
}

/// Builds a proven, unauthorized Orchard or Ironwood bundle according to `spec`, returning
/// the bundle and its spend authorizing keys.
fn build_proven_orchard(
    spec: &V7TestSignedOrchard,
    pool: orchard::ValuePool,
    is_coinbase: bool,
) -> Result<(ProvenOrchardBundle, Vec<orchard::keys::SpendAuthorizingKey>), String> {
    use incrementalmerkletree::Hashable;
    use orchard::{
        builder::{Builder, BundleType},
        bundle::{BundleVersion, Flags},
        keys::{FullViewingKey, OutgoingViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
        tree::MerkleHashOrchard,
        value::NoteValue,
        ValuePool,
    };
    use rand_10::rngs::SysRng;
    use rand_core_10::UnwrapErr;

    let mut rng = UnwrapErr(SysRng);
    let anchor = MerkleHashOrchard::empty_root(32.into()).into();
    let pk = crate::ORCHARD_PK_NU6_3
        .get()
        .ok_or("ORCHARD_PK_NU6_3 is not initialized")?;

    match pool {
        ValuePool::Orchard => {
            if is_coinbase {
                return Err("a v7 coinbase cannot have Orchard outputs".into());
            }
            let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([0x11; 32]))
                .ok_or("invalid Orchard test spending key")?;
            let fvk = FullViewingKey::from(&sk);
            let recipient = fvk.address_at(0u32, Scope::Internal);
            let version = BundleVersion::orchard_v3();
            let mut builder = Builder::new(
                BundleType::DEFAULT,
                version,
                version.default_flags(),
                anchor,
            )
            .map_err(|e| e.to_string())?;
            for _ in 0..spec.outputs {
                builder
                    .add_change_output(
                        fvk.clone(),
                        None,
                        recipient,
                        NoteValue::from_raw(spec.value),
                        [0u8; 512],
                    )
                    .map_err(|e| format!("{:?}", e))?;
            }
            let (unproven, _) = builder
                .build::<ZatBalance>(&mut rng)
                .map_err(|e| e.to_string())?
                .ok_or("the Orchard bundle has no outputs")?;
            let proven = unproven
                .create_proof(pk, &mut rng)
                .map_err(|e| e.to_string())?;
            Ok((proven, vec![SpendAuthorizingKey::from(&sk)]))
        }
        ValuePool::Ironwood => {
            let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([0x22; 32]))
                .ok_or("invalid Ironwood test spending key")?;
            let fvk = FullViewingKey::from(&sk);
            let recipient = fvk.address_at(0u32, Scope::External);
            let version = BundleVersion::ironwood_v3();
            let (bundle_type, flags, ovk) = if is_coinbase {
                (
                    BundleType::Coinbase,
                    Flags::from_byte(0b110, version).ok_or("invalid Ironwood coinbase flags")?,
                    Some(OutgoingViewingKey::from([0u8; 32])),
                )
            } else {
                (BundleType::DEFAULT, version.default_flags(), None)
            };
            let mut builder =
                Builder::new(bundle_type, version, flags, anchor).map_err(|e| e.to_string())?;
            for _ in 0..spec.outputs {
                builder
                    .add_output(
                        ovk.clone(),
                        recipient,
                        NoteValue::from_raw(spec.value),
                        [0u8; 512],
                    )
                    .map_err(|e| format!("{:?}", e))?;
            }
            let (unproven, _) = builder
                .build::<ZatBalance>(&mut rng)
                .map_err(|e| e.to_string())?
                .ok_or("the Ironwood bundle has no outputs")?;
            let proven = unproven
                .create_proof(pk, &mut rng)
                .map_err(|e| e.to_string())?;
            Ok((proven, vec![]))
        }
    }
}

/// Returns the v7 transaction of the given parts with any requested signed Sapling,
/// Orchard, and/or Ironwood bundles signed under ZIP 248 (`V7SignatureHashes::new`).
#[allow(clippy::too_many_arguments)]
fn sign_v7_shielded_bundles(
    branch: zcash_protocol::consensus::BranchId,
    lock_time: u32,
    expiry_height: zcash_protocol::consensus::BlockHeight,
    transparent_bundle: Option<transparent::bundle::Bundle<transparent::bundle::Authorized>>,
    random_sapling: Option<sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>,
    random_orchard: Option<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>>,
    random_ironwood: Option<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>>,
    fields: zcash_primitives::transaction::v7::V7Fields,
    pq: zcash_primitives::transaction::v7::PqParts<transparent::bundle::Authorized>,
    signed_sapling: Option<&V7TestSignedSapling>,
    signed_orchard: Option<&V7TestSignedOrchard>,
    signed_ironwood: Option<&V7TestSignedOrchard>,
    is_coinbase: bool,
) -> Result<
    zcash_primitives::transaction::TransactionData<zcash_primitives::transaction::Authorized>,
    String,
> {
    use rand_10::rngs::SysRng;
    use rand_core_10::UnwrapErr;
    use zcash_primitives::transaction::{
        sighash::V7SignatureHashes, v7::ShieldedBundleType, Authorization, Authorized,
        TransactionData,
    };

    use crate::{
        transaction_ffi::{MapTransparent, TransparentAuth},
        v7_ffi::{pq_coin, read_outputs},
    };

    /// Drops the coins that signing needed.
    struct DropCoins;
    impl transparent::bundle::MapAuth<TransparentAuth, transparent::bundle::Authorized> for DropCoins {
        fn map_script_sig(&self, s: transparent::address::Script) -> transparent::address::Script {
            s
        }
        fn map_authorization(&self, _: TransparentAuth) -> transparent::bundle::Authorized {
            transparent::bundle::Authorized
        }
    }

    let coin_specs: Vec<(&[u8], &[u8])> = [
        signed_sapling.map(|s| (&s.legacy_spent[..], &s.pq_spent[..])),
        signed_orchard.map(|o| (&o.legacy_spent[..], &o.pq_spent[..])),
        signed_ironwood.map(|i| (&i.legacy_spent[..], &i.pq_spent[..])),
    ]
    .iter()
    .flatten()
    .copied()
    .collect();
    let (legacy_bytes, pq_bytes) = *coin_specs.first().ok_or("no signed shielded bundles")?;
    if coin_specs
        .iter()
        .any(|&(l, p)| l != legacy_bytes || p != pq_bytes)
    {
        return Err("signed shielded bundles in one transaction must share spent coins".into());
    }

    let legacy_spent = read_outputs(legacy_bytes, "legacy_spent")?;
    let legacy_inputs = transparent_bundle.as_ref().map_or(0, |b| b.vin.len());
    if legacy_spent.len() != legacy_inputs {
        return Err(format!(
            "expected {} legacy coins, got {}",
            legacy_inputs,
            legacy_spent.len(),
        ));
    }
    let pq_spent = read_outputs(pq_bytes, "pq_spent")?
        .iter()
        .map(|out| pq_coin(out).ok_or("pq_spent holds a coin that is not a PQ coin"))
        .collect::<Result<Vec<_>, _>>()?;
    if pq_spent.len() != pq.inputs().len() {
        return Err(format!(
            "expected {} PQ coins, got {}",
            pq.inputs().len(),
            pq_spent.len(),
        ));
    }

    let rng = UnwrapErr(SysRng);
    let proven_sapling = signed_sapling
        .map(|spec| build_proven_sapling(spec, is_coinbase))
        .transpose()?;
    let proven_orchard = signed_orchard
        .map(|spec| build_proven_orchard(spec, orchard::ValuePool::Orchard, is_coinbase))
        .transpose()?;
    let proven_ironwood = signed_ironwood
        .map(|spec| build_proven_orchard(spec, orchard::ValuePool::Ironwood, is_coinbase))
        .transpose()?;

    let transparent_mapped =
        transparent_bundle.map(|b| b.map_authorization(MapTransparent::new(legacy_spent)));
    let pq_mapped = Some(pq.map_script_sigs::<TransparentAuth>(|s| s));

    fn extract_orchard_digests<A: Authorization>(
        hashes: &V7SignatureHashes<'_, A>,
        bundle_type: ShieldedBundleType,
        pool: orchard::ValuePool,
    ) -> Result<orchard::bundle::SignatureDigests, String> {
        hashes
            .shielded_sighashes(bundle_type)
            .and_then(|s| s.into_orchard_digests(pool))
            .map_err(|e| e.to_string())
    }

    match (proven_sapling, proven_orchard, proven_ironwood) {
        (Some((sapling_unsigned, sapling_keys)), None, None) => {
            struct SignableAuth;
            impl Authorization for SignableAuth {
                type TransparentAuth = TransparentAuth;
                type SaplingAuth = sapling::builder::InProgress<
                    sapling::builder::Proven,
                    sapling::builder::Unsigned,
                >;
                type OrchardAuth = orchard::bundle::Authorized;
            }
            let unsigned_tx = TransactionData::<SignableAuth>::from_parts_v7_with_pq(
                branch,
                lock_time,
                expiry_height,
                transparent_mapped,
                Some(sapling_unsigned),
                random_orchard,
                random_ironwood,
                fields,
                pq_mapped,
            )
            .map_err(|e| e.to_string())?;
            let digests = V7SignatureHashes::new(&unsigned_tx, &pq_spent)
                .and_then(|hashes| hashes.shielded_sighashes(ShieldedBundleType::Sapling))
                .and_then(|sighashes| sighashes.into_sapling_digests())
                .map_err(|e| e.to_string())?;
            unsigned_tx.try_map_bundles::<Authorized, String>(
                |t| Ok(t.map(|b| b.map_authorization(DropCoins))),
                |s| {
                    s.map(|b| {
                        b.apply_signatures(rng, digests, &sapling_keys)
                            .map_err(|e| e.to_string())
                    })
                    .transpose()
                },
                Ok,
                |p| Ok(p.map(|p| p.map_script_sigs::<transparent::bundle::Authorized>(|s| s))),
            )
        }
        (None, orchard_opt, ironwood_opt) => {
            struct SignableAuth;
            impl Authorization for SignableAuth {
                type TransparentAuth = TransparentAuth;
                type SaplingAuth = sapling::bundle::Authorized;
                type OrchardAuth =
                    orchard::builder::InProgress<orchard::Proof, orchard::builder::Unauthorized>;
            }
            let (orchard_bundle, orchard_keys) = match orchard_opt {
                Some((b, k)) => (Some(b), k),
                None => (None, vec![]),
            };
            let (ironwood_bundle, ironwood_keys) = match ironwood_opt {
                Some((b, k)) => (Some(b), k),
                None => (None, vec![]),
            };
            let has_orchard = orchard_bundle.is_some();
            let has_ironwood = ironwood_bundle.is_some();
            let unsigned_tx = TransactionData::<SignableAuth>::from_parts_v7_with_pq(
                branch,
                lock_time,
                expiry_height,
                transparent_mapped,
                random_sapling,
                orchard_bundle,
                ironwood_bundle,
                fields,
                pq_mapped,
            )
            .map_err(|e| e.to_string())?;
            let hashes =
                V7SignatureHashes::new(&unsigned_tx, &pq_spent).map_err(|e| e.to_string())?;
            let mut orchard_digests = if has_orchard {
                Some(extract_orchard_digests(
                    &hashes,
                    ShieldedBundleType::Orchard,
                    orchard::ValuePool::Orchard,
                )?)
            } else {
                None
            };
            let mut ironwood_digests = if has_ironwood {
                Some(extract_orchard_digests(
                    &hashes,
                    ShieldedBundleType::Ironwood,
                    orchard::ValuePool::Ironwood,
                )?)
            } else {
                None
            };
            unsigned_tx.try_map_bundles::<Authorized, String>(
                |t| Ok(t.map(|b| b.map_authorization(DropCoins))),
                Ok,
                |o| {
                    o.map(|b| match b.bundle_version().value_pool() {
                        orchard::ValuePool::Orchard => b
                            .apply_signatures(
                                rng,
                                orchard_digests
                                    .take()
                                    .ok_or("missing Orchard signature digests")?,
                                &orchard_keys,
                            )
                            .map_err(|e| e.to_string()),
                        orchard::ValuePool::Ironwood => b
                            .apply_signatures(
                                rng,
                                ironwood_digests
                                    .take()
                                    .ok_or("missing Ironwood signature digests")?,
                                &ironwood_keys,
                            )
                            .map_err(|e| e.to_string()),
                    })
                    .transpose()
                },
                |p| Ok(p.map(|p| p.map_script_sigs::<transparent::bundle::Authorized>(|s| s))),
            )
        }
        (Some((sapling_unsigned, sapling_keys)), orchard_opt, ironwood_opt) => {
            struct SignableAuth;
            impl Authorization for SignableAuth {
                type TransparentAuth = TransparentAuth;
                type SaplingAuth = sapling::builder::InProgress<
                    sapling::builder::Proven,
                    sapling::builder::Unsigned,
                >;
                type OrchardAuth =
                    orchard::builder::InProgress<orchard::Proof, orchard::builder::Unauthorized>;
            }
            let (orchard_bundle, orchard_keys) = match orchard_opt {
                Some((b, k)) => (Some(b), k),
                None => (None, vec![]),
            };
            let (ironwood_bundle, ironwood_keys) = match ironwood_opt {
                Some((b, k)) => (Some(b), k),
                None => (None, vec![]),
            };
            let has_orchard = orchard_bundle.is_some();
            let has_ironwood = ironwood_bundle.is_some();
            let unsigned_tx = TransactionData::<SignableAuth>::from_parts_v7_with_pq(
                branch,
                lock_time,
                expiry_height,
                transparent_mapped,
                Some(sapling_unsigned),
                orchard_bundle,
                ironwood_bundle,
                fields,
                pq_mapped,
            )
            .map_err(|e| e.to_string())?;
            let hashes =
                V7SignatureHashes::new(&unsigned_tx, &pq_spent).map_err(|e| e.to_string())?;
            let sapling_digests = hashes
                .shielded_sighashes(ShieldedBundleType::Sapling)
                .and_then(|s| s.into_sapling_digests())
                .map_err(|e| e.to_string())?;
            let mut orchard_digests = if has_orchard {
                Some(extract_orchard_digests(
                    &hashes,
                    ShieldedBundleType::Orchard,
                    orchard::ValuePool::Orchard,
                )?)
            } else {
                None
            };
            let mut ironwood_digests = if has_ironwood {
                Some(extract_orchard_digests(
                    &hashes,
                    ShieldedBundleType::Ironwood,
                    orchard::ValuePool::Ironwood,
                )?)
            } else {
                None
            };
            unsigned_tx.try_map_bundles::<Authorized, String>(
                |t| Ok(t.map(|b| b.map_authorization(DropCoins))),
                |s| {
                    s.map(|b| {
                        b.apply_signatures(rng, sapling_digests, &sapling_keys)
                            .map_err(|e| e.to_string())
                    })
                    .transpose()
                },
                |o| {
                    o.map(|b| match b.bundle_version().value_pool() {
                        orchard::ValuePool::Orchard => b
                            .apply_signatures(
                                rng,
                                orchard_digests
                                    .take()
                                    .ok_or("missing Orchard signature digests")?,
                                &orchard_keys,
                            )
                            .map_err(|e| e.to_string()),
                        orchard::ValuePool::Ironwood => b
                            .apply_signatures(
                                rng,
                                ironwood_digests
                                    .take()
                                    .ok_or("missing Ironwood signature digests")?,
                                &ironwood_keys,
                            )
                            .map_err(|e| e.to_string()),
                    })
                    .transpose()
                },
                |p| Ok(p.map(|p| p.map_script_sigs::<transparent::bundle::Authorized>(|s| s))),
            )
        }
    }
}

/// Gives every spend of `bundle` the anchor of its first spend, as v7 requires.
fn share_first_anchor(
    bundle: sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
) -> sapling::Bundle<sapling::bundle::Authorized, ZatBalance> {
    let Some(anchor) = bundle.shielded_spends().first().map(|s| *s.anchor()) else {
        return bundle;
    };
    sapling::Bundle::from_parts(
        bundle
            .shielded_spends()
            .iter()
            .map(|spend| {
                sapling::bundle::SpendDescription::from_parts(
                    spend.cv().clone(),
                    anchor,
                    *spend.nullifier(),
                    *spend.rk(),
                    *spend.zkproof(),
                    *spend.spend_auth_sig(),
                )
            })
            .collect(),
        bundle.shielded_outputs().to_vec(),
        *bundle.value_balance(),
        *bundle.authorization(),
    )
    .expect("the bundle had spends")
}

/// An Orchard-protocol bundle of `version` whose fields have valid encodings and random
/// values, with the given flags byte.
fn random_orchard_bundle<R: RngExt>(
    rng: &mut R,
    actions: usize,
    value_balance: i64,
    flags: u8,
    version: orchard::bundle::BundleVersion,
) -> Result<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>, String> {
    use group::ff::PrimeField;
    use orchard::{
        note::{ExtractedNoteCommitment, Nullifier, TransmittedNoteCiphertext},
        primitives::redpallas,
        value::ValueCommitment,
        Action, Anchor, Proof,
    };
    use pasta_curves::pallas;

    fn bytes<R: RngExt, const N: usize>(rng: &mut R) -> [u8; N] {
        let mut tmp = [0; N];
        rng.fill(&mut tmp[..]);
        tmp
    }
    let point = |rng: &mut R| pallas::Point::random(&mut *rng).to_bytes();
    let base = |rng: &mut R| pallas::Base::random(&mut *rng).to_repr();

    let actions = (0..actions)
        .map(|_| {
            Action::from_parts(
                Nullifier::from_bytes(&base(rng)).unwrap(),
                redpallas::VerificationKey::try_from(point(rng)).unwrap(),
                ExtractedNoteCommitment::from_bytes(&base(rng)).unwrap(),
                TransmittedNoteCiphertext {
                    epk_bytes: point(rng),
                    enc_ciphertext: bytes(rng),
                    out_ciphertext: bytes(rng),
                },
                ValueCommitment::from_bytes(&point(rng)).unwrap(),
                redpallas::Signature::from(bytes::<_, 64>(rng)),
            )
            .map_err(|e| format!("{:?}", e))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let actions = nonempty::NonEmpty::from_vec(actions).ok_or("a bundle has an action")?;
    let n = actions.len();
    orchard::Bundle::try_from_parts(
        actions,
        orchard::bundle::Flags::from_byte(flags, version).ok_or("flags")?,
        ZatBalance::from_i64(value_balance).map_err(|_| "value balance")?,
        Anchor::from_bytes(base(rng)).unwrap(),
        orchard::bundle::Authorized::from_parts(
            Proof::new(vec![0; Proof::expected_proof_size(n)]),
            redpallas::Signature::from(bytes::<_, 64>(rng)),
        ),
        version,
    )
    .map_err(|e| format!("{:?}", e))
}

/// An Ironwood bundle of `version` that pays `values` to random addresses, with outputs
/// and cross-address transfers enabled and spends disabled. Common's builder encrypts each
/// note, so the all-zero outgoing viewing key recovers it when `recoverable`; otherwise a
/// random key encrypts it. The proof is zeros and the signatures are random.
fn ironwood_output_bundle<R: RngExt>(
    rng: &mut R,
    values: &[u64],
    recoverable: bool,
    version: orchard::bundle::BundleVersion,
) -> Result<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>, String> {
    use orchard::{
        builder::{Builder, BundleType},
        bundle::{Authorized, Flags},
        keys::{FullViewingKey, OutgoingViewingKey, Scope, SpendingKey},
        primitives::redpallas,
        value::NoteValue,
        Anchor, Proof,
    };

    fn bytes<R: RngExt, const N: usize>(rng: &mut R) -> [u8; N] {
        let mut tmp = [0; N];
        rng.fill(&mut tmp[..]);
        tmp
    }

    let flags = Flags::from_byte(0b110, version).ok_or("flags")?;
    let mut builder = Builder::new(BundleType::Coinbase, version, flags, Anchor::empty_tree())
        .map_err(|e| format!("{:?}", e))?;
    let ovk = OutgoingViewingKey::from(if recoverable { [0; 32] } else { bytes(rng) });
    for value in values {
        let sk = loop {
            if let Some(sk) = Option::<SpendingKey>::from(SpendingKey::from_bytes(bytes(rng))) {
                break sk;
            }
        };
        let recipient = FullViewingKey::from(&sk).address_at(0u32, Scope::External);
        builder
            .add_output(
                Some(ovk.clone()),
                recipient,
                NoteValue::from_raw(*value),
                [0; 512],
            )
            .map_err(|e| format!("{:?}", e))?;
    }
    let (bundle, _) = builder
        .build::<ZatBalance>(&mut *rng)
        .map_err(|e| format!("{:?}", e))?
        .ok_or("the bundle has no outputs")?;
    let n = bundle.actions().len();
    Ok(bundle.map_authorization(
        rng,
        |rng, _, _| redpallas::Signature::from(bytes::<_, 64>(rng)),
        |rng, _| {
            Authorized::from_parts(
                Proof::new(vec![0; Proof::expected_proof_size(n)]),
                redpallas::Signature::from(bytes::<_, 64>(rng)),
            )
        },
    ))
}

/// Replaces the one occurrence of `from` in the encoded transaction `tx` with `to`, for
/// encodings that Common never writes. Returns an error unless `from` occurs exactly once.
pub(crate) fn test_only_v7_mutate(tx: &[u8], from: &[u8], to: &[u8]) -> Result<Vec<u8>, String> {
    crate::ffi_guard::guard_result("v7_test::mutate", || {
        if from.is_empty() {
            return Err("the pattern does not occur".into());
        }
        let at = |start: usize| {
            tx.get(start..)
                .and_then(|rest| rest.windows(from.len()).position(|w| w == from))
                .map(|i| start + i)
        };
        match at(0) {
            Some(i) if at(i + 1).is_none() => {
                let mut out = tx[..i].to_vec();
                out.extend_from_slice(to);
                out.extend_from_slice(&tx[i + from.len()..]);
                Ok::<_, String>(out)
            }
            Some(_) => Err("the pattern occurs more than once".into()),
            None => Err("the pattern does not occur".into()),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{test_only_v7_builder, test_only_v7_mutate};

    #[test]
    fn signed_builder_rejects_mismatched_legacy_spent_without_transparent_bundle() {
        use transparent::{address::Script, bundle::TxOut};
        use zcash_encoding::Vector;
        use zcash_protocol::value::Zatoshis;

        let coin = TxOut::new(
            Zatoshis::from_u64(1000).unwrap(),
            Script::read(&[1u8, 0x51][..]).unwrap(),
        );
        let mut non_empty_legacy = vec![];
        Vector::write(&mut non_empty_legacy, &[coin], |w, o| o.write(w)).unwrap();
        let mut empty = vec![];
        Vector::write(&mut empty, &[] as &[TxOut], |w, o| o.write(w)).unwrap();

        let mut builder = test_only_v7_builder();
        builder.set_signed_sapling_outputs(2, 500, &non_empty_legacy, &empty);
        let err = builder.build().unwrap_err();
        assert!(err.contains("expected 0 legacy coins, got 1"), "{}", err);
    }

    #[test]
    fn v7_mutate_handles_empty_missing_single_and_duplicate_patterns() {
        assert_eq!(
            test_only_v7_mutate(b"abcdef", b"", b"x").unwrap_err(),
            "the pattern does not occur"
        );
        assert_eq!(
            test_only_v7_mutate(b"abcdef", b"zz", b"x").unwrap_err(),
            "the pattern does not occur"
        );
        assert_eq!(
            test_only_v7_mutate(b"abab", b"ab", b"x").unwrap_err(),
            "the pattern occurs more than once"
        );
        assert_eq!(
            test_only_v7_mutate(b"abcdef", b"cd", b"XY").unwrap(),
            b"abXYef"
        );
    }

    #[test]
    fn v7_builder_rejects_delta_and_flag_overrides_on_ironwood_outputs() {
        let mut delta = test_only_v7_builder();
        delta.set_coinbase(20, 1000, &[], &[], 0, &[1; 8]);
        delta.set_ironwood_outputs(&[1000], true);
        delta.set_delta(4, -500);
        assert_eq!(
            delta.build().unwrap_err(),
            "cannot override delta for bundle type 4 set via set_ironwood_outputs"
        );

        let mut flags = test_only_v7_builder();
        flags.set_coinbase(20, 1000, &[], &[], 0, &[1; 8]);
        flags.set_ironwood_outputs(&[1000], true);
        flags.set_bundle_flags(4, 0);
        assert_eq!(
            flags.build().unwrap_err(),
            "cannot override flags for bundle type 4 set via set_ironwood_outputs"
        );
    }
}
