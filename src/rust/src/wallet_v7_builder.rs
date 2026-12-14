//! The wallet's builder for v7 transactions (ZIP 248 v7, NU8).
//!
//! The wallet builds a v7 transaction only when it has a PQ input or a PQ output (ZIP 248
//! "Choice", decision wd-9). It builds it through Common's `Builder`, as Zakura's
//! ecosystem wallet does (wallet-libraries `propose`), so Common chooses the format, checks
//! the local v7 rules, computes every sighash and signs every input. zcashd-compat adds no
//! signing code (nu8-350).
//!
//! The wallet derives each PQ signing key here from the mnemonic seed and the key origin
//! (`wallet_pq_keys.rs`). C++ passes the seed in, and the signing key never leaves Rust.
//! Common signs each PQ input under the fixed context `ZcashT` (Common #871, ZIP 273
//! "Signing"). The key keeps no signature count, so C++ counts the signatures of each key
//! and refuses past the ZIP 274 budget (decision wd-13).
//!
//! The wallet never sets a ZIP 233 amount (decision wd-16).

use std::convert::{Infallible, TryInto};

use rand_10::{rngs::StdRng, rngs::SysRng, SeedableRng};
use rand_core_10::UnwrapErr;
use sapling::zip32::ExtendedSpendingKey;
use transparent::{
    address::{Script, TransparentAddress},
    builder::TransparentSigningSet,
    bundle::{OutPoint, TxOut},
    pq::{bonsai::SigningKey, ParameterSet},
};
use zcash_primitives::{
    merkle_tree::merkle_path_from_slice,
    transaction::{
        builder::{BuildConfig, Builder, BundlePadding},
        fees::fixed::FeeRule,
        v7::PqTxOut,
    },
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType},
    memo::MemoBytes,
    value::Zatoshis,
};
use zeroize::Zeroizing;

use crate::{
    bridge::ffi::OrchardSpendInfoPtr, builder_ffi::OrchardSpendInfo, de_ct,
    ffi_guard::guard_result, params::Network, sapling::StaticTxProver, wallet_pq_keys,
};

/// A v7 transaction under construction, with the keys that sign it.
pub(crate) struct V7Builder {
    builder: Builder<Network, ()>,
    legacy_keys: TransparentSigningSet,
    sapling_keys: Vec<ExtendedSpendingKey>,
    orchard_keys: Vec<orchard::keys::SpendAuthorizingKey>,
}

fn anchor_bytes(bytes: &[u8], what: &str) -> Result<Option<[u8; 32]>, String> {
    match bytes.len() {
        0 => Ok(None),
        32 => Ok(Some(bytes.try_into().expect("32 bytes"))),
        n => Err(format!("{what} anchor has {n} bytes, not 0 or 32")),
    }
}

fn zatoshis(value: u64) -> Result<Zatoshis, String> {
    Zatoshis::from_u64(value).map_err(|_| format!("{value} zatoshis is out of range"))
}

fn parameters(scheme: u8) -> Result<ParameterSet, String> {
    ParameterSet::from_scheme(scheme).ok_or_else(|| format!("unknown PQ scheme {scheme}"))
}

fn network_type(network: &str) -> Result<NetworkType, String> {
    match network {
        "main" => Ok(NetworkType::Main),
        "test" => Ok(NetworkType::Test),
        "regtest" => Ok(NetworkType::Regtest),
        _ => Err(format!("unknown network {network}")),
    }
}

/// Starts a v7 transaction for the block at `target_height`, the next block, with
/// `expiry_height`.
///
/// An empty anchor leaves out the pool's builder. Common signs with the sighash variant
/// of the branch at `target_height`, so the wallet never signs for an upgrade that is
/// inactive at the height the transaction is mined (ZIP 248, zips#1528; wi-28).
pub(crate) fn new_v7_wallet_builder(
    network: &Network,
    target_height: u32,
    expiry_height: u32,
    sapling_anchor: &[u8],
    ironwood_anchor: &[u8],
) -> Result<Box<V7Builder>, String> {
    guard_result("wallet_v7::new_builder", || {
        let sapling_anchor = anchor_bytes(sapling_anchor, "Sapling")?
            .map(|bytes| {
                Option::from(sapling::Anchor::from_bytes(bytes))
                    .ok_or_else(|| "invalid Sapling anchor".to_string())
            })
            .transpose()?;
        let ironwood_anchor = anchor_bytes(ironwood_anchor, "Ironwood")?
            .map(|bytes| {
                Option::from(orchard::Anchor::from_bytes(bytes))
                    .ok_or_else(|| "invalid Ironwood anchor".to_string())
            })
            .transpose()?;
        let builder = Builder::new(
            *network,
            BlockHeight::from_u32(target_height),
            BuildConfig::Standard {
                sapling_anchor,
                orchard_anchor: None,
                ironwood_anchor,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        )
        .with_expiry_height(BlockHeight::from_u32(expiry_height));
        Ok::<_, String>(Box::new(V7Builder {
            builder,
            legacy_keys: TransparentSigningSet::new(),
            sapling_keys: vec![],
            orchard_keys: vec![],
        }))
    })
}

/// The `scriptSig` length in bytes of an input that spends a single-key coin under `scheme`
/// (ZIP 273 "Fees"; 7,858 bytes for Bonsai). C++ adds `PQ_INPUT_FIXED_SIZE` and the
/// `CompactSize` length prefix to obtain the full ZIP 317 input size (7,903 bytes).
pub(crate) fn pq_single_key_script_size(scheme: u8) -> Result<u64, String> {
    guard_result("wallet_v7::pq_single_key_script_size", || {
        let parameters = parameters(scheme)?;
        // A single-key body pushes the public key and ends with OP_CHECKPQSIG.
        let body_len = 1 + parameters.public_key_bytes() + 1;
        let push = |len: usize| {
            len + match len {
                0..=0x4b => 1,
                0x4c..=0xff => 2,
                _ => 3,
            }
        };
        let script_len = push(parameters.signature_bytes()) + push(body_len);
        Ok::<_, String>(script_len as u64)
    })
}

/// Builds the transaction, signs every input and returns its encoding.
///
/// `fee` is the whole fee; the inputs must pay exactly the outputs and the fee. An empty
/// `rng_seed` draws randomness from the system. A 32-byte seed makes the build
/// deterministic, for the fuzz entry point (decision wd-20).
#[allow(clippy::boxed_local)]
pub(crate) fn build_v7_wallet_tx(
    builder: Box<V7Builder>,
    fee: u64,
    rng_seed: &[u8],
) -> Result<Vec<u8>, String> {
    guard_result("wallet_v7::build", || builder.build(fee, rng_seed))
}

impl V7Builder {
    /// Adds a P2PKH coin, which the builder signs with `secret_key`. The coin's script
    /// must pay the compressed public key of the secret key.
    pub(crate) fn add_legacy_input(
        &mut self,
        secret_key: &[u8],
        txid: [u8; 32],
        index: u32,
        value: u64,
        script_pubkey: &[u8],
    ) -> Result<(), String> {
        guard_result("wallet_v7::Builder::add_legacy_input", || {
            let secret: Zeroizing<[u8; 32]> = Zeroizing::new(
                secret_key
                    .try_into()
                    .map_err(|_| "a secp256k1 secret key has 32 bytes".to_string())?,
            );
            let secret = secp256k1::SecretKey::from_secret_bytes(*secret)
                .map_err(|e| format!("invalid secp256k1 secret key: {e}"))?;
            let public_key = self.legacy_keys.add_key(secret);
            let coin = TxOut::new(
                zatoshis(value)?,
                Script(zcash_script::script::Code(script_pubkey.to_vec())),
            );
            self.builder
                .add_transparent_p2pkh_input(public_key, OutPoint::new(txid, index), coin)
                .map_err(|e| format!("cannot spend the legacy coin: {e}"))
        })
    }

    /// Adds a PQ input spending the coin at (`txid`, `n`), which commits to `commitment`
    /// under `scheme`. The signing key is the ZIP 333 key at `account` / `index` in `mode`,
    /// derived from `seed` on `network`. Common refuses the input unless the coin commits
    /// to the key's single-key body.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_pq_input(
        &mut self,
        network: &str,
        seed: &[u8],
        account: u32,
        index: u32,
        mode: u8,
        txid: [u8; 32],
        n: u32,
        value: u64,
        scheme: u8,
        commitment: [u8; 32],
    ) -> Result<(), String> {
        guard_result("wallet_v7::Builder::add_pq_input", || {
            let parameters = parameters(scheme)?;
            let material = wallet_pq_keys::key_material(
                network_type(network)?,
                seed,
                account,
                wallet_pq_keys::EXTERNAL_SCOPE,
                index,
                mode,
            )
            .map_err(|e| e.to_string())?;
            let key = SigningKey::from_seed(
                wallet_pq_keys::key_mode(mode).map_err(|e| e.to_string())?,
                &material,
            );
            let coin = PqTxOut::new(zatoshis(value)?, parameters, commitment);
            self.builder
                .add_transparent_pq_input::<Infallible>(key, OutPoint::new(txid, n), coin)
                .map_err(|e| format!("cannot spend the PQ coin: {e}"))
        })
    }

    /// Adds a Sapling note, encoded as `TransactionBuilder::AddSaplingSpend` encodes it.
    pub(crate) fn add_sapling_spend(
        &mut self,
        extsk: &[u8],
        recipient: [u8; 43],
        value: u64,
        rcm: [u8; 32],
        merkle_path: [u8; 1065],
    ) -> Result<(), String> {
        guard_result("wallet_v7::Builder::add_sapling_spend", || {
            let extsk = ExtendedSpendingKey::from_bytes(extsk)
                .map_err(|_| "invalid Sapling spending key".to_string())?;
            let recipient = sapling::PaymentAddress::from_bytes(&recipient)
                .ok_or_else(|| "invalid Sapling address".to_string())?;
            let rseed = de_ct(jubjub::Scalar::from_bytes(&rcm))
                .map(sapling::Rseed::BeforeZip212)
                .ok_or_else(|| "invalid Sapling rcm".to_string())?;
            let note = sapling::Note::from_parts(
                recipient,
                sapling::value::NoteValue::from_raw(value),
                rseed,
            );
            let merkle_path = merkle_path_from_slice(&merkle_path)
                .map_err(|e| format!("invalid Sapling Merkle path: {e}"))?;
            self.builder
                .add_sapling_spend::<Infallible>(
                    extsk.to_diversifiable_full_viewing_key().fvk().clone(),
                    note,
                    merkle_path,
                )
                .map_err(|e| format!("cannot spend the Sapling note: {e}"))?;
            self.sapling_keys.push(extsk);
            Ok::<_, String>(())
        })
    }

    /// Adds an Ironwood note. Takes ownership of `spend_info`, which
    /// `CWallet::GetOrchardSpendInfo` made, and signs with the Orchard spending key
    /// `spending_key` (32 bytes).
    ///
    /// # Safety
    ///
    /// `spend_info` must be a pointer that `orchard::SpendInfo` released, and nothing may
    /// use it after this call.
    pub(crate) unsafe fn add_ironwood_spend(
        &mut self,
        spend_info: *mut OrchardSpendInfoPtr,
        spending_key: &[u8],
    ) -> Result<(), String> {
        if spend_info.is_null() {
            return Err("null Ironwood spend".into());
        }
        // SAFETY: the caller passes a pointer from `Box::into_raw` of `OrchardSpendInfo`,
        // and gives up its ownership.
        let spend_info = unsafe { Box::from_raw(spend_info as *mut OrchardSpendInfo) };
        guard_result("wallet_v7::Builder::add_ironwood_spend", move || {
            let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(
                spending_key
                    .try_into()
                    .map_err(|_| "an Orchard spending key has 32 bytes".to_string())?,
            );
            let sk = Option::from(orchard::keys::SpendingKey::from_bytes(*bytes))
                .ok_or_else(|| "invalid Orchard spending key".to_string())?;
            let (fvk, note, merkle_path) = spend_info.into_parts();
            self.builder
                .add_ironwood_spend::<Infallible>(fvk, note, merkle_path)
                .map_err(|e| format!("cannot spend the Ironwood note: {e}"))?;
            self.orchard_keys
                .push(orchard::keys::SpendAuthorizingKey::from(&sk));
            Ok::<_, String>(())
        })
    }

    /// Pays `value` to the P2PKH (`kind` 0) or P2SH (`kind` 1) hash `hash`.
    pub(crate) fn add_legacy_output(
        &mut self,
        kind: u8,
        hash: [u8; 20],
        value: u64,
    ) -> Result<(), String> {
        guard_result("wallet_v7::Builder::add_legacy_output", || {
            let to = match kind {
                0 => TransparentAddress::PublicKeyHash(hash),
                1 => TransparentAddress::ScriptHash(hash),
                _ => return Err(format!("unknown legacy output kind {kind}")),
            };
            self.builder
                .add_transparent_output(&to, zatoshis(value)?)
                .map_err(|e| format!("cannot pay the legacy output: {e}"))
        })
    }

    /// Pays `value` to a format 0 PQ output that commits to `commitment` under `scheme`
    /// (ZIP 273 "Unified Address receiver"). An unknown scheme is refused.
    pub(crate) fn add_pq_output(
        &mut self,
        scheme: u8,
        commitment: [u8; 32],
        value: u64,
    ) -> Result<(), String> {
        guard_result("wallet_v7::Builder::add_pq_output", || {
            self.builder
                .add_transparent_pq_output::<Infallible>(
                    parameters(scheme)?,
                    &commitment,
                    zatoshis(value)?,
                )
                .map_err(|e| format!("cannot pay the PQ output: {e}"))
        })
    }

    /// Pays `value` to the Sapling address `to`.
    pub(crate) fn add_sapling_output(
        &mut self,
        ovk: [u8; 32],
        to: [u8; 43],
        value: u64,
        memo: [u8; 512],
    ) -> Result<(), String> {
        guard_result("wallet_v7::Builder::add_sapling_output", || {
            let to = sapling::PaymentAddress::from_bytes(&to)
                .ok_or_else(|| "invalid Sapling address".to_string())?;
            let memo = MemoBytes::from_bytes(&memo).map_err(|e| format!("invalid memo: {e}"))?;
            self.builder
                .add_sapling_output::<Infallible>(
                    Some(sapling::keys::OutgoingViewingKey(ovk)),
                    to,
                    zatoshis(value)?,
                    memo,
                )
                .map_err(|e| format!("cannot pay the Sapling output: {e}"))
        })
    }

    /// Pays `value` to the Orchard raw address `to` in the Ironwood pool.
    pub(crate) fn add_ironwood_output(
        &mut self,
        ovk: [u8; 32],
        to: [u8; 43],
        value: u64,
        memo: [u8; 512],
    ) -> Result<(), String> {
        guard_result("wallet_v7::Builder::add_ironwood_output", || {
            let to = Option::from(orchard::Address::from_raw_address_bytes(&to))
                .ok_or_else(|| "invalid Orchard address".to_string())?;
            let memo = MemoBytes::from_bytes(&memo).map_err(|e| format!("invalid memo: {e}"))?;
            self.builder
                .add_ironwood_output::<Infallible>(
                    Some(orchard::keys::OutgoingViewingKey::from(ovk)),
                    to,
                    zatoshis(value)?,
                    memo,
                )
                .map_err(|e| format!("cannot pay the Ironwood output: {e}"))
        })
    }

    fn build(self, fee: u64, rng_seed: &[u8]) -> Result<Vec<u8>, String> {
        let fee_rule = FeeRule::non_standard(zatoshis(fee)?);
        let prover = StaticTxProver;
        let result = match rng_seed.len() {
            0 => self.builder.build(
                &self.legacy_keys,
                &self.sapling_keys,
                &self.orchard_keys,
                UnwrapErr(SysRng),
                &prover,
                &prover,
                &fee_rule,
            ),
            32 => self.builder.build(
                &self.legacy_keys,
                &self.sapling_keys,
                &self.orchard_keys,
                StdRng::from_seed(rng_seed.try_into().expect("32 bytes")),
                &prover,
                &prover,
                &fee_rule,
            ),
            n => return Err(format!("the RNG seed has {n} bytes, not 0 or 32")),
        }
        .map_err(|e| format!("cannot build the v7 transaction: {e}"))?;
        let mut bytes = vec![];
        result
            .transaction()
            .write(&mut bytes)
            .map_err(|e| format!("cannot encode the v7 transaction: {e}"))?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use zcash_primitives::transaction::{Transaction, TxVersion};
    use zcash_protocol::consensus::BranchId;

    use transparent::pq::single_key;

    use crate::params::network;

    /// Regtest with every upgrade through NU8 at height 1.
    fn regtest() -> Box<Network> {
        network("regtest", 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1).unwrap()
    }

    /// Regtest with NU8 at `nu8`.
    fn regtest_nu8_at(nu8: i32) -> Box<Network> {
        network("regtest", 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, nu8).unwrap()
    }

    fn seed() -> Vec<u8> {
        (0..32).collect()
    }

    /// The wallet's key at `index` of account 0: its commitment.
    fn commitment(index: u32) -> [u8; 32] {
        let key = wallet_pq_keys::derive_pq_key("regtest", &seed(), 0, 0, index, 0).unwrap();
        single_key::commitment(ParameterSet::Bonsai, &key.public_key).unwrap()
    }

    fn pq_coin(index: u32, value: u64) -> PqTxOut {
        PqTxOut::new(
            Zatoshis::from_u64(value).unwrap(),
            ParameterSet::Bonsai,
            commitment(index),
        )
    }

    fn legacy_key() -> (Vec<u8>, TxOut) {
        let secret = [7u8; 32];
        let sk = secp256k1::SecretKey::from_secret_bytes(secret).unwrap();
        let pk = secp256k1::PublicKey::from_secret_key(&sk);
        let script = TransparentAddress::from_pubkey(&pk).script();
        (
            secret.to_vec(),
            TxOut::new(Zatoshis::from_u64(200_000).unwrap(), Script::from(script)),
        )
    }

    fn parse(bytes: &[u8]) -> Transaction {
        Transaction::read(bytes, BranchId::Nu8).expect("Common parses the transaction")
    }

    /// Checks the transaction as Zakura's verifier does: Common's local v7 rules, and every
    /// PQ input through `PreparedPqInputs::verify`. Returns the re-encoded bytes.
    fn check(bytes: &[u8], legacy_spent: &[TxOut], pq_spent: &[PqTxOut]) -> Transaction {
        let tx = parse(bytes);
        assert_eq!(tx.version(), TxVersion::V7);
        tx.check_v7_transaction_rules()
            .expect("Common's v7 transaction rules hold");
        let mut encoded = vec![];
        tx.write(&mut encoded).unwrap();
        assert_eq!(encoded, bytes, "Common re-encodes the bytes unchanged");
        if !pq_spent.is_empty() {
            let prepared = tx
                .prepare_pq_inputs(legacy_spent, pq_spent)
                .expect("the PQ inputs prepare");
            for index in 0..pq_spent.len() {
                prepared.verify(index).expect("the PQ input verifies");
            }
        }
        tx
    }

    fn add_pq(b: &mut V7Builder, index: u32, n: u32, value: u64) {
        b.add_pq_input(
            "regtest",
            &seed(),
            0,
            index,
            0,
            [index as u8 + 1; 32],
            n,
            value,
            1,
            commitment(index),
        )
        .unwrap();
    }

    #[test]
    fn mainnet_receiver_can_be_spent_from_seed_at_activation() {
        use zcash_address::unified::{pq_lookup, PqReceiver};
        use zcash_protocol::consensus::NetworkType;

        let main = network(
            "main", 347_500, 419_200, 653_600, 903_000, 1_046_400, 1_687_104, 2_726_400, 3_146_400,
            3_364_600, 3_428_143, 3_543_405, 3_685_000,
        )
        .unwrap();
        let seed: Vec<u8> = (0..64).collect();
        let key = wallet_pq_keys::derive_pq_key("main", &seed, 0, 0, 0, 0).unwrap();
        let commitment =
            wallet_pq_keys::pq_single_key_commitment(&key.public_key, &key.body).unwrap();
        let mut receiver = [0; 33];
        receiver[0] = ParameterSet::Bonsai.scheme();
        receiver[1..].copy_from_slice(&commitment);
        let address = pq_lookup::encode(NetworkType::Main, PqReceiver::from_bytes(receiver));
        let decoded = pq_lookup::parse(&address, NetworkType::Main).unwrap();
        assert_eq!(decoded.receiver().as_bytes(), &receiver);
        assert!(pq_lookup::parse(&address, NetworkType::Test).is_err());

        // Reconstruct the signing key from the seed and origin alone.
        let mut b = new_v7_wallet_builder(&main, 3_685_000, 3_685_120, &[], &[]).unwrap();
        b.add_pq_input("main", &seed, 0, 0, 0, [1; 32], 3, 100_000, 1, commitment)
            .unwrap();
        b.add_legacy_output(0, [9; 20], 90_000).unwrap();
        let bytes = build_v7_wallet_tx(b, 10_000, &[]).unwrap();
        let spent = PqTxOut::new(
            Zatoshis::from_u64(100_000).unwrap(),
            ParameterSet::Bonsai,
            commitment,
        );
        check(&bytes, &[], &[spent]);
    }

    /// case-187: one PQ coin pays a P2PKH address with PQ change to index 0. The input
    /// script is 7,858 bytes and the input 7,903, so ZIP 317 counts 10 actions.
    #[test]
    fn pq_coin_to_p2pkh_verifies() {
        let mut b = new_v7_wallet_builder(&regtest(), 10, 130, &[], &[]).unwrap();
        add_pq(&mut b, 0, 3, 100_000);
        b.add_legacy_output(0, [9; 20], 20_000).unwrap();
        b.add_pq_output(1, commitment(0), 70_000).unwrap();
        let bytes = build_v7_wallet_tx(b, 10_000, &[]).unwrap();
        let tx = check(&bytes, &[], &[pq_coin(0, 100_000)]);
        let parts = tx.pq_parts().unwrap();
        assert_eq!(parts.inputs().len(), 1);
        assert_eq!(parts.inputs()[0].sequence(), u32::MAX);
        assert_eq!(tx.lock_time(), 0);
        assert_eq!(tx.expiry_height(), BlockHeight::from_u32(130));
        assert_eq!(parts.outputs()[0].commitment(), &commitment(0));
        assert_eq!(pq_single_key_script_size(1).unwrap(), 7_858);
    }

    /// case-184 and case-190: legacy coins pay a PQ receiver, and a legacy coin and a PQ
    /// coin pay a P2PKH address. The legacy input signs the v7 variant 0 digest.
    #[test]
    fn legacy_and_pq_inputs_verify() {
        let (secret, coin) = legacy_key();
        let txid = [0x42; 32];

        let mut b = new_v7_wallet_builder(&regtest(), 10, 130, &[], &[]).unwrap();
        b.add_legacy_input(&secret, txid, 0, 200_000, &coin.script_pubkey().0 .0)
            .unwrap();
        b.add_pq_output(1, commitment(5), 150_000).unwrap();
        b.add_legacy_output(0, [3; 20], 45_000).unwrap();
        let bytes = build_v7_wallet_tx(b, 5_000, &[]).unwrap();
        let tx = check(&bytes, std::slice::from_ref(&coin), &[]);
        assert_eq!(tx.pq_parts().unwrap().outputs().len(), 1);

        let mut b = new_v7_wallet_builder(&regtest(), 10, 130, &[], &[]).unwrap();
        b.add_legacy_input(&secret, txid, 0, 200_000, &coin.script_pubkey().0 .0)
            .unwrap();
        add_pq(&mut b, 0, 1, 100_000);
        b.add_legacy_output(0, [3; 20], 240_000).unwrap();
        let bytes = build_v7_wallet_tx(b, 60_000, &[]).unwrap();
        check(&bytes, &[coin], &[pq_coin(0, 100_000)]);
    }

    /// case-192: four PQ coins of two keys merge into one PQ output.
    #[test]
    fn many_pq_inputs_verify() {
        let mut b = new_v7_wallet_builder(&regtest(), 10, 130, &[], &[]).unwrap();
        let mut spent = vec![];
        for i in 0..4 {
            add_pq(&mut b, i % 2, i, 10_000 + u64::from(i));
            spent.push(pq_coin(i % 2, 10_000 + u64::from(i)));
        }
        b.add_pq_output(1, commitment(0), 45).unwrap();
        let total: u64 = (0..4).map(|i| 10_000 + i).sum();
        let bytes = build_v7_wallet_tx(b, total - 45, &[]).unwrap();
        check(&bytes, &[], &spent);
    }

    /// The builder refuses a coin that commits to another key, an unknown scheme, and a
    /// transaction whose inputs do not pay exactly the outputs and the fee.
    #[test]
    fn refusals() {
        let mut b = new_v7_wallet_builder(&regtest(), 10, 130, &[], &[]).unwrap();
        assert!(b
            .add_pq_input(
                "regtest",
                &seed(),
                0,
                0,
                0,
                [1; 32],
                0,
                1_000,
                1,
                commitment(1)
            )
            .is_err());
        assert!(b.add_pq_output(7, commitment(0), 1_000).is_err());
        add_pq(&mut b, 0, 0, 100_000);
        b.add_legacy_output(0, [3; 20], 1_000).unwrap();
        assert!(build_v7_wallet_tx(b, 1_000, &[]).is_err());
    }

    /// case-200: before NU8 the target height has no v7 format, so Common refuses PQ parts.
    /// At NU8 the transaction states the NU8 branch.
    #[test]
    fn refuses_before_nu8() {
        let net = regtest_nu8_at(20);
        let mut b = new_v7_wallet_builder(&net, 19, 139, &[], &[]).unwrap();
        add_pq(&mut b, 0, 0, 100_000);
        b.add_legacy_output(0, [3; 20], 47_000).unwrap();
        assert!(build_v7_wallet_tx(b, 53_000, &[]).is_err());

        let mut b = new_v7_wallet_builder(&net, 20, 140, &[], &[]).unwrap();
        add_pq(&mut b, 0, 0, 100_000);
        b.add_legacy_output(0, [3; 20], 47_000).unwrap();
        let bytes = build_v7_wallet_tx(b, 53_000, &[]).unwrap();
        let tx = check(&bytes, &[], &[pq_coin(0, 100_000)]);
        assert_eq!(tx.consensus_branch_id(), BranchId::Nu8);
    }

    /// The builder honours the explicit expiry height passed from C++.
    #[test]
    fn respects_expiry_height() {
        let mut b = new_v7_wallet_builder(&regtest(), 10, 42, &[], &[]).unwrap();
        add_pq(&mut b, 0, 0, 100_000);
        b.add_legacy_output(0, [3; 20], 47_000).unwrap();
        let bytes = build_v7_wallet_tx(b, 53_000, &[5; 32]).unwrap();
        let tx = check(&bytes, &[], &[pq_coin(0, 100_000)]);
        assert_eq!(tx.expiry_height(), BlockHeight::from_u32(42));
    }

    /// One RNG seed gives one transaction, for the fuzz entry point.
    #[test]
    fn seeded_builds_repeat() {
        let one = || {
            let mut b = new_v7_wallet_builder(&regtest(), 10, 130, &[], &[]).unwrap();
            add_pq(&mut b, 0, 0, 100_000);
            b.add_legacy_output(0, [3; 20], 47_000).unwrap();
            build_v7_wallet_tx(b, 53_000, &[5; 32]).unwrap()
        };
        assert_eq!(one(), one());
    }
}
