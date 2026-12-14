/// FFI bridges between `zcashd`'s Rust and C++ code.
///
/// These are all collected into a single file because we can't use the same Rust type
/// across multiple bridges until https://github.com/dtolnay/cxx/issues/496 is closed.
///
/// The bridges that we leave separate are either standalone Rust code, or exporting C++
/// types to Rust (because we _can_ use the same C++ type across multiple bridges).
//
// This file can't use a module comment (`//! comment`) because it causes compilation issues in zcash_script.
use crate::{
    builder_ffi::shielded_signature_digest,
    bundlecache::init as bundlecache_init,
    ffi_guard::{test_only_arm_panic, test_only_disarm_panic, test_only_panic_in_guard},
    insight_ffi::{encode_pq_lookup, parse_pq_lookup},
    merkle_frontier::{new_orchard, orchard_empty_root, parse_orchard, Orchard, OrchardWallet},
    note_encryption::{
        try_sapling_note_decryption, try_sapling_output_recovery, DecryptedSaplingOutput,
    },
    orchard_bundle::{
        none_orchard_bundle, orchard_bundle_from_raw_box, parse_orchard_bundle, Action, Bundle,
    },
    orchard_ffi::{orchard_batch_validation_init, BatchValidator as OrchardBatchValidator},
    params::{branch_id, network, Network},
    sapling::{
        apply_sapling_bundle_signatures, build_sapling_bundle, finish_bundle_assembly,
        init_batch_validator as init_sapling_batch_validator, init_verifier, new_bundle_assembler,
        new_sapling_builder, none_sapling_bundle, parse_v4_sapling_components,
        parse_v4_sapling_output, parse_v4_sapling_spend, parse_v5_sapling_bundle,
        BatchValidator as SaplingBatchValidator, Bundle as SaplingBundle,
        BundleAssembler as SaplingBundleAssembler, Output, SaplingBuilder,
        SaplingUnauthorizedBundle, Spend, Verifier,
    },
    streams::{
        from_auto_file, from_blake2b_writer, from_buffered_file, from_data, from_hash_writer,
        from_size_computer, CppStream,
    },
    test_harness_ffi::{
        test_only_invalid_sapling_bundle, test_only_kat_public_key, test_only_kat_sign,
        test_only_replace_sapling_nullifier, test_only_replace_sapling_output_parts,
        test_only_v7_builder, test_only_v7_mutate, test_only_v7_pq_commitment,
        test_only_v7_pq_commitment_to, test_only_v7_pq_public_key, test_only_v7_pq_seed,
        test_only_v7_pq_sign, test_only_v7_pq_signing_context, test_only_v7_pq_verify,
        test_only_v7_set_script_sig, test_only_wallet_pq_sign, V7TestBuilder,
    },
    v7_ffi::{
        test_only_v7_signature_digests, v7_parse, v7_pq_sigops, v7_precompute, Precomputed, Tx,
    },
    wallet_pq_keys::{derive_pq_key, pq_single_key_commitment},
    wallet_scanner::{init_batch_scanner, BatchResult, BatchScanner},
    wallet_v7_builder::{
        build_v7_wallet_tx, new_v7_wallet_builder, pq_single_key_script_size, V7Builder,
    },
};

#[allow(clippy::needless_lifetimes)]
#[cxx::bridge]
pub(crate) mod ffi {
    extern "C++" {
        include!("hash.h");
        include!("streams.h");

        #[cxx_name = "RustDataStream"]
        type RustStream = crate::streams::ffi::RustStream;
        type CAutoFile = crate::streams::ffi::CAutoFile;
        type CBufferedFile = crate::streams::ffi::CBufferedFile;
        type CHashWriter = crate::streams::ffi::CHashWriter;
        type CBLAKE2bWriter = crate::streams::ffi::CBLAKE2bWriter;
        type CSizeComputer = crate::streams::ffi::CSizeComputer;
    }
    #[namespace = "stream"]
    extern "Rust" {
        type CppStream<'a>;

        fn from_data(stream: Pin<&mut RustStream>) -> Box<CppStream<'_>>;
        fn from_auto_file(file: Pin<&mut CAutoFile>) -> Box<CppStream<'_>>;
        fn from_buffered_file(file: Pin<&mut CBufferedFile>) -> Box<CppStream<'_>>;
        fn from_hash_writer(writer: Pin<&mut CHashWriter>) -> Box<CppStream<'_>>;
        fn from_blake2b_writer(writer: Pin<&mut CBLAKE2bWriter>) -> Box<CppStream<'_>>;
        fn from_size_computer(sc: Pin<&mut CSizeComputer>) -> Box<CppStream<'_>>;
    }

    #[namespace = "consensus"]
    extern "Rust" {
        type Network;

        #[allow(clippy::too_many_arguments)]
        fn network(
            network: &str,
            overwinter: i32,
            sapling: i32,
            blossom: i32,
            heartwood: i32,
            canopy: i32,
            nu5: i32,
            nu6: i32,
            nu6_1: i32,
            nu6_2: i32,
            nu6_3: i32,
            nu7: i32,
            nu8: i32,
        ) -> Result<Box<Network>>;
        fn branch_id(network: &Network, height: u32) -> u32;
    }

    #[cfg(not(test))]
    #[namespace = "libzcash"]
    unsafe extern "C++" {
        include!("zcash/cache.h");

        type BundleValidityCache;

        fn NewBundleValidityCache(kind: &str, bytes: usize) -> UniquePtr<BundleValidityCache>;
        fn insert(self: Pin<&mut BundleValidityCache>, entry: [u8; 32]);
        fn contains(&self, entry: &[u8; 32], erase: bool) -> bool;
    }
    #[namespace = "bundlecache"]
    extern "Rust" {
        #[rust_name = "bundlecache_init"]
        fn init(cache_bytes: usize);
    }

    #[namespace = "sapling"]
    extern "Rust" {
        type Spend;

        #[cxx_name = "parse_v4_spend"]
        fn parse_v4_sapling_spend(bytes: &[u8]) -> Result<Box<Spend>>;
        fn cv(self: &Spend) -> [u8; 32];
        fn anchor(self: &Spend) -> [u8; 32];
        fn nullifier(self: &Spend) -> [u8; 32];
        fn rk(self: &Spend) -> [u8; 32];
        fn zkproof(self: &Spend) -> [u8; 192];
        fn spend_auth_sig(self: &Spend) -> [u8; 64];

        type Output;

        #[cxx_name = "parse_v4_output"]
        fn parse_v4_sapling_output(bytes: &[u8]) -> Result<Box<Output>>;
        fn cv(self: &Output) -> [u8; 32];
        fn cmu(self: &Output) -> [u8; 32];
        fn ephemeral_key(self: &Output) -> [u8; 32];
        fn enc_ciphertext(self: &Output) -> [u8; 580];
        fn out_ciphertext(self: &Output) -> [u8; 80];
        fn zkproof(self: &Output) -> [u8; 192];
        fn serialize_v4(self: &Output, stream: &mut CppStream<'_>) -> Result<()>;

        #[cxx_name = "Bundle"]
        type SaplingBundle;

        #[cxx_name = "none_bundle"]
        fn none_sapling_bundle() -> Box<SaplingBundle>;
        fn box_clone(self: &SaplingBundle) -> Box<SaplingBundle>;
        #[cxx_name = "parse_v5_bundle"]
        fn parse_v5_sapling_bundle(stream: &mut CppStream<'_>) -> Result<Box<SaplingBundle>>;
        fn serialize_v4_components(
            self: &SaplingBundle,
            stream: &mut CppStream<'_>,
            has_sapling: bool,
        ) -> Result<()>;
        fn serialize_v5(self: &SaplingBundle, stream: &mut CppStream<'_>) -> Result<()>;
        fn recursive_dynamic_usage(self: &SaplingBundle) -> usize;
        fn is_present(self: &SaplingBundle) -> bool;
        fn spends(self: &SaplingBundle) -> Vec<Spend>;
        fn outputs(self: &SaplingBundle) -> Vec<Output>;
        fn num_spends(self: &SaplingBundle) -> usize;
        fn num_outputs(self: &SaplingBundle) -> usize;
        fn value_balance_zat(self: &SaplingBundle) -> i64;
        fn binding_sig(self: &SaplingBundle) -> [u8; 64];

        #[cxx_name = "test_only_invalid_bundle"]
        fn test_only_invalid_sapling_bundle(
            spends: usize,
            outputs: usize,
            value_balance: i64,
        ) -> Box<SaplingBundle>;
        #[cxx_name = "test_only_replace_nullifier"]
        fn test_only_replace_sapling_nullifier(
            bundle: &mut SaplingBundle,
            spend_index: usize,
            nullifier: [u8; 32],
        );
        #[cxx_name = "test_only_replace_output_parts"]
        fn test_only_replace_sapling_output_parts(
            bundle: &mut SaplingBundle,
            output_index: usize,
            cmu: [u8; 32],
            enc_ciphertext: [u8; 580],
            out_ciphertext: [u8; 80],
        );

        #[rust_name = "SaplingBundleAssembler"]
        type BundleAssembler;

        fn new_bundle_assembler() -> Box<SaplingBundleAssembler>;
        #[cxx_name = "parse_v4_components"]
        fn parse_v4_sapling_components(
            stream: &mut CppStream<'_>,
            has_sapling: bool,
        ) -> Result<Box<SaplingBundleAssembler>>;
        fn have_actions(self: &SaplingBundleAssembler) -> bool;
        fn finish_bundle_assembly(
            assembler: Box<SaplingBundleAssembler>,
            binding_sig: [u8; 64],
        ) -> Result<Box<SaplingBundle>>;

        #[cxx_name = "Builder"]
        type SaplingBuilder;

        #[cxx_name = "new_builder"]
        fn new_sapling_builder(
            network: &Network,
            height: u32,
            anchor: [u8; 32],
            coinbase: bool,
        ) -> Result<Box<SaplingBuilder>>;
        fn add_spend(
            self: &mut SaplingBuilder,
            extsk: &[u8],
            recipient: [u8; 43],
            value: u64,
            rcm: [u8; 32],
            merkle_path: [u8; 1065],
        ) -> Result<()>;
        fn add_recipient(
            self: &mut SaplingBuilder,
            ovk: [u8; 32],
            to: [u8; 43],
            value: u64,
            memo: [u8; 512],
        ) -> Result<()>;
        #[cxx_name = "build_bundle"]
        fn build_sapling_bundle(
            builder: Box<SaplingBuilder>,
        ) -> Result<Box<SaplingUnauthorizedBundle>>;

        #[cxx_name = "UnauthorizedBundle"]
        type SaplingUnauthorizedBundle;

        #[cxx_name = "apply_bundle_signatures"]
        fn apply_sapling_bundle_signatures(
            bundle: Box<SaplingUnauthorizedBundle>,
            sighash_bytes: [u8; 32],
        ) -> Result<Box<SaplingBundle>>;

        type Verifier;

        fn init_verifier() -> Box<Verifier>;
        #[allow(clippy::too_many_arguments)]
        fn check_spend(
            self: &mut Verifier,
            cv: &[u8; 32],
            anchor: &[u8; 32],
            nullifier: &[u8; 32],
            rk: &[u8; 32],
            zkproof: &[u8; 192], // GROTH_PROOF_SIZE
            spend_auth_sig: &[u8; 64],
            sighash_value: &[u8; 32],
        ) -> bool;
        fn check_output(
            self: &mut Verifier,
            cv: &[u8; 32],
            cm: &[u8; 32],
            ephemeral_key: &[u8; 32],
            zkproof: &[u8; 192], // GROTH_PROOF_SIZE
        ) -> bool;
        fn final_check(
            self: &Verifier,
            value_balance: i64,
            binding_sig: &[u8; 64],
            sighash_value: &[u8; 32],
        ) -> bool;

        #[cxx_name = "BatchValidator"]
        type SaplingBatchValidator;
        #[cxx_name = "init_batch_validator"]
        fn init_sapling_batch_validator(cache_store: bool) -> Box<SaplingBatchValidator>;
        fn check_bundle(
            self: &mut SaplingBatchValidator,
            bundle: Box<SaplingBundle>,
            sighash: [u8; 32],
        ) -> Result<bool>;
        fn validate(self: &mut SaplingBatchValidator) -> Result<bool>;
        fn check_bundle_digests(
            self: &mut SaplingBatchValidator,
            bundle: Box<SaplingBundle>,
            precomputed: &Precomputed,
        ) -> Result<bool>;
    }

    unsafe extern "C++" {
        include!("rust/orchard.h");
        type OrchardBundlePtr;
    }
    #[namespace = "orchard_bundle"]
    extern "Rust" {
        type Action;
        type Bundle;

        fn cv(self: &Action) -> [u8; 32];
        fn nullifier(self: &Action) -> [u8; 32];
        fn rk(self: &Action) -> [u8; 32];
        fn cmx(self: &Action) -> [u8; 32];
        fn ephemeral_key(self: &Action) -> [u8; 32];
        fn enc_ciphertext(self: &Action) -> [u8; 580];
        fn out_ciphertext(self: &Action) -> [u8; 80];
        fn spend_auth_sig(self: &Action) -> [u8; 64];

        #[rust_name = "none_orchard_bundle"]
        fn none() -> Box<Bundle>;
        #[rust_name = "orchard_bundle_from_raw_box"]
        unsafe fn from_raw_box(bundle: *mut OrchardBundlePtr) -> Box<Bundle>;
        fn box_clone(self: &Bundle) -> Box<Bundle>;
        #[rust_name = "parse_orchard_bundle"]
        fn parse(
            stream: &mut CppStream<'_>,
            consensus_branch_id: u32,
            format: BundleFormat,
        ) -> Result<Box<Bundle>>;
        fn serialize(self: &Bundle, stream: &mut CppStream<'_>, format: BundleFormat)
            -> Result<()>;
        fn as_ptr(self: &Bundle) -> *const OrchardBundlePtr;
        fn recursive_dynamic_usage(self: &Bundle) -> usize;
        fn is_present(self: &Bundle) -> bool;
        fn actions(self: &Bundle) -> Vec<Action>;
        fn num_actions(self: &Bundle) -> usize;
        fn enable_spends(self: &Bundle) -> bool;
        fn enable_outputs(self: &Bundle) -> bool;
        fn value_balance_zat(self: &Bundle) -> i64;
        fn anchor(self: &Bundle) -> [u8; 32];
        fn proof(self: &Bundle) -> Vec<u8>;
        fn binding_sig(self: &Bundle) -> [u8; 64];
        fn validate_action_encodings(self: &Bundle) -> Result<bool>;
        fn coinbase_outputs_are_valid(self: &Bundle) -> Result<bool>;
    }

    #[namespace = "orchard"]
    pub enum BundleFormat {
        /// The single Orchard bundle of a v5 (ZIP 225) transaction.
        V5,
        /// The Orchard bundle of a v6 (ZIP 248) transaction.
        V6Orchard,
        /// The Ironwood bundle of a v6 (ZIP 248) transaction.
        V6Ironwood,
    }

    #[namespace = "orchard"]
    #[cxx_name = "OrchardValuePool"]
    pub enum ValuePool {
        /// The Orchard value pool.
        Orchard,
        /// The Ironwood value pool.
        Ironwood,
    }

    #[namespace = "orchard"]
    pub enum ProtocolVersion {
        /// The original version of the protocol, used in Zcash prior to NU6.2, only instantiated for
        /// the Orchard value pool.
        ///
        /// Uses the historical unsound Orchard circuit. Cross-address transfers are permitted and
        /// notes use the V2 plaintext format. Used to reconstruct the historical verifying key and to
        /// parse/verify historical bundles, not to build new ones.
        InsecureV1,
        /// The version of the Orchard protocol used in Zcash for NU6.2, only instantiated for the
        /// Orchard value pool.
        ///
        /// Uses the post-NU6.2 fixed Orchard circuit. Cross-address transfers are permitted and notes
        /// use the V2 plaintext format.
        V2,
        /// The version of the Orchard protocol used in Zcash NU6.3, instantiated for both the Orchard
        /// and Ironwood value pools.
        ///
        /// Uses the post-NU6.3 circuit for both the Orchard and Ironwood value pools.
        ///
        /// For transactional bundles affecting the [`ValuePool::Orchard`] value pool,
        /// `enableCrossAddress = 0` is required by consensus, so cross-address transfers are
        /// prohibited and Orchard actions are disallowed in coinbase. Notes use V2 plaintexts.
        ///
        /// For transactional bundles affecting the [`ValuePool::Ironwood`] value pool, cross-address
        /// transfers are permitted and notes use V3 plaintexts.
        V3,
    }

    #[namespace = "orchard"]
    pub struct BundleVersion {
        value_pool: ValuePool,
        protocol_version: ProtocolVersion,
    }

    #[namespace = "orchard"]
    pub struct Flags {
        /// Flag denoting whether Orchard spends are enabled in the transaction.
        ///
        /// If `false`, spent notes within [`Action`]s in the transaction's [`Bundle`] are
        /// guaranteed to be dummy notes. If `true`, the spent notes may be either real or
        /// dummy notes.
        spends_enabled: bool,
        /// Flag denoting whether Orchard outputs are enabled in the transaction.
        ///
        /// If `false`, created notes within [`Action`]s in the transaction's [`Bundle`] are
        /// guaranteed to be dummy notes. If `true`, the created notes may be either real or
        /// dummy notes.
        outputs_enabled: bool,
        /// Flag denoting whether Orchard spends and outputs may use different expanded
        /// receivers.
        ///
        /// If `false`, every action's output is constrained to be addressed to the same
        /// expanded receiver as the note it spends; proving and verification must reject the
        /// bundle unless they use a circuit key that supports the restriction.
        cross_address_enabled: bool,
    }

    #[namespace = "orchard"]
    enum OrchardCircuitVersion {
        PostNu6_3,
        FixedPostNu6_2,
        InsecurePreNu6_2,
    }

    #[namespace = "orchard"]
    extern "Rust" {
        #[cxx_name = "BatchValidator"]
        type OrchardBatchValidator;
        #[cxx_name = "init_batch_validator"]
        fn orchard_batch_validation_init(
            cache_store: bool,
            circuit_version: OrchardCircuitVersion,
        ) -> Result<Box<OrchardBatchValidator>>;
        fn add_bundle(
            self: &mut OrchardBatchValidator,
            bundle: Box<Bundle>,
            sighash: [u8; 32],
        ) -> Result<()>;
        fn validate(self: &mut OrchardBatchValidator) -> Result<bool>;
        fn add_bundle_digests(
            self: &mut OrchardBatchValidator,
            bundle: Box<Bundle>,
            precomputed: &Precomputed,
            pool: ValuePool,
        ) -> Result<()>;
    }

    /// A post-quantum input of a v7 transaction's transparent bundle (ZIP 248 bundle
    /// type 0): the PQ output it spends and its sequence number. Its `scriptSig` stays in
    /// the Rust transaction, which verifies it; `script_size` is the script's length in
    /// bytes, which mempool policy and ZIP 317 read.
    #[namespace = "v7"]
    struct PqInput {
        prevout_hash: [u8; 32],
        prevout_n: u32,
        sequence: u32,
        script_size: u32,
    }

    /// A post-quantum output of a v7 transaction's transparent bundle. `script` holds the
    /// 34 raw bytes `format || scheme || commitment` that a PQ coin stores.
    #[namespace = "v7"]
    struct PqOutput {
        value: i64,
        script: [u8; 34],
    }

    /// One `mLockboxDeposits` entry of a v7 coinbase bundle.
    #[namespace = "v7"]
    struct LockboxDeposit {
        lockbox_id: u32,
        value: i64,
    }

    /// The rule of Common's `check_v7_transaction_rules` that a v7 transaction breaks, as
    /// `Tx::check_rules` returns it. `Valid` means that every rule holds. Each other value
    /// names one `TransactionRuleError` variant, and `Other` stands for a variant that a
    /// later Common adds. C++ maps each value to a reject reason (`src/main.cpp`).
    #[namespace = "v7"]
    #[repr(u32)]
    enum RuleCode {
        Valid = 0,
        CoinbaseFeeNegative = 1,
        FeePositive = 2,
        CoinbaseDeltaMismatch = 3,
        UnassignedLockbox = 4,
        CoinbaseExpiryMismatch = 5,
        CoinbaseOrchardActions = 6,
        CoinbaseSaplingOutputs = 7,
        NoSpendsOrOutputs = 8,
        OrchardBalanceNegative = 9,
        SaplingBalanceNegative = 10,
        NsmDeltaPositive = 11,
        TooManyInputs = 12,
        PqInputScriptTooLarge = 13,
        NullPrevout = 14,
        DuplicatePrevout = 15,
        TransparentOutputTotalTooLarge = 16,
        TransparentDeltaMismatch = 17,
        NoInputs = 18,
        NoOutputs = 19,
        Unbalanced = 20,
        Other = 21,
    }

    /// The fields of a v7 transaction that C++ copies into `V7Data`, beyond the legacy
    /// inputs and outputs that it copies into `vin` and `vout`.
    ///
    /// Each `*_delta` field is the `mValuePoolDeltas` entry of its bundle, or 0 for an
    /// absent entry. `block_height`, `block_subsidy` and `lockbox_deposits` come from the
    /// coinbase bundle, and are zero and empty when `is_coinbase` is false.
    #[namespace = "v7"]
    struct V7Shape {
        consensus_branch_id: u32,
        lock_time: u32,
        expiry_height: u32,
        is_coinbase: bool,
        pq_inputs: Vec<PqInput>,
        pq_outputs: Vec<PqOutput>,
        transparent_delta: i64,
        coinbase_delta: i64,
        sapling_delta: i64,
        orchard_delta: i64,
        ironwood_delta: i64,
        fee_delta: i64,
        nsm_delta: i64,
        block_height: u32,
        block_subsidy: i64,
        lockbox_deposits: Vec<LockboxDeposit>,
    }

    /// One `mValuePoolDeltas` entry of a v7 transaction: a bundle's nonzero change to the
    /// transparent transaction value pool.
    #[namespace = "v7"]
    struct ValuePoolDeltaEntry {
        bundle_type: u32,
        bundle_variant: u32,
        value: i64,
    }

    /// One signal of a miner's poll response in a v7 coinbase bundle.
    #[namespace = "v7"]
    struct MinerSignal {
        signal_code: u8,
        level_of_support: u8,
    }

    /// The `scriptSig` of one PQ input.
    #[namespace = "v7"]
    struct PqInputScript {
        script: Vec<u8>,
    }

    /// The fields of a v7 transaction that the verbose transaction RPCs show beyond
    /// `V7Shape`, as Zakura shows them (zakura #2921, #2814, #2910).
    ///
    /// `pq_input_scripts` and `pq_output_parameter_sets` follow the order of
    /// `V7Shape::pq_inputs` and `V7Shape::pq_outputs`. `value_pool_deltas` holds the
    /// `mValuePoolDeltas` entries in encoding order. The coinbase fields are empty for a
    /// transaction that is not a coinbase, and `poll_digest` is zero without a poll.
    #[namespace = "v7"]
    struct V7RpcFields {
        pq_input_scripts: Vec<PqInputScript>,
        pq_output_parameter_sets: Vec<String>,
        value_pool_deltas: Vec<ValuePoolDeltaEntry>,
        coinbase_data: Vec<u8>,
        has_miner_poll: bool,
        poll_digest: [u8; 16],
        miner_signals: Vec<MinerSignal>,
    }

    // The v7 transaction surface, implemented in `v7_ffi.rs`. Each function is a stub
    // that returns an error until its owning lane fills it in.
    #[namespace = "v7"]
    extern "Rust" {
        type Tx;
        type Precomputed;

        #[cxx_name = "parse"]
        fn v7_parse(header: u32, stream: &mut CppStream<'_>) -> Result<Box<Tx>>;
        fn write(self: &Tx, stream: &mut CppStream<'_>) -> Result<()>;
        fn box_clone(self: &Tx) -> Result<Box<Tx>>;
        fn recursive_dynamic_usage(self: &Tx) -> usize;
        fn shape(self: &Tx) -> Result<V7Shape>;
        fn rpc_fields(self: &Tx) -> Result<V7RpcFields>;
        fn legacy_transparent(self: &Tx) -> Result<Vec<u8>>;
        fn sapling_bundle(self: &Tx) -> Result<Box<SaplingBundle>>;
        fn orchard_bundle(self: &Tx) -> Result<Box<Bundle>>;
        fn ironwood_bundle(self: &Tx) -> Result<Box<Bundle>>;
        /// Returns a `RuleCode` value.
        fn check_rules(self: &Tx) -> Result<u32>;

        #[cxx_name = "precompute"]
        fn v7_precompute(tx: &Tx, legacy_spent: &[u8], pq_spent: &[u8])
            -> Result<Box<Precomputed>>;
        fn verify_legacy_input(
            self: &Precomputed,
            index: u32,
            script_sig: &[u8],
            script_pubkey: &[u8],
            lock_time: u32,
            is_final: bool,
        ) -> Result<u32>;
        fn verify_pq_input(self: &Precomputed, index: u32) -> Result<u32>;
        #[cxx_name = "pq_sigops"]
        fn v7_pq_sigops(tx: &Tx, pq_spent: &[u8]) -> Result<u32>;
    }

    /// One signature digest of a v7 transaction, with a label that names the signature
    /// (`v7_ffi.rs`, `test_only_v7_signature_digests`). Test-only.
    #[namespace = "v7_test"]
    struct V7TestDigest {
        label: String,
        digest: [u8; 32],
    }

    /// The 34-byte lookup key of a PQ address, `format || scheme || commitment`, which is
    /// the script of the PQ coins it names (`insight_ffi.rs`, nu8-338).
    #[namespace = "insight"]
    struct PqLookupKey {
        is_pq_address: bool,
        has_lock: bool,
        key: [u8; 34],
    }

    #[namespace = "insight"]
    extern "Rust" {
        fn parse_pq_lookup(network: &str, s: &str) -> Result<PqLookupKey>;
        fn encode_pq_lookup(network: &str, key: &[u8; 34]) -> Result<String>;
    }

    // Test-only v7 transaction builder (`test_harness_ffi.rs`).
    #[namespace = "v7_test"]
    extern "Rust" {
        type V7TestBuilder;

        #[cxx_name = "signature_digests"]
        fn test_only_v7_signature_digests(precomputed: &Precomputed) -> Result<Vec<V7TestDigest>>;

        #[cxx_name = "new_builder"]
        fn test_only_v7_builder() -> Box<V7TestBuilder>;
        #[cxx_name = "pq_commitment"]
        fn test_only_v7_pq_commitment(index: u32) -> [u8; 32];
        #[cxx_name = "mutate"]
        fn test_only_v7_mutate(tx: &[u8], from: &[u8], to: &[u8]) -> Result<Vec<u8>>;
        #[cxx_name = "set_script_sig"]
        fn test_only_v7_set_script_sig(
            tx: &[u8],
            pq: bool,
            index: u32,
            script_sig: &[u8],
        ) -> Result<Vec<u8>>;

        #[cxx_name = "kat_public_key"]
        fn test_only_kat_public_key() -> Vec<u8>;
        #[cxx_name = "kat_sign"]
        fn test_only_kat_sign(message: &[u8], context: &[u8]) -> Result<Vec<u8>>;
        // Bonsai test keys and PQ scripts.
        #[cxx_name = "pq_seed"]
        fn test_only_v7_pq_seed(index: u32) -> [u8; 60];
        #[cxx_name = "pq_public_key"]
        fn test_only_v7_pq_public_key(seed: &[u8], custody: bool) -> Result<[u8; 40]>;
        #[cxx_name = "pq_sign"]
        fn test_only_v7_pq_sign(
            seed: &[u8],
            custody: bool,
            message: &[u8],
            context: &[u8],
        ) -> Result<Vec<u8>>;
        #[cxx_name = "pq_verify"]
        fn test_only_v7_pq_verify(
            public_key: &[u8],
            message: &[u8],
            context: &[u8],
            signature: &[u8],
        ) -> bool;
        #[cxx_name = "pq_signing_context"]
        fn test_only_v7_pq_signing_context() -> Vec<u8>;
        #[cxx_name = "pq_commitment_to"]
        fn test_only_v7_pq_commitment_to(body: &[u8]) -> [u8; 32];
        #[cxx_name = "wallet_pq_sign"]
        fn test_only_wallet_pq_sign(
            network: &str,
            seed: &[u8],
            account: u32,
            index: u32,
            mode: u8,
            message: &[u8],
        ) -> Result<Vec<u8>>;

        fn set_header(self: &mut V7TestBuilder, consensus_branch_id: u32, expiry_height: u32);
        fn set_lock_time(self: &mut V7TestBuilder, lock_time: u32);
        fn add_legacy_input(
            self: &mut V7TestBuilder,
            prevout_hash: [u8; 32],
            prevout_n: u32,
            script_sig: &[u8],
            sequence: u32,
            coin_value: u64,
        );
        fn add_legacy_output(self: &mut V7TestBuilder, value: u64, script_pubkey: &[u8]);
        fn add_pq_input(
            self: &mut V7TestBuilder,
            prevout_hash: [u8; 32],
            prevout_n: u32,
            script_sig: &[u8],
            sequence: u32,
            coin_value: u64,
        );
        fn add_pq_output(self: &mut V7TestBuilder, value: u64, commitment: [u8; 32]);
        fn set_fee(self: &mut V7TestBuilder, fee: u64);
        fn set_zip233_amount(self: &mut V7TestBuilder, amount: u64);
        fn set_sapling(self: &mut V7TestBuilder, spends: usize, outputs: usize, value_balance: i64);
        fn set_orchard(self: &mut V7TestBuilder, actions: usize, value_balance: i64);
        fn set_ironwood(self: &mut V7TestBuilder, actions: usize, value_balance: i64);
        fn set_ironwood_outputs(self: &mut V7TestBuilder, values: &[u64], recoverable: bool);
        fn set_signed_sapling_outputs(
            self: &mut V7TestBuilder,
            outputs: usize,
            value: u64,
            legacy_spent: &[u8],
            pq_spent: &[u8],
        );
        fn set_signed_sapling(
            self: &mut V7TestBuilder,
            spends: usize,
            spend_value: u64,
            outputs: usize,
            output_value: u64,
            legacy_spent: &[u8],
            pq_spent: &[u8],
        );
        fn set_signed_orchard(
            self: &mut V7TestBuilder,
            outputs: usize,
            value: u64,
            legacy_spent: &[u8],
            pq_spent: &[u8],
        );
        fn set_signed_ironwood(
            self: &mut V7TestBuilder,
            outputs: usize,
            value: u64,
            legacy_spent: &[u8],
            pq_spent: &[u8],
        );
        fn set_bundle_flags(self: &mut V7TestBuilder, bundle_type: u32, flags: u8);
        fn set_coinbase(
            self: &mut V7TestBuilder,
            block_height: u32,
            block_subsidy: u64,
            deposit_ids: &[u32],
            deposit_values: &[u64],
            fees: u64,
            coinbase_data: &[u8],
        );
        fn set_miner_poll(
            self: &mut V7TestBuilder,
            poll_digest: [u8; 16],
            signal_codes: &[u8],
            levels_of_support: &[u8],
        );
        fn set_delta(self: &mut V7TestBuilder, bundle_type: u32, value: i64);
        fn copy_shielded_bundles(self: &mut V7TestBuilder, tx: &[u8]) -> Result<()>;
        fn build(self: &V7TestBuilder) -> Result<Vec<u8>>;
    }

    // Test-only hooks for the bridge panic guard (decision D-16).
    #[namespace = "ffi_guard"]
    extern "Rust" {
        fn test_only_arm_panic(entry: &str);
        fn test_only_disarm_panic();
        fn test_only_panic_in_guard() -> Result<()>;
    }

    #[namespace = "merkle_frontier"]
    struct OrchardAppendResult {
        has_subtree_boundary: bool,
        completed_subtree_root: [u8; 32],
    }

    #[namespace = "merkle_frontier"]
    extern "Rust" {
        type Orchard;
        type OrchardWallet;

        fn orchard_empty_root() -> [u8; 32];
        fn new_orchard() -> Box<Orchard>;
        fn box_clone(self: &Orchard) -> Box<Orchard>;
        fn parse_orchard(reader: &mut CppStream<'_>) -> Result<Box<Orchard>>;
        fn serialize(self: &Orchard, writer: &mut CppStream<'_>) -> Result<()>;
        fn serialize_legacy(self: &Orchard, writer: &mut CppStream<'_>) -> Result<()>;
        fn dynamic_memory_usage(self: &Orchard) -> usize;
        fn root(self: &Orchard) -> [u8; 32];
        fn size(self: &Orchard) -> u64;
        fn append_bundle(self: &mut Orchard, bundle: &Bundle) -> Result<OrchardAppendResult>;
        unsafe fn init_wallet(self: &Orchard, wallet: *mut OrchardWallet) -> bool;
    }

    unsafe extern "C++" {
        include!("rust/builder.h");
        type OrchardUnauthorizedBundlePtr;
        type OrchardSpendInfoPtr;
    }
    #[namespace = "builder"]
    extern "Rust" {
        unsafe fn shielded_signature_digest(
            consensus_branch_id: u32,
            tx_bytes: &[u8],
            all_prev_outputs: &[u8],
            sapling_bundle: &SaplingUnauthorizedBundle,
            orchard_bundle: *const OrchardUnauthorizedBundlePtr,
        ) -> Result<[u8; 32]>;
    }

    #[namespace = "wallet"]
    struct SaplingDecryptionResult {
        txid: [u8; 32],
        output: u32,
        ivk: [u8; 32],
        diversifier: [u8; 11],
        pk_d: [u8; 32],
    }

    #[namespace = "wallet"]
    pub(crate) struct SaplingShieldedOutput {
        cv: [u8; 32],
        cmu: [u8; 32],
        ephemeral_key: [u8; 32],
        enc_ciphertext: [u8; 580],
        out_ciphertext: [u8; 80],
    }

    #[namespace = "wallet"]
    extern "Rust" {
        fn try_sapling_note_decryption(
            network: &Network,
            height: u32,
            raw_ivk: &[u8; 32],
            output: SaplingShieldedOutput,
        ) -> Result<Box<DecryptedSaplingOutput>>;
        fn try_sapling_output_recovery(
            network: &Network,
            height: u32,
            ovk: [u8; 32],
            output: SaplingShieldedOutput,
        ) -> Result<Box<DecryptedSaplingOutput>>;

        type DecryptedSaplingOutput;
        fn note_value(self: &DecryptedSaplingOutput) -> u64;
        fn note_rseed(self: &DecryptedSaplingOutput) -> [u8; 32];
        fn zip_212_enabled(self: &DecryptedSaplingOutput) -> bool;
        fn recipient_d(self: &DecryptedSaplingOutput) -> [u8; 11];
        fn recipient_pk_d(self: &DecryptedSaplingOutput) -> [u8; 32];
        fn memo(self: &DecryptedSaplingOutput) -> [u8; 512];

        type BatchScanner;
        type BatchResult;

        fn init_batch_scanner(
            network: &Network,
            sapling_ivks: &[[u8; 32]],
        ) -> Result<Box<BatchScanner>>;
        fn add_transaction(
            self: &mut BatchScanner,
            block_tag: [u8; 32],
            tx_bytes: &[u8],
            height: u32,
        ) -> Result<()>;
        fn flush(self: &mut BatchScanner);
        fn collect_results(
            self: &mut BatchScanner,
            block_tag: [u8; 32],
            txid: [u8; 32],
        ) -> Box<BatchResult>;

        fn get_sapling(self: &BatchResult) -> Vec<SaplingDecryptionResult>;
    }

    // The wallet's v7 builder over Common's `Builder` (`wallet_v7_builder.rs`, wd-9).
    #[namespace = "wallet_v7"]
    extern "Rust" {
        #[cxx_name = "Builder"]
        type V7Builder;

        /// Starts a v7 transaction for the block at `target_height` with `expiry_height`.
        /// An empty anchor leaves out that pool.
        #[cxx_name = "new_builder"]
        fn new_v7_wallet_builder(
            network: &Network,
            target_height: u32,
            expiry_height: u32,
            sapling_anchor: &[u8],
            ironwood_anchor: &[u8],
        ) -> Result<Box<V7Builder>>;
        /// The single-key `scriptSig` length in bytes for `scheme` (7,858 bytes for Bonsai).
        fn pq_single_key_script_size(scheme: u8) -> Result<u64>;
        fn add_legacy_input(
            self: &mut V7Builder,
            secret_key: &[u8],
            txid: [u8; 32],
            index: u32,
            value: u64,
            script_pubkey: &[u8],
        ) -> Result<()>;
        #[allow(clippy::too_many_arguments)]
        fn add_pq_input(
            self: &mut V7Builder,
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
        ) -> Result<()>;
        fn add_sapling_spend(
            self: &mut V7Builder,
            extsk: &[u8],
            recipient: [u8; 43],
            value: u64,
            rcm: [u8; 32],
            merkle_path: [u8; 1065],
        ) -> Result<()>;
        unsafe fn add_ironwood_spend(
            self: &mut V7Builder,
            spend_info: *mut OrchardSpendInfoPtr,
            spending_key: &[u8],
        ) -> Result<()>;
        fn add_legacy_output(
            self: &mut V7Builder,
            kind: u8,
            hash: [u8; 20],
            value: u64,
        ) -> Result<()>;
        fn add_pq_output(
            self: &mut V7Builder,
            scheme: u8,
            commitment: [u8; 32],
            value: u64,
        ) -> Result<()>;
        fn add_sapling_output(
            self: &mut V7Builder,
            ovk: [u8; 32],
            to: [u8; 43],
            value: u64,
            memo: [u8; 512],
        ) -> Result<()>;
        fn add_ironwood_output(
            self: &mut V7Builder,
            ovk: [u8; 32],
            to: [u8; 43],
            value: u64,
            memo: [u8; 512],
        ) -> Result<()>;
        /// Builds, signs and encodes the transaction. An empty `rng_seed` uses system
        /// randomness; 32 bytes make the build deterministic.
        #[cxx_name = "build"]
        fn build_v7_wallet_tx(
            builder: Box<V7Builder>,
            fee: u64,
            rng_seed: &[u8],
        ) -> Result<Vec<u8>>;
    }

    /// A ZIP 333 post-quantum key: its Bonsai public key and its single-key body. The
    /// secrets stay in Rust.
    #[namespace = "wallet_pq"]
    struct PqDerivedKey {
        public_key: [u8; 40],
        body: Vec<u8>,
    }

    #[namespace = "wallet_pq"]
    extern "Rust" {
        /// Derives the ZIP 333 key at `333' / coin_type' / account' / scope' /
        /// index'[1, mode]`. `network` is "main", "test" or "regtest". Refuses Mainnet,
        /// scope 1, an index or account at or above 2^31, a mode other than 0 or 1, and a
        /// seed outside 32 to 252 bytes.
        fn derive_pq_key(
            network: &str,
            seed: &[u8],
            account: u32,
            scope: u32,
            index: u32,
            mode: u8,
        ) -> Result<PqDerivedKey>;

        /// Returns the commitment of `body` if it is the single-key body of `public_key`
        /// and `zcash_script::pq::check_body` accepts it.
        fn pq_single_key_commitment(public_key: &[u8], body: &[u8]) -> Result<[u8; 32]>;
    }
}
