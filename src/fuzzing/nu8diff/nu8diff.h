/* Copyright (c) 2026 The Zcash developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://www.opensource.org/licenses/mit-license.php .
 */

/*
 * libzcashd_nu8diff.so: zcashd-compat's consensus and policy checks as a C ABI.
 *
 * A Rust libFuzzer harness (pq-fuzz `harnesses/nu8x`) loads this library beside Zakura
 * and Common, and runs one fuzz input through all three in one process. The library is
 * test-only: `./configure --enable-nu8diff` builds it, and no release ships it.
 *
 * Conventions:
 *
 * - Every export catches every C++ exception and every Rust panic, never aborts, and
 *   returns a `nu8diff_stage`. It also writes that stage to the `stage` field of its
 *   result.
 * - Call `nu8diff_init` before any other export except `nu8diff_abi_version`. An export
 *   called before it returns `NU8DIFF_STAGE_BAD_ARGUMENT`.
 * - Integers are little-endian. A 32-byte hash is in zcashd's `uint256` byte order,
 *   which is the order on the wire and in Common's `TxId`. The hex that RPCs show is
 *   that order reversed.
 * - The library is not thread-safe. Call it from one thread at a time.
 * - A pointer that a result returns stays valid until the next call of the same export,
 *   except that `nu8diff_coins_reset`, `nu8diff_coins_apply`, and `nu8diff_coins_undo`
 *   share one report buffer: a `coins` pointer they return stays valid only until the
 *   next call to any `nu8diff_coins_*` export.
 * - The library keeps zcashd-compat's signature and bundle caches across calls, as a
 *   node does, so that a wrong cache key shows up on a later input.
 *
 * The coin list layout, used by `nu8diff_check_inputs`, `nu8diff_sigops`, the coins
 * exports, and `nu8diff_wallet_build`:
 *
 *     coin list := count:u32 || coin * count
 *     coin      := txid:[32] || index:u32 || kind:u8 || is_coinbase:u8 || height:u32
 *                  || value:i64 || script_len:u32 || script:[script_len]
 *
 * `value` must be in [0, MAX_MONEY] and `height` at most INT32_MAX, as for any coin a
 * node holds. `kind` is a `nu8diff_coin_kind`. A legacy coin's `script` is its scriptPubKey. A PQ
 * coin's `script` is the 34 bytes `format || scheme || commitment`, and its `index` is
 * `n + j`, where `n` counts the legacy outputs of its transaction and `j` is its place
 * among the PQ outputs (decision D-10 A). All coins with one `txid` must share `height`
 * and `is_coinbase`. Every legacy index must precede every PQ index for that `txid`.
 */

#ifndef ZCASH_FUZZING_NU8DIFF_NU8DIFF_H
#define ZCASH_FUZZING_NU8DIFF_NU8DIFF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The ABI version. A change to any declaration in this header increments it. */
#define NU8DIFF_ABI_VERSION 1

/** The size of every `reason` buffer, including its terminating NUL. */
#define NU8DIFF_REASON_SIZE 256

/** How far an export got, and why it stopped. */
enum nu8diff_stage {
    /** Every check that the export runs passed. */
    NU8DIFF_STAGE_OK = 0,
    /** The input bytes did not deserialize, or left trailing bytes. */
    NU8DIFF_STAGE_PARSE = 1,
    /** A context-free check rejected the input: `CheckTransactionWithoutProofVerification`
     *  or `CheckBlock`. */
    NU8DIFF_STAGE_CONTEXT_FREE = 2,
    /** A contextual check rejected the input: `ContextualCheckTransaction` or
     *  `ContextualCheckBlock`. */
    NU8DIFF_STAGE_CONTEXTUAL = 3,
    /** An input check rejected the transaction: a missing or spent input, or
     *  `Consensus::CheckTxInputs`. */
    NU8DIFF_STAGE_INPUTS = 4,
    /** A script check of `ContextualCheckInputs` rejected the transaction. */
    NU8DIFF_STAGE_SCRIPTS = 5,
    /** `IsFinalTx` rejected the transaction's lock time. */
    NU8DIFF_STAGE_LOCK_TIME = 6,
    /** `IsStandardTx` rejected the transaction. */
    NU8DIFF_STAGE_POLICY = 7,
    /** A Rust bridge entry point returned an error. */
    NU8DIFF_STAGE_BRIDGE = 8,
    /** The caller passed a null pointer, an unknown enum value, malformed coins, or
     *  called an export before `nu8diff_init`. */
    NU8DIFF_STAGE_BAD_ARGUMENT = 9,
    /** The export's callee has not landed in zcashd-compat yet. `reason` names the lane
     *  that fills it. */
    NU8DIFF_STAGE_UNAVAILABLE = 10,
    /** A C++ exception that no check expects escaped. This is a zcashd-compat finding. */
    NU8DIFF_STAGE_EXCEPTION = 11,
    /** The Rust bridge caught a panic (decision D-16). A node keeps the block retryable;
     *  this is a finding in zcashd-compat's Rust or in Common. */
    NU8DIFF_STAGE_FATAL = 12,
};

/** The networks that `nu8diff_init` selects. */
enum nu8diff_network {
    NU8DIFF_NETWORK_MAINNET = 0,
    NU8DIFF_NETWORK_TESTNET = 1,
    NU8DIFF_NETWORK_REGTEST = 2,
};

/** Network upgrade indices, equal to zcashd's `Consensus::UpgradeIndex`. */
enum nu8diff_upgrade {
    NU8DIFF_UPGRADE_OVERWINTER = 2,
    NU8DIFF_UPGRADE_SAPLING = 3,
    NU8DIFF_UPGRADE_BLOSSOM = 4,
    NU8DIFF_UPGRADE_HEARTWOOD = 5,
    NU8DIFF_UPGRADE_CANOPY = 6,
    NU8DIFF_UPGRADE_NU5 = 7,
    NU8DIFF_UPGRADE_NU6 = 8,
    NU8DIFF_UPGRADE_NU6_1 = 9,
    NU8DIFF_UPGRADE_NU6_2 = 10,
    NU8DIFF_UPGRADE_NU6_3 = 11,
    NU8DIFF_UPGRADE_NU7 = 12,
    NU8DIFF_UPGRADE_NU8 = 13,
    /** One past the last index. */
    NU8DIFF_UPGRADE_COUNT = 14,
};

/** An activation height that keeps the network's default. */
#define NU8DIFF_HEIGHT_DEFAULT INT32_MIN
/** An activation height that never activates (zcashd's `NO_ACTIVATION_HEIGHT`). */
#define NU8DIFF_HEIGHT_NEVER (-1)

/** The kind of a coin in a coin list. */
enum nu8diff_coin_kind {
    /** A legacy transparent output, spent by a script. */
    NU8DIFF_COIN_LEGACY = 0,
    /** A PQ output (ZIP 248 v7), stored at `n + j` (decision D-10 A). */
    NU8DIFF_COIN_PQ = 1,
};

/** The flags that `nu8diff_check_inputs` checks scripts under. */
enum nu8diff_mode {
    /** The consensus flags of `ConnectBlock`. */
    NU8DIFF_MODE_BLOCK = 0,
    /** The flags of `AcceptToMemoryPool`: `MEMPOOL_SCRIPT_VERIFY_FLAGS`, which are the
     *  consensus flags (mempool-1, mp-5). */
    NU8DIFF_MODE_MEMPOOL = 1,
};

/**
 * The verdict of a transaction or block export. Each export fills the fields its
 * comment names and zeroes the rest.
 */
typedef struct nu8diff_verdict {
    /** The `nu8diff_stage` that the export returned. */
    int32_t stage;
    /** The DoS score of the rejecting `CValidationState`, or 0. */
    int32_t dos;
    /** The reject code of the rejecting `CValidationState` (`REJECT_INVALID` is 0x10),
     *  or 0. */
    uint32_t reject_code;
    /** The reject reason, or the error text of a parse, bridge, or exception stage.
     *  NUL-terminated and truncated to fit. */
    char reason[NU8DIFF_REASON_SIZE];

    /** Every transaction export: `GetHash()`, the ZIP 244 txid for v5 and later. */
    uint8_t txid[32];
    /** Every transaction export: `GetAuthDigest()`. Before v5 it is ZIP 244's
     *  placeholder, 32 bytes of 0xFF. */
    uint8_t auth_digest[32];
    /** Every transaction export: `GetWTxId()`, the 64 bytes `txid || auth_digest` (ZIP
     *  239). */
    uint8_t wtxid[64];
    /** Every transaction export: `nVersion`, without the overwintered bit. */
    int32_t version;
    /** Every transaction export: `nVersionGroupId`. */
    uint32_t version_group_id;
    /** Every transaction export: the serialized size in bytes. */
    uint32_t size;
    /** Every transaction export: 1 for a coinbase, else 0. */
    uint32_t is_coinbase;
    /** Every transaction export: the number of legacy transparent inputs. */
    uint32_t legacy_inputs;
    /** Every transaction export: `nLegacyOutputs`, the number of legacy transparent
     *  outputs. Before v7 every output is legacy. */
    uint32_t legacy_outputs;
    /** Every transaction export: the number of PQ inputs. Zero before v7. */
    uint32_t pq_inputs;
    /** Every transaction export: the number of PQ outputs. Zero before v7. */
    uint32_t pq_outputs;

    /** `nu8diff_check_inputs`: the value of the inputs less the value of the outputs. */
    int64_t fee;

    /** `nu8diff_sigops`: `GetLegacySigOpCount`. */
    uint32_t legacy_sigops;
    /** `nu8diff_sigops`: `GetP2SHSigOpCount` over the given coins. */
    uint32_t p2sh_sigops;
    /** `nu8diff_sigops`: `v7::pq_sigops`, 0 before v7. */
    uint32_t pq_sigops;

    /** `nu8diff_policy`: the number of legacy and PQ outputs below their dust thresholds. */
    uint32_t dust_outputs;
    /** `nu8diff_policy`: `CTransaction::GetLogicalActionCount()` (ZIP 317). */
    uint32_t logical_actions;
    /** `nu8diff_policy`: ZIP 317 unpaid actions at the given fee, as the mempool counts
     *  them (`CTxMemPoolEntry::GetUnpaidActionCount`). */
    uint32_t unpaid_actions;
    /** `nu8diff_policy`: `CTransaction::GetMempoolConventionalFee()`, at the mempool's
     *  400 zatoshis per action (mp-3). */
    int64_t conventional_fee;

    /** `nu8diff_parse_tx`: the re-serialization; NULL elsewhere. */
    const uint8_t* bytes;
    /** The length of `bytes`. */
    size_t bytes_len;
} nu8diff_verdict;

/** The UTXO set after a coins export. */
typedef struct nu8diff_coins_result {
    /** The `nu8diff_stage` that the export returned. */
    int32_t stage;
    /** The number of applied transactions that `nu8diff_coins_undo` can undo. */
    uint32_t undo_depth;
    /** Why the export stopped, or empty. */
    char reason[NU8DIFF_REASON_SIZE];
    /** Every spendable outpoint, read back from the flushed database, as a coin list
     *  sorted by txid and index. Valid until the next call to any `nu8diff_coins_*`
     *  export. */
    const uint8_t* coins;
    /** The length of `coins`. */
    size_t coins_len;
} nu8diff_coins_result;

/**
 * The synthetic chain that `nu8diff_check_block` checks a block against. The library
 * builds up to 11 parent block indices from it. `ContextualCheckBlock` reads only their
 * heights today: it checks lock times against the block's own time, and it reads no
 * history root. The times and the history root are there for checks that need the
 * parents, such as the median time past or the NU5 block commitments.
 */
typedef struct nu8diff_block_context {
    /** The height of the block to check. */
    int32_t height;
    /** The number of entries of `prev_times` to use, at most 11. */
    uint32_t prev_time_count;
    /** The times of the blocks before it, newest first: `prev_times[0]` is the parent. */
    uint32_t prev_times[11];
    /** The parent's `hashChainHistoryRoot`. */
    uint8_t history_root[32];
} nu8diff_block_context;

/** `BuildWalletTransactionForFuzz`'s result (`im-wallet-4`, case-218). */
enum nu8diff_wallet_status {
    /** The wallet built a transaction. */
    NU8DIFF_WALLET_BUILT = 0,
    /** The wallet refused the request; `reason` holds its refusal text. */
    NU8DIFF_WALLET_REFUSED = 1,
    /** The request bytes did not decode; `reason` holds the error. */
    NU8DIFF_WALLET_MALFORMED = 2,
};

/** The result of `nu8diff_wallet_build`. */
typedef struct nu8diff_wallet_result {
    /** The `nu8diff_stage`: OK when the builder returned, whatever its status. */
    int32_t stage;
    /** The `nu8diff_wallet_status`, valid when `stage` is OK. */
    int32_t status;
    /** The `nu8diff_network` that the request ran on. */
    uint32_t network;
    /** The height of the next block, which the transaction targets. */
    uint32_t next_height;
    /** The Sapling anchor that the build used, or all zeroes. */
    uint8_t sapling_anchor[32];
    /** The Ironwood anchor that the build used, or all zeroes. */
    uint8_t ironwood_anchor[32];
    /** The refusal or error text, or empty. */
    char reason[NU8DIFF_REASON_SIZE];
    /** The built transaction, or NULL. */
    const uint8_t* tx;
    /** The length of `tx`. */
    size_t tx_len;
    /** Every coin that the request held, as a coin list, so that a verifier needs no
     *  request decoder (oracle W). */
    const uint8_t* coins;
    /** The length of `coins`. */
    size_t coins_len;
} nu8diff_wallet_result;

/** The Rust bridge entry points that `nu8diff_bridge_call` reaches (case-181). */
enum nu8diff_bridge_entry {
    /** `mmr::hash_node`. Input: branch ID u32, then node bytes. */
    NU8DIFF_BRIDGE_MMR_HASH_NODE = 0,
    /** `mmr::append`. Input: branch ID u32, tree length u32, node count u8, that many
     *  index u32 and 326-byte entries, then the new node bytes. */
    NU8DIFF_BRIDGE_MMR_APPEND = 1,
    /** `mmr::remove`. Input: branch ID u32, tree length u32, node count u8, that many
     *  index u32 and 326-byte entries, then the peak count u32. */
    NU8DIFF_BRIDGE_MMR_REMOVE = 2,
    /** `zcash_transaction_digests`. Input: a serialized transaction. */
    NU8DIFF_BRIDGE_TRANSACTION_DIGESTS = 3,
    /** `sapling::parse_v4_spend`. Input: the spend bytes. */
    NU8DIFF_BRIDGE_SAPLING_PARSE_V4_SPEND = 4,
    /** `sapling::parse_v4_output`. Input: the output bytes. */
    NU8DIFF_BRIDGE_SAPLING_PARSE_V4_OUTPUT = 5,
    /** `sapling::parse_v4_components`. Input: a flag byte (has Sapling), then the
     *  stream. */
    NU8DIFF_BRIDGE_SAPLING_PARSE_V4_COMPONENTS = 6,
    /** `sapling::parse_v5_bundle`. Input: the stream. */
    NU8DIFF_BRIDGE_SAPLING_PARSE_V5_BUNDLE = 7,
    /** `orchard_bundle::parse` in the v5 format. Input: branch ID u32, then the stream. */
    NU8DIFF_BRIDGE_ORCHARD_PARSE_BUNDLE = 8,
    /** `sapling::parse_v5_bundle`, then `sapling::BatchValidator::check_bundle` and
     *  `validate`. Input: a 32-byte sighash, then the stream. */
    NU8DIFF_BRIDGE_SAPLING_CHECK_BUNDLE = 9,
    /** `orchard_bundle::parse`, then `orchard::BatchValidator::add_bundle` and
     *  `validate`. Input: branch ID u32, a 32-byte sighash, then the stream. */
    NU8DIFF_BRIDGE_ORCHARD_ADD_BUNDLE = 10,
    /** `v7::parse`. Input: a serialized transaction, header first. */
    NU8DIFF_BRIDGE_V7_PARSE = 11,
    /** `v7::parse`, then `Tx::write`. */
    NU8DIFF_BRIDGE_V7_WRITE = 12,
    /** `v7::parse`, then `Tx::box_clone`. */
    NU8DIFF_BRIDGE_V7_BOX_CLONE = 13,
    /** `v7::parse`, then `Tx::shape`. */
    NU8DIFF_BRIDGE_V7_SHAPE = 14,
    /** `v7::parse`, then `Tx::sapling_bundle`. */
    NU8DIFF_BRIDGE_V7_SAPLING_BUNDLE = 15,
    /** `v7::parse`, then `Tx::orchard_bundle`. */
    NU8DIFF_BRIDGE_V7_ORCHARD_BUNDLE = 16,
    /** `v7::parse`, then `Tx::ironwood_bundle`. */
    NU8DIFF_BRIDGE_V7_IRONWOOD_BUNDLE = 17,
    /** `v7::parse`, then `Tx::check_rules`. */
    NU8DIFF_BRIDGE_V7_CHECK_RULES = 18,
    /** `v7::parse`, then `v7::pq_sigops` with no spent PQ outputs. */
    NU8DIFF_BRIDGE_V7_PQ_SIGOPS = 19,
    /** `v7::parse`, then `v7::precompute` with no spent outputs. */
    NU8DIFF_BRIDGE_V7_PRECOMPUTE = 20,
    /** `v7::precompute`, then `Precomputed::verify_legacy_input` for input 0. */
    NU8DIFF_BRIDGE_V7_VERIFY_LEGACY_INPUT = 21,
    /** `v7::precompute`, then `Precomputed::verify_pq_input` for input 0. */
    NU8DIFF_BRIDGE_V7_VERIFY_PQ_INPUT = 22,
    /** `v7::precompute`, then `sapling::BatchValidator::check_bundle_digests` on the
     *  transaction's Sapling bundle. */
    NU8DIFF_BRIDGE_V7_SAPLING_CHECK_BUNDLE_DIGESTS = 23,
    /** `v7::precompute`, then `orchard::BatchValidator::add_bundle_digests` on the
     *  transaction's Orchard bundle. */
    NU8DIFF_BRIDGE_V7_ORCHARD_ADD_BUNDLE_DIGESTS = 24,
    /** One past the last entry point. */
    NU8DIFF_BRIDGE_COUNT = 25,
};

/** Returns `NU8DIFF_ABI_VERSION`. Needs no `nu8diff_init`. */
uint32_t nu8diff_abi_version(void);

/**
 * Selects `network` and sets its activation heights. `heights` holds
 * `NU8DIFF_UPGRADE_COUNT` entries indexed by `nu8diff_upgrade`; entries 0 and 1 are
 * ignored. An entry of `NU8DIFF_HEIGHT_DEFAULT` keeps the network's default, as does a
 * null `heights`. Regtest accepts other heights for `NU8DIFF_UPGRADE_OVERWINTER` through
 * `NU8DIFF_UPGRADE_NU8`; Testnet accepts overrides for `NU8DIFF_UPGRADE_NU8` only (a
 * test-only override for replaying a configured NU8 fork); Mainnet accepts only defaults.
 * Every non-default height must be `NU8DIFF_HEIGHT_NEVER` or at least 1 (height 0 is
 * rejected).
 *
 * The first call also starts the process state: libsodium, the secp256k1 context, the
 * signature and bundle caches, and the zk-SNARK verifying keys, and points the data
 * directory at a new temporary directory. Later calls reset every height to the values
 * this call gives, so one call fully determines the parameters. Heights must keep the
 * upgrades in order: an upgrade never activates before, or without, the one before it.
 */
int32_t nu8diff_init(uint32_t network, const int32_t* heights);

/** Deserializes a transaction, and fills the transaction fields, `bytes`, and
 *  `bytes_len`. Trailing bytes are a parse failure. */
int32_t nu8diff_parse_tx(const uint8_t* tx, size_t tx_len, nu8diff_verdict* out);

/** Runs `CheckTransactionWithoutProofVerification`, then `ContextualCheckTransaction` at
 *  `height`, as a block (`is_mined` = 1) or the mempool (`is_mined` = 0) does. */
int32_t nu8diff_check_tx(
    const uint8_t* tx, size_t tx_len, int32_t height, int32_t is_mined, nu8diff_verdict* out);

/**
 * Checks the inputs of a transaction in a block at `height` (at least 1) whose median
 * time past is `mtp`, over a view that holds exactly `coins`: `IsFinalTx`, then
 * `ContextualCheckInputs` (with `Consensus::CheckTxInputs`) under the flags of `mode`,
 * running every script check inline. Fills `fee`.
 */
int32_t nu8diff_check_inputs(
    const uint8_t* tx, size_t tx_len,
    int32_t height, int64_t mtp,
    const uint8_t* coins, size_t coins_len,
    uint32_t mode,
    nu8diff_verdict* out);

/** Counts the legacy, P2SH, and PQ signature operations of a transaction that spends
 *  `coins`. */
int32_t nu8diff_sigops(
    const uint8_t* tx, size_t tx_len,
    const uint8_t* coins, size_t coins_len,
    nu8diff_verdict* out);

/** Replaces the coins database with an in-memory one (`fMemory`) that holds `coins`,
 *  clears the undo stack, and reports the set. Every coin height must be at least 1
 *  (because zcashd's undo data cannot restore a coin at height 0), and every script must
 *  be at most `MAX_SCRIPT_SIZE` bytes (the limit that `CScriptCompressor` preserves). */
int32_t nu8diff_coins_reset(const uint8_t* coins, size_t coins_len, nu8diff_coins_result* out);

/** Applies a transaction at `height` (at least 1) with `UpdateCoins`, keeps its undo
 *  data, flushes, reloads, and reports the set. The transaction must pass
 *  `CheckTransactionWithoutProofVerification`, and every input must be unspent. */
int32_t nu8diff_coins_apply(
    const uint8_t* tx, size_t tx_len, int32_t height, nu8diff_coins_result* out);

/** Undoes the last applied transaction as `DisconnectBlock` does, from undo data that
 *  went through its serialization, then flushes, reloads, and reports the set. */
int32_t nu8diff_coins_undo(nu8diff_coins_result* out);

/**
 * Checks a coinbase at `height` with block `fees`, NSM balance `nsm_balance`, and
 * lockbox balance `lockbox`. Returns `NU8DIFF_STAGE_UNAVAILABLE` until `pools-1` fills
 * it with the coinbase checks of `coinbase-1` and `pools-1`.
 */
int32_t nu8diff_check_coinbase(
    const uint8_t* tx, size_t tx_len,
    int32_t height, int64_t fees, int64_t nsm_balance, int64_t lockbox,
    nu8diff_verdict* out);

/** Runs `CheckBlock` (without proof of work) and `ContextualCheckBlock` against a
 *  synthetic chain built from `ctx`. It runs no header check (`ContextualCheckBlockHeader`
 *  needs the real difficulty of the parents). The transaction fields stay zero. */
int32_t nu8diff_check_block(
    const uint8_t* block, size_t block_len,
    const nu8diff_block_context* ctx,
    nu8diff_verdict* out);

/**
 * Runs `IsStandardTx` at `height`, counts dust outputs, and computes the ZIP 317
 * logical actions, conventional fee, and unpaid actions at `fee` (which must be in
 * `[0, MAX_MONEY]`). `mempool-1` adds the PQ policy checks that these calls do not reach.
 */
int32_t nu8diff_policy(
    const uint8_t* tx, size_t tx_len, int32_t height, int64_t fee, nu8diff_verdict* out);

/**
 * Builds a wallet transaction from a fuzz request with `BuildWalletTransactionForFuzz`
 * (`im-wallet-4`, wd-19, wd-20). Returns `NU8DIFF_STAGE_UNAVAILABLE` until `im-wallet-4`
 * fills it, and always in a library built with `--disable-wallet`.
 */
int32_t nu8diff_wallet_build(const uint8_t* input, size_t len, nu8diff_wallet_result* out);

/** Calls one Rust bridge entry point with arbitrary input (case-181). Fills only
 *  `stage` and `reason`: OK when the entry point returned a value, BRIDGE when it
 *  returned an error, FATAL when it panicked. */
int32_t nu8diff_bridge_call(
    uint32_t entry, const uint8_t* input, size_t len, nu8diff_verdict* out);

#ifdef __cplusplus
}
#endif

#endif /* ZCASH_FUZZING_NU8DIFF_NU8DIFF_H */
