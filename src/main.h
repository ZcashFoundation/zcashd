// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2025 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_MAIN_H
#define BITCOIN_MAIN_H

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#include "amount.h"
#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "fs.h"
#include "net.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "proof_verifier.h"
#include "script/script.h"
#include "script/sigcache.h"
#include "script/standard.h"
#include "sync.h"
#include "tinyformat.h"
#include "txdb.h"
#include "txmempool.h"
#include "uint256.h"
#include "addressindex.h"
#include "spentindex.h"
#include "timestampindex.h"

#include <algorithm>
#include <atomic>
#include <exception>
#include <map>
#include <optional>
#include <set>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

#include <rust/bridge.h>
#include <rust/orchard.h>

#include <boost/unordered_map.hpp>

class CBlockIndex;
class CBlockTreeDB;
class CBloomFilter;
class CChainParams;
class CInv;
class CScriptCheck;
class CTxInUndo;
class CTxUndo;
class CValidationInterface;
class CValidationState;
class PrecomputedTransactionData;

struct CNodeStateStats;

/**
 * Maximum reorg length we will accept before we shut down and alert the user. It matches
 * Zakura's MAX_BLOCK_REORG_HEIGHT, so this node follows any reorg Zakura does. (Blocks are
 * 3 times as frequent from NU7, and ZIP 218 scales the recommended limit up accordingly.)
 * MIN_BLOCKS_TO_KEEP, WITNESS_CACHE_SIZE and the Orchard wallet's MAX_CHECKPOINTS (in
 * src/rust/src/wallet.rs) must cover it.
 */
static const unsigned int MAX_REORG_LENGTH = 1000;
/** Default for DEFAULT_WHITELISTRELAY. */
static const bool DEFAULT_WHITELISTRELAY = true;
/** Default for DEFAULT_WHITELISTFORCERELAY. */
static const bool DEFAULT_WHITELISTFORCERELAY = true;
/** Default for -minrelaytxfee, minimum relay fee rate for transactions in zatoshis per 1000 bytes. TODO(misnamed, this is a rate) */
static const unsigned int DEFAULT_MIN_RELAY_TX_FEE = 100;
/** Default for -maxtxfee in zatoshis. */
static const CAmount DEFAULT_TRANSACTION_MAXFEE = 0.1 * COIN;
/** Discourage users from setting fee rates higher than this in zatoshis per 1000 bytes. */
static const CAmount HIGH_TX_FEE_PER_KB = 0.01 * COIN;
/** Warn if -maxtxfee is set to a fee higher than this in zatoshis. */
static const CAmount HIGH_MAX_TX_FEE = 100 * HIGH_TX_FEE_PER_KB;
//! -maxtxfee will error if called with a fee that won’t allow tx to have this many actions
static const unsigned int LOW_LOGICAL_ACTIONS = 10;
/** Default for -maxorphantx, maximum number of orphan transactions kept in memory */
static const unsigned int DEFAULT_MAX_ORPHAN_TRANSACTIONS = 100;
/** Expiration time for orphan transactions in seconds */
static const int64_t ORPHAN_TX_EXPIRE_TIME = 20 * 60;
/** Minimum time between orphan transactions expire time checks in seconds */
static const int64_t ORPHAN_TX_EXPIRE_INTERVAL = 5 * 60;
/** Default for -limitancestorcount, max number of in-mempool ancestors */
static const unsigned int DEFAULT_ANCESTOR_LIMIT = MAX_MEMPOOL_PACKAGE_TRANSACTIONS;
/** Default for -limitancestorsize, maximum kilobytes of tx + all in-mempool ancestors */
static const unsigned int DEFAULT_ANCESTOR_SIZE_LIMIT = 1800;
/** Default for -limitdescendantcount, max number of in-mempool descendants */
static const unsigned int DEFAULT_DESCENDANT_LIMIT = MAX_MEMPOOL_PACKAGE_TRANSACTIONS;
/** Default for -limitdescendantsize, maximum kilobytes of in-mempool descendants */
static const unsigned int DEFAULT_DESCENDANT_SIZE_LIMIT = 5000;
/** Default for -txexpirydelta, in number of blocks */
static const unsigned int DEFAULT_PRE_BLOSSOM_TX_EXPIRY_DELTA = 20;
static const unsigned int DEFAULT_POST_BLOSSOM_TX_EXPIRY_DELTA = DEFAULT_PRE_BLOSSOM_TX_EXPIRY_DELTA * Consensus::BLOSSOM_POW_TARGET_SPACING_RATIO;
/** ZIP 218 keeps the default expiry time the same by scaling it with the NU7 target spacing. */
static const unsigned int DEFAULT_POST_NU7_TX_EXPIRY_DELTA = DEFAULT_POST_BLOSSOM_TX_EXPIRY_DELTA * Consensus::NU7_POW_TARGET_SPACING_RATIO;
/** The number of blocks within expiry height when a tx is considered to be expiring soon */
static constexpr uint32_t TX_EXPIRING_SOON_THRESHOLD = 3;
/** The maximum size of a blk?????.dat file (since 0.8) */
static const unsigned int MAX_BLOCKFILE_SIZE = 0x8000000; // 128 MiB
/** The pre-allocation chunk size for blk?????.dat files (since 0.8) */
static const unsigned int BLOCKFILE_CHUNK_SIZE = 0x1000000; // 16 MiB
/** The pre-allocation chunk size for rev?????.dat files (since 0.8) */
static const unsigned int UNDOFILE_CHUNK_SIZE = 0x100000; // 1 MiB

/** Maximum number of script-checking threads allowed */
static const int MAX_SCRIPTCHECK_THREADS = 16;
/** -par default (number of script-checking threads, 0 = auto) */
static const int DEFAULT_SCRIPTCHECK_THREADS = 0;
/**
 * Number of blocks that can be requested at any given time from a single peer. ZIP 218
 * recommends tripling it for NU7, but Zakura, the sidecar's only peer, serves at most 16
 * blocks per getdata (its GETDATA_MAX_BLOCK_COUNT) and ignores the rest, so a larger
 * window would stall until the block download timeout disconnects it.
 */
static const int MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16;
/** Timeout in seconds during which a peer must stall block download progress before being disconnected. */
static const unsigned int BLOCK_STALLING_TIMEOUT = 2;
/** Timeout in seconds for a peer to answer a getheaders before we re-send it.
 *
 * Headers sync is a strict request/response chain: each headers message triggers the next
 * getheaders. Upstream zcashd has no timeout here, because it assumes many peers, so a peer
 * that never answers is simply outrun by the others. This sidecar build is pinned to a single
 * Zakura peer via -connect, so there is no other peer to pick up the slack: one unanswered
 * getheaders stalls the chain forever, with the connection still alive and ping/pong flowing.
 *
 * This must comfortably exceed the peer's own inbound service timeout so a slow-but-live
 * response is not duplicated needlessly. Zakura's inbound service timeout is 5 seconds, and
 * a peer that closes the connection is noticed directly, without waiting for this timeout.
 * So this only fires against a peer that goes silent without disconnecting, which is exactly
 * the case nothing else here detects. */
static const unsigned int HEADERS_RESPONSE_TIMEOUT = 30;
/** While in initial block download, re-request headers from the sync peer if none have
 * arrived for this many seconds.
 *
 * This is deliberately longer than HEADERS_RESPONSE_TIMEOUT so an outstanding request
 * follows its timeout/retry path instead of overlapping a poll. Since this sidecar uses
 * a loopback peer, one cheap request per minute bounds idle time without meaningful load. */
static const unsigned int HEADERS_IBD_POLL_INTERVAL = 60;
/** Number of times to re-send an unanswered getheaders before disconnecting the peer.
 *
 * Disconnecting is a working last resort: ThreadOpenConnections re-dials the -connect peer,
 * which resets the peer's CNodeState and restarts headers sync from our best header. */
static const int MAX_HEADERS_SYNC_RETRIES = 3;
/** Number of headers sent in one getheaders result. We rely on the assumption that if a peer sends
 *  less than this number, we reached its tip. Changing this value is a protocol upgrade. */
static const unsigned int MAX_HEADERS_RESULTS = 160;
/** Size of the "block download window": how far ahead of our current height do we fetch?
 *  Larger windows tolerate larger download speed differences between peer, but increase the potential
 *  degree of disordering of blocks on disk (which make reindexing and in the future perhaps pruning
 *  harder). We'll probably want to make this a per-peer adaptive value at some point. */
static const unsigned int BLOCK_DOWNLOAD_WINDOW = 3072;
/** Time to wait (in seconds) between writing blocks/block index to disk. */
static const unsigned int DATABASE_WRITE_INTERVAL = 60 * 60;
/** Time to wait (in seconds) between flushing chainstate to disk. */
static const unsigned int DATABASE_FLUSH_INTERVAL = 24 * 60 * 60;
/** Time to wait (in seconds) between writing wallet witness data to disk. */
static const unsigned int WITNESS_WRITE_INTERVAL = 10 * 60;
/** Number of updates between writing wallet witness data to disk. */
static const unsigned int WITNESS_WRITE_UPDATES = 10000;
/** Maximum length of reject messages. */
static const unsigned int MAX_REJECT_MESSAGE_LENGTH = 111;
/** Average delay between local address broadcasts in seconds. */
static const unsigned int AVG_LOCAL_ADDRESS_BROADCAST_INTERVAL = 24 * 24 * 60;
/** Average delay between peer address broadcasts in seconds. */
static const unsigned int AVG_ADDRESS_BROADCAST_INTERVAL = 30;
/** Average delay between trickled inventory transmissions in seconds.
 *  Blocks and whitelisted receivers bypass this, outbound peers get half this delay. */
static const unsigned int INVENTORY_BROADCAST_INTERVAL = 5;
/** Maximum number of inventory items to send per transmission.
 *  Limits the impact of low-fee transaction floods. */
static const unsigned int INVENTORY_BROADCAST_MAX = 7 * INVENTORY_BROADCAST_INTERVAL;

static const int64_t DEFAULT_MAX_TIP_AGE = 24 * 60 * 60;

/** Default for -permitbaremultisig */
static const bool DEFAULT_PERMIT_BAREMULTISIG = true;
static const bool DEFAULT_CHECKPOINTS_ENABLED = true;
static const bool DEFAULT_IBD_SKIP_TX_VERIFICATION = false;
static const bool DEFAULT_TXINDEX = false;
static const unsigned int DEFAULT_BANSCORE_THRESHOLD = 100;

/** Default for -nurejectoldversions */
static const bool DEFAULT_NU_REJECT_OLD_VERSIONS = true;

#define equihash_parameters_acceptable(N, K) \
    ((CBlockHeader::HEADER_SIZE + equihash_solution_size(N, K))*MAX_HEADERS_RESULTS < \
     MAX_PROTOCOL_MESSAGE_LENGTH-1000)

static const bool DEFAULT_PEERBLOOMFILTERS = true;
static const bool DEFAULT_ENFORCENODEBLOOM = false;

struct BlockHasher
{
    size_t operator()(const uint256& hash) const { return hash.GetCheapHash(); }
};

extern std::optional<unsigned int> expiryDeltaArg;
extern CScript COINBASE_FLAGS;
extern CCriticalSection cs_main;
extern CTxMemPool mempool;
typedef boost::unordered_map<uint256, CBlockIndex*, BlockHasher> BlockMap;
extern BlockMap mapBlockIndex;
extern std::optional<uint64_t> last_block_num_txs;
extern std::optional<uint64_t> last_block_size;
extern const std::string strMessageMagic;

//! These four variables are used to notify getblocktemplate RPC of new tips.
//! When UpdateTip() establishes a new tip (best block), it must awaken a
//! waiting getblocktemplate RPC (if there is one) immediately. But upon waking
//! up, getblocktemplate cannot call chainActive->Tip() because it does not
//! (and cannot) hold cs_main. So the g_best_block_height and g_best_block variables
//! (protected by g_best_block_mutex) provide the needed height and block
//! hash respectively to getblocktemplate without it requiring cs_main.
extern Mutex g_best_block_mutex;
extern std::condition_variable g_best_block_cv;
extern int g_best_block_height;
extern uint256 g_best_block;

extern std::atomic_bool fImporting;
extern std::atomic_bool fReindex;
extern int nScriptCheckThreads;
extern bool fTxIndex;

// The following flags enable specific indices (DB tables), but are not exposed as
// separate command-line options; instead they are enabled by experimental feature "-insightexplorer"

// Maintain a full address index, used to query for the balance, txids and unspent outputs for addresses
extern bool fAddressIndex;

// Maintain a full spent index, used to query the spending txid and input index for an outpoint
extern bool fSpentIndex;

// Maintain a full timestamp index, used to query for blocks within a time range
extern bool fTimestampIndex;

// END insightexplorer

extern bool fIsBareMultisigStd;
extern bool fCheckBlockIndex;
extern bool fCheckpointsEnabled;
extern bool fIBDSkipTxVerification;
// TODO: remove this flag by structuring our code such that
// it is unneeded for testing
extern bool fCoinbaseEnforcedShieldingEnabled;
extern size_t nCoinCacheUsage;
/** Transactions must have at least this fee rate (in zatoshis per 1000 bytes) for relaying, mining and transaction creation. */
extern CFeeRate minRelayTxFee;
/** Absolute maximum transaction fee (in zatoshis) used by wallet and mempool (rejects high fee in sendrawtransaction). */
extern CAmount maxTxFee;
/** Limit on the number of unpaid actions a transaction can have to be accepted to the mempool. */
extern CAmount nTxUnpaidActionLimit;
/** If the tip is older than this (in seconds), the node is considered to be in initial block download. */
extern int64_t nMaxTipAge;

/** Best header we've seen so far (used for getheaders queries' starting points). */
extern CBlockIndex *pindexBestHeader;

/** Minimum disk space required - used in CheckDiskSpace() */
static const uint64_t nMinDiskSpace = 52428800;

/** Pruning-related variables and constants */
/** True if any block files have ever been pruned. */
extern bool fHavePruned;
/** True if we're running in -prune mode. */
extern bool fPruneMode;
/** Number of MiB of block files that we're trying to stay below. */
extern uint64_t nPruneTarget;
/**
 * Block files containing a block-height within MIN_BLOCKS_TO_KEEP of chainActive.Tip() will
 * not be pruned, so a pruned node can still disconnect every block of a MAX_REORG_LENGTH
 * reorg. That is more than the 864 blocks ZIP 218 recommends for NU7.
 */
static const unsigned int MIN_BLOCKS_TO_KEEP = MAX_REORG_LENGTH + 1;

static const signed int DEFAULT_CHECKBLOCKS = 288;
static const unsigned int DEFAULT_CHECKLEVEL = 3;

/** Prefer to create v4 transactions. */
static const int32_t DEFAULT_PREFERRED_TX_VERSION = ZIP225_TX_VERSION;
static const std::set<int32_t> SUPPORTED_TX_VERSIONS = { SAPLING_TX_VERSION, ZIP225_TX_VERSION };
extern int32_t nPreferredTxVersion;

// Require that user allocate at least 550MB for block & undo files (blk???.dat and rev???.dat)
// At 1MB per block, 288 blocks = 288MB.
// Add 15% for Undo data = 331MB
// Add 20% for Orphan block rate = 397MB
// We want the low water mark after pruning to be at least 397 MB and since we prune in
// full block file chunks, we need the high water mark which triggers the prune to be
// one 128MB block file + added 15% undo data = 147MB greater for a total of 545MB
// Setting the target to > than 550MB will make it likely we can respect the target.
static const uint64_t MIN_DISK_SPACE_FOR_BLOCK_FILES = 550 * 1024 * 1024;

/** Register with a network node to receive its signals */
void RegisterNodeSignals(CNodeSignals& nodeSignals);
/** Unregister a network node */
void UnregisterNodeSignals(CNodeSignals& nodeSignals);

/**
 * Process an incoming block. This only returns after the best known valid
 * block is made active. Note that it does not, however, guarantee that the
 * specific block passed to it has been checked for validity!
 *
 * @param[out]  state   This may be set to an Error state if any error occurred processing it, including during validation/connection/etc of otherwise unrelated blocks during reorganisation; or it may be set to an Invalid state if pblock is itself invalid (but this is not guaranteed even when the block is checked). If you want to *possibly* get feedback on whether pblock is valid, you must also install a CValidationInterface (see validationinterface.h) - this will have its BlockChecked method called whenever *any* block completes validation.
 * @param[in]   pfrom   The node which we are receiving the block from; it is added to mapBlockSource and may be penalised if the block is invalid.
 * @param[in]   pblock  The block we want to process.
 * @param[in]   fForceProcessing Process this block even if unrequested; used for non-network block sources and whitelisted peers.
 * @param[out]  dbp     The already known disk position of pblock, or NULL if not yet stored.
 * @return True if state.IsValid()
 */
bool ProcessNewBlock(CValidationState& state, const CChainParams& chainparams, const CNode* pfrom, const CBlock* pblock, bool fForceProcessing, const CDiskBlockPos* dbp);
/** Check whether enough disk space is available for an incoming block */
bool CheckDiskSpace(uint64_t nAdditionalBytes = 0);
/** Open a block file (blk?????.dat) */
FILE* OpenBlockFile(const CDiskBlockPos &pos, bool fReadOnly = false);
/** Open an undo file (rev?????.dat) */
FILE* OpenUndoFile(const CDiskBlockPos &pos, bool fReadOnly = false);
/** Translation to a filesystem path */
fs::path GetBlockPosFilename(const CDiskBlockPos &pos, const char *prefix);
/** Import blocks from an external file */
bool LoadExternalBlockFile(const CChainParams& chainparams, FILE* fileIn, CDiskBlockPos *dbp = NULL);
/** Initialize a new block tree database + block data on disk */
bool InitBlockIndex(const CChainParams& chainparams);
/** Load the block tree and coins database from disk */
bool LoadBlockIndex();
/** Unload database information */
void UnloadBlockIndex();
/** Process protocol messages received from a given node */
bool ProcessMessages(const CChainParams& chainparams, CNode* pfrom);
/**
 * Send queued protocol messages to be sent to a give node.
 *
 * @param[in]   params          Active chain parameters.
 * @param[in]   pto             The node which we are sending messages to.
 */
bool SendMessages(const Consensus::Params& params, CNode* pto);
/** Run an instance of the script checking thread */
void ThreadScriptCheck();
/** Check whether we are doing an initial block download (synchronizing from disk or network) */
bool IsInitialBlockDownload(const Consensus::Params& params);
/** testing-only, set or reset initial block down (IBD) state, return previous */
bool TestSetIBD(bool);
/** Test only: sets when the peer `nodeid` started stalling block download, in microseconds. */
void TestSetStallingSince(NodeId nodeid, int64_t nTime);
/** Format a string that describes several potential problems detected by the core */
std::pair<std::string, int64_t> GetWarnings(const std::string& strFor);
/** Retrieve a transaction (from memory pool, or from disk, if possible) */
bool GetTransaction(const uint256& hash, CTransaction& tx, const Consensus::Params& params, uint256& hashBlock, bool fAllowSlow = false, const CBlockIndex* blockIndex = nullptr);
/** Find the best known block, and make it the tip of the block chain */
bool ActivateBestChain(CValidationState& state, const CChainParams& chainparams, const CBlock* pblock = NULL);
CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams);

/**
 * Prune block and undo files (blk???.dat and undo???.dat) so that the disk space used is less than a user-defined target.
 * The user sets the target (in MB) on the command line or in config file.  This will be run on startup and whenever new
 * space is allocated in a block or undo file, staying below the target. Changing back to unpruned requires a reindex
 * (which in this case means the blockchain must be re-downloaded.)
 *
 * Pruning functions are called from FlushStateToDisk when the global fCheckForPruning flag has been set.
 * Block and undo files are deleted in lock-step (when blk00003.dat is deleted, so is rev00003.dat.)
 * Pruning cannot take place until the longest chain is at least a certain length (100000 on mainnet, 1000 on testnet, 10 on regtest).
 * Pruning will never delete a block within a defined distance (currently 288) from the active chain's tip.
 * The block index is updated by unsetting HAVE_DATA and HAVE_UNDO for any blocks that were stored in the deleted files.
 * A db flag records the fact that at least some block files have been pruned.
 *
 * @param[out]   setFilesToPrune   The set of file indices that can be unlinked will be returned
 */
void FindFilesToPrune(std::set<int>& setFilesToPrune, uint64_t nPruneAfterHeight);

/**
 *  Actually unlink the specified files
 */
void UnlinkPrunedFiles(std::set<int>& setFilesToPrune);

/** Create a new block index entry for a given block hash */
CBlockIndex * InsertBlockIndex(const uint256& hash);
/** Get statistics from node state */
bool GetNodeStateStats(NodeId nodeid, CNodeStateStats &stats);
/** Increase a node's misbehavior score. */
void Misbehaving(NodeId nodeid, int howmuch);
/** Flush all state, indexes and buffers to disk. */
void FlushStateToDisk();
/** Prune block files and flush state to disk. */
void PruneAndFlush();

/** (try to) add transaction to memory pool **/
bool AcceptToMemoryPool(
        const CChainParams& chainparams,
        CTxMemPool& pool, CValidationState &state, const CTransaction &tx, bool fLimitFree,
        bool* pfMissingInputs, bool fRejectAbsurdFee=false);

/** Convert CValidationState to a human-readable message for logging */
std::string FormatStateMessage(const CValidationState &state);

struct CNodeStateStats {
    int nMisbehavior;
    int nSyncHeight;
    int nCommonHeight;
    std::vector<int> vHeightInFlight;
};


/**
 * Count ECDSA signature operations the old-fashioned (pre-0.6) way
 * @return number of sigops this transaction's outputs will produce when spent
 * @see CTransaction::FetchInputs
 */
unsigned int GetLegacySigOpCount(const CTransaction& tx);

/**
 * Count ECDSA signature operations in pay-to-script-hash inputs.
 *
 * @param[in] mapInputs Map of previous transactions that have outputs we're spending
 * @return maximum number of sigops required to validate this transaction's inputs
 * @see CTransaction::FetchInputs
 */
unsigned int GetP2SHSigOpCount(const CTransaction& tx, const CCoinsViewCache& mapInputs);

/**
 * Count the signature operations of the PQ inputs of a v7 transaction (ZIP 273 "Signature
 * operation count"): for each, the PQ checks of the body that its coin commits to, or the
 * checks that its size pays for, whichever is fewer. Zero for any other transaction.
 *
 * The caller must have checked that `inputs` holds every spent coin. Throws
 * std::runtime_error if a coin's value is out of range, and rust::Error if Common cannot
 * read the coins.
 */
unsigned int GetPqSigOpCount(const CTransaction& tx, const CCoinsViewCache& inputs);


/**
 * Check whether all inputs of this transaction are valid (no double spends, scripts & sigs, amounts)
 * This does not modify the UTXO set. If pvChecks is not NULL, script checks are pushed onto it
 * instead of being performed inline. If pTxFee is not NULL and tx is not a coinbase, sets it
 * to the fee that Consensus::CheckTxInputs returns.
 */
bool ContextualCheckInputs(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &view, bool fScriptChecks,
                           unsigned int flags, bool cacheStore, PrecomputedTransactionData& txdata,
                           const Consensus::Params& consensusParams, uint32_t consensusBranchId,
                           std::vector<CScriptCheck> *pvChecks = NULL, CAmount* pTxFee = NULL);

/**
 * Check whether all shielded inputs of this transaction are valid.
 *
 * This checks that:
 * - The anchors in the transaction exist in the given view.
 * - The nullifiers in the transaction do not exist in the given view.
 * - The signatures for the transaction's shielded components are valid.
 *
 * This also currently checks the Sapling proofs, due to the way the Rust verification
 * code is written. Sprout and Orchard proofs are currently checked in CheckTransaction().
 * Once we have batch proof validation implemented, these will all be accumulated in
 * CheckTransaction().
 *
 * To skip checking signatures, use `Consensus::CheckTxShieldedInputs` instead.
 *
 * This does not modify the view to add the nullifiers to the spent set.
 *
 * The `isInitBlockDownload` argument is a function parameter to assist with testing.
 */
bool ContextualCheckShieldedInputs(
        const CTransaction& tx,
        const PrecomputedTransactionData& txdata,
        CValidationState &state,
        const CCoinsViewCache &view,
        std::optional<rust::Box<sapling::BatchValidator>>& saplingAuth,
        std::optional<rust::Box<orchard::BatchValidator>>& orchardAuth,
        const Consensus::Params& consensus,
        uint32_t consensusBranchId,
        bool nu5Active,
        bool isMined,
        bool (*isInitBlockDownload)(const Consensus::Params&) = IsInitialBlockDownload);

/** Check a transaction contextually against a set of consensus rules */
bool ContextualCheckTransaction(const CTransaction& tx, CValidationState &state,
                                const CChainParams& chainparams, int nHeight, bool isMined,
                                bool (*isInitBlockDownload)(const Consensus::Params&) = IsInitialBlockDownload);

/** Apply the effects of this transaction on the UTXO set represented by view */
void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, int nHeight);
/** Apply the effects of this transaction on the UTXO set represented by view, and record
 *  in txundo what spending its inputs removed */
void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo &txundo, int nHeight);
/** Restore the spent output `out` from its undo data, as DisconnectBlock does. Returns
 *  false if the view was inconsistent with the undo data. */
bool ApplyTxInUndo(const CTxInUndo& undo, CCoinsViewCache& view, const COutPoint& out);

/** Transaction validation functions */

/** Context-independent validity checks */
bool CheckTransaction(const CTransaction& tx, CValidationState& state,
                      ProofVerifier& verifier);
bool CheckTransactionWithoutProofVerification(const CTransaction& tx, CValidationState &state);

/**
 * The reject reason for a rule of Common's `check_v7_transaction_rules`, as
 * `v7::Tx::check_rules` reports it. Each rule has its own reason.
 */
const char* V7RuleRejectReason(v7::RuleCode code);

namespace Consensus {

/**
 * Check whether all shielded inputs of this transaction are valid.
 *
 * This checks that:
 * - The anchors in the transaction exist in the given view.
 * - The nullifiers in the transaction do not exist in the given view.
 *
 * This does not modify the view to add the nullifiers to the spent set.
 * This does not check proofs or signatures.
 */
bool CheckTxShieldedInputs(
    const CTransaction& tx,
    CValidationState& state,
    const CCoinsViewCache& view,
    int dosLevel);

/**
 * Check whether all inputs of this transaction are valid (no double spends, coin kinds,
 * coinbase maturity and shielding, amounts, and the transparent delta of a v7 transaction).
 * This does not modify the UTXO set. This does not check scripts and sigs.
 * If pTxFee is not NULL, sets it to the transaction's fee: the negated fee delta of a v7
 * transaction, and the value in less the value out otherwise.
 * Preconditions: tx.IsCoinBase() is false.
 */
bool CheckTxInputs(const CTransaction& tx, CValidationState& state, const CCoinsViewCache& inputs, int nSpendHeight, const Consensus::Params& consensusParams, CAmount* pTxFee = nullptr);

} // namespace Consensus

/**
 * Check if transaction is final and can be included in a block with the
 * specified height and time. Consensus critical.
 */
bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime);

/**
 * Check if transaction is expired and can be included in a block with the
 * specified height. Consensus critical.
 */
bool IsExpiredTx(const CTransaction &tx, int nBlockHeight);

/**
 * Check if transaction is expiring soon. The wallet reports such a transaction as
 * "expiringsoon". The mempool still accepts and relays it, as Zakura does.
 */
bool IsExpiringSoonTx(const CTransaction &tx, int nNextBlockHeight);

/**
 * Check if transaction will be final in the next block to be created.
 *
 * Calls IsFinalTx() with current block height and appropriate block time.
 *
 * See consensus/consensus.h for flag definitions.
 */
bool CheckFinalTx(const CTransaction &tx, int flags = -1);

/**
 * Closure representing one script verification
 * Note that this stores references to the spending transaction
 */
class CScriptCheck
{
public:
    /** The input that a check verifies, and the verifier that runs it. */
    enum class Kind : uint8_t {
        /** A legacy input of a v1 to v6 transaction, in the C++ interpreter. */
        Legacy,
        /**
         * A legacy input of a v7 transaction, in Common's interpreter with fixed flags
         * (ZIP 248; decision D-9).
         */
        V7Legacy,
        /** A PQ input of a v7 transaction, by Common (ZIP 273). `nIn` is its PQ index. */
        Pq,
    };

private:
    CScript scriptPubKey;
    CAmount amount;
    const CTransaction *ptxTo;
    unsigned int nIn;
    unsigned int nFlags;
    bool cacheStore;
    uint32_t consensusBranchId;
    ScriptError error;
    // We store a pointer instead of a reference here, to allow it to be null for
    // performance reasons (enabling fast swaps in CCheckQueue::Loop).
    PrecomputedTransactionData *txdata;
    Kind kind;
    /**
     * Set when a v7 check could not run: its digests were unavailable or Rust panicked.
     * That is a local failure, not an invalid input (decision D-16).
     */
    bool localFailure;
    /** If set, a local failure also sets this flag, which outlives the check queue. */
    std::atomic<bool>* localFailureFlag;

public:
    CScriptCheck(): amount(0), ptxTo(0), nIn(0), nFlags(0), cacheStore(false), consensusBranchId(0), error(SCRIPT_ERR_UNKNOWN_ERROR), txdata(nullptr), kind(Kind::Legacy), localFailure(false), localFailureFlag(nullptr) {}
    CScriptCheck(const CCoins& txFromIn, const CTransaction& txToIn, unsigned int nInIn, unsigned int nFlagsIn, bool cacheIn, uint32_t consensusBranchIdIn, PrecomputedTransactionData* txdataIn) :
        scriptPubKey(txFromIn.vout[txToIn.vin[nInIn].prevout.n].scriptPubKey), amount(txFromIn.vout[txToIn.vin[nInIn].prevout.n].nValue),
        ptxTo(&txToIn), nIn(nInIn), nFlags(nFlagsIn), cacheStore(cacheIn), consensusBranchId(consensusBranchIdIn), error(SCRIPT_ERR_UNKNOWN_ERROR), txdata(txdataIn),
        kind(Kind::Legacy), localFailure(false), localFailureFlag(nullptr) { }

    /**
     * A check of the legacy input `nInIn` of the v7 transaction `txToIn`, which spends a
     * coin in `txFromIn`. It reads the input's digest from `txdataIn->v7Precomputed`.
     */
    static CScriptCheck V7Legacy(const CCoins& txFromIn, const CTransaction& txToIn, unsigned int nInIn, PrecomputedTransactionData* txdataIn);

    /** A check of the PQ input `pqIndex` of the v7 transaction `txToIn`. */
    static CScriptCheck Pq(const CTransaction& txToIn, unsigned int pqIndex, PrecomputedTransactionData* txdataIn);

    bool operator()();

    void swap(CScriptCheck &check) {
        scriptPubKey.swap(check.scriptPubKey);
        std::swap(ptxTo, check.ptxTo);
        std::swap(amount, check.amount);
        std::swap(nIn, check.nIn);
        std::swap(nFlags, check.nFlags);
        std::swap(cacheStore, check.cacheStore);
        std::swap(consensusBranchId, check.consensusBranchId);
        std::swap(error, check.error);
        std::swap(txdata, check.txdata);
        std::swap(kind, check.kind);
        std::swap(localFailure, check.localFailure);
        std::swap(localFailureFlag, check.localFailureFlag);
    }

    ScriptError GetScriptError() const { return error; }
    Kind GetKind() const { return kind; }
    bool IsLocalFailure() const { return localFailure; }
    void SetLocalFailureFlag(std::atomic<bool>* flag) { localFailureFlag = flag; }
};

bool GetSpentIndex(CSpentIndexKey &key, CSpentIndexValue &value);
bool GetAddressIndex(const uint160& addressHash, int type,
        std::vector<CAddressIndexDbEntry> &addressIndex,
        int start = 0, int end = 0);
bool GetAddressUnspent(const uint160& addressHash, int type,
        std::vector<CAddressUnspentDbEntry>& unspentOutputs);
/** Reads the PQ address index rows of a PQ lookup key (nu8-338). */
bool GetPqAddressIndex(const CPqLookupKey& key,
        std::vector<CPqAddressIndexDbEntry>& addressIndex,
        int start = 0, int end = 0);
/** Reads the unspent PQ coins of a PQ lookup key (nu8-338). */
bool GetPqAddressUnspent(const CPqLookupKey& key,
        std::vector<CPqAddressUnspentDbEntry>& unspentOutputs);
bool GetTimestampIndex(unsigned int high, unsigned int low, bool fActiveOnly,
    std::vector<std::pair<uint256, unsigned int> > &hashes);

/** Functions for disk access for blocks */
bool WriteBlockToDisk(const CBlock& block, CDiskBlockPos& pos, const CMessageHeader::MessageStartChars& messageStart);
bool ReadBlockFromDisk(CBlock& block, const CDiskBlockPos& pos, const Consensus::Params& consensusParams);
bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* pindex, const Consensus::Params& consensusParams);

/** Functions for validating blocks and updating the block tree */

/** Context-independent validity checks */

bool CheckBlockHeader(const CBlockHeader& block, CValidationState& state,
    const CChainParams& chainparams,
    bool fCheckPOW = true);

bool CheckBlock(const CBlock& block, CValidationState& state,
                const CChainParams& chainparams,
                ProofVerifier& verifier,
                bool fCheckPOW,
                bool fCheckMerkleRoot,
                bool fCheckTransactions);

/** Context-dependent validity checks.
 *  By "context", we mean only the previous block headers, but not the UTXO
 *  set; UTXO-related validity checks are done in ConnectBlock(). */
bool ContextualCheckBlockHeader(const CBlockHeader& block, CValidationState& state,
                                const CChainParams& chainparams, CBlockIndex *pindexPrev);
bool ContextualCheckBlock(const CBlock& block, CValidationState& state,
                          const CChainParams& chainparams,
                          CBlockIndex *pindexPrev,
                          bool fCheckTransactions);

/**
 * What a ZIP 248 v7 coinbase transaction states about its block's issuance and fees.
 * Zakura derives the same amounts in `V7CoinbaseIssuance`
 * (zakura-chain/src/parameters/network/subsidy/v7_coinbase.rs).
 */
struct V7CoinbaseIssuance {
    /** `blockSubsidy`: the block subsidy, including the ZIP 237 reissuance bonus. */
    CAmount blockSubsidy = 0;
    /**
     * `mLockboxDeposits`: what the funding streams deposit into each lockbox, as
     * (lockboxId, value) pairs, one per nonzero deposit, in ascending lockboxId.
     */
    std::vector<std::pair<uint32_t, CAmount>> lockboxDeposits;
    /** The fees of the block's other transactions before ZIP 235; the fee delta. */
    CAmount fees = 0;
    /** `NSMFeeContribution(height)`: the part of `fees` that ZIP 235 removes. */
    CAmount nsmFeeContribution = 0;

    /**
     * The coinbase delta: `blockSubsidy` less the deposits and `nsmFeeContribution`. It
     * can be negative.
     */
    CAmount CoinbaseDelta() const;
};

/**
 * Returns what a v7 coinbase transaction states for the block at `nHeight`, whose block
 * subsidy is `blockSubsidy` (0 to MAX_MONEY) and whose other transactions pay `fees`
 * (0 to MAX_MONEY).
 */
V7CoinbaseIssuance GetV7CoinbaseIssuance(
    const Consensus::Params& params, int nHeight, CAmount blockSubsidy, CAmount fees);

/**
 * Checks that the coinbase transaction of the block at `nHeight` claims what the block
 * issues: its total output value plus the lockbox change must equal `blockSubsidy` plus
 * the miner's ZIP 235 share of `fees` from NU6, and must not exceed it before NU6. A v7
 * coinbase transaction must also state the block height, `blockSubsidy`, the lockbox
 * deposits, `fees` and its coinbase delta, as GetV7CoinbaseIssuance gives them (ZIP 248).
 *
 * `blockSubsidy` includes the ZIP 237 reissuance bonus, `fees` (0 to MAX_MONEY) is the
 * total fee of the block's other transactions, and `lockboxValue` is the block's net
 * change to both lockboxes: the funding stream deposits into the deferred lockbox
 * (`totalDeferredOutput`) and the FDLDF lockbox (`totalFDLDFOutput`, ZIP 1018), less any
 * ZIP 271 disbursement.
 */
bool CheckCoinbaseClaim(
    const CTransaction& coinbase,
    int nHeight,
    CAmount blockSubsidy,
    CAmount fees,
    CAmount lockboxValue,
    const Consensus::Params& params,
    CValidationState& state);

/**
 * How a given block should be checked.
 *
 * - `CheckAs::Block` applies all relevant block checks.
 * - `CheckAs::BlockTemplate` is the same as `CheckAs::Block` except that proofs
 *   and signatures are not validated, and the authDataRoot is not checked (as
 *   the coinbase transaction is not fully complete).
 * - `CheckAs::SlowBenchmark` is the same as `CheckAs::Block` except that the
 *   authDataRoot is not checked (as the required history tree state is not
 *   currently faked).
 */
enum class CheckAs {
    Block,
    BlockTemplate,
    SlowBenchmark,
};

/** Apply the effects of this block (with given index) on the UTXO set represented by coins.
 *  Validity checks that depend on the UTXO set are also done; ConnectBlock()
 *  can fail if those validity checks fail (among other reasons). */
bool ConnectBlock(const CBlock& block, CValidationState& state, CBlockIndex* pindex, CCoinsViewCache& coins,
                  const CChainParams& chainparams,
                  bool fJustCheck = false, CheckAs blockChecks = CheckAs::Block);

/**
 * Check that a block is completely valid from start to finish, as if it were
 * appended to the current chain tip. Must be called with `cs_main` held. The
 * block must build directly on the active tip; this is asserted internally
 * via `block.hashPrevBlock == chainActive.Tip()->GetBlockHash()`.
 */
bool TestNewBlockAtTipValidity(CValidationState& state, const CChainParams& chainparams, const CBlock& block, bool fIsBlockTemplate);

/**
 * This will clear the subtree database for a given shielded type from the
 * current CCoinsView and regenerate the subtree database based on the current
 * active chain.
 *
 * Only supports Sapling and Orchard. This does nothing in the event the chain
 * is fresh or if the shielded protocol has not activated yet on chain.
 */
bool RegenerateSubtrees(ShieldedType type, const Consensus::Params& consensusParams);

/**
 * When there are blocks in the active chain with missing data (e.g. if the
 * activation height and branch ID of a particular upgrade have been altered),
 * rewind the chainstate and remove them from the block index.
 *
 * clearWitnessCaches is an output parameter that will be set to true iff
 * witness caches should be cleared in order to handle an intended long rewind.
 */
bool RewindBlockIndex(const CChainParams& chainparams, bool& clearWitnessCaches);

/** RAII wrapper for VerifyDB: Verify consistency of the block and coin databases */
class CVerifyDB {
public:
    CVerifyDB();
    ~CVerifyDB();
    bool VerifyDB(const CChainParams& chainparams, CCoinsView *coinsview, int nCheckLevel, int nCheckDepth);
};

/** Find the last common block between the parameter chain and a locator. */
CBlockIndex* FindForkInGlobalIndex(const CChain& chain, const CBlockLocator& locator);

/** Mark a block as invalid. */
bool InvalidateBlock(CValidationState& state, const CChainParams& chainparams, CBlockIndex *pindex);

/** Remove invalidity status from a block and its descendants. */
bool ReconsiderBlock(CValidationState& state, CBlockIndex *pindex);

/** The currently-connected chain of blocks (protected by cs_main). */
extern CChain chainActive;

/** Global variable that points to the active CCoinsView (protected by cs_main) */
extern CCoinsViewCache *pcoinsTip;

/** Global variable that points to the active block tree (protected by cs_main) */
extern CBlockTreeDB *pblocktree;

/**
 * Return the spend height, which is one more than the inputs.GetBestBlock().
 * While checking, GetBestBlock() refers to the parent block. (protected by cs_main)
 * This is also true for mempool checks.
 */
int GetSpendHeight(const CCoinsViewCache& inputs);

/** Reject codes greater or equal to this can be returned by AcceptToMemPool
 * for transactions, to signal internal conditions. They cannot and should not
 * be sent over the P2P network.
 */
static const unsigned int REJECT_INTERNAL = 0x100;
/** Too high fee. Can not be triggered by P2P transactions */
static const unsigned int REJECT_HIGHFEE = 0x100;
/** Transaction is already known (either in mempool or blockchain) */
static const unsigned int REJECT_ALREADY_KNOWN = 0x101;
/** Transaction conflicts with a transaction already known */
static const unsigned int REJECT_CONFLICT = 0x102;

uint64_t CalculateCurrentUsage();

/**
 * Return a CMutableTransaction with contextual default values based on set of consensus rules at nHeight. The expiryDelta will
 * either be based on the command-line argument '-txexpirydelta' or derived from consensusParams.
 */
CMutableTransaction CreateNewContextualCMutableTransaction(
    const Consensus::Params& consensusParams,
    int nHeight,
    bool requireV4);

std::pair<std::list<CTransaction>, std::optional<uint64_t>> TakeRecentlyConflicted(const CBlockIndex* pindex);
uint64_t GetChainConnectedSequence();
void SetChainNotifiedSequence(const CChainParams& chainparams, uint64_t recentlyConflictedSequence);
bool ChainIsFullyNotified(const CChainParams& chainparams);

#endif // BITCOIN_MAIN_H
