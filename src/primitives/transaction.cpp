// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "primitives/transaction.h"
#include "policy/policy.h"

#include "hash.h"
#include "streams.h"
#include "tinyformat.h"
#include "version.h"
#include "util/strencodings.h"
#include "zip317.h"

#include <rust/ffi_guard.h>
#include <rust/transaction.h>

std::string COutPoint::ToString() const
{
    return strprintf("COutPoint(%s, %u)", hash.ToString().substr(0,10), n);
}

std::string SaplingOutPoint::ToString() const
{
    return strprintf("SaplingOutPoint(%s, %u)", hash.ToString().substr(0, 10), n);
}

std::string OrchardOutPoint::ToString() const
{
    return strprintf("OrchardOutPoint(%s, %u)", hash.ToString().substr(0, 10), n);
}

CTxIn::CTxIn(COutPoint prevoutIn, CScript scriptSigIn, uint32_t nSequenceIn)
{
    prevout = prevoutIn;
    scriptSig = scriptSigIn;
    nSequence = nSequenceIn;
}

CTxIn::CTxIn(uint256 hashPrevTx, uint32_t nOut, CScript scriptSigIn, uint32_t nSequenceIn)
{
    prevout = COutPoint(hashPrevTx, nOut);
    scriptSig = scriptSigIn;
    nSequence = nSequenceIn;
}

std::string CTxIn::ToString() const
{
    std::string str;
    str += "CTxIn(";
    str += prevout.ToString();
    if (prevout.IsNull())
        str += strprintf(", coinbase %s", HexStr(scriptSig));
    else
        str += strprintf(", scriptSig=%s", HexStr(scriptSig).substr(0, 24));
    if (nSequence != std::numeric_limits<unsigned int>::max())
        str += strprintf(", nSequence=%u", nSequence);
    str += ")";
    return str;
}

CTxOut::CTxOut(const CAmount& nValueIn, CScript scriptPubKeyIn)
{
    nValue = nValueIn;
    scriptPubKey = scriptPubKeyIn;
}

CAmount CTxOut::GetDustThreshold() const
{
    // See the comment on ONE_THIRD_DUST_THRESHOLD_RATE in policy.h.
    static const CFeeRate oneThirdDustThresholdRate {ONE_THIRD_DUST_THRESHOLD_RATE};

    if (scriptPubKey.IsUnspendable())
        return 0;

    // A typical spendable txout is 34 bytes, and will need a txin of at
    // least 148 bytes to spend. With ONE_THIRD_DUST_THRESHOLD_RATE == 100,
    // the dust threshold for such a txout would be
    // 3*floor(100*(34 + 148)/1000) zats = 54 zats.
    size_t nSize = GetSerializeSize(*this, SER_DISK, 0) + 148u;
    return 3*oneThirdDustThresholdRate.GetFee(nSize);
}

CAmount CTxOut::GetPqDustThreshold()
{
    // See the comment on ONE_THIRD_DUST_THRESHOLD_RATE in policy.h. A PQ output encodes to
    // PQ_OUTPUT_SIZE bytes. As in GetDustThreshold, spending it counts as a 148-byte input.
    static const CFeeRate oneThirdDustThresholdRate {ONE_THIRD_DUST_THRESHOLD_RATE};
    return 3*oneThirdDustThresholdRate.GetFee(PQ_OUTPUT_SIZE + 148u);
}

uint256 CTxOut::GetHash() const
{
    return SerializeHash(*this);
}

std::string CTxOut::ToString() const
{
    return strprintf("CTxOut(nValue=%d.%08d, scriptPubKey=%s)", nValue / COIN, nValue % COIN, HexStr(scriptPubKey).substr(0, 30));
}


CMutableTransaction::CMutableTransaction() : nVersion(CTransaction::SPROUT_MIN_CURRENT_VERSION), fOverwintered(false), nVersionGroupId(0), nExpiryHeight(0), nLockTime(0) {}
CMutableTransaction::CMutableTransaction(const CTransaction& tx) : nVersion(tx.nVersion), fOverwintered(tx.fOverwintered), nVersionGroupId(tx.nVersionGroupId), nExpiryHeight(tx.nExpiryHeight),
                                                                   nConsensusBranchId(tx.GetConsensusBranchId()),
                                                                   vin(tx.vin), vout(tx.vout), nLockTime(tx.nLockTime),
                                                                   saplingBundle(tx.GetSaplingBundle()),
                                                                   orchardBundle(tx.GetOrchardBundle()),
                                                                   ironwoodBundle(tx.GetIronwoodBundle()),
                                                                   vJoinSplit(tx.vJoinSplit), joinSplitPubKey(tx.joinSplitPubKey), joinSplitSig(tx.joinSplitSig),
                                                                   v7Data(tx.IsV7() ? std::optional<V7Data>(tx.GetV7()) : std::nullopt)
{
}

/**
 * The legacy view of a v7 transaction (N1): `vin` and `vout` hold only the legacy inputs
 * and outputs. The PQ inputs and outputs and the coinbase bundle stay in V7Data, so a v7
 * coinbase has no `vin[0]`. The lock time comes from the transparent bundle, and is 0
 * without inputs; the expiry height and branch ID come from the header.
 */
struct V7LegacyView {
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    SaplingBundle saplingBundle;
    OrchardBundle orchardBundle;
    OrchardBundle ironwoodBundle;

    explicit V7LegacyView(const V7Data& data) :
        saplingBundle(data.GetSaplingBundle()),
        orchardBundle(data.GetOrchardBundle()),
        ironwoodBundle(data.GetIronwoodBundle())
    {
        auto bytes = data.GetLegacyTransparent();
        CDataStream ss(
            reinterpret_cast<const char*>(bytes.data()),
            reinterpret_cast<const char*>(bytes.data() + bytes.size()),
            SER_NETWORK, PROTOCOL_VERSION);
        ss >> vin;
        ss >> vout;
        if (!ss.empty()) {
            throw std::ios_base::failure("v7 legacy transparent fields have trailing data");
        }
    }
};

void CMutableTransaction::SetV7(V7Data&& data)
{
    V7LegacyView view(data);
    const auto& shape = data.GetShape();
    fOverwintered = true;
    nVersion = V7_TX_VERSION;
    nVersionGroupId = V7_VERSION_GROUP_ID;
    nConsensusBranchId = shape.consensus_branch_id;
    nLockTime = shape.lock_time;
    nExpiryHeight = shape.expiry_height;
    vin = std::move(view.vin);
    vout = std::move(view.vout);
    saplingBundle = std::move(view.saplingBundle);
    orchardBundle = std::move(view.orchardBundle);
    ironwoodBundle = std::move(view.ironwoodBundle);
    vJoinSplit.clear();
    joinSplitPubKey = ed25519::VerificationKey();
    joinSplitSig = ed25519::Signature();
    v7Data = std::move(data);
}

void CTransaction::SetV7(V7Data&& data)
{
    V7LegacyView view(data);
    const auto& shape = data.GetShape();
    *const_cast<bool*>(&fOverwintered) = true;
    *const_cast<int32_t*>(&nVersion) = V7_TX_VERSION;
    *const_cast<uint32_t*>(&nVersionGroupId) = V7_VERSION_GROUP_ID;
    nConsensusBranchId = shape.consensus_branch_id;
    *const_cast<uint32_t*>(&nLockTime) = shape.lock_time;
    *const_cast<uint32_t*>(&nExpiryHeight) = shape.expiry_height;
    *const_cast<std::vector<CTxIn>*>(&vin) = std::move(view.vin);
    *const_cast<std::vector<CTxOut>*>(&vout) = std::move(view.vout);
    saplingBundle = std::move(view.saplingBundle);
    orchardBundle = std::move(view.orchardBundle);
    ironwoodBundle = std::move(view.ironwoodBundle);
    const_cast<std::vector<JSDescription>*>(&vJoinSplit)->clear();
    *const_cast<ed25519::VerificationKey*>(&joinSplitPubKey) = ed25519::VerificationKey();
    *const_cast<ed25519::Signature*>(&joinSplitSig) = ed25519::Signature();
    v7Data = std::move(data);
}

/**
 * Throws if `zcash_transaction_digests` returned anything but ZCASH_TX_DIGESTS_OK.
 * An invalid transaction throws std::ios_base::failure, as deserialization errors do.
 * A Rust panic throws RustPanicError, so the caller cannot mistake it for invalid data.
 */
static void CheckTransactionDigests(const char* caller, uint8_t status)
{
    switch (status) {
    case ZCASH_TX_DIGESTS_OK:
        return;
    case ZCASH_TX_DIGESTS_PANICKED:
        throw RustPanicError(strprintf("%s: Rust panic in zcash_transaction_digests", caller));
    default:
        throw std::ios_base::failure(strprintf("%s: Invalid transaction format", caller));
    }
}

uint256 CMutableTransaction::GetHash() const
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << *this;
    uint256 hash;
    CheckTransactionDigests(
        "CMutableTransaction::GetHash",
        zcash_transaction_digests(
            reinterpret_cast<const unsigned char*>(ss.data()),
            ss.size(),
            hash.begin(),
            nullptr));
    return hash;
}

uint256 CMutableTransaction::GetAuthDigest() const
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << *this;
    uint256 authDigest;
    CheckTransactionDigests(
        "CMutableTransaction::GetAuthDigest",
        zcash_transaction_digests(
            reinterpret_cast<const unsigned char*>(ss.data()),
            ss.size(),
            nullptr,
            authDigest.begin()));
    return authDigest;
}

void CTransaction::UpdateHash() const
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << *this;
    // CONSENSUS: `zcash_transaction_digests` reparses the serialized transaction through
    // librustzcash, which enforces consensus encoding rules (e.g. canonical Orchard element
    // encodings, and from NU6.2 the canonical Orchard proof size, keyed on the transaction's
    // own v5+ consensus branch id; see `zcash_transaction_digests` in src/rust/src/
    // transaction_ffi.rs). This runs on construction of every CTransaction, so the throw
    // below is how those rules reject a malformed transaction. Do not weaken this throw or
    // skip the reparse on the assumption it is only computing hashes.
    CheckTransactionDigests(
        "CTransaction::UpdateHash",
        zcash_transaction_digests(
            reinterpret_cast<const unsigned char*>(ss.data()),
            ss.size(),
            const_cast<uint256*>(&wtxid.hash)->begin(),
            const_cast<uint256*>(&wtxid.authDigest)->begin()));
}

CTransaction::CTransaction() : nVersion(CTransaction::SPROUT_MIN_CURRENT_VERSION),
                               fOverwintered(false), nVersionGroupId(0), nExpiryHeight(0),
                               nConsensusBranchId(std::nullopt),
                               vin(), vout(), nLockTime(0),
                               saplingBundle(),
                               orchardBundle(),
                               ironwoodBundle(),
                               vJoinSplit(), joinSplitPubKey(), joinSplitSig() { }

static bool HasV7Header(const CMutableTransaction& tx)
{
    return tx.fOverwintered &&
        tx.nVersion == V7_TX_VERSION &&
        tx.nVersionGroupId == V7_VERSION_GROUP_ID;
}

CTransaction::CTransaction(const CMutableTransaction &tx) : nVersion(tx.nVersion), fOverwintered(tx.fOverwintered), nVersionGroupId(tx.nVersionGroupId), nExpiryHeight(tx.nExpiryHeight),
                                                            nConsensusBranchId(tx.nConsensusBranchId),
                                                            vin(tx.vin), vout(tx.vout), nLockTime(tx.nLockTime),
                                                            saplingBundle(tx.saplingBundle),
                                                            orchardBundle(tx.orchardBundle),
                                                            ironwoodBundle(tx.ironwoodBundle),
                                                            vJoinSplit(tx.vJoinSplit), joinSplitPubKey(tx.joinSplitPubKey), joinSplitSig(tx.joinSplitSig),
                                                            v7Data(HasV7Header(tx) ? tx.v7Data : std::nullopt)
{
    UpdateHash();
}

// Protected constructor which only derived classes can call.
// For developer testing only.
CTransaction::CTransaction(
    const CMutableTransaction &tx,
    bool evilDeveloperFlag) : nVersion(tx.nVersion), fOverwintered(tx.fOverwintered), nVersionGroupId(tx.nVersionGroupId), nExpiryHeight(tx.nExpiryHeight),
                              nConsensusBranchId(tx.nConsensusBranchId),
                              vin(tx.vin), vout(tx.vout), nLockTime(tx.nLockTime),
                              saplingBundle(tx.saplingBundle),
                              orchardBundle(tx.orchardBundle),
                              ironwoodBundle(tx.ironwoodBundle),
                              vJoinSplit(tx.vJoinSplit), joinSplitPubKey(tx.joinSplitPubKey), joinSplitSig(tx.joinSplitSig),
                              v7Data(HasV7Header(tx) ? tx.v7Data : std::nullopt)
{
    assert(evilDeveloperFlag);
}

CTransaction::CTransaction(CMutableTransaction &&tx) : nVersion(tx.nVersion),
                                                       fOverwintered(tx.fOverwintered), nVersionGroupId(tx.nVersionGroupId),
                                                       nConsensusBranchId(tx.nConsensusBranchId),
                                                       vin(std::move(tx.vin)), vout(std::move(tx.vout)),
                                                       nLockTime(tx.nLockTime), nExpiryHeight(tx.nExpiryHeight),
                                                       saplingBundle(std::move(tx.saplingBundle)),
                                                       orchardBundle(std::move(tx.orchardBundle)),
                                                       ironwoodBundle(std::move(tx.ironwoodBundle)),
                                                       vJoinSplit(std::move(tx.vJoinSplit)),
                                                       joinSplitPubKey(std::move(tx.joinSplitPubKey)), joinSplitSig(std::move(tx.joinSplitSig)),
                                                       v7Data(HasV7Header(tx) ? std::move(tx.v7Data) : std::nullopt)
{
    UpdateHash();
}

CTransaction& CTransaction::operator=(const CTransaction &tx) {
    *const_cast<bool*>(&fOverwintered) = tx.fOverwintered;
    *const_cast<int*>(&nVersion) = tx.nVersion;
    *const_cast<uint32_t*>(&nVersionGroupId) = tx.nVersionGroupId;
    nConsensusBranchId = tx.nConsensusBranchId;
    *const_cast<std::vector<CTxIn>*>(&vin) = tx.vin;
    *const_cast<std::vector<CTxOut>*>(&vout) = tx.vout;
    *const_cast<unsigned int*>(&nLockTime) = tx.nLockTime;
    *const_cast<uint32_t*>(&nExpiryHeight) = tx.nExpiryHeight;
    saplingBundle = tx.saplingBundle;
    orchardBundle = tx.orchardBundle;
    ironwoodBundle = tx.ironwoodBundle;
    *const_cast<std::vector<JSDescription>*>(&vJoinSplit) = tx.vJoinSplit;
    *const_cast<ed25519::VerificationKey*>(&joinSplitPubKey) = tx.joinSplitPubKey;
    *const_cast<ed25519::Signature*>(&joinSplitSig) = tx.joinSplitSig;
    v7Data = tx.v7Data;
    *const_cast<uint256*>(&wtxid.hash) = tx.wtxid.hash;
    *const_cast<uint256*>(&wtxid.authDigest) = tx.wtxid.authDigest;
    return *this;
}

std::vector<COutPoint> CTransaction::GetPqPrevouts() const
{
    std::vector<COutPoint> prevouts;
    if (v7Data) {
        const auto& inputs = v7Data->GetShape().pq_inputs;
        prevouts.reserve(inputs.size());
        for (const auto& input : inputs) {
            prevouts.emplace_back(uint256::FromRawBytes(input.prevout_hash), input.prevout_n);
        }
    }
    return prevouts;
}

std::vector<COutPoint> CTransaction::GetAllPrevouts() const
{
    std::vector<COutPoint> prevouts;
    prevouts.reserve(vin.size() + (v7Data ? v7Data->GetShape().pq_inputs.size() : 0));
    for (const CTxIn& txin : vin) {
        prevouts.push_back(txin.prevout);
    }
    if (v7Data) {
        for (const auto& input : v7Data->GetShape().pq_inputs) {
            prevouts.emplace_back(uint256::FromRawBytes(input.prevout_hash), input.prevout_n);
        }
    }
    return prevouts;
}

std::vector<CTxOut> CTransaction::GetPqOutputs() const
{
    std::vector<CTxOut> outputs;
    if (v7Data) {
        const auto& pqOutputs = v7Data->GetShape().pq_outputs;
        outputs.reserve(pqOutputs.size());
        for (const auto& output : pqOutputs) {
            outputs.emplace_back(output.value, CScript(output.script.begin(), output.script.end()));
        }
    }
    return outputs;
}

CAmount CTransaction::GetValueOut() const
{
    CAmount nValueOut = 0;
    for (const auto& out : vout) {
        if (!MoneyRange(out.nValue)) {
            throw std::runtime_error("CTransaction::GetValueOut(): nValue out of range");
        }
        nValueOut += out.nValue;
        if (!MoneyRange(nValueOut)) {
            throw std::runtime_error("CTransaction::GetValueOut(): nValueOut out of range");
        }
    }
    // PQ outputs are transparent outputs too (ZIP 273 "Value pool delta").
    if (v7Data) {
        for (const auto& out : v7Data->GetShape().pq_outputs) {
            if (!MoneyRange(out.value)) {
                throw std::runtime_error("CTransaction::GetValueOut(): PQ output value out of range");
            }
            nValueOut += out.value;
            if (!MoneyRange(nValueOut)) {
                throw std::runtime_error("CTransaction::GetValueOut(): nValueOut out of range");
            }
        }
    }

    auto valueBalanceSapling = saplingBundle.GetValueBalance();
    if (valueBalanceSapling <= 0) {
        // NB: negative valueBalanceSapling "takes" money from the transparent value pool just as outputs do
        if (!MoneyDeltaRange(valueBalanceSapling)) {
            throw std::runtime_error("CTransaction::GetValueOut(): valueBalanceSapling out of range");
        }
        nValueOut += -valueBalanceSapling;

        if (!MoneyRange(nValueOut)) {
            throw std::runtime_error("CTransaction::GetValueOut(): value out of range");
        }
    }

    auto valueBalanceOrchard = orchardBundle.GetValueBalance();
    if (valueBalanceOrchard <= 0) {
        // NB: negative valueBalanceOrchard "takes" money from the transparent value pool just as outputs do
        if (!MoneyDeltaRange(valueBalanceOrchard)) {
            throw std::runtime_error("CTransaction::GetValueOut(): valueBalanceOrchard out of range");
        }
        nValueOut += -valueBalanceOrchard;

        if (!MoneyRange(nValueOut)) {
            throw std::runtime_error("CTransaction::GetValueOut(): value out of range");
        }
    }

    auto valueBalanceIronwood = ironwoodBundle.GetValueBalance();
    if (valueBalanceIronwood <= 0) {
        // NB: negative valueBalanceIronwood "takes" money from the transparent value pool just as outputs do
        if (!MoneyDeltaRange(valueBalanceIronwood)) {
            throw std::runtime_error("CTransaction::GetValueOut(): valueBalanceIronwood out of range");
        }
        nValueOut += -valueBalanceIronwood;

        if (!MoneyRange(nValueOut)) {
            throw std::runtime_error("CTransaction::GetValueOut(): value out of range");
        }
    }

    for (const auto& jsDescription : vJoinSplit) {
        // NB: vpub_old "takes" money from the transparent value pool just as outputs do
        if (!MoneyRange(jsDescription.vpub_old)) {
            throw std::runtime_error("CTransaction::GetValueOut(): vpub_old out of range");
        }
        nValueOut += jsDescription.vpub_old;
        if (!MoneyRange(nValueOut)) {
            throw std::runtime_error("CTransaction::GetValueOut(): value out of range");
        }
    }
    return nValueOut;
}

CAmount CTransaction::GetShieldedValueIn() const
{
    CAmount nValue = 0;

    auto valueBalanceSapling = saplingBundle.GetValueBalance();
    if (valueBalanceSapling >= 0) {
        // NB: positive valueBalanceSapling "gives" money to the transparent value pool just as inputs do
        if (valueBalanceSapling > MAX_MONEY) {
            throw std::runtime_error("CTransaction::GetShieldedValueIn(): valueBalanceSapling out of range");
        }
        nValue += valueBalanceSapling;

        if (!MoneyRange(nValue)) {
            throw std::runtime_error("CTransaction::GetShieldedValueIn(): value out of range");
        }
    }

    auto valueBalanceOrchard = orchardBundle.GetValueBalance();
    if (valueBalanceOrchard >= 0) {
        // NB: positive valueBalanceOrchard "gives" money to the transparent value pool just as inputs do
        if (valueBalanceOrchard > MAX_MONEY) {
            throw std::runtime_error("CTransaction::GetShieldedValueIn(): valueBalanceOrchard out of range");
        }
        nValue += valueBalanceOrchard;
        if (!MoneyRange(nValue)) {
            throw std::runtime_error("CTransaction::GetShieldedValueIn(): nValue out of range");
        }
    }

    auto valueBalanceIronwood = ironwoodBundle.GetValueBalance();
    if (valueBalanceIronwood >= 0) {
        // NB: positive valueBalanceIronwood "gives" money to the transparent value pool just as inputs do
        if (valueBalanceIronwood > MAX_MONEY) {
            throw std::runtime_error("CTransaction::GetShieldedValueIn(): valueBalanceIronwood out of range");
        }
        nValue += valueBalanceIronwood;
        if (!MoneyRange(nValue)) {
            throw std::runtime_error("CTransaction::GetShieldedValueIn(): nValue out of range");
        }
    }

    for (const auto& jsDescription : vJoinSplit) {
        // NB: vpub_new "gives" money to the transparent value pool just as inputs do
        if (!MoneyRange(jsDescription.vpub_new)) {
            throw std::runtime_error("CTransaction::GetShieldedValueIn(): vpub_new out of range");
        }
        nValue += jsDescription.vpub_new;
        if (!MoneyRange(nValue)) {
            throw std::runtime_error("CTransaction::GetShieldedValueIn(): value out of range");
        }
    }

    if (IsCoinBase() && nValue != 0) {
        throw std::runtime_error("CTransaction::GetShieldedValueIn(): shielded value of inputs must be zero in coinbase transactions.");
    }

    return nValue;
}

CAmount CTransaction::GetConventionalFee() const {
    return CalculateConventionalFee(GetLogicalActionCount());
}

CAmount CTransaction::GetMempoolConventionalFee() const {
    return CalculateMempoolConventionalFee(GetLogicalActionCount());
}

size_t CTransaction::GetLogicalActionCount() const {
    std::vector<size_t> pqInputScriptSizes;
    size_t pqOutputCount = 0;
    if (v7Data) {
        const auto& shape = v7Data->GetShape();
        for (const auto& input : shape.pq_inputs) {
            pqInputScriptSizes.push_back(input.script_size);
        }
        pqOutputCount = shape.pq_outputs.size();
    }
    return CalculateLogicalActionCount(
            vin,
            vout,
            vJoinSplit.size(),
            GetSaplingSpendsCount(),
            GetSaplingOutputsCount(),
            // Orchard and Ironwood actions share the same logical-action count.
            orchardBundle.GetNumActions() + ironwoodBundle.GetNumActions(),
            pqInputScriptSizes,
            pqOutputCount,
            IsV7() ? V7_SIGHASH_INFO_SIZE : 0,
            TRANSPARENT_INPUT_BYTES_PER_ACTION);
}

std::string CTransaction::ToString() const
{
    std::string str;
    if (!fOverwintered) {
        str += strprintf("CTransaction(hash=%s, ver=%d, vin.size=%u, vout.size=%u, nLockTime=%u)\n",
            GetHash().ToString().substr(0,10),
            nVersion,
            vin.size(),
            vout.size(),
            nLockTime);
    } else if (nVersion >= SAPLING_MIN_TX_VERSION) {
        str += strprintf("CTransaction(hash=%s, ver=%d, fOverwintered=%d, nVersionGroupId=%08x, vin.size=%u, vout.size=%u, nLockTime=%u, nExpiryHeight=%u, valueBalanceSapling=%u, vSaplingSpend.size=%u, vSaplingOutput.size=%u",
            GetHash().ToString().substr(0,10),
            nVersion,
            fOverwintered,
            nVersionGroupId,
            vin.size(),
            vout.size(),
            nLockTime,
            nExpiryHeight,
            saplingBundle.GetValueBalance(),
            GetSaplingSpendsCount(),
            GetSaplingOutputsCount());
        if (nVersion >= ZIP225_MIN_TX_VERSION) {
            str += strprintf(", nConsensusBranchId=%08x, valueBalanceOrchard=%u, vOrchardAction.size=%u",
                nConsensusBranchId.value_or(0),
                orchardBundle.GetValueBalance(),
                orchardBundle.GetNumActions());
        }
        if (nVersion >= V6_TX_VERSION) {
            str += strprintf(", valueBalanceIronwood=%u, vIronwoodAction.size=%u",
                ironwoodBundle.GetValueBalance(),
                ironwoodBundle.GetNumActions());
        }
        str += ")\n";
    } else if (nVersion >= 3) {
        str += strprintf("CTransaction(hash=%s, ver=%d, fOverwintered=%d, nVersionGroupId=%08x, vin.size=%u, vout.size=%u, nLockTime=%u, nExpiryHeight=%u)\n",
            GetHash().ToString().substr(0,10),
            nVersion,
            fOverwintered,
            nVersionGroupId,
            vin.size(),
            vout.size(),
            nLockTime,
            nExpiryHeight);
    }
    for (unsigned int i = 0; i < vin.size(); i++)
        str += "    " + vin[i].ToString() + "\n";
    for (unsigned int i = 0; i < vout.size(); i++)
        str += "    " + vout[i].ToString() + "\n";
    return str;
}

ShieldedActionCounts::ShieldedActionCounts(const CTransaction& tx) :
    orchardActions(tx.GetOrchardBundle().GetNumActions()),
    ironwoodActions(tx.GetIronwoodBundle().GetNumActions()),
    saplingIOs(tx.GetSaplingSpendsCount() + tx.GetSaplingOutputsCount()),
    sproutJoinSplits(tx.vJoinSplit.size()) {}

ShieldedActionCounts& ShieldedActionCounts::operator+=(const ShieldedActionCounts& other)
{
    orchardActions += other.orchardActions;
    ironwoodActions += other.ironwoodActions;
    saplingIOs += other.saplingIOs;
    sproutJoinSplits += other.sproutJoinSplits;
    return *this;
}

uint64_t ShieldedActionCounts::Cost() const
{
    return orchardActions + ironwoodActions + saplingIOs + 2 * sproutJoinSplits;
}

std::optional<std::string> ShieldedActionCounts::ExceededLimit() const
{
    if (orchardActions > ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT) {
        return "bad-blk-orchard-actions";
    }
    if (ironwoodActions > ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT) {
        return "bad-blk-ironwood-actions";
    }
    if (saplingIOs > SAPLING_BLOCK_IO_LIMIT) {
        return "bad-blk-sapling-ios";
    }
    if (sproutJoinSplits > SPROUT_BLOCK_JOINSPLIT_LIMIT) {
        return "bad-blk-joinsplits";
    }
    if (Cost() > GLOBAL_SHIELDED_BUDGET) {
        return "bad-blk-shielded-cost";
    }
    return std::nullopt;
}
