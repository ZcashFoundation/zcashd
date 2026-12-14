// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "test/nu8_chain_setup.h"
#include "test/nu8_pq_spend.h"

#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "core_io.h"
#include "hash.h"
#include "key.h"
#include "main.h"
#include "net.h"
#include "policy/policy.h"
#include "protocol.h"
#include "script/standard.h"
#include "test/test_util.h"
#include "txmempool.h"
#include "univalue.h"
#include "zip317.h"

#include <rust/bridge.h>

#include <algorithm>
#include <functional>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// Lane mempool-1: the zcashd-compat mempool admits and relays v7 transactions with
// Zakura's policy (decisions D-13 and D-14; ZIP 273 "Relay policy" and "Fees"). Each
// test checks the verdict and the mempool state that Zakura gives for its case. The
// fixture applies the standard rules on regtest, as Testnet and Mainnet do.

#ifdef ENABLE_MINING

using namespace nu8_pq;

namespace {

const CAmount FEE = 30000;

const CScript& OpTrue()
{
    static const CScript script = CScript() << OP_TRUE;
    return script;
}

const CScript& P2shOpTrue()
{
    static const CScript script = GetScriptForDestination(CScriptID(OpTrue()));
    return script;
}

/** A P2SH(OP_TRUE) scriptSig: the redeem script pushed. */
CScript P2shOpTrueScriptSig()
{
    return CScript() << ToBytes(OpTrue());
}

CScript P2pkh(const CKey& key)
{
    return GetScriptForDestination(key.GetPubKey().GetID());
}

/** Queues a P2P message from `node`, as if it had arrived from the network. */
void ReceiveRawMessage(CNode& node, const char* command, const CDataStream& payload)
{
    CDataStream msg(SER_NETWORK, PROTOCOL_VERSION);
    CMessageHeader hdr(Params().MessageStart(), command, payload.size());
    uint256 hash = Hash(payload.begin(), payload.end());
    memcpy(hdr.pchChecksum, hash.begin(), CMessageHeader::CHECKSUM_SIZE);
    msg << hdr;
    msg.insert(msg.end(), payload.begin(), payload.end());
    LOCK(node.cs_vRecvMsg);
    BOOST_REQUIRE(node.ReceiveMsgBytes((const char*)&msg[0], msg.size()));
}

/** The messages queued to send to `node`, as (command, payload) pairs. */
std::vector<std::pair<std::string, CDataStream>> Outbound(CNode& node)
{
    std::vector<std::pair<std::string, CDataStream>> out;
    LOCK(node.cs_vSend);
    for (const CSerializeData& msg : node.vSendMsg) {
        CDataStream ss(msg, SER_NETWORK, PROTOCOL_VERSION);
        CMessageHeader hdr(Params().MessageStart());
        ss >> hdr;
        out.emplace_back(hdr.GetCommand(), ss);
    }
    return out;
}

/** The inventory of the `command` messages ("inv" or "getdata") queued to send to `node`. */
std::vector<CInv> OutboundInventory(CNode& node, const std::string& command)
{
    std::vector<CInv> invs;
    for (auto& [cmd, ss] : Outbound(node)) {
        if (cmd == command) {
            std::vector<CInv> part;
            ss >> part;
            invs.insert(invs.end(), part.begin(), part.end());
        }
    }
    return invs;
}

size_t CountOutbound(CNode& node, const std::string& command)
{
    const auto out = Outbound(node);
    return std::count_if(out.begin(), out.end(), [&](const auto& msg) { return msg.first == command; });
}

/** A peer at `ip` that relays transactions, past the version handshake. */
std::unique_ptr<CNode> MakePeer(uint32_t ip)
{
    struct in_addr addr;
    addr.s_addr = ip;
    auto peer = std::make_unique<CNode>(
        INVALID_SOCKET, CAddress(CService(CNetAddr(addr), Params().GetDefaultPort())), "", false);
    peer->nVersion = PROTOCOL_VERSION;
    {
        LOCK(peer->cs_vSend);
        peer->ssSend.SetVersion(PROTOCOL_VERSION);
    }
    {
        LOCK(peer->cs_vRecvMsg);
        peer->SetRecvVersion(PROTOCOL_VERSION);
    }
    {
        LOCK(peer->cs_filter);
        peer->fRelayTxes = true;
    }
    return peer;
}

/** Sends `tx` from `peer` in a `tx` message and processes it. */
void SendTx(CNode& peer, const CTransaction& tx)
{
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << tx;
    ReceiveRawMessage(peer, "tx", payload);
    ProcessMessages(Params(), &peer);
}

/** Announces `tx` to `peer`, which also puts it in the relay map, and returns the inventory sent. */
std::vector<CInv> Announce(CNode& peer, const CTransaction& tx)
{
    const size_t before = OutboundInventory(peer, "inv").size();
    peer.PushTxInventory(tx.GetWTxId());
    BOOST_REQUIRE(SendMessages(Params().GetConsensus(), &peer));
    const auto invs = OutboundInventory(peer, "inv");
    return std::vector<CInv>(invs.begin() + before, invs.end());
}

/** Whether a getdata of `inv` from `peer` is answered with a transaction. */
bool Serves(CNode& peer, const CInv& inv)
{
    const size_t before = CountOutbound(peer, "tx");
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << std::vector<CInv>{inv};
    ReceiveRawMessage(peer, "getdata", payload);
    ProcessMessages(Params(), &peer);
    return CountOutbound(peer, "tx") > before;
}

CInv WtxInv(const CTransaction& tx)
{
    return CInv(MSG_WTX, tx.GetHash(), tx.GetAuthDigest());
}

bool InPool(const CTransaction& tx)
{
    return mempool.exists(tx.GetHash());
}

/** Turns the DER signature `sig` (hash type byte excluded) into its high-S twin. */
std::vector<unsigned char> HighS(const std::vector<unsigned char>& sig)
{
    static const unsigned char ORDER[32] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41};
    BOOST_REQUIRE(sig.size() > 8 && sig[0] == 0x30 && sig[2] == 0x02);
    const size_t rLen = sig[3];
    const std::vector<unsigned char> r(sig.begin() + 4, sig.begin() + 4 + rLen);
    BOOST_REQUIRE(sig[4 + rLen] == 0x02);
    const size_t sLen = sig[5 + rLen];
    std::vector<unsigned char> s(sig.begin() + 6 + rLen, sig.begin() + 6 + rLen + sLen);
    while (s.size() > 32) s.erase(s.begin());
    s.insert(s.begin(), 32 - s.size(), 0);
    // n - s, big-endian.
    std::vector<unsigned char> high(32);
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int d = int(ORDER[i]) - int(s[i]) - borrow;
        borrow = d < 0;
        high[i] = (unsigned char)(d + (borrow ? 256 : 0));
    }
    if (high[0] & 0x80) high.insert(high.begin(), 0);
    std::vector<unsigned char> out{0x30, 0, 0x02, (unsigned char)r.size()};
    out.insert(out.end(), r.begin(), r.end());
    out.push_back(0x02);
    out.push_back((unsigned char)high.size());
    out.insert(out.end(), high.begin(), high.end());
    out[1] = out.size() - 2;
    return out;
}

/** Turns the DER signature `sig` into a non-strict encoding: R gains a zero byte. */
std::vector<unsigned char> PaddedR(const std::vector<unsigned char>& sig)
{
    std::vector<unsigned char> out(sig);
    out.insert(out.begin() + 4, 0x00);
    out[3] += 1;
    out[1] += 1;
    return out;
}

/** Regtest with NU8 at NU8_HEIGHT, the standard rules on, and P2SH(OP_TRUE) coins at height 101. */
struct Nu8MempoolSetup : public Nu8ChainSetup {
    static constexpr int NU8_HEIGHT = 110;

    bool previousRequireStandard;
    bool previousIBD;
    uint256 funding;
    std::vector<CAmount> fundValues;

    Nu8MempoolSetup() : Nu8ChainSetup(NU8_HEIGHT)
    {
        previousRequireStandard = UpdateRegtestRequireStandardForTesting(true);
        previousIBD = TestSetIBD(false);
        CNode::ClearBanned();
    }

    ~Nu8MempoolSetup()
    {
        CNode::ClearBanned();
        TestSetIBD(previousIBD);
        UpdateRegtestRequireStandardForTesting(previousRequireStandard);
        mempool.clear();
    }

    /**
     * The next block with `txs` after a coinbase from the block template, solved. The
     * coinbase also collects the miner's share of `fees` (ZIP 235).
     */
    CBlock Assemble(const std::vector<CTransaction>& txs, CAmount fees)
    {
        auto tmpl = Template();
        tmpl->block.vtx.resize(1);
        // The template's coinbase collects the miner's share of the mempool's fees
        // (vTxFees[0] is its negation); this block collects the share of `fees` instead.
        const CAmount feeShare = Params().GetConsensus().MinerFeeShare(chainActive.Height() + 1, fees);
        if (feeShare + tmpl->vTxFees[0] != 0) {
            CMutableTransaction coinbase(tmpl->block.vtx[0]);
            auto miner = std::find_if(coinbase.vout.begin(), coinbase.vout.end(), [&](const CTxOut& out) {
                return out.scriptPubKey == coinbaseScript;
            });
            BOOST_REQUIRE(miner != coinbase.vout.end());
            miner->nValue += feeShare + tmpl->vTxFees[0];
            tmpl->block.vtx[0] = coinbase;
        }
        for (const auto& tx : txs) {
            tmpl->block.vtx.push_back(tx);
        }
        unsigned int extraNonce = 0;
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, Params().GetConsensus());
        CBlock block = tmpl->block;
        Solve(block);
        return block;
    }

    /**
     * Mines the next block with only `txs`, which pay `fees` in total, and returns the
     * reject reason, or nullopt if it became the tip.
     */
    std::optional<std::string> MineWith(const std::vector<CTransaction>& txs, CAmount fees = 0)
    {
        return Process(Assemble(txs, fees));
    }

    void MineRequired(const std::vector<CTransaction>& txs, CAmount fees = 0)
    {
        const auto reject = MineWith(txs, fees);
        BOOST_REQUIRE_MESSAGE(!reject.has_value(), "block rejected: " + reject.value_or(""));
    }

    /** Mines empty blocks until the tip is at nHeight. */
    void MineEmptyTo(int nHeight)
    {
        while (chainActive.Height() < nHeight) {
            MineRequired({});
        }
    }

    /** Splits the coinbase of height 1 into `count` P2SH(OP_TRUE) coins at height 101. */
    void Fund(int count)
    {
        MineTo(100);
        const auto& consensus = Params().GetConsensus();
        const CTransaction& prev = coinbaseTxns.at(0);
        const uint32_t branch = CurrentEpochBranchId(chainActive.Height() + 1, consensus);
        CMutableTransaction mtx;
        mtx.fOverwintered = true;
        mtx.nVersion = ZIP225_TX_VERSION;
        mtx.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
        mtx.nConsensusBranchId = branch;
        mtx.vin.emplace_back(COutPoint(prev.GetHash(), 0));
        const CAmount value = prev.vout[0].nValue / count;
        for (int i = 0; i < count; i++) {
            fundValues.push_back(i + 1 == count ? prev.vout[0].nValue - (count - 1) * value : value);
            mtx.vout.emplace_back(fundValues.back(), P2shOpTrue());
        }
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL, branch));
        MineRequired({CTransaction(mtx)});
        funding = mtx.GetHash();
    }

    /** A v7 legacy input that spends the funding coin `n`. */
    Input FundInput(uint32_t n) const
    {
        return {COutPoint(funding, n), CTxOut(fundValues.at(n), P2shOpTrue()), P2shOpTrueScriptSig()};
    }

    /**
     * A v7 transaction that spends `from` to one PQ coin of `value` for each body of
     * `bodies`, after `legacyOutputs` and a P2SH(OP_TRUE) change output, paying FEE.
     */
    Spend PayToPqSpend(const Input& from, const std::vector<CScript>& bodies, CAmount value,
                       const std::vector<Output>& legacyOutputs = {})
    {
        Spend pay;
        pay.legacy.push_back(from);
        pay.outputs = legacyOutputs;
        CAmount rest = from.coin.nValue - value * CAmount(bodies.size()) - FEE;
        for (const Output& out : legacyOutputs) rest -= out.value;
        pay.outputs.insert(pay.outputs.begin(), LegacyOutput(rest, P2shOpTrue()));
        for (const CScript& body : bodies) {
            pay.outputs.push_back(PqOutput(value, CommitmentTo(body)));
        }
        pay.fee = FEE;
        pay.Build();
        return pay;
    }

    /** The PQ coins that `pay` (from PayToPqSpend) creates, as unsigned PQ inputs. */
    static std::vector<Input> PqCoinsOf(const Spend& pay, const std::vector<CScript>& bodies, CAmount value)
    {
        std::vector<Input> out;
        const uint32_t firstPq = pay.tx.vout.size();
        for (uint32_t j = 0; j < bodies.size(); j++) {
            out.push_back({COutPoint(pay.tx.GetHash(), firstPq + j), PqCoin(value, bodies[j]), InputScript({}, bodies[j])});
        }
        return out;
    }

    /** Mines PayToPqSpend and returns its PQ coins. */
    std::vector<Input> PayToPq(const Input& from, const std::vector<CScript>& bodies, CAmount value,
                               const std::vector<Output>& legacyOutputs = {})
    {
        const Spend pay = PayToPqSpend(from, bodies, value, legacyOutputs);
        MineRequired({pay.tx}, FEE);
        return PqCoinsOf(pay, bodies, value);
    }

    /** Submits `tx` as the P2P path does, and returns the reject reason if it is refused. */
    std::optional<std::string> Submit(const CTransaction& tx, int* dos = nullptr)
    {
        LOCK(cs_main);
        CValidationState state;
        bool missingInputs = false;
        if (AcceptToMemoryPool(Params(), mempool, state, tx, true, &missingInputs)) {
            return std::nullopt;
        }
        if (missingInputs) {
            return std::string("missing-inputs");
        }
        int level = -1;
        BOOST_CHECK(state.IsInvalid(level));
        if (dos) *dos = level;
        return state.GetRejectReason();
    }

    /** Removes `tx` and its descendants from the mempool. */
    static void Evict(const CTransaction& tx)
    {
        LOCK(mempool.cs);
        std::list<CTransaction> removed;
        mempool.remove(tx, removed, true);
    }

    /** Runs CTxMemPool::check unconditionally against the current chain tip coins view. */
    static void CheckMempool()
    {
        LOCK(cs_main);
        const uint32_t previous = mempool.GetCheckFrequency();
        mempool.setSanityCheck(1.0);
        mempool.check(pcoinsTip);
        mempool.setSanityCheck(previous ? 1.0 : 0.0);
    }
};

/** A spend of the PQ coin `in`, locked to the single-key body of `seed`, to `outputs`, signed. */
Spend SignedPqSpend(const Input& in, const Seed& seed, const std::vector<Output>& outputs, CAmount fee)
{
    Spend spend;
    spend.pq.push_back(in);
    spend.outputs = outputs;
    spend.fee = fee;
    spend.Build();
    spend.SignSingleKey(0, seed);
    return spend;
}

/** The unsigned PQ input that spends PQ output `j` of `parent`, locked to `body`. */
Input PqChild(const Spend& parent, uint32_t j, CAmount value, const CScript& body)
{
    return {COutPoint(parent.tx.GetHash(), parent.tx.vout.size() + j), PqCoin(value, body), InputScript({}, body)};
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_mempool_tests, Nu8MempoolSetup)

// case-40 (nu8-186, nu8-334): a PQ input may spend a PQ output of a transaction in the
// mempool, and a chain of such spends is mined together. The fourth transaction of the
// chain is case-148's package limit.
BOOST_AUTO_TEST_CASE(pq_child_spends_an_unmined_pq_output)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const Seed seedA = KeySeed(11), seedB = KeySeed(12), seedC = KeySeed(13);
    const CScript bodyA = SingleKeyBody(KeyOf(seedA));
    const CScript bodyB = SingleKeyBody(KeyOf(seedB));
    const CScript bodyC = SingleKeyBody(KeyOf(seedC));
    const CAmount value = 1000000;

    const Spend parent = PayToPqSpend(FundInput(0), {bodyA}, value);
    BOOST_REQUIRE_EQUAL(Submit(parent.tx).value_or("accepted"), "accepted");
    const Spend child = SignedPqSpend(PqChild(parent, 0, value, bodyA), seedA,
                                      {PqOutput(value - FEE, CommitmentTo(bodyB))}, FEE);
    BOOST_CHECK_EQUAL(Submit(child.tx).value_or("accepted"), "accepted");
    const Spend grandchild = SignedPqSpend(PqChild(child, 0, value - FEE, bodyB), seedB,
                                           {PqOutput(value - 2 * FEE, CommitmentTo(bodyC))}, FEE);
    BOOST_CHECK_EQUAL(Submit(grandchild.tx).value_or("accepted"), "accepted");
    {
        LOCK(mempool.cs);
        BOOST_CHECK(mempool.mapNextTx.count(COutPoint(parent.tx.GetHash(), parent.tx.vout.size())));
        BOOST_CHECK(mempool.mapNextTx.count(COutPoint(child.tx.GetHash(), 0)));
    }

    // The miner takes the chain in order, and the grandchild's PQ output is a PQ coin.
    MineBlock();
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
    LOCK(cs_main);
    CCoins coins;
    BOOST_REQUIRE(pcoinsTip->GetCoins(grandchild.tx.GetHash(), coins));
    BOOST_CHECK(coins.IsAvailable(0));
    BOOST_CHECK(coins.IsPqCoin(0));
}

// case-88 (nu8-102, nu8-335): a PQ spend paying 400 per conventional action less one
// zatoshi is refused for an unpaid action; a block accepts it.
BOOST_AUTO_TEST_CASE(fee_one_zatoshi_short_rejects)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const Seed seed = KeySeed(21);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const CAmount value = 1000000;
    const auto coins = PayToPq(FundInput(0), {body}, value);

    const CAmount conventional = 400 * 50;
    const Spend shortSpend = SignedPqSpend(coins[0], seed, {LegacyOutput(value - conventional + 1, P2shOpTrue())}, conventional - 1);
    BOOST_REQUIRE_EQUAL(shortSpend.tx.GetLogicalActionCount(), 50u);
    BOOST_CHECK_EQUAL(shortSpend.tx.GetMempoolConventionalFee(), conventional);
    int dos = -1;
    const auto reason = Submit(shortSpend.tx, &dos);
    BOOST_REQUIRE(reason.has_value());
    BOOST_CHECK_EQUAL(reason.value(), "tx unpaid action limit exceeded: 1 action(s) exceeds limit of 0");
    BOOST_CHECK_EQUAL(dos, 0);
    BOOST_CHECK(!InPool(shortSpend.tx));

    const Spend exact = SignedPqSpend(coins[0], seed, {LegacyOutput(value - conventional, P2shOpTrue())}, conventional);
    BOOST_CHECK_EQUAL(Submit(exact.tx).value_or("accepted"), "accepted");
    Evict(exact.tx);

    MineRequired({shortSpend.tx}, conventional - 1);
}

// case-89 (nu8-335, nu8-345): the mempool accepts 400, 999 and 1,000 zatoshis per
// conventional action, for a PQ spend (B1), a spend to a PQ output (B2) and a v5 P2PKH
// spend, as Zakura's does. The wallet's 1,000 covers it.
BOOST_AUTO_TEST_CASE(marginal_fee_of_400_accepts)
{
    Fund(3);
    MineEmptyTo(NU8_HEIGHT);
    const Seed seed = KeySeed(31);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const CKey key = CKey::TestOnlyRandomKey(true);
    keystore.AddKey(key);
    const CAmount value = 1000000;
    const auto pq = PayToPq(FundInput(0), {body}, value, {LegacyOutput(value, P2pkh(key))});
    const COutPoint p2pkhCoin(pq[0].prevout.hash, 1);

    for (const CAmount perAction : {400, 999, 1000}) {
        BOOST_TEST_CONTEXT("per action " << perAction) {
            // B1: a single-key PQ spend, 50 actions.
            const CAmount b1Fee = perAction * 50;
            const Spend b1 = SignedPqSpend(pq[0], seed, {LegacyOutput(value - b1Fee, P2shOpTrue())}, b1Fee);
            BOOST_CHECK_EQUAL(b1.tx.GetLogicalActionCount(), 50u);
            BOOST_CHECK_EQUAL(Submit(b1.tx).value_or("accepted"), "accepted");
            Evict(b1.tx);

            // B2: a legacy input paying a change output and a PQ output, 32 + 42 bytes of
            // outputs: 3 actions.
            const CAmount b2Fee = perAction * 3;
            Spend b2;
            b2.legacy.push_back(FundInput(1));
            b2.outputs = {LegacyOutput(FundInput(1).coin.nValue - 1000 - b2Fee, P2shOpTrue()),
                          PqOutput(1000, CommitmentTo(body))};
            b2.fee = b2Fee;
            b2.Build();
            BOOST_CHECK_EQUAL(b2.tx.GetLogicalActionCount(), 3u);
            BOOST_CHECK_EQUAL(Submit(b2.tx).value_or("accepted"), "accepted");
            Evict(b2.tx);

            // A v5 P2PKH spend, the two grace actions.
            const CAmount v5Fee = perAction * 2;
            CMutableTransaction mtx = CreateNewContextualCMutableTransaction(
                Params().GetConsensus(), chainActive.Height() + 1, false);
            mtx.vin.emplace_back(p2pkhCoin);
            mtx.vout.emplace_back(value - v5Fee, P2pkh(key));
            const PrecomputedTransactionData txdata(mtx, {CTxOut(value, P2pkh(key))});
            BOOST_REQUIRE(SignSignature(keystore, P2pkh(key), mtx, txdata, 0, value, SIGHASH_ALL,
                                        CurrentEpochBranchId(chainActive.Height() + 1, Params().GetConsensus())));
            const CTransaction v5(mtx);
            BOOST_CHECK_EQUAL(v5.nVersion, 5);
            BOOST_CHECK_EQUAL(Submit(v5).value_or("accepted"), "accepted");
            Evict(v5);
        }
    }
}

// case-93 (nu8-185, nu8-333): a PQ output of 56 zatoshis is dust and 57 is not; a P2PKH
// output of 53 is dust and 54 is not. Blocks accept dust.
BOOST_AUTO_TEST_CASE(pq_dust_below_57)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const CScript body = CScript() << OP_TRUE;
    const CKey key = CKey::TestOnlyRandomKey(true);
    auto pay = [&](const Output& out) {
        Spend spend;
        spend.legacy.push_back(FundInput(0));
        spend.outputs = {LegacyOutput(FundInput(0).coin.nValue - out.value - FEE, P2shOpTrue()), out};
        spend.fee = FEE;
        return spend.Build().tx;
    };
    const CTransaction pq56 = pay(PqOutput(56, CommitmentTo(body)));
    const CTransaction pq57 = pay(PqOutput(57, CommitmentTo(body)));
    const CTransaction legacy53 = pay(LegacyOutput(53, P2pkh(key)));
    const CTransaction legacy54 = pay(LegacyOutput(54, P2pkh(key)));

    BOOST_CHECK_EQUAL(Submit(pq56).value_or("accepted"), "dust");
    BOOST_CHECK_EQUAL(Submit(pq57).value_or("accepted"), "accepted");
    Evict(pq57);
    BOOST_CHECK_EQUAL(Submit(legacy53).value_or("accepted"), "dust");
    BOOST_CHECK_EQUAL(Submit(legacy54).value_or("accepted"), "accepted");
    Evict(legacy54);

    MineRequired({pq56}, FEE);
    BOOST_CHECK(!InPool(pq56));
}

// case-136 (nu8-10, nu8-128): at tip H - 2 the mempool takes a v5 transaction for NU7 and
// refuses a v7 one. At tip H - 1 the next block activates NU8, so the mempool drops the
// NU7 transaction and accepts the v7 one, as Zakura's reset does. A reorg back to H - 2
// drops the v7 transaction again.
BOOST_AUTO_TEST_CASE(activation_resets_the_mempool)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT - 2);
    const auto& consensus = Params().GetConsensus();

    CMutableTransaction mtx = CreateNewContextualCMutableTransaction(consensus, chainActive.Height() + 1, false);
    mtx.nExpiryHeight = 0;
    mtx.vin.emplace_back(FundInput(0).prevout, P2shOpTrueScriptSig());
    mtx.vout.emplace_back(FundInput(0).coin.nValue - FEE, P2shOpTrue());
    const CTransaction nu7Tx(mtx);
    BOOST_REQUIRE_EQUAL(nu7Tx.GetConsensusBranchId().value(), NetworkUpgradeInfo[Consensus::UPGRADE_NU7].nBranchId);

    Spend v7;
    v7.legacy.push_back(FundInput(1));
    v7.outputs = {LegacyOutput(FundInput(1).coin.nValue - FEE, P2shOpTrue())};
    v7.fee = FEE;
    v7.Build();

    BOOST_CHECK_EQUAL(Submit(nu7Tx).value_or("accepted"), "accepted");
    BOOST_CHECK_EQUAL(Submit(v7.tx).value_or("accepted"), "bad-tx-v7-before-nu8");

    MineRequired({});
    BOOST_CHECK(!InPool(nu7Tx));
    BOOST_CHECK_EQUAL(Submit(v7.tx).value_or("accepted"), "accepted");
    BOOST_CHECK_EQUAL(Submit(nu7Tx).value_or("accepted"), "bad-tx-consensus-branch-id-mismatch");

    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), chainActive.Tip()));
    }
    BOOST_REQUIRE_EQUAL(chainActive.Height(), NU8_HEIGHT - 2);
    BOOST_CHECK(!InPool(v7.tx));
    BOOST_CHECK_EQUAL(Submit(nu7Tx).value_or("accepted"), "accepted");
}

// case-141 (nu8-308): a v7 transaction is announced by MSG_WTX with its txid and ZIP 248
// auth digest, requested by MSG_WTX, and served only by MSG_WTX (ZIP 239).
BOOST_AUTO_TEST_CASE(v7_relays_by_msg_wtx)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    Spend spend;
    spend.legacy.push_back(FundInput(0));
    spend.outputs = {LegacyOutput(FundInput(0).coin.nValue - FEE, P2shOpTrue())};
    spend.fee = FEE;
    spend.Build();
    const CTransaction& tx = spend.tx;
    BOOST_REQUIRE(tx.IsV7());
    BOOST_CHECK(tx.GetAuthDigest() != uint256());
    BOOST_CHECK(tx.GetAuthDigest() != uint256S("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));

    // (a, b) A peer announces the transaction by MSG_WTX; the node asks for it by MSG_WTX
    // with the same auth digest, and takes the reply.
    auto zakura = MakePeer(0x0a000001);
    {
        CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
        payload << std::vector<CInv>{WtxInv(tx)};
        ReceiveRawMessage(*zakura, "inv", payload);
        ProcessMessages(Params(), zakura.get());
        BOOST_REQUIRE(SendMessages(Params().GetConsensus(), zakura.get()));
    }
    const auto requested = OutboundInventory(*zakura, "getdata");
    BOOST_REQUIRE_EQUAL(requested.size(), 1);
    BOOST_CHECK_EQUAL(requested[0].type, MSG_WTX);
    BOOST_CHECK(requested[0].hash == tx.GetHash());
    BOOST_CHECK(requested[0].hashAux == tx.GetAuthDigest());
    SendTx(*zakura, tx);
    BOOST_REQUIRE(InPool(tx));

    // (c) The node announces it to another peer by MSG_WTX, and serves a MSG_WTX getdata.
    auto other = MakePeer(0x0a000002);
    const auto announced = Announce(*other, tx);
    BOOST_REQUIRE_EQUAL(announced.size(), 1);
    BOOST_CHECK_EQUAL(announced[0].type, MSG_WTX);
    BOOST_CHECK(announced[0].hash == tx.GetHash());
    BOOST_CHECK(announced[0].hashAux == tx.GetAuthDigest());
    BOOST_CHECK(Serves(*other, WtxInv(tx)));
    // A getdata for another auth digest of the same txid gets no transaction.
    BOOST_CHECK(!Serves(*other, CInv(MSG_WTX, tx.GetHash(), uint256S("01"))));

    // (d) A MSG_TX getdata for a v7 transaction gets no transaction (ZIP 239).
    auto third = MakePeer(0x0a000003);
    Announce(*third, tx);
    BOOST_CHECK(!Serves(*third, CInv(MSG_TX, tx.GetHash())));
}

// case-146 (nu8-181, nu8-182, nu8-332): the mempool takes a 320,000-byte transaction and
// refuses a 320,001-byte one; a block accepts it. A PQ input script of 166,913 bytes is
// non-standard, and one of 166,912 bytes is not.
BOOST_AUTO_TEST_CASE(size_cap_320000)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const Input from = FundInput(0);
    // P2SH(OP_TRUE) outputs of 32 bytes each, and an OP_RETURN output whose data length
    // tunes the size to the byte.
    auto build = [&](size_t outputs, size_t data, CAmount fee) {
        Spend spend;
        spend.legacy.push_back(from);
        spend.outputs.push_back(LegacyOutput(from.coin.nValue - fee - 1000 * CAmount(outputs), P2shOpTrue()));
        for (size_t i = 0; i < outputs; i++) {
            spend.outputs.push_back(LegacyOutput(1000, P2shOpTrue()));
        }
        spend.outputs.push_back(LegacyOutput(0, CScript() << OP_RETURN << Bytes(data, 0x42)));
        spend.fee = fee;
        return spend.Build().tx;
    };
    // A nonzero fee adds a fee delta to the transaction (ZIP 248 "ValuePoolDelta"), so the
    // sizes are measured with a fee of 1.
    auto sized = [&](size_t target) {
        const size_t base = ::GetSerializeSize(build(0, 0, 1), SER_NETWORK, PROTOCOL_VERSION);
        size_t outputs = (target - base - 40) / 32;
        size_t size = ::GetSerializeSize(build(outputs, 0, 1), SER_NETWORK, PROTOCOL_VERSION);
        BOOST_REQUIRE(size <= target && target - size <= 75);
        const size_t data = target - size;
        const CAmount fee = 400 * CAmount(build(outputs, data, 1).GetLogicalActionCount());
        const CTransaction tx = build(outputs, data, fee);
        BOOST_REQUIRE_EQUAL(::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION), target);
        return std::make_pair(tx, fee);
    };
    const auto [max, maxFee] = sized(320000);
    const auto [over, overFee] = sized(320001);
    int dos = -1;
    BOOST_CHECK_EQUAL(Submit(over, &dos).value_or("accepted"), "tx-size");
    BOOST_CHECK_EQUAL(dos, 0);
    BOOST_CHECK_EQUAL(Submit(max).value_or("accepted"), "accepted");
    Evict(max);
    MineRequired({over}, overFee);

    // The relay limit on PQ input scripts: one push of 166,907 or 166,908 bytes (PUSHDATA4).
    auto withScript = [&](size_t size) {
        Spend spend = SingleKeySpend(KeySeed(41));
        spend.outputs[0] = LegacyOutput(spend.outputs[0].value, P2shOpTrue());
        spend.Build();
        spend.SetPqScriptSig(0, CScript() << Bytes(size - 5, 0x5a));
        BOOST_REQUIRE_EQUAL(spend.pq[0].scriptSig.size(), size);
        return spend.tx;
    };
    BOOST_CHECK_EQUAL(Submit(withScript(166912)).value_or("accepted"), "missing-inputs");
    BOOST_CHECK_EQUAL(Submit(withScript(166913)).value_or("accepted"), "pq-scriptsig-size");
}

// case-147 (nu8-183, nu8-331): the 4,000 standard sigops count each PQ input's checks,
// and the mempool counts them before it verifies any script.
BOOST_AUTO_TEST_CASE(standard_sigops_count_pq_checks)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const Seed seed = KeySeed(51);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const CKey key = CKey::TestOnlyRandomKey(true);
    // A P2SH redeem script with 15 sigops, the most a standard P2SH input may have.
    CScript redeem;
    for (int i = 0; i < 15; i++) redeem << OP_CHECKSIG;
    const CScript p2shRedeem = GetScriptForDestination(CScriptID(redeem));
    const CAmount value = 10000000;
    const auto coins = PayToPq(FundInput(0), {body}, value, {LegacyOutput(value, p2shRedeem)});
    const Input p2shInput{COutPoint(coins[0].prevout.hash, 1), CTxOut(value, p2shRedeem), CScript() << ToBytes(redeem)};

    auto spend = [&](size_t p2pkhOutputs, bool withP2sh, bool sign) {
        Spend s;
        s.pq.push_back(coins[0]);
        if (withP2sh) s.legacy.push_back(p2shInput);
        CAmount in = value + (withP2sh ? value : 0);
        const CAmount fee = 400 * CAmount(p2pkhOutputs + 60);
        s.outputs.push_back(LegacyOutput(in - fee - 100 * CAmount(p2pkhOutputs), P2shOpTrue()));
        for (size_t i = 0; i < p2pkhOutputs; i++) {
            s.outputs.push_back(LegacyOutput(100, P2pkh(key)));
        }
        s.fee = fee;
        s.Build();
        if (sign) {
            s.SignSingleKey(0, seed);
        } else {
            // The committed body with a signature of the right size that does not verify.
            s.SetPqScriptSig(0, InputScript({Bytes(SIGNATURE_BYTES, 0x5a)}, body));
        }
        BOOST_REQUIRE_EQUAL(s.PqSigops(), 1);
        return s.tx;
    };

    // 3,999 P2PKH outputs and one PQ check: 4,000.
    const CTransaction atLimit = spend(3999, false, true);
    BOOST_CHECK_EQUAL(Submit(atLimit).value_or("accepted"), "accepted");
    Evict(atLimit);
    // 4,000 P2PKH outputs and one PQ check: 4,001, refused before the bad signature is seen.
    int dos = -1;
    BOOST_CHECK_EQUAL(Submit(spend(4000, false, false), &dos).value_or("accepted"), "bad-txns-too-many-sigops");
    BOOST_CHECK_EQUAL(dos, 0);
    // 3,985 legacy sigops, 15 P2SH sigops and one PQ check: 4,001.
    BOOST_CHECK_EQUAL(Submit(spend(3985, true, false)).value_or("accepted"), "bad-txns-too-many-sigops");
    // Without the PQ check, the same transaction would be at the limit.
    {
        LOCK(cs_main);
        CCoinsViewMemPool viewMemPool(pcoinsTip, mempool);
        CCoinsViewCache view(&viewMemPool);
        const CTransaction mix = spend(3985, true, false);
        BOOST_CHECK_EQUAL(GetLegacySigOpCount(mix) + GetP2SHSigOpCount(mix, view), 4000);
        BOOST_CHECK_EQUAL(GetPqSigOpCount(mix, view), 1);
    }
}

// case-148 (nu8-186, nu8-334): a package holds at most three transactions, counting
// parents, children, siblings and the other parents of a child (Zakura's dependency
// group). A legacy input cannot spend an unmined PQ output, and a child leaves the mempool
// with its parent.
BOOST_AUTO_TEST_CASE(package_limit_of_three)
{
    Fund(5);
    MineEmptyTo(NU8_HEIGHT);
    const Seed seedA = KeySeed(61), seedB = KeySeed(62), seedC = KeySeed(63);
    const CScript bodyA = SingleKeyBody(KeyOf(seedA));
    const CScript bodyB = SingleKeyBody(KeyOf(seedB));
    const CScript bodyC = SingleKeyBody(KeyOf(seedC));
    const CAmount value = 1000000;

    // A chain: the fourth transaction is refused.
    const Spend p = PayToPqSpend(FundInput(0), {bodyA}, value);
    BOOST_REQUIRE_EQUAL(Submit(p.tx).value_or("accepted"), "accepted");
    const Spend c = SignedPqSpend(PqChild(p, 0, value, bodyA), seedA, {PqOutput(value - FEE, CommitmentTo(bodyB))}, FEE);
    BOOST_REQUIRE_EQUAL(Submit(c.tx).value_or("accepted"), "accepted");
    const Spend g = SignedPqSpend(PqChild(c, 0, value - FEE, bodyB), seedB, {PqOutput(value - 2 * FEE, CommitmentTo(bodyC))}, FEE);
    BOOST_REQUIRE_EQUAL(Submit(g.tx).value_or("accepted"), "accepted");
    const Spend gg = SignedPqSpend(PqChild(g, 0, value - 2 * FEE, bodyC), seedC, {LegacyOutput(value - 3 * FEE, P2shOpTrue())}, FEE);
    int dos = -1;
    BOOST_CHECK_EQUAL(Submit(gg.tx, &dos).value_or("accepted"), "too-long-mempool-chain");
    BOOST_CHECK_EQUAL(dos, 0);
    BOOST_CHECK(!InPool(gg.tx));

    // Siblings: a parent with two children is a package of three, so a third child is refused.
    const Spend p2 = PayToPqSpend(FundInput(1), {bodyA, bodyA, bodyA}, value);
    BOOST_REQUIRE_EQUAL(Submit(p2.tx).value_or("accepted"), "accepted");
    std::vector<Spend> children;
    for (uint32_t j = 0; j < 3; j++) {
        children.push_back(SignedPqSpend(PqChild(p2, j, value, bodyA), seedA, {LegacyOutput(value - FEE, P2shOpTrue())}, FEE));
    }
    BOOST_CHECK_EQUAL(Submit(children[0].tx).value_or("accepted"), "accepted");
    BOOST_CHECK_EQUAL(Submit(children[1].tx).value_or("accepted"), "accepted");
    BOOST_CHECK_EQUAL(Submit(children[2].tx).value_or("accepted"), "too-long-mempool-chain");

    // A child of two parents joins their packages: a second child of one parent would make
    // a package of four, though it has one ancestor and that parent two descendants.
    const Spend a = PayToPqSpend(FundInput(3), {bodyA, bodyA}, value);
    const Spend b = PayToPqSpend(FundInput(4), {bodyA}, value);
    BOOST_REQUIRE_EQUAL(Submit(a.tx).value_or("accepted"), "accepted");
    BOOST_REQUIRE_EQUAL(Submit(b.tx).value_or("accepted"), "accepted");
    Spend both;
    both.pq = {PqChild(a, 0, value, bodyA), PqChild(b, 0, value, bodyA)};
    both.outputs = {LegacyOutput(2 * value - 2 * FEE, P2shOpTrue())};
    both.fee = 2 * FEE;
    both.Build();
    both.SignSingleKey(0, seedA);
    both.SignSingleKey(1, seedA);
    BOOST_CHECK_EQUAL(Submit(both.tx).value_or("accepted"), "accepted");
    const Spend cousin = SignedPqSpend(PqChild(a, 1, value, bodyA), seedA, {LegacyOutput(value - FEE, P2shOpTrue())}, FEE);
    BOOST_CHECK_EQUAL(Submit(cousin.tx).value_or("accepted"), "too-long-mempool-chain");

    // A child leaves with its parent: a block spends the parent's funding coin elsewhere.
    Spend conflict;
    conflict.legacy.push_back(FundInput(1));
    conflict.outputs = {LegacyOutput(FundInput(1).coin.nValue - FEE, P2shOpTrue())};
    conflict.fee = FEE;
    conflict.Build();
    MineRequired({conflict.tx}, FEE);
    BOOST_CHECK(!InPool(p2.tx));
    BOOST_CHECK(!InPool(children[0].tx));
    BOOST_CHECK(!InPool(children[1].tx));
    // The block also mined nothing of the first chain, which stays.
    BOOST_CHECK(InPool(p.tx) && InPool(c.tx) && InPool(g.tx));

    // A legacy input that spends an unmined PQ output fails the coin-kind check (ZIP 273
    // "Outpoints and coin kinds"); the standard rules refuse it first.
    const Spend p3 = PayToPqSpend(FundInput(2), {bodyA}, value);
    BOOST_REQUIRE_EQUAL(Submit(p3.tx).value_or("accepted"), "accepted");
    Spend wrongKind;
    wrongKind.legacy.push_back({COutPoint(p3.tx.GetHash(), p3.tx.vout.size()), PqCoin(value, bodyA), P2shOpTrueScriptSig()});
    wrongKind.outputs = {LegacyOutput(value - FEE, P2shOpTrue())};
    wrongKind.fee = FEE;
    wrongKind.Build();
    BOOST_CHECK_EQUAL(Submit(wrongKind.tx).value_or("accepted"), "bad-txns-nonstandard-inputs");
    UpdateRegtestRequireStandardForTesting(false);
    BOOST_CHECK_EQUAL(Submit(wrongKind.tx, &dos).value_or("accepted"), "bad-txns-legacy-input-spends-pq-coin");
    BOOST_CHECK_EQUAL(dos, 100);
    UpdateRegtestRequireStandardForTesting(true);
    Evict(p3.tx);
}

// case-148 (nu8-334): a reorg cannot leave a package of more than three. tx0 pays tx1 and
// tx2, which a block mines; tx3 spends tx1 and tx2 from the mempool. Disconnecting the
// block returns tx0, tx1 and tx2 to the mempool, which then drops tx3.
BOOST_AUTO_TEST_CASE(reorg_keeps_packages_within_three)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    auto spend = [&](const std::vector<Input>& from, size_t outputs) {
        Spend s;
        s.legacy = from;
        CAmount in = 0;
        for (const Input& input : from) in += input.coin.nValue;
        const CAmount each = (in - FEE) / CAmount(outputs);
        for (size_t i = 0; i < outputs; i++) {
            s.outputs.push_back(LegacyOutput(i + 1 == outputs ? in - FEE - each * CAmount(outputs - 1) : each, P2shOpTrue()));
        }
        s.fee = FEE;
        return s.Build();
    };
    auto coin = [](const Spend& s, uint32_t n) {
        return Input{COutPoint(s.tx.GetHash(), n), CTxOut(s.tx.vout[n].nValue, P2shOpTrue()), P2shOpTrueScriptSig()};
    };
    const Spend tx0 = spend({FundInput(0)}, 2);
    const Spend tx1 = spend({coin(tx0, 0)}, 1);
    const Spend tx2 = spend({coin(tx0, 1)}, 1);
    MineRequired({tx0.tx, tx1.tx, tx2.tx}, 3 * FEE);
    const Spend tx3 = spend({coin(tx1, 0), coin(tx2, 0)}, 1);
    BOOST_REQUIRE_EQUAL(Submit(tx3.tx).value_or("accepted"), "accepted");

    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), chainActive.Tip()));
    }
    BOOST_CHECK(InPool(tx0.tx) && InPool(tx1.tx) && InPool(tx2.tx));
    BOOST_CHECK(!InPool(tx3.tx));
    BOOST_CHECK_EQUAL(mempool.size(), 3u);
    CheckMempool();
}

// case-148 (nu8-334): a two-block reorg cannot leave a package of more than three either.
// Block 1 mines tx0 -> tx1 and block 2 mines tx2 -> tx3 spending tx1. Invalidating block 1
// disconnects block 2 first (leaving {tx2, tx3} in the mempool) and then block 1
// (linking tx1 -> tx2 into a four-tx chain), so RemoveOverfullPackages drops tx2 and tx3.
BOOST_AUTO_TEST_CASE(two_block_reorg_keeps_packages_within_three)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    auto spend = [&](const Input& from) {
        Spend s;
        s.legacy.push_back(from);
        s.outputs.push_back(LegacyOutput(from.coin.nValue - FEE, P2shOpTrue()));
        s.fee = FEE;
        return s.Build();
    };
    auto coin = [](const Spend& s) {
        return Input{COutPoint(s.tx.GetHash(), 0), CTxOut(s.tx.vout[0].nValue, P2shOpTrue()), P2shOpTrueScriptSig()};
    };

    const Spend tx0 = spend(FundInput(0));
    const Spend tx1 = spend(coin(tx0));
    MineRequired({tx0.tx, tx1.tx}, 2 * FEE);
    CBlockIndex* const block1 = chainActive.Tip();

    const Spend tx2 = spend(coin(tx1));
    const Spend tx3 = spend(coin(tx2));
    MineRequired({tx2.tx, tx3.tx}, 2 * FEE);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), NU8_HEIGHT + 2);

    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), block1));
    }
    BOOST_CHECK_EQUAL(chainActive.Height(), NU8_HEIGHT);
    BOOST_CHECK(InPool(tx0.tx) && InPool(tx1.tx));
    BOOST_CHECK(!InPool(tx2.tx) && !InPool(tx3.tx));
    BOOST_CHECK_EQUAL(mempool.size(), 2u);
    CheckMempool();
}

// case-148 (nu8-334): RemoveOverfullPackages handles PQ spends and shared descendants
// across a reorg without leaving dangling links or exceeding three transactions.
BOOST_AUTO_TEST_CASE(pq_spend_reorg_keeps_packages_within_three)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const Seed seedA = KeySeed(65), seedB = KeySeed(66), seedC = KeySeed(67);
    const CScript bodyA = SingleKeyBody(KeyOf(seedA));
    const CScript bodyB = SingleKeyBody(KeyOf(seedB));
    const CScript bodyC = SingleKeyBody(KeyOf(seedC));
    const CAmount value = 1000000;

    // A block mines a 3-tx PQ chain p0 -> p1 -> p2, where p2 creates two PQ outputs.
    const Spend p0 = PayToPqSpend(FundInput(0), {bodyA}, value);
    const Spend p1 = SignedPqSpend(PqChild(p0, 0, value, bodyA), seedA,
                                   {PqOutput(value - FEE, CommitmentTo(bodyB))}, FEE);
    const CAmount splitValue = (value - 2 * FEE) / 2;
    const Spend p2 = SignedPqSpend(PqChild(p1, 0, value - FEE, bodyB), seedB,
                                   {PqOutput(splitValue, CommitmentTo(bodyC)),
                                    PqOutput(splitValue, CommitmentTo(bodyC))}, FEE);
    MineRequired({p0.tx, p1.tx, p2.tx}, 3 * FEE);

    // Two PQ mempool spends of p2, where p4 also spends p3 (so removing p3 recursively
    // removes p4 too, exercising the already-removed child skip in RemoveOverfullPackages).
    const Spend p3 = SignedPqSpend(PqChild(p2, 0, splitValue, bodyC), seedC,
                                   {PqOutput(splitValue - FEE, CommitmentTo(bodyC))}, FEE);
    BOOST_REQUIRE_EQUAL(Submit(p3.tx).value_or("accepted"), "accepted");

    Spend p4;
    p4.pq = {PqChild(p2, 1, splitValue, bodyC), PqChild(p3, 0, splitValue - FEE, bodyC)};
    p4.outputs = {LegacyOutput(2 * splitValue - 3 * FEE, P2shOpTrue())};
    p4.fee = 2 * FEE;
    p4.Build();
    p4.SignSingleKey(0, seedC);
    p4.SignSingleKey(1, seedC);
    BOOST_REQUIRE_EQUAL(Submit(p4.tx).value_or("accepted"), "accepted");

    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), chainActive.Tip()));
    }
    BOOST_CHECK(InPool(p0.tx) && InPool(p1.tx) && InPool(p2.tx));
    BOOST_CHECK(!InPool(p3.tx) && !InPool(p4.tx));
    BOOST_CHECK_EQUAL(mempool.size(), 3u);
    CheckMempool();
}

// case-149 (nu8-153): of two spends of one PQ coin, the mempool keeps the first; the
// second, paying 1,000 more, is a conflict and replaces nothing.
BOOST_AUTO_TEST_CASE(conflicting_pq_spends)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const Seed seed = KeySeed(71);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const CAmount value = 1000000;
    const auto coins = PayToPq(FundInput(0), {body}, value);

    const Spend first = SignedPqSpend(coins[0], seed, {LegacyOutput(value - FEE, P2shOpTrue())}, FEE);
    const Spend second = SignedPqSpend(coins[0], seed, {LegacyOutput(value - FEE - 1000, P2shOpTrue())}, FEE + 1000);
    BOOST_CHECK_EQUAL(Submit(first.tx).value_or("accepted"), "accepted");
    BOOST_CHECK_EQUAL(Submit(second.tx).value_or("accepted"), "txn-mempool-conflict");
    BOOST_CHECK(InPool(first.tx));
    BOOST_CHECK(!InPool(second.tx));
}

// case-150 (nu8-308): a v7 spend with a corrupted signature is rejected and its wtxid is
// remembered; the same effects with a valid signature (same txid, new wtxid) are still
// accepted from the next peer.
BOOST_AUTO_TEST_CASE(witness_retry_keys_v7_rejections_by_wtxid)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const Seed seed = KeySeed(81);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const CAmount value = 1000000;
    const auto coins = PayToPq(FundInput(0), {body}, value);

    const Spend good = SignedPqSpend(coins[0], seed, {LegacyOutput(value - FEE, P2shOpTrue())}, FEE);
    Spend bad = good;
    Bytes signature(good.pq[0].scriptSig.begin() + 3, good.pq[0].scriptSig.begin() + 3 + SIGNATURE_BYTES);
    signature[100] ^= 0x01;
    bad.SetPqScriptSig(0, InputScript({signature}, body));
    BOOST_REQUIRE(bad.tx.GetHash() == good.tx.GetHash());
    BOOST_REQUIRE(bad.tx.GetAuthDigest() != good.tx.GetAuthDigest());

    auto first = MakePeer(0x0b000001);
    SendTx(*first, bad.tx);
    BOOST_CHECK(!InPool(bad.tx));

    // The same corrupted transaction from another peer is not checked again.
    auto second = MakePeer(0x0b000002);
    SendTx(*second, bad.tx);
    BOOST_CHECK_EQUAL(CountOutbound(*second, "reject"), 0);
    BOOST_CHECK_EQUAL(CountOutbound(*first, "reject"), 1);

    auto third = MakePeer(0x0b000003);
    SendTx(*third, good.tx);
    BOOST_REQUIRE(InPool(good.tx));
    LOCK(mempool.cs);
    BOOST_CHECK(mempool.mapTx.find(good.tx.GetHash())->GetTx().GetAuthDigest() == good.tx.GetAuthDigest());
}

// case-151 (nu8-14, nu8-252): v7 transactions that expire at tip + 1, tip + 3 and tip + 4
// are accepted and relayed, and each leaves the mempool once the tip reaches its expiry.
BOOST_AUTO_TEST_CASE(expiry_removes_without_expiring_soon)
{
    Fund(3);
    MineEmptyTo(NU8_HEIGHT);
    const int tip = chainActive.Height();
    std::vector<CTransaction> txs;
    for (const int delta : {1, 3, 4}) {
        Spend spend;
        const Input from = FundInput(txs.size());
        spend.legacy.push_back(from);
        spend.outputs = {LegacyOutput(from.coin.nValue - FEE, P2shOpTrue())};
        spend.fee = FEE;
        spend.expiryHeight = tip + delta;
        spend.Build();
        BOOST_CHECK_EQUAL(Submit(spend.tx).value_or("accepted"), "accepted");
        txs.push_back(spend.tx);
    }

    // The transaction one block from expiry is announced and served.
    auto peer = MakePeer(0x0c000001);
    const auto announced = Announce(*peer, txs[0]);
    BOOST_CHECK_EQUAL(announced.size(), 1);
    BOOST_CHECK(Serves(*peer, WtxInv(txs[0])));

    const std::vector<std::vector<bool>> expected{
        {false, true, true},  // tip + 1
        {false, true, true},  // tip + 2
        {false, false, true}, // tip + 3
        {false, false, false} // tip + 4
    };
    for (size_t step = 0; step < expected.size(); step++) {
        MineRequired({});
        for (size_t i = 0; i < txs.size(); i++) {
            BOOST_CHECK_MESSAGE(InPool(txs[i]) == expected[step][i],
                "tip + " << step + 1 << ", transaction " << i);
        }
        // An expired transaction is not served from the relay map either.
        if (step == 0) {
            BOOST_CHECK(!Serves(*peer, WtxInv(txs[0])));
        }
    }
}

// sendrawtransaction enforces the same expiry boundary as P2P: it accepts transactions
// expiring within TX_EXPIRING_SOON_THRESHOLD blocks and rejects expired transactions with
// tx-overwinter-expired.
BOOST_AUTO_TEST_CASE(sendrawtransaction_accepts_expiring_soon_and_rejects_expired)
{
    Fund(3);
    MineEmptyTo(NU8_HEIGHT);
    const int tip = chainActive.Height();
    auto withExpiry = [&](uint32_t coin, uint32_t expiryHeight) {
        Spend spend;
        const Input from = FundInput(coin);
        spend.legacy.push_back(from);
        spend.outputs = {LegacyOutput(from.coin.nValue - FEE, P2shOpTrue())};
        spend.fee = FEE;
        spend.expiryHeight = expiryHeight;
        return spend.Build().tx;
    };

    const CTransaction expiringNext = withExpiry(0, tip + 1);
    const CTransaction expiringSoon = withExpiry(1, tip + TX_EXPIRING_SOON_THRESHOLD);
    const CTransaction alreadyExpired = withExpiry(2, tip);

    const UniValue resNext = CallRPC("sendrawtransaction " + EncodeHexTx(expiringNext));
    BOOST_CHECK_EQUAL(resNext.get_str(), expiringNext.GetHash().GetHex());
    BOOST_CHECK(InPool(expiringNext));

    const UniValue resSoon = CallRPC("sendrawtransaction " + EncodeHexTx(expiringSoon));
    BOOST_CHECK_EQUAL(resSoon.get_str(), expiringSoon.GetHash().GetHex());
    BOOST_CHECK(InPool(expiringSoon));

    CheckRPCThrows("sendrawtransaction " + EncodeHexTx(alreadyExpired), "16: tx-overwinter-expired");
    BOOST_CHECK(!InPool(alreadyExpired));

    // Once the tip reaches expiringNext's expiry height, it is evicted and rejected as expired.
    MineRequired({});
    BOOST_CHECK(!InPool(expiringNext));
    BOOST_CHECK(InPool(expiringSoon));
    CheckRPCThrows("sendrawtransaction " + EncodeHexTx(expiringNext), "16: tx-overwinter-expired");
}

// case-175 (nu8-10, nu8-128): from tip H - 6 to tip H - 1, a v5 transaction for NU7 is
// accepted up to tip H - 2 and dropped at tip H - 1, and a v7 transaction is accepted at
// tip H - 1 only, as in Zakura.
BOOST_AUTO_TEST_CASE(relay_height_window_matches_zakura)
{
    Fund(12);
    const auto& consensus = Params().GetConsensus();
    std::vector<CTransaction> held;
    uint32_t coin = 0;
    for (int tip = NU8_HEIGHT - 6; tip <= NU8_HEIGHT - 1; tip++) {
        MineEmptyTo(tip);
        BOOST_TEST_CONTEXT("tip H - " << NU8_HEIGHT - tip) {
            CMutableTransaction mtx = CreateNewContextualCMutableTransaction(consensus, tip + 1, false);
            mtx.nExpiryHeight = 0;
            mtx.vin.emplace_back(FundInput(coin).prevout, P2shOpTrueScriptSig());
            mtx.vout.emplace_back(FundInput(coin).coin.nValue - FEE, P2shOpTrue());
            coin++;
            const CTransaction legacy(mtx);
            const auto legacyVerdict = Submit(legacy);
            if (tip <= NU8_HEIGHT - 2) {
                BOOST_CHECK_EQUAL(legacy.GetConsensusBranchId().value(), NetworkUpgradeInfo[Consensus::UPGRADE_NU7].nBranchId);
                BOOST_CHECK_EQUAL(legacyVerdict.value_or("accepted"), "accepted");
                held.push_back(legacy);
            } else {
                // From tip H - 1 the wallet's transaction commits to NU8, and is accepted.
                BOOST_CHECK_EQUAL(legacy.GetConsensusBranchId().value(), NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId);
                BOOST_CHECK_EQUAL(legacyVerdict.value_or("accepted"), "accepted");
            }

            Spend v7;
            v7.legacy.push_back(FundInput(coin++));
            v7.outputs = {LegacyOutput(v7.legacy[0].coin.nValue - FEE, P2shOpTrue())};
            v7.fee = FEE;
            v7.Build();
            const auto v7Verdict = Submit(v7.tx);
            BOOST_CHECK_EQUAL(v7Verdict.value_or("accepted"), tip == NU8_HEIGHT - 1 ? "accepted" : "bad-tx-v7-before-nu8");

            for (const CTransaction& tx : held) {
                BOOST_CHECK_EQUAL(InPool(tx), tip <= NU8_HEIGHT - 2);
            }
        }
    }
}

// case-177 (nu8-29, nu8-65): the mempool checks v5 inputs with Zakura's flags, P2SH and
// CHECKLOCKTIMEVERIFY: (a) a high-S signature, (b) a CHECKMULTISIG dummy of 0x01, (c) a
// P2SH redeem script that leaves an extra stack item, (d) a non-minimal push and (e)
// OP_NOP4 are accepted in the mempool and in a block; (f) a signature that is not
// strict DER is refused by both.
BOOST_AUTO_TEST_CASE(script_flags_match_zakura)
{
    Fund(2);
    MineEmptyTo(NU8_HEIGHT);
    const auto& consensus = Params().GetConsensus();
    const CKey key = CKey::TestOnlyRandomKey(true);
    const std::vector<unsigned char> pubkey = ToByteVector(key.GetPubKey());
    const CScript p2pkh = P2pkh(key);
    const CScript multisig = CScript() << OP_1 << pubkey << OP_1 << OP_CHECKMULTISIG;
    const CScript redeemExtra = CScript() << pubkey << OP_CHECKSIGVERIFY << OP_1;
    const CScript redeemNop = CScript() << OP_NOP4 << OP_1;
    const std::vector<CScript> locks{
        p2pkh, multisig, GetScriptForDestination(CScriptID(redeemExtra)), p2pkh,
        GetScriptForDestination(CScriptID(redeemNop)), p2pkh};
    const CAmount value = 1000000;

    // Fund one coin per row in a v5 transaction.
    const int fundHeight = chainActive.Height() + 1;
    CMutableTransaction fund = CreateNewContextualCMutableTransaction(consensus, fundHeight, false);
    fund.vin.emplace_back(FundInput(0).prevout, P2shOpTrueScriptSig());
    CAmount rest = FundInput(0).coin.nValue - FEE;
    for (const CScript& lock : locks) {
        fund.vout.emplace_back(value, lock);
        rest -= value;
    }
    fund.vout.emplace_back(rest, P2shOpTrue());
    MineRequired({CTransaction(fund)}, FEE);
    const uint256 fundId = fund.GetHash();

    const uint32_t branch = CurrentEpochBranchId(chainActive.Height() + 1, consensus);
    // A v5 spend of row coin `i` whose scriptSig `makeSig` builds from the signature.
    auto spendRow = [&](size_t i, const CScript& scriptCode,
                        std::function<CScript(const std::vector<unsigned char>&)> makeSig) {
        CMutableTransaction mtx = CreateNewContextualCMutableTransaction(consensus, chainActive.Height() + 1, false);
        mtx.vin.emplace_back(COutPoint(fundId, i));
        mtx.vout.emplace_back(value - FEE, P2shOpTrue());
        const CTxOut spent(value, locks[i]);
        const PrecomputedTransactionData txdata(mtx, {spent});
        const uint256 hash = SignatureHash(scriptCode, mtx, 0, SIGHASH_ALL, value, branch, txdata);
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(hash, sig));
        mtx.vin[0].scriptSig = makeSig(sig);
        return CTransaction(mtx);
    };
    auto withType = [](std::vector<unsigned char> sig) {
        sig.push_back(SIGHASH_ALL);
        return sig;
    };

    const CTransaction a = spendRow(0, p2pkh, [&](const auto& sig) {
        return CScript() << withType(HighS(sig)) << pubkey;
    });
    const CTransaction b = spendRow(1, multisig, [&](const auto& sig) {
        return CScript() << OP_1 << withType(sig);
    });
    const CTransaction c = spendRow(2, redeemExtra, [&](const auto& sig) {
        return CScript() << OP_1 << withType(sig) << ToByteVector(redeemExtra);
    });
    const CTransaction d = spendRow(3, p2pkh, [&](const auto& sig) {
        // The signature pushed with OP_PUSHDATA1, where a direct push is minimal.
        const std::vector<unsigned char> typed = withType(sig);
        CScript script;
        script.push_back(OP_PUSHDATA1);
        script.push_back((unsigned char)typed.size());
        script.insert(script.end(), typed.begin(), typed.end());
        return script << pubkey;
    });
    const CTransaction e = spendRow(4, redeemNop, [&](const auto&) {
        return CScript() << ToByteVector(redeemNop);
    });
    const CTransaction f = spendRow(5, p2pkh, [&](const auto& sig) {
        return CScript() << withType(PaddedR(sig)) << pubkey;
    });

    const std::vector<CTransaction> accepted{a, b, c, d, e};
    for (size_t i = 0; i < accepted.size(); i++) {
        BOOST_TEST_CONTEXT("row " << char('a' + i)) {
            BOOST_CHECK_EQUAL(Submit(accepted[i]).value_or("accepted"), "accepted");
        }
    }
    int dos = -1;
    const auto reason = Submit(f, &dos);
    BOOST_REQUIRE(reason.has_value());
    BOOST_CHECK_MESSAGE(reason->find("mandatory-script-verify-flag-failed") == 0, reason.value());
    BOOST_CHECK_EQUAL(dos, 100);

    BOOST_CHECK(MineWith({f}, FEE).has_value());
    for (const CTransaction& tx : accepted) {
        Evict(tx);
    }
    MineRequired(accepted, FEE * CAmount(accepted.size()));
    BOOST_CHECK_EQUAL(chainActive.Height(), NU8_HEIGHT + 2);
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
