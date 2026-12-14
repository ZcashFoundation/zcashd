// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "hash.h"
#include "main.h"
#include "miner.h"
#include "net.h"
#include "script/script.h"
#include "script/sign.h"
#include "script/standard.h"
#include "serialize.h"
#include "streams.h"
#include "util/time.h"
#include "version.h"

#include "test/nu8_chain_setup.h"
#include "test/test_bitcoin.h"

#include <rust/bridge.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

// The sidecar link: zcashd-compat's single -connect peer is a Zakura node. zcashd-compat
// never disconnects or bans that peer (D-11), it ignores bytes after a `tx` or `block`
// message body as Zakura does, and it fetches a block again after a "time-too-new" reject.

struct COrphanTx {
    CTransaction tx;
    NodeId fromPeer;
    int64_t nTimeExpire;
};
extern std::map<uint256, COrphanTx> mapOrphanTransactions GUARDED_BY(cs_main);

namespace {

/** The -connect argument that names the Zakura node. */
const std::string SIDECAR = "zakura.test:18344";

CAddress TestAddress(uint32_t i)
{
    struct in_addr s;
    s.s_addr = i;
    return CAddress(CService(CNetAddr(s), Params().GetDefaultPort()));
}

/** A regtest node whose -connect names the Zakura node, outside initial block download. */
struct LinkSetup : public TestingSetup {
    bool previousIBD;

    LinkSetup() : TestingSetup(CBaseChainParams::REGTEST)
    {
        mapMultiArgs["-connect"] = {SIDECAR};
        CNode::ClearBanned();
        previousIBD = TestSetIBD(false);
    }

    ~LinkSetup()
    {
        TestSetIBD(previousIBD);
        CNode::ClearBanned();
        mapMultiArgs.erase("-connect");
    }
};

/**
 * An outbound peer at `ip`, dialled as `dest`. It is the sidecar peer when `dest` is
 * SIDECAR. With `nVersion` 0 it has not sent `version` yet; otherwise it is past the
 * version handshake with that protocol version.
 */
std::unique_ptr<CNode> MakePeer(uint32_t ip, const std::string& dest, int nVersion = PROTOCOL_VERSION)
{
    auto peer = std::make_unique<CNode>(INVALID_SOCKET, TestAddress(ip), dest, false);
    MarkSidecarPeer(*peer, dest);
    peer->nVersion = nVersion;
    const int streamVersion = nVersion == 0 ? INIT_PROTO_VERSION : std::min(nVersion, PROTOCOL_VERSION);
    {
        LOCK(peer->cs_vSend);
        peer->ssSend.SetVersion(streamVersion);
    }
    {
        LOCK(peer->cs_vRecvMsg);
        peer->SetRecvVersion(streamVersion);
    }
    {
        LOCK(peer->cs_filter);
        peer->fRelayTxes = true;
    }
    return peer;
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

/** A `reject` message queued to send. */
struct Reject {
    std::string message;
    unsigned char code;
    std::string reason;
};

/** The `reject` messages queued to send to `node`, in send order. */
std::vector<Reject> Rejects(CNode& node)
{
    std::vector<Reject> rejects;
    LOCK(node.cs_vSend);
    for (const CSerializeData& msg : node.vSendMsg) {
        CDataStream ss(msg, SER_NETWORK, PROTOCOL_VERSION);
        CMessageHeader hdr(Params().MessageStart());
        ss >> hdr;
        if (hdr.GetCommand() != "reject") {
            continue;
        }
        Reject reject;
        ss >> LIMITED_STRING(reject.message, CMessageHeader::COMMAND_SIZE) >> reject.code >>
            LIMITED_STRING(reject.reason, MAX_REJECT_MESSAGE_LENGTH);
        rejects.push_back(reject);
    }
    return rejects;
}

int Misbehavior(const CNode& node)
{
    CNodeStateStats stats;
    BOOST_REQUIRE(GetNodeStateStats(node.GetId(), stats));
    return stats.nMisbehavior;
}

bool HasOrphanTx(const uint256& hash)
{
    LOCK(cs_main);
    return mapOrphanTransactions.count(hash) == 1;
}

/** Runs SendMessages for `node` under cs_sendProcessing, matching ThreadMessageHandler. */
bool Send(CNode& node)
{
    LOCK(node.cs_sendProcessing);
    return SendMessages(Params().GetConsensus(), &node);
}

/** Processes the queued messages from `node`, then runs SendMessages for it. */
void Process(CNode& node)
{
    {
        LOCK(node.cs_vRecvMsg);
        ProcessMessages(Params(), &node);
    }
    Send(node);
}

/** A transaction that spends a coin nobody has, so the mempool keeps it as an orphan. */
CTransaction OrphanTransaction()
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(GetRandHash(), 0);
    mtx.vin[0].scriptSig = CScript() << OP_1;
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 1000;
    mtx.vout[0].scriptPubKey = CScript() << OP_1;
    return CTransaction(mtx);
}

/** A transaction that CheckTransaction rejects with a 100-point DoS verdict. */
CTransaction DuplicateInputTransaction(CAmount value)
{
    CMutableTransaction mtx;
    const COutPoint prevout(GetRandHash(), 0);
    mtx.vin.resize(2);
    for (CTxIn& txin : mtx.vin) {
        txin.prevout = prevout;
        txin.scriptSig = CScript() << OP_1;
    }
    mtx.vout.resize(1);
    mtx.vout[0].nValue = value;
    mtx.vout[0].scriptPubKey = CScript() << OP_1;
    return CTransaction(mtx);
}

/** Sends a `version` message with protocol version `nVersion` from `peer`. */
void SendVersion(CNode& peer, int nVersion, uint64_t nServices = NODE_NETWORK)
{
    // A `version` message is serialized before the versions are known.
    CDataStream payload(SER_NETWORK, INIT_PROTO_VERSION);
    payload << nVersion << nServices << GetTime() << CAddress(CService()) << CAddress(CService())
            << uint64_t(0x1234567890abcdef) << std::string("/Zakura:test/") << int(0) << true;
    ReceiveRawMessage(peer, "version", payload);
    Process(peer);
}

/** Sends a `ping` message from `peer`. */
void SendPing(CNode& peer)
{
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << uint64_t(1);
    ReceiveRawMessage(peer, "ping", payload);
    Process(peer);
}

/** Whether a `reject` with REJECT_OBSOLETE is queued to send to `node`. */
bool RejectedObsolete(CNode& node)
{
    const auto rejects = Rejects(node);
    return std::any_of(rejects.begin(), rejects.end(), [](const Reject& r) { return r.code == REJECT_OBSOLETE; });
}

/** Sets the activation height of `idx` on Regtest until it goes out of scope. */
struct ActivationGuard {
    Consensus::UpgradeIndex idx;
    int previous;

    ActivationGuard(Consensus::UpgradeIndex idxIn, int height) :
        idx(idxIn), previous(Params().GetConsensus().vUpgrades[idxIn].nActivationHeight)
    {
        UpdateNetworkUpgradeParameters(idx, height);
    }

    ~ActivationGuard() { UpdateNetworkUpgradeParameters(idx, previous); }

    void Set(int height) { UpdateNetworkUpgradeParameters(idx, height); }
};

/** Fixes the clock at the current time until it goes out of scope. */
struct MockTimeGuard {
    MockTimeGuard()
    {
        int64_t nStartTime = GetTime();
        FixedClock::SetGlobal();
        FixedClock::Instance()->Set(std::chrono::seconds(nStartTime));
    }

    ~MockTimeGuard() { SystemClock::SetGlobal(); }

    void Set(int64_t nTime) { FixedClock::Instance()->Set(std::chrono::seconds(nTime)); }

    void Advance(int64_t seconds) { Set(GetTime() + seconds); }
};

/** The number of queued messages to `node` with command `command`. */
size_t CountOutbound(CNode& node, const std::string& command)
{
    size_t count = 0;
    LOCK(node.cs_vSend);
    for (const CSerializeData& msg : node.vSendMsg) {
        CDataStream ss(msg, SER_NETWORK, PROTOCOL_VERSION);
        CMessageHeader hdr(Params().MessageStart());
        ss >> hdr;
        count += hdr.GetCommand() == command;
    }
    return count;
}

/** The blocks requested from `node` by its queued getdata messages, in send order. */
std::vector<uint256> RequestedBlocks(CNode& node)
{
    std::vector<uint256> blocks;
    LOCK(node.cs_vSend);
    for (const CSerializeData& msg : node.vSendMsg) {
        CDataStream ss(msg, SER_NETWORK, PROTOCOL_VERSION);
        CMessageHeader hdr(Params().MessageStart());
        ss >> hdr;
        if (hdr.GetCommand() != "getdata") {
            continue;
        }
        std::vector<CInv> invs;
        ss >> invs;
        for (const CInv& inv : invs) {
            blocks.push_back(inv.hash);
        }
    }
    return blocks;
}

/** A `getheaders` message queued to send. */
struct GetHeadersMsg {
    CBlockLocator locator;
    uint256 hashStop;
};

/** The `getheaders` messages queued to send to `node`, in send order. */
std::vector<GetHeadersMsg> SentGetHeaders(CNode& node)
{
    std::vector<GetHeadersMsg> msgs;
    LOCK(node.cs_vSend);
    for (const CSerializeData& msg : node.vSendMsg) {
        CDataStream ss(msg, SER_NETWORK, PROTOCOL_VERSION);
        CMessageHeader hdr(Params().MessageStart());
        ss >> hdr;
        if (hdr.GetCommand() != "getheaders") {
            continue;
        }
        GetHeadersMsg req;
        ss >> req.locator >> req.hashStop;
        msgs.push_back(std::move(req));
    }
    return msgs;
}

/** How a liveness timeout left a peer: whether it was disconnected, and the requests sent. */
struct TimeoutOutcome {
    bool disconnected;
    size_t getheaders;
    std::vector<uint256> blocks;
};

/**
 * A peer dialled as `dest` never answers getheaders. Runs SendMessages through
 * MAX_HEADERS_SYNC_RETRIES + 1 response timeouts.
 */
TimeoutOutcome HeadersTimeout(const std::string& dest)
{
    MockTimeGuard clock;
    auto peer = MakePeer(0xa0b0c001, dest);
    BOOST_REQUIRE(Send(*peer));
    BOOST_REQUIRE_EQUAL(CountOutbound(*peer, "getheaders"), 1u);
    for (int i = 0; i <= MAX_HEADERS_SYNC_RETRIES && !peer->fDisconnect; i++) {
        clock.Advance(HEADERS_RESPONSE_TIMEOUT + 1);
        Send(*peer);
    }
    return {peer->fDisconnect, CountOutbound(*peer, "getheaders"), RequestedBlocks(*peer)};
}

#ifdef ENABLE_MINING
/** The next block after the tip, with time `nTime` if given, solved but not processed. */
CBlock NextBlock(std::optional<uint32_t> nTime = std::nullopt)
{
    boost::shared_ptr<CReserveScript> script(new CReserveScript());
    script->reserveScript = CScript() << OP_TRUE;
    std::unique_ptr<CBlockTemplate> tmpl(BlockAssembler(Params()).CreateNewBlock(script));
    unsigned int extraNonce = 0;
    IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, Params().GetConsensus());
    if (nTime.has_value()) {
        tmpl->block.nTime = nTime.value();
    }
    Nu8ChainSetup::Solve(tmpl->block);
    return tmpl->block;
}

/** Sends `block` from `peer` in a `block` message, followed by `extra` zero bytes. */
void SendBlock(CNode& peer, const CBlock& block, size_t extra = 0)
{
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    payload << block;
    payload.insert(payload.end(), extra, 0);
    ReceiveRawMessage(peer, "block", payload);
    Process(peer);
}

/** Sends the headers of `blocks` from `peer` in a `headers` message. */
void SendHeaders(CNode& peer, const std::vector<CBlock>& blocks)
{
    CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
    WriteCompactSize(payload, blocks.size());
    for (const CBlock& block : blocks) {
        payload << block.GetBlockHeader();
        WriteCompactSize(payload, 0);
    }
    ReceiveRawMessage(peer, "headers", payload);
    Process(peer);
}

/**
 * A peer dialled as `dest` announces the headers of the next two blocks and never sends
 * the blocks. With `stall`, the peer is marked as stalling block download before the block
 * download timeout; otherwise the block download timeout passes.
 */
TimeoutOutcome BlockTimeout(const std::string& dest, bool stall)
{
    MockTimeGuard clock;
    const CBlock first = NextBlock();
    CBlock second = first;
    second.hashPrevBlock = first.GetHash();
    second.nTime = first.nTime + 1;
    Nu8ChainSetup::Solve(second);
    auto peer = MakePeer(0xa0b0c001, dest);
    SendHeaders(*peer, {first, second});
    BOOST_REQUIRE(RequestedBlocks(*peer) == std::vector<uint256>({first.GetHash(), second.GetHash()}));

    if (stall) {
        TestSetStallingSince(peer->GetId(), GetTimeMicros() - 1000000 * (BLOCK_STALLING_TIMEOUT + 1));
    } else {
        // With nothing else in flight, `GetBlockTimeout` gives the first block two target
        // spacings, and the second block more.
        clock.Advance(2 * Params().GetConsensus().PoWTargetSpacing(1) + 1);
    }
    Send(*peer);
    // The re-request rotates `first` to the back with a fresh timeout and clears stalling,
    // while `second` has not timed out yet, so the next round sends nothing new.
    Send(*peer);
    return {peer->fDisconnect, CountOutbound(*peer, "getheaders"), RequestedBlocks(*peer)};
}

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

/** Nu8ChainSetup with NU8 from height 2, a -connect that names the Zakura node, and no IBD. */
struct Nu8LinkSetup : public Nu8ChainSetup {
    bool previousIBD;

    Nu8LinkSetup() : Nu8ChainSetup(2)
    {
        mapMultiArgs["-connect"] = {SIDECAR};
        CNode::ClearBanned();
        previousIBD = TestSetIBD(false);
    }

    ~Nu8LinkSetup()
    {
        TestSetIBD(previousIBD);
        CNode::ClearBanned();
        mapMultiArgs.erase("-connect");
    }

    /**
     * Mines a v5 transaction that pays the coinbase output of height 1 to `outputs` equal
     * P2SH(OP_TRUE) coins, and returns it. The tip must be at least height 100.
     */
    CTransaction FundOpTrueCoins(int outputs)
    {
        const auto& consensus = Params().GetConsensus();
        const CTransaction& prev = coinbaseTxns.at(0);
        const int nextHeight = chainActive.Height() + 1;
        const uint32_t branch = CurrentEpochBranchId(nextHeight, consensus);

        CMutableTransaction mtx;
        mtx.fOverwintered = true;
        mtx.nVersion = ZIP225_TX_VERSION;
        mtx.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
        mtx.nConsensusBranchId = branch;
        mtx.nExpiryHeight = 0;
        mtx.vin.emplace_back(COutPoint(prev.GetHash(), 0));
        // The last output takes the remainder, so the transaction pays no fee.
        const CAmount value = prev.vout[0].nValue / outputs;
        for (int i = 0; i < outputs; i++) {
            mtx.vout.emplace_back(i + 1 == outputs ? prev.vout[0].nValue - value * i : value, P2shOpTrue());
        }
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL, branch));

        auto tmpl = Template();
        tmpl->block.vtx.resize(1);
        tmpl->block.vtx.push_back(mtx);
        unsigned int extraNonce = 0;
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, consensus);
        Solve(tmpl->block);
        CValidationState state;
        ProcessNewBlock(state, Params(), NULL, &tmpl->block, true, NULL);
        BOOST_REQUIRE_MESSAGE(
            chainActive.Tip()->GetBlockHash() == tmpl->block.GetHash(),
            "funding block rejected: " + FormatStateMessage(state));
        coinbaseTxns.push_back(tmpl->block.vtx[0]);
        return CTransaction(mtx);
    }

    /** The next block with the coinbase from the block template and `txs`, solved but not processed. */
    CBlock BlockWith(const std::vector<CTransaction>& txs)
    {
        auto tmpl = Template();
        tmpl->block.vtx.resize(1);
        tmpl->block.vtx.insert(tmpl->block.vtx.end(), txs.begin(), txs.end());
        unsigned int extraNonce = 0;
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, Params().GetConsensus());
        Solve(tmpl->block);
        return tmpl->block;
    }
};

/**
 * The bytes of a v7 transaction with the NU8 branch ID that spends the P2SH(OP_TRUE)
 * coin `prevout` of value `value`, once for each entry of `inputs`, to one P2SH(OP_TRUE)
 * output of value `value`.
 */
std::vector<uint8_t> V7Bytes(const COutPoint& prevout, CAmount value, size_t inputs = 1)
{
    const CScript scriptSig = CScript() << ToByteVector(OpTrue());
    const std::vector<uint8_t> sig(scriptSig.begin(), scriptSig.end());
    const std::vector<uint8_t> spk(P2shOpTrue().begin(), P2shOpTrue().end());
    std::array<uint8_t, 32> hash;
    std::copy(prevout.hash.begin(), prevout.hash.end(), hash.begin());

    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    for (size_t i = 0; i < inputs; i++) {
        builder->add_legacy_input(hash, prevout.n, {sig.data(), sig.size()}, 0xffffffff, value);
    }
    builder->add_legacy_output(value, {spk.data(), spk.size()});
    const auto bytes = builder->build();
    return std::vector<uint8_t>(bytes.begin(), bytes.end());
}

CTransaction ParseTx(const std::vector<uint8_t>& bytes)
{
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()), reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    BOOST_REQUIRE(tx.IsV7());
    return tx;
}

/** Sends `bytes` from `peer` in a `tx` message, followed by `extra` zero bytes. */
void SendTxBytes(CNode& peer, const std::vector<uint8_t>& bytes, size_t extra = 0)
{
    CDataStream payload(
        reinterpret_cast<const char*>(bytes.data()), reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    payload.insert(payload.end(), extra, 0);
    ReceiveRawMessage(peer, "tx", payload);
    Process(peer);
}
#endif // ENABLE_MINING

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_link_tests, LinkSetup)

BOOST_AUTO_TEST_CASE(sidecar_stays_connected_across_nu8)
{
    // case-137: the NU8 protocol version floor never disconnects the sidecar peer, neither
    // at the handshake nor when the tip reaches the NU8 activation height H. Another peer
    // below the floor is still disconnected. The floor reads the epoch at the tip height,
    // so moving H to the tip height (0) stands in for the tip reaching H.
    const auto upgrade = Consensus::UPGRADE_NU8;
    const int floor = Params().GetConsensus().vUpgrades[upgrade].nProtocolVersion;
    BOOST_REQUIRE_EQUAL(floor, 170200);
    // A zcashd-compat or Zakura release from before NU8.
    const int oldVersion = 170190;
    ActivationGuard nu7(Consensus::UPGRADE_NU7, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);
    ActivationGuard activation(upgrade, 1);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), 0);
    BOOST_REQUIRE_EQUAL(CurrentEpoch(0, Params().GetConsensus()), Consensus::UPGRADE_NU7);

    // Below H, both peers connect with the old version.
    auto sidecar = MakePeer(0xa0b0c001, SIDECAR, 0);
    auto other = MakePeer(0xa0b0c002, "other.test:18344", 0);
    SendVersion(*sidecar, oldVersion);
    SendVersion(*other, oldVersion);
    BOOST_CHECK_EQUAL(sidecar->nVersion, oldVersion);
    BOOST_CHECK_EQUAL(other->nVersion, oldVersion);
    BOOST_CHECK(!sidecar->fDisconnect && !other->fDisconnect);

    // At H, the connected sidecar stays; the other peer is disconnected.
    activation.Set(Consensus::NetworkUpgrade::ALWAYS_ACTIVE);
    BOOST_REQUIRE_EQUAL(CurrentEpoch(chainActive.Height(), Params().GetConsensus()), upgrade);
    SendPing(*sidecar);
    SendPing(*other);
    BOOST_CHECK(!sidecar->fDisconnect);
    BOOST_CHECK(!RejectedObsolete(*sidecar));
    BOOST_CHECK(other->fDisconnect);
    BOOST_CHECK(RejectedObsolete(*other));

    // At H, a new sidecar connection with the old version stays; another peer does not.
    auto newSidecar = MakePeer(0xa0b0c003, SIDECAR, 0);
    auto newOther = MakePeer(0xa0b0c004, "other.test:18344", 0);
    SendVersion(*newSidecar, oldVersion);
    SendVersion(*newOther, oldVersion);
    BOOST_CHECK_EQUAL(newSidecar->nVersion, oldVersion);
    BOOST_CHECK(!newSidecar->fDisconnect);
    BOOST_CHECK(!RejectedObsolete(*newSidecar));
    BOOST_CHECK(newOther->fDisconnect);
    BOOST_CHECK(RejectedObsolete(*newOther));

    // A peer at the floor connects.
    auto current = MakePeer(0xa0b0c005, "other.test:18344", 0);
    SendVersion(*current, floor);
    BOOST_CHECK_EQUAL(current->nVersion, floor);
    BOOST_CHECK(!current->fDisconnect);

    for (CNode* peer : {sidecar.get(), newSidecar.get()}) {
        BOOST_CHECK_EQUAL(Misbehavior(*peer), 0);
        BOOST_CHECK(!CNode::IsBanned(peer->addr));
    }
}

BOOST_AUTO_TEST_CASE(advertises_no_zakura_only_service_bits)
{
    // case-139: zcashd-compat never advertises Zakura's bit 24 (NODE_P2P_V2), 25
    // (NODE_PRUNED) or 26 (NODE_BLOCK_PUSH). Zakura pushes full blocks without `inv` to a
    // peer with bit 26 and offers the v2 upgrade to a peer with bit 24.
    const uint64_t zakuraOnly = (uint64_t(1) << 24) | (uint64_t(1) << 25) | (uint64_t(1) << 26);
    BOOST_CHECK_EQUAL(nLocalServices & zakuraOnly, 0u);
    BOOST_CHECK(nLocalServices & NODE_NETWORK);

    auto sidecar = MakePeer(0xa0b0c001, SIDECAR, 0);
    sidecar->PushVersion();
    bool sawVersion = false;
    {
        LOCK(sidecar->cs_vSend);
        for (const CSerializeData& msg : sidecar->vSendMsg) {
            CDataStream ss(msg, SER_NETWORK, INIT_PROTO_VERSION);
            CMessageHeader hdr(Params().MessageStart());
            ss >> hdr;
            if (hdr.GetCommand() != "version") {
                continue;
            }
            int32_t wireVersion = 0;
            uint64_t wireServices = 0;
            int64_t wireTime = 0;
            CAddress wireAddrYou;
            CAddress wireAddrMe;
            ss >> wireVersion >> wireServices >> wireTime >> wireAddrYou >> wireAddrMe;
            BOOST_CHECK_EQUAL(wireVersion, PROTOCOL_VERSION);
            BOOST_CHECK_EQUAL(wireServices & zakuraOnly, 0u);
            BOOST_CHECK(wireServices & NODE_NETWORK);
            BOOST_CHECK_EQUAL(wireAddrMe.nServices & zakuraOnly, 0u);
            sawVersion = true;
        }
    }
    BOOST_CHECK(sawVersion);
}

BOOST_AUTO_TEST_CASE(old_sidecar_skips_wtx_inv_relay)
{
    // Because EpochFloorDisconnects keeps the sidecar peer connected even below
    // CINV_WTX_VERSION, SendMessages must skip MSG_WTX inventory for it instead of
    // aborting on assert(pto->nVersion >= CINV_WTX_VERSION) or throwing on serialization.
    ActivationGuard nu8(Consensus::UPGRADE_NU8, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);
    struct MempoolGuard {
        ~MempoolGuard()
        {
            LOCK(cs_main);
            mempool.clear();
        }
    } clearMempool;

    const uint32_t branchId = NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId;
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = ZIP225_TX_VERSION;
    mtx.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
    mtx.nConsensusBranchId = branchId;
    mtx.nExpiryHeight = 0;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(GetRandHash(), 0);
    mtx.vin[0].scriptSig = CScript() << OP_1;
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 1000;
    mtx.vout[0].scriptPubKey = CScript() << OP_1;
    const uint256 txid = mtx.GetHash();
    {
        LOCK(cs_main);
        TestMemPoolEntryHelper entry;
        mempool.addUnchecked(
            txid,
            entry.Fee(10000).Time(GetTime()).BranchId(branchId).FromTx(mtx));
    }

    auto oldSidecar = MakePeer(0xa0b0c001, SIDECAR, 0);
    auto capableRelay = MakePeer(0xa0b0c002, SIDECAR, 0);
    auto capableMempool = MakePeer(0xa0b0c003, SIDECAR, 0);
    SendVersion(*oldSidecar, CINV_WTX_VERSION - 1);
    SendVersion(*capableRelay, CINV_WTX_VERSION);
    SendVersion(*capableMempool, CINV_WTX_VERSION);
    BOOST_REQUIRE_EQUAL(oldSidecar->nVersion, CINV_WTX_VERSION - 1);
    BOOST_REQUIRE(!oldSidecar->fDisconnect);
    BOOST_REQUIRE(!capableRelay->fDisconnect);
    BOOST_REQUIRE(!capableMempool->fDisconnect);

    // Tx inv relay path.
    for (CNode* peer : {oldSidecar.get(), capableRelay.get()}) {
        {
            LOCK(peer->cs_inventory);
            peer->setInventoryTxToSend.insert(txid);
        }
        BOOST_CHECK_NO_THROW(Send(*peer));
    }
    BOOST_CHECK(!oldSidecar->fDisconnect);
    BOOST_CHECK_EQUAL(CountOutbound(*oldSidecar, "inv"), 0u);
    BOOST_CHECK(!capableRelay->fDisconnect);
    BOOST_CHECK_EQUAL(CountOutbound(*capableRelay, "inv"), 1u);

    // BIP35 mempool response path.
    for (CNode* peer : {oldSidecar.get(), capableMempool.get()}) {
        CDataStream empty(SER_NETWORK, PROTOCOL_VERSION);
        ReceiveRawMessage(*peer, "mempool", empty);
        BOOST_CHECK_NO_THROW(Process(*peer));
    }
    BOOST_CHECK(!oldSidecar->fDisconnect);
    BOOST_CHECK_EQUAL(CountOutbound(*oldSidecar, "inv"), 0u);
    BOOST_CHECK(!capableMempool->fDisconnect);
    BOOST_CHECK_EQUAL(CountOutbound(*capableMempool, "inv"), 1u);
}

BOOST_AUTO_TEST_CASE(sidecar_keeps_its_treatment_whatever_zakura_advertises)
{
    // case-139: Zakura may advertise bit 24 (NODE_P2P_V2), 25 (NODE_PRUNED) or 26
    // (NODE_BLOCK_PUSH) beside NODE_NETWORK (zakura #2537). zcashd-compat accepts the
    // sidecar's `version` with each of them, records the bits, and keeps the sidecar
    // connected, whitelisted and unpunished.
    for (uint64_t bit : {uint64_t(0), uint64_t(1) << 24, uint64_t(1) << 25, uint64_t(1) << 26,
                         (uint64_t(1) << 24) | (uint64_t(1) << 25) | (uint64_t(1) << 26)}) {
        auto sidecar = MakePeer(0xa0b0c001, SIDECAR, 0);
        SendVersion(*sidecar, PROTOCOL_VERSION, NODE_NETWORK | bit);
        BOOST_CHECK_EQUAL(sidecar->nVersion, PROTOCOL_VERSION);
        BOOST_CHECK_EQUAL(sidecar->nServices, NODE_NETWORK | bit);
        BOOST_CHECK(sidecar->fSidecarPeer && sidecar->fWhitelisted);
        BOOST_CHECK(!sidecar->fDisconnect);
        BOOST_CHECK_EQUAL(Misbehavior(*sidecar), 0);
        SendPing(*sidecar);
        BOOST_CHECK(!sidecar->fDisconnect);
    }
}

BOOST_AUTO_TEST_CASE(rejections_never_punish_the_sidecar)
{
    // case-143: zcashd-compat rejects a transaction that the sidecar relays, logs the
    // verdict, and keeps the sidecar connected and unbanned. Another peer is still
    // disconnected and banned for the same verdict.
    auto sidecar = MakePeer(0xa0b0c001, SIDECAR);
    auto other = MakePeer(0xa0b0c002, "other.test:18344");
    BOOST_REQUIRE(sidecar->fSidecarPeer && sidecar->fWhitelisted);
    BOOST_REQUIRE(!other->fSidecarPeer && !other->fWhitelisted);

    for (auto [peer, value] : {std::make_pair(sidecar.get(), CAmount(1000)), std::make_pair(other.get(), CAmount(2000))}) {
        CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
        payload << DuplicateInputTransaction(value);
        ReceiveRawMessage(*peer, "tx", payload);
        Process(*peer);
        const auto rejects = Rejects(*peer);
        BOOST_REQUIRE_EQUAL(rejects.size(), 1u);
        BOOST_CHECK_EQUAL(rejects[0].message, "tx");
        BOOST_CHECK_EQUAL(rejects[0].reason, "bad-txns-inputs-duplicate");
        BOOST_CHECK_EQUAL(Misbehavior(*peer), 100);
    }

    BOOST_CHECK(!sidecar->fDisconnect);
    BOOST_CHECK(!CNode::IsBanned(sidecar->addr));
    BOOST_CHECK(other->fDisconnect);
    BOOST_CHECK(CNode::IsBanned(other->addr));
}

BOOST_AUTO_TEST_CASE(trailing_bytes_after_tx_and_block)
{
    // case-142: zcashd-compat ignores bytes after a `tx` or `block` message body, as Zakura
    // does, and the IDs exclude them. Header length and checksum cover the extra bytes.
    auto sidecar = MakePeer(0xa0b0c001, SIDECAR);
    for (size_t extra : {size_t(1), size_t(32)}) {
        const CTransaction tx = OrphanTransaction();
        CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
        payload << tx;
        payload.insert(payload.end(), extra, 0);
        ReceiveRawMessage(*sidecar, "tx", payload);
        Process(*sidecar);
        BOOST_CHECK(HasOrphanTx(tx.GetHash()));
    }
#ifdef ENABLE_MINING
    // The same for a `block` message: the block connects.
    for (size_t extra : {size_t(1), size_t(32)}) {
        const CBlock block = NextBlock();
        SendBlock(*sidecar, block, extra);
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    }
#endif
    BOOST_CHECK(Rejects(*sidecar).empty());
    BOOST_CHECK_EQUAL(Misbehavior(*sidecar), 0);
    BOOST_CHECK(!sidecar->fDisconnect);
}

BOOST_AUTO_TEST_CASE(sidecar_survives_headers_timeout)
{
    // The sidecar peer that never answers getheaders stays connected. zcashd-compat keeps
    // re-sending getheaders past MAX_HEADERS_SYNC_RETRIES instead of reconnecting.
    const auto outcome = HeadersTimeout(SIDECAR);
    BOOST_CHECK(!outcome.disconnected);
    BOOST_CHECK_EQUAL(outcome.getheaders, size_t(MAX_HEADERS_SYNC_RETRIES + 2));
}

#ifdef ENABLE_MINING
BOOST_AUTO_TEST_CASE(sidecar_recovers_inv_getheaders_timeout)
{
    // An inv-triggered getheaders uses a locator at pindexBestHeader and a non-null
    // hashStop. If the sidecar omits an empty headers reply (e.g. Zakura at tip or after a
    // reorg), after MAX_HEADERS_SYNC_RETRIES the sidecar stays connected and resets
    // pendingGetHeaders/fDeferredGetHeaders to a fresh locator from pindexBestHeader->pprev
    // with a null hashStop.
    MockTimeGuard clock;
    CBlock b1 = NextBlock();
    {
        CValidationState state;
        BOOST_REQUIRE(ProcessNewBlock(state, Params(), NULL, &b1, true, NULL));
    }
    CBlock b2 = NextBlock();
    {
        CValidationState state;
        BOOST_REQUIRE(ProcessNewBlock(state, Params(), NULL, &b2, true, NULL));
    }
    BOOST_REQUIRE_EQUAL(chainActive.Height(), 2);

    auto sidecar = MakePeer(0xa0b0c001, SIDECAR);
    BOOST_REQUIRE(Send(*sidecar));
    BOOST_REQUIRE_EQUAL(SentGetHeaders(*sidecar).size(), 1u);
    // Answer the initial getheaders (locator starts at b1) with header b2 so
    // pendingGetHeaders clears.
    SendHeaders(*sidecar, {b2});
    BOOST_REQUIRE_EQUAL(SentGetHeaders(*sidecar).size(), 1u);

    // An inv for an unknown block triggers getheaders at pindexBestHeader (b2) with a
    // non-null hashStop.
    const uint256 unknown1 = GetRandHash();
    {
        CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
        payload << std::vector<CInv>{CInv(MSG_BLOCK, unknown1)};
        ReceiveRawMessage(*sidecar, "inv", payload);
        Process(*sidecar);
    }
    auto msgs = SentGetHeaders(*sidecar);
    BOOST_REQUIRE_EQUAL(msgs.size(), 2u);
    BOOST_REQUIRE(!msgs.back().locator.vHave.empty());
    BOOST_CHECK(msgs.back().locator.vHave.front() == b2.GetHash());
    BOOST_CHECK(msgs.back().hashStop == unknown1);

    // A second inv while pending sets fDeferredGetHeaders.
    {
        CDataStream payload(SER_NETWORK, PROTOCOL_VERSION);
        payload << std::vector<CInv>{CInv(MSG_BLOCK, GetRandHash())};
        ReceiveRawMessage(*sidecar, "inv", payload);
        Process(*sidecar);
    }
    BOOST_REQUIRE_EQUAL(SentGetHeaders(*sidecar).size(), 2u);

    // Retries 1..MAX_HEADERS_SYNC_RETRIES resend the original inv-triggered request.
    for (int i = 0; i < MAX_HEADERS_SYNC_RETRIES; i++) {
        clock.Advance(HEADERS_RESPONSE_TIMEOUT + 1);
        Send(*sidecar);
        BOOST_CHECK(!sidecar->fDisconnect);
        msgs = SentGetHeaders(*sidecar);
        BOOST_REQUIRE_EQUAL(msgs.size(), size_t(3 + i));
        BOOST_REQUIRE(!msgs.back().locator.vHave.empty());
        BOOST_CHECK(msgs.back().locator.vHave.front() == b2.GetHash());
        BOOST_CHECK(msgs.back().hashStop == unknown1);
    }

    // Past MAX_HEADERS_SYNC_RETRIES, the sidecar recovers in place: fresh locator from
    // pindexBestHeader->pprev (b1) and null hashStop.
    clock.Advance(HEADERS_RESPONSE_TIMEOUT + 1);
    Send(*sidecar);
    BOOST_CHECK(!sidecar->fDisconnect);
    msgs = SentGetHeaders(*sidecar);
    BOOST_REQUIRE_EQUAL(msgs.size(), size_t(3 + MAX_HEADERS_SYNC_RETRIES));
    BOOST_REQUIRE(!msgs.back().locator.vHave.empty());
    BOOST_CHECK(msgs.back().locator.vHave.front() == b1.GetHash());
    BOOST_CHECK(msgs.back().hashStop.IsNull());

    // Answering the restarted getheaders with b2 clears pendingGetHeaders cleanly without
    // triggering a stale deferred getheaders.
    const size_t totalBeforeReply = msgs.size();
    SendHeaders(*sidecar, {b2});
    BOOST_CHECK_EQUAL(SentGetHeaders(*sidecar).size(), totalBeforeReply);
    clock.Advance(HEADERS_RESPONSE_TIMEOUT + 1);
    Send(*sidecar);
    BOOST_CHECK_EQUAL(SentGetHeaders(*sidecar).size(), totalBeforeReply);
}

BOOST_AUTO_TEST_CASE(sidecar_survives_block_download_timeout)
{
    // After the block download timeout the sidecar peer stays connected, evicts the oldest
    // block in flight, and immediately re-requests it via FindNextBlocksToDownload (moving it
    // to the back of vBlocksInFlight) without re-requesting the newer block.
    const auto outcome = BlockTimeout(SIDECAR, false);
    BOOST_CHECK(!outcome.disconnected);
    BOOST_REQUIRE_EQUAL(outcome.blocks.size(), 3u);
    BOOST_CHECK(outcome.blocks[2] == outcome.blocks[0]);
}

BOOST_AUTO_TEST_CASE(sidecar_evicts_orphaned_block_in_flight)
{
    // An orphaned fork block that is never delivered is evicted on timeout rather than
    // pinned at vBlocksInFlight.front() forever: its in-flight slot is reclaimed and newer
    // active-chain blocks queued behind it are not head-of-line stalled.
    MockTimeGuard clock;
    const int64_t spacing = Params().GetConsensus().PoWTargetSpacing(1);
    const CBlock a1 = NextBlock();
    const CBlock b1 = NextBlock(a1.nTime + 1);
    BOOST_REQUIRE(a1.GetHash() != b1.GetHash());

    auto sidecar = MakePeer(0xa0b0c001, SIDECAR);
    // Sidecar announces fork header A1 and never delivers block A1.
    SendHeaders(*sidecar, {a1});
    BOOST_REQUIRE(RequestedBlocks(*sidecar) == std::vector<uint256>({a1.GetHash()}));

    // A longer chain B1 -> B2 arrives and connects.
    SendHeaders(*sidecar, {b1});
    SendBlock(*sidecar, b1);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == b1.GetHash());
    const CBlock b2 = NextBlock();
    SendHeaders(*sidecar, {b2});
    SendBlock(*sidecar, b2);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == b2.GetHash());

    // Sidecar announces active-chain header B3 (height 3) and drops the block.
    const CBlock b3 = NextBlock();
    SendHeaders(*sidecar, {b3});
    const std::vector<uint256> expectedBeforeTimeout{
        a1.GetHash(), b1.GetHash(), b2.GetHash(), b3.GetHash()};
    BOOST_REQUIRE(RequestedBlocks(*sidecar) == expectedBeforeTimeout);
    CNodeStateStats stats;
    BOOST_REQUIRE(GetNodeStateStats(sidecar->GetId(), stats));
    BOOST_REQUIRE(stats.vHeightInFlight == std::vector<int>({1, 3}));

    // After A1's timeout passes, A1 is evicted and not re-requested; its slot is reclaimed.
    clock.Advance(2 * spacing + 1);
    Send(*sidecar);
    BOOST_CHECK(!sidecar->fDisconnect);
    BOOST_CHECK(RequestedBlocks(*sidecar) == expectedBeforeTimeout);
    stats = CNodeStateStats{};
    BOOST_REQUIRE(GetNodeStateStats(sidecar->GetId(), stats));
    BOOST_CHECK(stats.vHeightInFlight == std::vector<int>({3}));

    // After B3's timeout passes, B3 (now at the front) is re-requested rather than starved
    // behind A1.
    clock.Advance(spacing);
    Send(*sidecar);
    BOOST_CHECK(!sidecar->fDisconnect);
    std::vector<uint256> expectedAfterB3Timeout = expectedBeforeTimeout;
    expectedAfterB3Timeout.push_back(b3.GetHash());
    BOOST_CHECK(RequestedBlocks(*sidecar) == expectedAfterB3Timeout);
}

BOOST_AUTO_TEST_CASE(sidecar_survives_stalling)
{
    // A sidecar peer that stalls block download stays connected, evicts the oldest block in
    // flight, and requests it again without disconnecting.
    const auto outcome = BlockTimeout(SIDECAR, true);
    BOOST_CHECK(!outcome.disconnected);
    BOOST_REQUIRE_EQUAL(outcome.blocks.size(), 3u);
    BOOST_CHECK(outcome.blocks[2] == outcome.blocks[0]);

    // When stalling fires with no blocks in flight, the sidecar stays connected, clears the
    // stall timer, and requests nothing.
    MockTimeGuard clock;
    auto emptySidecar = MakePeer(0xa0b0c002, SIDECAR);
    TestSetStallingSince(emptySidecar->GetId(), GetTimeMicros() - 1000000 * (BLOCK_STALLING_TIMEOUT + 1));
    Send(*emptySidecar);
    BOOST_CHECK(!emptySidecar->fDisconnect);
    BOOST_CHECK(RequestedBlocks(*emptySidecar).empty());
}

BOOST_AUTO_TEST_CASE(other_peers_are_still_dropped_on_timeouts)
{
    // Every peer that is not the sidecar is still disconnected for each liveness timeout,
    // without a new request.
    const std::string other = "other.test:18344";
    const auto headers = HeadersTimeout(other);
    BOOST_CHECK(headers.disconnected);
    BOOST_CHECK_EQUAL(headers.getheaders, size_t(MAX_HEADERS_SYNC_RETRIES + 1));
    for (bool stall : {false, true}) {
        const auto outcome = BlockTimeout(other, stall);
        BOOST_CHECK(outcome.disconnected);
        BOOST_CHECK_EQUAL(outcome.blocks.size(), 2u);
    }
}

BOOST_AUTO_TEST_CASE(time_too_new_block_is_fetched_again)
{
    // case-174: a block whose time is too far ahead of the local clock is rejected but not
    // stored as invalid, so it connects when the sidecar sends it again after the clock
    // catches up. Zakura's limits: local time + 2 hours (zakura-chain/src/block/header.rs)
    // and median-time-past + 90 minutes (zakura-state/src/service/read/difficulty.rs).
    MockTimeGuard clock;
    auto sidecar = MakePeer(0xa0b0c001, SIDECAR);
    SendBlock(*sidecar, NextBlock());
    BOOST_REQUIRE_EQUAL(chainActive.Height(), 1);

    // Height 2 is the first height with the median-time-past rule on Regtest.
    const int64_t limitMTP = chainActive.Tip()->GetMedianTimePast() + MAX_FUTURE_BLOCK_TIME_MTP;
    const CBlock aheadOfMTP = NextBlock(limitMTP + 1);
    const CBlock atMTP = NextBlock(limitMTP);

    // The sidecar host's clock lags: atMTP is 1 second past local time + 2 hours.
    clock.Set(limitMTP - MAX_FUTURE_BLOCK_TIME_LOCAL - 1);
    SendBlock(*sidecar, atMTP);
    BOOST_CHECK_EQUAL(chainActive.Height(), 1);
    {
        LOCK(cs_main);
        BOOST_CHECK(mapBlockIndex.count(atMTP.GetHash()) == 0);
    }
    auto rejects = Rejects(*sidecar);
    BOOST_REQUIRE_EQUAL(rejects.size(), 1u);
    BOOST_CHECK_EQUAL(rejects[0].reason, "time-too-new");

    // A block past median-time-past + 90 minutes stays rejected after the clock catches up.
    clock.Set(limitMTP - MAX_FUTURE_BLOCK_TIME_LOCAL);
    SendBlock(*sidecar, aheadOfMTP);
    BOOST_CHECK_EQUAL(chainActive.Height(), 1);
    rejects = Rejects(*sidecar);
    BOOST_REQUIRE_EQUAL(rejects.size(), 2u);
    BOOST_CHECK_EQUAL(rejects[1].reason, "time-too-far-ahead-of-mtp");

    // At the local limit the same block connects.
    SendBlock(*sidecar, atMTP);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == atMTP.GetHash());
    BOOST_CHECK_EQUAL(Rejects(*sidecar).size(), 2u);
    BOOST_CHECK_EQUAL(Misbehavior(*sidecar), 0);
    BOOST_CHECK(!sidecar->fDisconnect);
}

BOOST_FIXTURE_TEST_CASE(v7_rejections_never_punish_the_sidecar, Nu8LinkSetup)
{
    // case-143 for v7: a v7 transaction that CheckTransaction rejects with a 100-point DoS
    // verdict never disconnects or bans the sidecar. Another peer is disconnected and banned.
    MineTo(1);
    auto sidecar = MakePeer(0xa0b0c001, SIDECAR);
    auto other = MakePeer(0xa0b0c002, "other.test:18344");
    for (auto [peer, value] : {std::make_pair(sidecar.get(), CAmount(1000)), std::make_pair(other.get(), CAmount(2000))}) {
        SendTxBytes(*peer, V7Bytes(COutPoint(GetRandHash(), 0), value, 2));
        const auto rejects = Rejects(*peer);
        BOOST_REQUIRE_EQUAL(rejects.size(), 1u);
        BOOST_CHECK_EQUAL(rejects[0].reason, "bad-tx-v7-inputs-duplicate");
        BOOST_CHECK_EQUAL(Misbehavior(*peer), 100);
    }
    BOOST_CHECK(!sidecar->fDisconnect);
    BOOST_CHECK(!CNode::IsBanned(sidecar->addr));
    BOOST_CHECK(other->fDisconnect);
    BOOST_CHECK(CNode::IsBanned(other->addr));
}

BOOST_FIXTURE_TEST_CASE(v7_trailing_bytes_after_tx_and_block, Nu8LinkSetup)
{
    // case-142 (a), (b), (c) with v7: zcashd-compat ignores bytes after a v7 `tx` body and
    // after a `block` whose last transaction is v7, as Zakura does. The IDs exclude them.
    MineTo(100);
    const CTransaction funding = FundOpTrueCoins(2);
    auto sidecar = MakePeer(0xa0b0c001, SIDECAR);

    // A v7 transaction that spends a coin nobody has becomes an orphan under its own txid.
    for (size_t extra : {size_t(1), size_t(32)}) {
        const auto bytes = V7Bytes(COutPoint(GetRandHash(), 0), 1000);
        SendTxBytes(*sidecar, bytes, extra);
        BOOST_CHECK(HasOrphanTx(ParseTx(bytes).GetHash()));
    }

    for (uint32_t n : {0u, 1u}) {
        const size_t extra = n == 0 ? 1 : 32;
        const CBlock block = BlockWith({ParseTx(V7Bytes(COutPoint(funding.GetHash(), n), funding.vout[n].nValue))});
        SendBlock(*sidecar, block, extra);
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    }
    BOOST_CHECK(Rejects(*sidecar).empty());
    BOOST_CHECK_EQUAL(Misbehavior(*sidecar), 0);
    BOOST_CHECK(!sidecar->fDisconnect);
}

BOOST_FIXTURE_TEST_CASE(v7_decode_error_adds_no_score, Nu8LinkSetup)
{
    // F1: a v7 `tx` body that fails to decode stays a parse exception. It adds no DoS score
    // and disconnects no peer, the sidecar or any other.
    MineTo(1);
    auto bytes = V7Bytes(COutPoint(GetRandHash(), 0), 1000);
    bytes.pop_back();
    auto sidecar = MakePeer(0xa0b0c001, SIDECAR);
    auto other = MakePeer(0xa0b0c002, "other.test:18344");
    for (CNode* peer : {sidecar.get(), other.get()}) {
        SendTxBytes(*peer, bytes);
        const auto rejects = Rejects(*peer);
        BOOST_REQUIRE_EQUAL(rejects.size(), 1u);
        BOOST_CHECK_EQUAL(rejects[0].code, REJECT_MALFORMED);
        BOOST_CHECK_EQUAL(Misbehavior(*peer), 0);
        BOOST_CHECK(!peer->fDisconnect);
        BOOST_CHECK(!CNode::IsBanned(peer->addr));
    }
}
#endif // ENABLE_MINING

BOOST_AUTO_TEST_SUITE_END()
