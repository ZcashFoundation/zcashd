#include "test/nu8_chain_setup.h"

#include "checkqueue.h"
#include "coins.h"
#include "primitives/block.h"
#include "rust/history.h"

#include <rust/bridge.h>
#include <rust/ffi_guard.h>

#include <boost/thread.hpp>
#include <atomic>
#include <condition_variable>
#include <mutex>

// NU8 on a regtest chain mined across the NU8 height: the block commitments (case-129),
// and the bridge panic guard in ConnectBlock and AcceptToMemoryPool (case-181, D-16).

#ifdef ENABLE_MINING

namespace {

constexpr CAmount FEE = 10001;

uint32_t BranchId(Consensus::UpgradeIndex idx)
{
    return NetworkUpgradeInfo[idx].nBranchId;
}

/** Arms a panic at a Rust entry point for the lifetime of the object. */
class ArmedPanic
{
public:
    explicit ArmedPanic(const char* entry) { ffi_guard::test_only_arm_panic(entry); }
    ~ArmedPanic() { ffi_guard::test_only_disarm_panic(); }
};

/** Submits `mtx` to the mempool, and returns the result with its state. */
bool Submit(const CMutableTransaction& mtx, CValidationState& state)
{
    LOCK(cs_main);
    return AcceptToMemoryPool(Params(), mempool, state, CTransaction(mtx), false, nullptr);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_chain_tests, Nu8ChainSetup)

// case-129, nu8-249: the NU8 activation block commits to the NU7 history tree, and the
// next block commits to a new NU8 tree that holds the activation block, as Zakura does
// (zakura-chain/src/block/commitment.rs:142, history_tree.rs). Both use the NU5
// construction over the history root and the auth data root.
BOOST_AUTO_TEST_CASE(block_commitments_cover_the_nu8_history_root)
{
    const uint32_t nu7 = BranchId(Consensus::UPGRADE_NU7);
    const uint32_t nu8 = BranchId(Consensus::UPGRADE_NU8);
    MineTo(nu8Height - 1);

    const uint256 nu7Root = pcoinsTip->GetHistoryRoot(nu7);
    const auto nu7Length = pcoinsTip->GetHistoryLength(nu7);
    BOOST_CHECK_EQUAL(pcoinsTip->GetHistoryLength(nu8), 0);

    CBlock activation = MineBlock();
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(nu8Height, Params().GetConsensus()), nu8);
    BOOST_CHECK(activation.hashBlockCommitments ==
                DeriveBlockCommitmentsHash(nu7Root, activation.BuildAuthDataMerkleTree()));
    BOOST_CHECK_EQUAL(pcoinsTip->GetHistoryLength(nu7), nu7Length);
    BOOST_CHECK_EQUAL(pcoinsTip->GetHistoryLength(nu8), 1);

    // A one-node tree's root is the hash of its node, in the V3 format.
    const uint256 nu8Root = pcoinsTip->GetHistoryRoot(nu8);
    BOOST_CHECK(nu8Root == uint256::FromRawBytes(mmr::hash_node(nu8, pcoinsTip->GetHistoryAt(nu8, 0))));

    // The next block carries a v5 transaction under the NU8 branch.
    CValidationState state;
    BOOST_REQUIRE(Submit(FeeTransaction(1, FEE), state));
    CBlock next = MineBlock();
    BOOST_CHECK_EQUAL(next.vtx.size(), size_t(2));
    BOOST_CHECK_EQUAL(next.vtx[1].GetConsensusBranchId().value(), nu8);
    BOOST_CHECK(next.hashBlockCommitments ==
                DeriveBlockCommitmentsHash(nu8Root, next.BuildAuthDataMerkleTree()));
    // Two leaves and their parent.
    BOOST_CHECK_EQUAL(pcoinsTip->GetHistoryLength(nu8), 3);
}

// case-181: a Rust panic in ConnectBlock is a local error. ConnectTip marks nothing
// invalid, so the block connects once the panic is gone.
BOOST_AUTO_TEST_CASE(bridge_panic_keeps_the_block_retryable)
{
    MineTo(nu8Height);
    CBlock block = NextBlock();
    {
        // The NU8 history tree holds one node, so the next push calls mmr::append.
        ArmedPanic armed("mmr::append");
        CValidationState state;
        BOOST_CHECK(!ProcessNewBlock(state, Params(), NULL, &block, true, NULL));
        BOOST_CHECK(state.IsError());
        BOOST_CHECK(!state.IsInvalid());
    }
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
    {
        LOCK(cs_main);
        const auto it = mapBlockIndex.find(block.GetHash());
        BOOST_REQUIRE(it != mapBlockIndex.end());
        BOOST_CHECK_EQUAL(it->second->nStatus & BLOCK_FAILED_MASK, 0U);
    }

    CValidationState state;
    BOOST_CHECK(ActivateBestChain(state, Params()));
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
}

// case-181: a Rust panic in AcceptToMemoryPool is a local error with no DoS score, and
// the same transaction is accepted once the panic is gone.
BOOST_AUTO_TEST_CASE(bridge_panic_adds_no_mempool_dos_score)
{
    MineTo(nu8Height);
    const CMutableTransaction mtx = FeeTransaction(1, FEE);
    {
        ArmedPanic armed("sapling::BatchValidator::validate");
        CValidationState state;
        BOOST_CHECK(!Submit(mtx, state));
        BOOST_CHECK(state.IsError());
        int dos = 0;
        BOOST_CHECK(!state.IsInvalid(dos));
        BOOST_CHECK_EQUAL(dos, 0);
    }
    BOOST_CHECK(!mempool.exists(mtx.GetHash()));

    CValidationState state;
    BOOST_CHECK(Submit(mtx, state));
    BOOST_CHECK(mempool.exists(mtx.GetHash()));
}

// case-181: a Rust panic in DisconnectBlock (mmr::remove) is caught and mapped to
// CValidationState::Error / DISCONNECT_FAILED instead of escaping uncaught.
BOOST_AUTO_TEST_CASE(bridge_panic_during_disconnect_sets_state_error)
{
    MineTo(nu8Height + 2);
    const uint32_t nu8 = BranchId(Consensus::UPGRADE_NU8);
    // Three NU8 blocks produce a 4-node history tree, so popping calls mmr::remove.
    BOOST_REQUIRE_EQUAL(pcoinsTip->GetHistoryLength(nu8), 4U);
    CBlockIndex* const tip = chainActive.Tip();
    BOOST_REQUIRE(tip != nullptr);

    {
        ArmedPanic armed("mmr::remove");
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!InvalidateBlock(state, Params(), tip));
        BOOST_CHECK(state.IsError());
        BOOST_CHECK(!state.IsInvalid());
        BOOST_CHECK(state.GetRejectReason().find("Rust panic in mmr::remove") != std::string::npos);
        BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height + 2);
        BOOST_CHECK(chainActive.Tip() == tip);
    }

    {
        LOCK(cs_main);
        CValidationState retryState;
        BOOST_CHECK(InvalidateBlock(retryState, Params(), tip));
        BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height + 1);
    }
}

// case-181: a Rust panic inside ZIP 244 sighash calculation on script-check threads
// propagates through EvalScript and CCheckQueue::Wait() to ConnectBlock's panic guard.
BOOST_AUTO_TEST_CASE(bridge_panic_in_script_check_keeps_block_retryable)
{
    MineTo(nu8Height);
    {
        CValidationState mempoolState;
        BOOST_REQUIRE(Submit(FeeTransaction(1, FEE), mempoolState));
    }
    CBlock block = NextBlock();
    BOOST_REQUIRE_EQUAL(block.vtx.size(), size_t(2));

    {
        ArmedPanic armed("zcash_transaction_zip244_signature_digest");
        CValidationState state;
        BOOST_CHECK(!ProcessNewBlock(state, Params(), NULL, &block, true, NULL));
        BOOST_CHECK(state.IsError());
        BOOST_CHECK(!state.IsInvalid());
        BOOST_CHECK(
            state.GetRejectReason().find("Rust panic in zcash_transaction_zip244_signature_digest") !=
            std::string::npos);
    }
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
    {
        LOCK(cs_main);
        const auto it = mapBlockIndex.find(block.GetHash());
        BOOST_REQUIRE(it != mapBlockIndex.end());
        BOOST_CHECK_EQUAL(it->second->nStatus & BLOCK_FAILED_MASK, 0U);
    }

    CValidationState state;
    BOOST_CHECK(ActivateBestChain(state, Params()));
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
}

// case-181: CCheckQueue captures RustPanicError / panic rust::Error on a worker thread
// and rethrows it on the master thread from Wait(), leaving the queue reusable afterward.
BOOST_AUTO_TEST_CASE(checkqueue_propagates_worker_rust_panic)
{
    struct WorkerPanicCheck {
        enum class Mode { Ok, ThrowRustPanicError, ThrowPanicRustError };
        Mode mode{Mode::Ok};
        std::atomic<bool>* workerRan{nullptr};
        std::mutex* mtx{nullptr};
        std::condition_variable* cv{nullptr};

        WorkerPanicCheck() = default;
        WorkerPanicCheck(
            Mode modeIn,
            std::atomic<bool>* workerRanIn,
            std::mutex* mtxIn,
            std::condition_variable* cvIn) :
            mode(modeIn), workerRan(workerRanIn), mtx(mtxIn), cv(cvIn) {}

        bool operator()()
        {
            if (workerRan != nullptr) {
                {
                    std::lock_guard<std::mutex> lock(*mtx);
                    workerRan->store(true);
                }
                cv->notify_one();
            }
            if (mode == Mode::ThrowRustPanicError) {
                throw RustPanicError("Rust panic in worker_test");
            }
            if (mode == Mode::ThrowPanicRustError) {
                ffi_guard::test_only_panic_in_guard();
            }
            return true;
        }

        void swap(WorkerPanicCheck& other)
        {
            std::swap(mode, other.mode);
            std::swap(workerRan, other.workerRan);
            std::swap(mtx, other.mtx);
            std::swap(cv, other.cv);
        }
    };

    CCheckQueue<WorkerPanicCheck> queue(1);
    boost::thread_group tg;
    tg.create_thread([&] { queue.Thread(); });

    {
        std::atomic<bool> workerRan{false};
        std::mutex mtx;
        std::condition_variable cv;
        CCheckQueueControl<WorkerPanicCheck> control(&queue);
        std::vector<WorkerPanicCheck> checks;
        checks.emplace_back(WorkerPanicCheck::Mode::ThrowRustPanicError, &workerRan, &mtx, &cv);
        control.Add(checks);
        {
            std::unique_lock<std::mutex> lock(mtx);
            cv.wait(lock, [&] { return workerRan.load(); });
        }
        BOOST_CHECK_THROW(control.Wait(), RustPanicError);
    }

    {
        std::atomic<bool> workerRan{false};
        std::mutex mtx;
        std::condition_variable cv;
        CCheckQueueControl<WorkerPanicCheck> control(&queue);
        std::vector<WorkerPanicCheck> checks;
        checks.emplace_back(WorkerPanicCheck::Mode::ThrowPanicRustError, &workerRan, &mtx, &cv);
        control.Add(checks);
        {
            std::unique_lock<std::mutex> lock(mtx);
            cv.wait(lock, [&] { return workerRan.load(); });
        }
        bool caughtPanic = false;
        try {
            control.Wait();
        } catch (const rust::Error& e) {
            caughtPanic = IsRustPanic(e);
        }
        BOOST_CHECK(caughtPanic);
    }

    // Queue remains usable and clean after worker panics.
    {
        CCheckQueueControl<WorkerPanicCheck> control(&queue);
        std::vector<WorkerPanicCheck> checks;
        checks.emplace_back(WorkerPanicCheck::Mode::Ok, nullptr, nullptr, nullptr);
        control.Add(checks);
        BOOST_CHECK(control.Wait());
    }

    tg.interrupt_all();
    tg.join_all();
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
