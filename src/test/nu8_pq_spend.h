// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_TEST_NU8_PQ_SPEND_H
#define ZCASH_TEST_NU8_PQ_SPEND_H

// Helpers that build and sign v7 transactions with PQ inputs (ZIP 273), for the gtests,
// the Boost tests and the benchmarks of lane scripts-1. A test builds a transaction with
// `Spend`, reads each input's ZIP 248 digest from it, signs the digest with a Bonsai test
// key, and writes the signed input script back. No digest commits to an input script, so
// writing one changes no digest.

#include "amount.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "streams.h"
#include "uint256.h"
#include "version.h"

#include <rust/bridge.h>

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace nu8_pq {

using Bytes = std::vector<uint8_t>;
using Seed = std::array<uint8_t, 60>;
using PublicKey = std::array<uint8_t, 40>;
using Commitment = std::array<uint8_t, 32>;

constexpr uint32_t NU8_BRANCH_ID = 0x42e13092;
constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;
constexpr size_t SIGNATURE_BYTES = 7812;

// The PQ check opcodes (ZIP 273), which the C++ interpreter does not name.
const opcodetype OP_CHECKPQSIG = opcodetype(0xba);
const opcodetype OP_CHECKPQSIGVERIFY = opcodetype(0xbb);
const opcodetype OP_CHECKPQSIGADD = opcodetype(0xbc);

inline rust::Slice<const uint8_t> Slice(const Bytes& bytes)
{
    return {bytes.data(), bytes.size()};
}

template <size_t N>
rust::Slice<const uint8_t> Slice(const std::array<uint8_t, N>& bytes)
{
    return {bytes.data(), N};
}

inline Bytes ToBytes(const CScript& script)
{
    return Bytes(script.begin(), script.end());
}

inline std::array<uint8_t, 32> HashBytes(const uint256& hash)
{
    std::array<uint8_t, 32> out;
    std::copy(hash.begin(), hash.end(), out.begin());
    return out;
}

/** Appends a push of `data` in its shortest encoding, the only encoding a PQ input allows. */
inline CScript& PushMinimal(CScript& script, const Bytes& data)
{
    if (data.empty()) {
        script << OP_0;
    } else if (data.size() == 1 && data[0] >= 1 && data[0] <= 16) {
        script << CScript::EncodeOP_N(data[0]);
    } else if (data.size() == 1 && data[0] == 0x81) {
        script << OP_1NEGATE;
    } else {
        script << data;
    }
    return script;
}

/** The PQ input script that pushes `arguments`, bottom of the stack first, then `body`. */
inline CScript InputScript(const std::vector<Bytes>& arguments, const CScript& body)
{
    CScript script;
    for (const Bytes& argument : arguments) {
        PushMinimal(script, argument);
    }
    return PushMinimal(script, ToBytes(body));
}

/** The seed of the Bonsai test key `index`. */
inline Seed KeySeed(uint32_t index)
{
    return v7_test::pq_seed(index);
}

/** The public key of the Bonsai key of `seed`, in custody mode if `custody` is set. */
inline PublicKey KeyOf(const Seed& seed, bool custody = false)
{
    return v7_test::pq_public_key(Slice(seed), custody);
}

inline Bytes ToBytes(const PublicKey& key)
{
    return Bytes(key.begin(), key.end());
}

/** The single-key body `push40(pk) OP_CHECKPQSIG` of ZIP 273, 42 bytes. */
inline CScript SingleKeyBody(const PublicKey& key)
{
    return CScript() << ToBytes(key) << OP_CHECKPQSIG;
}

/** The format 0 commitment to `body`: BLAKE2b-256 personalized "ZcashIP273Script". */
inline Commitment CommitmentTo(const CScript& body)
{
    const Bytes bytes = ToBytes(body);
    return v7_test::pq_commitment_to(Slice(bytes));
}

/** A PQ coin as the coin set stores it (decision D-10): format 0 ‖ scheme 1 ‖ commitment. */
inline CTxOut PqCoin(CAmount value, const Commitment& commitment)
{
    std::vector<unsigned char> script{0, 1};
    script.insert(script.end(), commitment.begin(), commitment.end());
    return CTxOut(value, CScript(script.begin(), script.end()));
}

/** A PQ coin that commits to `body`. */
inline CTxOut PqCoin(CAmount value, const CScript& body)
{
    return PqCoin(value, CommitmentTo(body));
}

/** The commitment that the PQ coin `coin` holds. */
inline Commitment CommitmentOf(const CTxOut& coin)
{
    if (coin.scriptPubKey.size() != 34) {
        throw std::invalid_argument("not a PQ coin");
    }
    Commitment out;
    std::copy(coin.scriptPubKey.begin() + 2, coin.scriptPubKey.end(), out.begin());
    return out;
}

/** Encodes outputs as `v7::precompute` and `v7::pq_sigops` read them. */
inline Bytes Encode(const std::vector<CTxOut>& outputs)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << outputs;
    return Bytes(ss.begin(), ss.end());
}

inline CTransaction Parse(const Bytes& bytes)
{
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    if (!tx.IsV7() || !ss.empty()) {
        throw std::runtime_error("not one v7 transaction");
    }
    return tx;
}

inline Bytes Serialize(const CTransaction& tx)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tx;
    return Bytes(ss.begin(), ss.end());
}

/** Signs `digest` with the Bonsai key of `seed` under the context of every PQ spend. */
inline Bytes Sign(const Seed& seed, const uint256& digest, bool custody = false)
{
    const auto context = v7_test::pq_signing_context();
    const auto signature = v7_test::pq_sign(
        Slice(seed), custody, {digest.begin(), digest.size()}, {context.data(), context.size()});
    return Bytes(signature.begin(), signature.end());
}

/** A coin that a test transaction spends, and how its input spends it. */
struct Input {
    COutPoint prevout;
    CTxOut coin;
    CScript scriptSig;
    uint32_t sequence = SEQUENCE_FINAL;
};

/** A legacy or PQ output of a test transaction. A PQ output holds `commitment`. */
struct Output {
    CAmount value;
    CScript scriptPubKey;
    Commitment commitment{};
    bool pq = false;
};

inline Output LegacyOutput(CAmount value, const CScript& scriptPubKey)
{
    return {value, scriptPubKey, {}, false};
}

inline Output PqOutput(CAmount value, const Commitment& commitment)
{
    return {value, CScript(), commitment, true};
}

/** A distinct outpoint for the `n`th coin of a test that needs no chain. */
inline COutPoint TestPrevout(uint32_t n)
{
    uint256 hash;
    std::fill(hash.begin(), hash.end(), 0xc0);
    std::copy_n(reinterpret_cast<const uint8_t*>(&n), 4, hash.begin());
    return COutPoint(hash, n);
}

/**
 * A v7 transaction with the NU8 branch ID and the coins that it spends. Every value pool
 * delta follows from the parts (`v7_test::new_builder`).
 */
struct Spend {
    std::vector<Input> legacy;
    std::vector<Input> pq;
    std::vector<Output> outputs;
    uint32_t lockTime = 0;
    uint32_t expiryHeight = 0;
    CAmount fee = 0;
    /**
     * Sapling outputs of `saplingValue` each, with proofs and a binding signature over the
     * digest that the spent coins give. Building them needs the Sapling proving parameters.
     */
    size_t saplingOutputs = 0;
    CAmount saplingValue = 0;
    CTransaction tx;

    /** Builds `tx` from the parts. Call it again after changing a part. */
    Spend& Build()
    {
        auto builder = v7_test::new_builder();
        builder->set_header(NU8_BRANCH_ID, expiryHeight);
        builder->set_lock_time(lockTime);
        for (const Input& in : legacy) {
            const Bytes sig = ToBytes(in.scriptSig);
            builder->add_legacy_input(
                HashBytes(in.prevout.hash), in.prevout.n, Slice(sig), in.sequence, in.coin.nValue);
        }
        for (const Input& in : pq) {
            const Bytes sig = ToBytes(in.scriptSig);
            builder->add_pq_input(
                HashBytes(in.prevout.hash), in.prevout.n, Slice(sig), in.sequence, in.coin.nValue);
        }
        for (const Output& out : outputs) {
            if (out.pq) {
                builder->add_pq_output(out.value, out.commitment);
            } else {
                const Bytes script = ToBytes(out.scriptPubKey);
                builder->add_legacy_output(out.value, Slice(script));
            }
        }
        builder->set_fee(fee);
        if (saplingOutputs > 0) {
            const Bytes legacySpent = Encode(LegacyCoins());
            const Bytes pqSpent = Encode(PqCoins());
            builder->set_signed_sapling_outputs(saplingOutputs, saplingValue, Slice(legacySpent), Slice(pqSpent));
        }
        const auto bytes = builder->build();
        tx = Parse(Bytes(bytes.begin(), bytes.end()));
        return *this;
    }

    std::vector<CTxOut> LegacyCoins() const
    {
        std::vector<CTxOut> out;
        for (const Input& in : legacy) out.push_back(in.coin);
        return out;
    }

    std::vector<CTxOut> PqCoins() const
    {
        std::vector<CTxOut> out;
        for (const Input& in : pq) out.push_back(in.coin);
        return out;
    }

    PrecomputedTransactionData Precompute() const
    {
        return PrecomputedTransactionData(tx, LegacyCoins(), PqCoins());
    }

    /** The digest labelled `label` by `v7_test::signature_digests`, such as "pq 0". */
    uint256 Digest(const std::string& label) const
    {
        const auto txdata = Precompute();
        for (const auto& digest : v7_test::signature_digests(*txdata.v7Precomputed.value())) {
            if (std::string(digest.label) == label) {
                return uint256::FromRawBytes(digest.digest);
            }
        }
        throw std::invalid_argument("no digest " + label);
    }

    uint256 PqDigest(size_t j) const { return Digest("pq " + std::to_string(j)); }
    uint256 LegacyDigest(size_t i) const { return Digest("t " + std::to_string(i)); }

    /** Writes `scriptSig` into the PQ input `j` of `tx`, and of the parts. */
    Spend& SetPqScriptSig(size_t j, const CScript& scriptSig)
    {
        pq.at(j).scriptSig = scriptSig;
        return SetScriptSig(true, j, scriptSig);
    }

    /** Writes `scriptSig` into the legacy input `i` of `tx`, and of the parts. */
    Spend& SetLegacyScriptSig(size_t i, const CScript& scriptSig)
    {
        legacy.at(i).scriptSig = scriptSig;
        return SetScriptSig(false, i, scriptSig);
    }

    /** Signs the PQ input `j` with `seed` for the single-key body of its key. */
    Spend& SignSingleKey(size_t j, const Seed& seed)
    {
        return SetPqScriptSig(j, InputScript({Sign(seed, PqDigest(j))}, SingleKeyBody(KeyOf(seed))));
    }

    /** The `ScriptError` code of the PQ input `j`. Throws if it cannot be verified. */
    uint32_t VerifyPq(size_t j) const
    {
        return Precompute().v7Precomputed.value()->verify_pq_input(j);
    }

    /** The `ScriptError` code of the legacy input `i`. Throws if it cannot be verified. */
    uint32_t VerifyLegacy(size_t i) const
    {
        const CTxIn& txin = tx.vin.at(i);
        const Bytes sig = ToBytes(txin.scriptSig);
        const Bytes pubkey = ToBytes(legacy.at(i).coin.scriptPubKey);
        return Precompute().v7Precomputed.value()->verify_legacy_input(
            i, Slice(sig), Slice(pubkey), tx.nLockTime, txin.IsFinal());
    }

    /** The PQ sigops of `tx` (`v7::pq_sigops`). */
    uint32_t PqSigops() const
    {
        const Bytes coins = Encode(PqCoins());
        return v7::pq_sigops(tx.GetV7().GetTx(), Slice(coins));
    }

private:
    Spend& SetScriptSig(bool isPq, size_t index, const CScript& scriptSig)
    {
        const Bytes bytes = Serialize(tx);
        const Bytes sig = ToBytes(scriptSig);
        const auto out = v7_test::set_script_sig(Slice(bytes), isPq, index, Slice(sig));
        tx = Parse(Bytes(out.begin(), out.end()));
        return *this;
    }
};

/**
 * A transaction that spends one PQ coin of `value` locked to the single-key body of
 * `seed`, paying it to an OP_TRUE legacy output. Its input script is unsigned.
 */
inline Spend SingleKeySpend(const Seed& seed, CAmount value = 10000, uint32_t n = 0)
{
    Spend spend;
    const CScript body = SingleKeyBody(KeyOf(seed));
    spend.pq.push_back({TestPrevout(n), PqCoin(value, body), InputScript({}, body)});
    spend.outputs.push_back(LegacyOutput(value, CScript() << OP_TRUE));
    spend.Build();
    return spend;
}

} // namespace nu8_pq

#endif // ZCASH_TEST_NU8_PQ_SPEND_H
