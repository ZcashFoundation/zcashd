// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/pq_wallet.h"

#include <algorithm>

#include <rust/bridge.h>
#include <rust/cxx.h>

std::optional<PqKeyMode> PqKeyModeFromString(const std::string& str)
{
    if (str == "regular") {
        return PqKeyMode::Regular;
    } else if (str == "high-volume") {
        return PqKeyMode::HighVolume;
    } else {
        return std::nullopt;
    }
}

std::string PqKeyModeToString(PqKeyMode mode)
{
    switch (mode) {
        case PqKeyMode::Regular: return "regular";
        case PqKeyMode::HighVolume: return "high-volume";
    }
    assert(false);
}

std::variant<uint256, PqKeyError> PqCommitSingleKey(
    const std::array<uint8_t, PQ_PUBLIC_KEY_BYTES>& publicKey,
    const std::vector<uint8_t>& body)
{
    try {
        auto commitment = wallet_pq::pq_single_key_commitment(
            rust::Slice<const uint8_t>(publicKey.data(), publicKey.size()),
            rust::Slice<const uint8_t>(body.data(), body.size()));
        uint256 result;
        std::copy(commitment.begin(), commitment.end(), result.begin());
        return result;
    } catch (const rust::Error& e) {
        return PqKeyError(e.what());
    }
}

std::variant<PqKeyRecord, PqKeyError> PqCommitKey(const PqDerivedKey& key)
{
    auto commitment = PqCommitSingleKey(key.publicKey, key.body);
    if (std::holds_alternative<PqKeyError>(commitment)) {
        return std::get<PqKeyError>(commitment);
    }
    PqKeyRecord record;
    record.origin = key.origin;
    record.mode = key.mode;
    record.publicKey = key.publicKey;
    record.commitment = std::get<uint256>(commitment);
    return record;
}

std::variant<PqDerivedKey, PqKeyError> PqDeriveKey(
    const std::string& network,
    const HDSeed& seed,
    const PqKeyOrigin& origin,
    PqKeyMode mode)
{
    try {
        auto rawSeed = seed.RawSeed();
        auto derived = wallet_pq::derive_pq_key(
            network,
            rust::Slice<const uint8_t>(rawSeed.data(), rawSeed.size()),
            origin.account,
            PQ_EXTERNAL_SCOPE,
            origin.index,
            static_cast<uint8_t>(mode));

        PqDerivedKey key;
        key.origin = origin;
        key.mode = mode;
        std::copy(derived.public_key.begin(), derived.public_key.end(), key.publicKey.begin());
        key.body.assign(derived.body.begin(), derived.body.end());
        return key;
    } catch (const rust::Error& e) {
        return PqKeyError(e.what());
    }
}

uint32_t LegacyPqWindowEnd(
    const std::map<uint32_t, int>& paymentDepths,
    int settlementDepth,
    uint32_t windowSize)
{
    assert(windowSize > 0);
    uint64_t start = 0;
    while (start < (1u << 31)) {
        // The highest settled index in [start, start + W), if any.
        std::optional<uint32_t> settled;
        for (auto it = paymentDepths.lower_bound(static_cast<uint32_t>(start));
             it != paymentDepths.end() && it->first < start + windowSize;
             ++it) {
            if (it->second >= settlementDepth) {
                settled = it->first;
            }
        }
        if (!settled.has_value()) {
            break;
        }
        start = uint64_t(settled.value()) + 1;
    }
    // ZIP 32 indices stay below 2^31, so the end fits in 32 bits.
    return static_cast<uint32_t>(std::min<uint64_t>(start + windowSize, 1u << 31));
}

std::optional<PqOutputCommitment> ParsePqOutputScript(const CScript& script)
{
    if (script.size() != 2 + 32 || script[0] != PQ_OUTPUT_FORMAT_0) {
        return std::nullopt;
    }
    PqOutputCommitment out;
    out.scheme = script[1];
    std::copy(script.begin() + 2, script.end(), out.commitment.begin());
    return out;
}
