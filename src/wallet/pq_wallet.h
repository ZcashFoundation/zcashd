// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_WALLET_PQ_WALLET_H
#define ZCASH_WALLET_PQ_WALLET_H

#include "amount.h"
#include "script/script.h"
#include "serialize.h"
#include "uint256.h"
#include "zcash/address/unified.h"
#include "zcash/address/zip32.h"

#include <array>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <variant>

/**
 * ZIP 333 post-quantum transparent keys in the zcashd wallet.
 *
 * Rust derives every key (`src/rust/src/wallet_pq_keys.rs`), so the seed and the key
 * material never reach C++. The wallet stores each key's origin, public key and
 * commitment, never a secret, and re-derives the signing key from the mnemonic seed to
 * sign.
 */

/** The Bonsai scheme byte (ZIP 274; Common `PQ_SCHEME_BONSAI`). */
static const uint8_t PQ_SCHEME_BONSAI = 1;

/** Output format 0, the first byte of a PQ coin's script (ZIP 273; Common `PQ_FORMAT_0`). */
static const uint8_t PQ_OUTPUT_FORMAT_0 = 0;

/** The external scope, the only scope ZIP 333 enables at launch. */
static const uint32_t PQ_EXTERNAL_SCOPE = 0;

/** Bytes in a Bonsai public key. */
static const size_t PQ_PUBLIC_KEY_BYTES = 40;

/** ZIP 333 `W_external` (wd-6; wallet-libraries `PQ_KEY_WINDOW`). */
static const uint32_t PQ_EXTERNAL_WINDOW = 1;

/**
 * The settlement depth at which the wallet issues the next external index (wd-5). Zakura's
 * ecosystem wallet settles at 1,000 blocks, Zakura's `MAX_BLOCK_REORG_HEIGHT`.
 */
static const int PQ_ISSUE_SETTLEMENT_DEPTH = 1000;

/** The settlement depth of ZIP 333 "Window", at which the wallet watches (im-wallet-3). */
static const int PQ_WATCH_SETTLEMENT_DEPTH = 100;

/**
 * The most signatures one key may make (ZIP 274 "Signing"): 2^21 in regular mode and 2^28
 * in high-volume mode, counted across every copy and restore of the seed. Common's
 * `SigningKey` keeps no count, so the wallet counts (decision wd-13).
 */
static const uint64_t PQ_REGULAR_SIGNATURE_BUDGET = uint64_t{1} << 21;
static const uint64_t PQ_HIGH_VOLUME_SIGNATURE_BUDGET = uint64_t{1} << 28;

/**
 * The smallest PQ output the wallet pays (decision wd-12). Zakura's relay policy treats a
 * smaller PQ output as dust (`zakura-chain/src/transparent/pq.rs:148-155`), so the wallet
 * refuses a smaller payment and adds smaller change to the fee.
 */
static const CAmount PQ_WALLET_DUST_LIMIT = 57;

/** The largest transaction Zakura's mempool admits (D-14; `mempool/config.rs:153`). */
static const size_t PQ_WALLET_MAX_TX_BYTES = 320000;

/**
 * The most transactions in one mempool dependency group: a transaction, its unconfirmed
 * parents and their other children (D-14; Zakura `MAX_MEMPOOL_PACKAGE_TRANSACTIONS`).
 */
static const size_t WALLET_MAX_PACKAGE_TRANSACTIONS = 3;

/** The ZIP 274 key mode, which is also the second byte of the ZIP 333 path tag. */
enum class PqKeyMode : uint8_t {
    Regular = 0,
    // Common calls this mode `KeyMode::Custody`.
    HighVolume = 1,
};

std::optional<PqKeyMode> PqKeyModeFromString(const std::string& str);
std::string PqKeyModeToString(PqKeyMode mode);

/**
 * Where a PQ key sits in the ZIP 333 tree: `333' / coin_type' / account' / 0' / index'`.
 * The coin type comes from the network. The scope is always external and the scheme is
 * always Bonsai under ZIP 333 "Initial restrictions".
 */
class PqKeyOrigin {
public:
    libzcash::SeedFingerprint seedFp;
    libzcash::AccountId account{0};
    uint32_t index{0};

    PqKeyOrigin() {}
    PqKeyOrigin(const libzcash::SeedFingerprint& seedFp, libzcash::AccountId account, uint32_t index) :
        seedFp(seedFp), account(account), index(index) {}

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(seedFp);
        READWRITE(account);
        READWRITE(index);
    }

    friend inline bool operator==(const PqKeyOrigin& a, const PqKeyOrigin& b) {
        return a.seedFp == b.seedFp && a.account == b.account && a.index == b.index;
    }
    friend inline bool operator<(const PqKeyOrigin& a, const PqKeyOrigin& b) {
        return std::tie(a.seedFp, a.account, a.index) < std::tie(b.seedFp, b.account, b.index);
    }
};

/** The PQ state of one unified account: the mode its first PQ derivation chose. */
class PqAccount {
public:
    static const uint8_t VERSION = 1;

    PqKeyMode mode{PqKeyMode::Regular};

    PqAccount() {}
    PqAccount(PqKeyMode mode) : mode(mode) {}

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, VERSION);
        ::Serialize(s, static_cast<uint8_t>(mode));
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        uint8_t version, modeByte;
        ::Unserialize(s, version);
        ::Unserialize(s, modeByte);
        if (version != VERSION || modeByte > static_cast<uint8_t>(PqKeyMode::HighVolume)) {
            throw std::ios_base::failure("Invalid pqaccount record");
        }
        mode = static_cast<PqKeyMode>(modeByte);
    }
};

/**
 * A PQ key that the wallet derived: its origin and mode, its public key, and the
 * commitment to its single-key body. `issued` records whether a Unified Address has shown
 * the key's receiver, and `issuedWithOrchard` whether that address also held the Orchard
 * receiver at the same diversifier index.
 */
class PqKeyRecord {
public:
    static const uint8_t VERSION = 1;

    PqKeyOrigin origin;
    PqKeyMode mode{PqKeyMode::Regular};
    std::array<uint8_t, PQ_PUBLIC_KEY_BYTES> publicKey{};
    uint256 commitment;
    bool issued{false};
    bool issuedWithOrchard{false};

    libzcash::PqTransparentReceiver Receiver() const {
        return libzcash::PqTransparentReceiver(PQ_SCHEME_BONSAI, commitment);
    }

    /** The `pqkey` record value: version, scheme, mode, public key, commitment. */
    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, VERSION);
        ::Serialize(s, PQ_SCHEME_BONSAI);
        ::Serialize(s, static_cast<uint8_t>(mode));
        s.write(reinterpret_cast<const char*>(publicKey.data()), publicKey.size());
        ::Serialize(s, commitment);
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        uint8_t version, scheme, modeByte;
        ::Unserialize(s, version);
        ::Unserialize(s, scheme);
        ::Unserialize(s, modeByte);
        if (version != VERSION || scheme != PQ_SCHEME_BONSAI ||
            modeByte > static_cast<uint8_t>(PqKeyMode::HighVolume)) {
            throw std::ios_base::failure("Invalid pqkey record");
        }
        mode = static_cast<PqKeyMode>(modeByte);
        s.read(reinterpret_cast<char*>(publicKey.data()), publicKey.size());
        ::Unserialize(s, commitment);
        if (commitment.IsNull()) {
            throw std::ios_base::failure("Invalid pqkey record: null commitment");
        }
    }
};

/**
 * The `pqissued` record value: the shape of the Revision 2 address that showed the key.
 */
class PqIssuance {
public:
    static const uint8_t VERSION = 1;

    bool withOrchard{false};

    PqIssuance() {}
    PqIssuance(bool withOrchard) : withOrchard(withOrchard) {}

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, VERSION);
        ::Serialize(s, withOrchard);
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        uint8_t version;
        ::Unserialize(s, version);
        if (version != VERSION) {
            throw std::ios_base::failure("Invalid pqissued record");
        }
        ::Unserialize(s, withOrchard);
    }
};

/** The signature budget of a key in `mode`. */
inline uint64_t PqSignatureBudget(PqKeyMode mode) {
    return mode == PqKeyMode::HighVolume ? PQ_HIGH_VOLUME_SIGNATURE_BUDGET : PQ_REGULAR_SIGNATURE_BUDGET;
}

/**
 * The `pqsigcount` record value: how many signatures the wallet has published with one
 * key (decision wd-13). The wallet writes it before it relays a transaction that signs
 * with the key.
 */
class PqSigCount {
public:
    static const uint8_t VERSION = 1;

    uint64_t count{0};

    PqSigCount() {}
    PqSigCount(uint64_t count) : count(count) {}

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, VERSION);
        ::Serialize(s, count);
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        uint8_t version;
        ::Unserialize(s, version);
        if (version != VERSION) {
            throw std::ios_base::failure("Invalid pqsigcount record");
        }
        ::Unserialize(s, count);
    }
};

/** Why the Rust derivation or the commitment check refused. */
class PqKeyError {
public:
    std::string message;
    PqKeyError(std::string message) : message(message) {}
};

/** A key that Rust derived, before the wallet commits to its body. */
class PqDerivedKey {
public:
    PqKeyOrigin origin;
    PqKeyMode mode{PqKeyMode::Regular};
    std::array<uint8_t, PQ_PUBLIC_KEY_BYTES> publicKey{};
    /** The single-key body `PUSH40(publicKey) OP_CHECKPQSIG` from Common. */
    std::vector<uint8_t> body;
};

/**
 * Derives the ZIP 333 key at `origin` in `mode` from `seed` on `network` ("main",
 * "test" or "regtest"). Rust refuses Mainnet, an index or account at or above 2^31, and
 * a seed outside 32 to 252 bytes, and keeps the seed and key material secret.
 */
std::variant<PqDerivedKey, PqKeyError> PqDeriveKey(
    const std::string& network,
    const HDSeed& seed,
    const PqKeyOrigin& origin,
    PqKeyMode mode);

/**
 * The wallet's commit path: returns the commitment to `body` only if `body` is the
 * single-key body of `publicKey` and `zcash_script::pq::check_body` accepts it (ZIP 273
 * "Single-key body"; case-164). The wallet stores no commitment that this refuses.
 */
std::variant<uint256, PqKeyError> PqCommitSingleKey(
    const std::array<uint8_t, PQ_PUBLIC_KEY_BYTES>& publicKey,
    const std::vector<uint8_t>& body);

/** Runs `PqCommitSingleKey` on a derived key and returns its unissued record. */
std::variant<PqKeyRecord, PqKeyError> PqCommitKey(const PqDerivedKey& key);

/**
 * ZIP 333 "Window": starting at index 0, while a settled payment lands in
 * [start, start + W), move start past it. Returns start + W, the end of the window.
 *
 * `paymentDepths` maps each external index that has received a payment to the depth of
 * its deepest payment. A payment is settled at `settlementDepth` or deeper. The wallet
 * issues below the end at depth `PQ_ISSUE_SETTLEMENT_DEPTH` and watches below the end at
 * depth `PQ_WATCH_SETTLEMENT_DEPTH`.
 */
uint32_t PqWindowEnd(
    const std::map<uint32_t, int>& paymentDepths,
    int settlementDepth,
    uint32_t windowSize = PQ_EXTERNAL_WINDOW);

/** The scheme and commitment of a PQ output. */
class PqOutputCommitment {
public:
    uint8_t scheme;
    uint256 commitment;
};

/**
 * Reads the script of a PQ output, as `CTransaction::GetPqOutputs` and `CCoins` give it:
 * the 34 bytes `format || scheme || commitment`. Returns nullopt for any other format or
 * length, which no wallet key can match.
 */
std::optional<PqOutputCommitment> ParsePqOutputScript(const CScript& script);

#endif // ZCASH_WALLET_PQ_WALLET_H
