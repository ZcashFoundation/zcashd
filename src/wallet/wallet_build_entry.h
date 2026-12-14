// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_WALLET_WALLET_BUILD_ENTRY_H
#define ZCASH_WALLET_WALLET_BUILD_ENTRY_H

#include "amount.h"
#include "serialize.h"
#include "uint256.h"

#include <array>
#include <string>
#include <vector>

/**
 * The wallet builder entry point for differential fuzzing (wd-20; fuzz-plan A.7.1).
 * `fz-cabi` exports it from `libzcashd_nu8diff.so` as `nu8diff_wallet_build`, and
 * pq-fuzz's `nu8x_wallet_build` checks that Zakura's verifier accepts every transaction it
 * builds (oracle W) and that it never aborts (oracle A, case-218).
 *
 * A `WalletBuildRequest` describes a wallet and one send. The entry point loads it into an
 * in-memory `CWallet`, then runs `WalletTxBuilder::PrepareTransaction` and
 * `TransactionEffects::ApproveAndBuild`, as `z_sendmany` does.
 *
 * The caller selects the Regtest parameters and starts ECC before the first call, as a
 * node does at startup. The entry point sets the network upgrade heights of the request
 * for the duration of the call and restores Regtest's afterwards.
 */

/** A legacy P2PKH coin of the wallet's legacy account. */
class WalletBuildLegacyCoin {
public:
    //! The secp256k1 secret key that the coin pays; the wallet holds it, compressed.
    std::array<uint8_t, 32> secretKey{};
    //! The coin's value in zatoshis.
    CAmount value{0};
    //! The coin's confirmations at the next height minus one; 0 is unconfirmed.
    uint32_t depth{0};
    //! True for a coinbase output.
    bool coinbase{false};

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(secretKey);
        READWRITE(value);
        READWRITE(depth);
        READWRITE(coinbase);
    }
};

/** A PQ coin of a unified account: PQ output j of a transaction, at outpoint (txid, n + j). */
class WalletBuildPqCoin {
public:
    uint256 txid;
    uint32_t n{0};
    CAmount value{0};
    //! The ZIP 273 signature scheme byte; 1 is Bonsai.
    uint8_t scheme{1};
    //! The 32-byte single-key commitment the coin stores. A coin whose commitment is not
    //! the commitment of the key at (`account`, `index`) makes the build fail (refused).
    uint256 commitment;
    uint32_t account{0};
    uint32_t index{0};
    //! The height of the block that mined the coin; 0 is unconfirmed.
    uint32_t height{0};
    bool coinbase{false};

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(txid);
        READWRITE(n);
        READWRITE(value);
        READWRITE(scheme);
        READWRITE(commitment);
        READWRITE(account);
        READWRITE(index);
        READWRITE(height);
        READWRITE(coinbase);
    }
};

/** A unified account and its PQ state (ZIP 333). Accounts are numbered 0, 1, ... in order. */
class WalletBuildAccount {
public:
    //! The ZIP 274 key mode: 0 regular, 1 high-volume.
    uint8_t pqMode{0};
    //! The PQ keys the account derived: indices 0 to `pqKeys` − 1.
    uint32_t pqKeys{0};
    //! The signatures each derived key has made, by index; missing entries are 0.
    std::vector<uint64_t> signatureCounts;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(pqMode);
        READWRITE(pqKeys);
        READWRITE(signatureCounts);
    }
};

/** One payment of the send. */
class WalletBuildRecipient {
public:
    //! Any address `z_sendmany` takes, PQ lookup strings and Revision 2 `tu` included.
    std::string address;
    CAmount amount{0};
    //! The memo bytes, at most 512; empty for none.
    std::vector<uint8_t> memo;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(address);
        READWRITE(amount);
        READWRITE(memo);
    }
};

/**
 * A wallet and one send, version 1.
 *
 * Version 1 holds no Sapling or Ironwood notes: the v7 path spends none yet (iw4-3), and the
 * other paths need note commitment trees. `anchorsOut` is therefore always empty.
 */
class WalletBuildRequest {
public:
    static const uint8_t VERSION = 1;

    uint8_t version{VERSION};
    //! The network: "regtest" (the only one version 1 takes).
    std::string network{"regtest"};
    //! The height of the next block, which the transaction targets; 2 to 1,000.
    uint32_t nextHeight{0};
    //! The NU8 activation height; every earlier upgrade is active from height 1.
    uint32_t nu8Height{1};
    //! The entropy of the wallet's ZIP 339 mnemonic seed.
    std::array<uint8_t, 32> seedEntropy{};
    std::vector<WalletBuildAccount> accounts;
    std::vector<WalletBuildLegacyCoin> legacyCoins;
    std::vector<WalletBuildPqCoin> pqCoins;
    std::vector<WalletBuildRecipient> recipients;
    //! The sender: -1 for `ANY_TADDR` (the legacy coins), or an account number, whose PQ
    //! coins and the legacy coins fund the send.
    int32_t fromAccount{-1};
    //! A `z_sendmany` privacy policy name, such as "NoPrivacy".
    std::string privacyPolicy{"NoPrivacy"};
    bool hasFee{false};
    CAmount fee{0};
    //! The randomness of the v7 build.
    std::array<uint8_t, 32> rngSeed{};

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(version);
        if (version != VERSION) {
            throw std::ios_base::failure("unknown WalletBuildRequest version");
        }
        READWRITE(network);
        READWRITE(nextHeight);
        READWRITE(nu8Height);
        READWRITE(seedEntropy);
        READWRITE(accounts);
        READWRITE(legacyCoins);
        READWRITE(pqCoins);
        READWRITE(recipients);
        READWRITE(fromAccount);
        READWRITE(privacyPolicy);
        READWRITE(hasFee);
        READWRITE(fee);
        READWRITE(rngSeed);
    }
};

/** The entry point's results. */
enum WalletBuildStage {
    WALLET_BUILD_BUILT = 0,
    WALLET_BUILD_REFUSED = 1,
    WALLET_BUILD_MALFORMED = 2,
};

/**
 * Builds the send that the `requestLen` bytes at `request`, a serialized
 * `WalletBuildRequest`, describe. zcashd has no `Span`, so the bytes come as a pointer and
 * a length (iw4-5).
 *
 * Returns 0 if the wallet built a transaction, which `txOut` then holds serialized;
 * 1 if the wallet refused, with the reason in `errorOut`; and 2 if the request is
 * malformed. `anchorsOut` gets the note commitment tree anchors the build used. Never
 * throws and never aborts.
 */
int BuildWalletTransactionForFuzz(
    const unsigned char* request,
    size_t requestLen,
    std::vector<unsigned char>& txOut,
    std::vector<uint256>& anchorsOut,
    std::string& errorOut);

#endif // ZCASH_WALLET_WALLET_BUILD_ENTRY_H
