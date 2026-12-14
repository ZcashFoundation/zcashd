// Copyright (c) 2020-2023 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_RUST_INCLUDE_RUST_TRANSACTION_H
#define ZCASH_RUST_INCLUDE_RUST_TRANSACTION_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct PrecomputedTxParts;
typedef struct PrecomputedTxParts PrecomputedTxParts;

/// The result of `zcash_transaction_digests`.
enum ZcashTxDigestsStatus {
    /// The digests were calculated.
    ZCASH_TX_DIGESTS_OK = 0,
    /// The transaction is invalid.
    ZCASH_TX_DIGESTS_INVALID = 1,
    /// Rust panicked while parsing or hashing the transaction (decision D-16). This
    /// says nothing about the transaction's validity.
    ZCASH_TX_DIGESTS_PANICKED = 2,
};

/// Calculates identifying and authorizing digests for the given transaction.
///
/// `txid_ret` and `authDigest_ret` must either be `nullptr` or point to a
/// 32-byte array.
///
/// If either `txid_ret` or `authDigest_ret` is `nullptr`, the corresponding
/// digest will not be calculated.
///
/// Returns a `ZcashTxDigestsStatus`.
uint8_t zcash_transaction_digests(
    const unsigned char* txBytes,
    size_t txBytes_len,
    unsigned char* txid_ret,
    unsigned char* authDigest_ret);

/// The result of `zcash_transaction_precomputed_init`.
enum ZcashTxPrecomputedStatus {
    /// The precomputed transaction data was initialized.
    ZCASH_TX_PRECOMPUTED_OK = 0,
    /// The transaction or previous outputs are invalid, or a v1-v4 transaction format.
    ZCASH_TX_PRECOMPUTED_INVALID = 1,
    /// Rust panicked while parsing or precomputing the transaction (decision D-16). This
    /// says nothing about the transaction's validity.
    ZCASH_TX_PRECOMPUTED_PANICKED = 2,
};

/// Precomputes data for calculating signature digests from the given
/// transaction.
///
/// On `ZCASH_TX_PRECOMPUTED_OK`, writes the allocated handle to `*preTx_ret`;
/// please free it with `zcash_transaction_precomputed_free` when you are done.
/// On non-OK status, writes `nullptr` to `*preTx_ret` (if non-null).
///
/// Returns a `ZcashTxPrecomputedStatus`.
uint8_t zcash_transaction_precomputed_init(
    const unsigned char* txBytes,
    size_t txBytes_len,
    const unsigned char* allPrevOutputs,
    size_t allPrevOutputsLen,
    PrecomputedTxParts** preTx_ret);

/// Frees a precomputed transaction from `zcash_transaction_precomputed_init`.
void zcash_transaction_precomputed_free(PrecomputedTxParts* preTx);

/// The result of `zcash_transaction_zip244_signature_digest`.
enum ZcashTxSighashStatus {
    /// The signature digest was calculated.
    ZCASH_TX_SIGHASH_OK = 0,
    /// One or more parameters are invalid; `sighash_ret` is unaltered.
    ZCASH_TX_SIGHASH_INVALID = 1,
    /// Rust panicked while computing the signature digest (decision D-16); `sighash_ret`
    /// is unaltered. This says nothing about the transaction's validity.
    ZCASH_TX_SIGHASH_PANICKED = 2,
};

/// Calculates a ZIP 244 signature digest for the given transaction.
///
/// `index` must be an index into the transaction's `vin`, or `NOT_AN_INPUT` for
/// calculating the signature digest for shielded signatures.
///
/// `sighash_ret` must point to a 32-byte array.
///
/// Returns a `ZcashTxSighashStatus`. On non-OK status, `sighash_ret` will be
/// unaltered.
uint8_t zcash_transaction_zip244_signature_digest(
    const PrecomputedTxParts* preTx,
    uint32_t sighashType,
    size_t index,
    unsigned char* sighash_ret);

#ifdef __cplusplus
}
#endif

#endif // ZCASH_RUST_INCLUDE_RUST_TRANSACTION_H
