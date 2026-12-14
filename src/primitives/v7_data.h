// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_PRIMITIVES_V7_DATA_H
#define ZCASH_PRIMITIVES_V7_DATA_H

#include "streams.h"
#include "streams_rust.h"

#include <rust/bridge.h>

#include <cstddef>
#include <exception>

/**
 * Throws the exception for an error that a v7 bridge call returned while parsing or
 * writing: RustPanicError for a caught Rust panic (decision D-16), and
 * std::ios_base::failure for anything else, as other parse errors do.
 */
[[noreturn]] void ThrowV7CodecError(const char* context, const std::exception& e);

/**
 * A v7 transaction (ZIP 248, NU8) as Common parsed it.
 *
 * zcashd-compat parses and writes v7 through Common's `Transaction::read` and
 * `Transaction::write` (src/rust/src/v7_ffi.rs), so every v7 bundle rule that Common checks
 * at decode applies here too. `CTransaction` copies the legacy view of the transaction into
 * `vin`, `vout`, `nLockTime`, `nExpiryHeight`, `nConsensusBranchId` and its Sapling,
 * Orchard and Ironwood bundles. The rest of the transaction is the shape, which this class
 * copies from Rust once: the PQ inputs and outputs, the `mValuePoolDeltas` entries and the
 * coinbase bundle.
 */
class V7Data
{
private:
    /// The parsed transaction. Memory is allocated by Rust.
    rust::Box<v7::Tx> inner;
    v7::V7Shape shape;

public:
    explicit V7Data(rust::Box<v7::Tx>&& tx);

    V7Data(const V7Data& other);
    V7Data(V7Data&& other) = default;
    V7Data& operator=(const V7Data& other);
    V7Data& operator=(V7Data&& other) = default;

    /**
     * Parses the rest of a v7 transaction from `s`, after the caller read its header and
     * its version group ID.
     */
    template<typename Stream>
    static V7Data Read(Stream& s, uint32_t header)
    {
        auto parsed = [&] {
            try {
                return v7::parse(header, *ToRustStream(s));
            } catch (const std::exception& e) {
                ThrowV7CodecError("v7::parse", e);
            }
        }();
        return V7Data(std::move(parsed));
    }

    /** Writes the transaction after its header and version group ID. */
    template<typename Stream>
    void Write(Stream& s) const
    {
        try {
            inner->write(*ToRustStream(s));
        } catch (const std::exception& e) {
            ThrowV7CodecError("v7::Tx::write", e);
        }
    }

    const v7::Tx& GetTx() const { return *inner; }

    const v7::V7Shape& GetShape() const { return shape; }

    /** Returns an estimate of dynamically-allocated memory owned by this V7Data. */
    size_t RecursiveDynamicUsage() const;

    /** The legacy inputs and outputs, in the encoding of `vin` and `vout`. */
    rust::Vec<uint8_t> GetLegacyTransparent() const;

    /** The Sapling bundle, whose value balance is `mValuePoolDeltas[2]` (or 0). */
    rust::Box<sapling::Bundle> GetSaplingBundle() const;

    /** The Orchard bundle, whose value balance is `mValuePoolDeltas[3]` (or 0). */
    rust::Box<orchard_bundle::Bundle> GetOrchardBundle() const;

    /** The Ironwood bundle, whose value balance is `mValuePoolDeltas[4]` (or 0). */
    rust::Box<orchard_bundle::Bundle> GetIronwoodBundle() const;
};

#endif // ZCASH_PRIMITIVES_V7_DATA_H
