// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "primitives/v7_data.h"

#include "tinyformat.h"

#include <rust/ffi_guard.h>

#include <ios>

void ThrowV7CodecError(const char* context, const std::exception& e)
{
    if (auto rustError = dynamic_cast<const rust::Error*>(&e)) {
        if (IsRustPanic(*rustError)) {
            throw RustPanicError(strprintf("%s: %s", context, e.what()));
        }
    }
    throw std::ios_base::failure(strprintf("%s: %s", context, e.what()));
}

namespace {

template <typename F>
auto CallV7Codec(const char* context, F&& f)
{
    try {
        return f();
    } catch (const std::exception& e) {
        ThrowV7CodecError(context, e);
    }
}

} // namespace

V7Data::V7Data(rust::Box<v7::Tx>&& tx) :
    inner(std::move(tx)),
    shape(CallV7Codec("v7::Tx::shape", [&] { return inner->shape(); }))
{
}

V7Data::V7Data(const V7Data& other) : inner(other.inner->box_clone()), shape(other.shape) {}

V7Data& V7Data::operator=(const V7Data& other)
{
    if (this != &other) {
        inner = other.inner->box_clone();
        shape = other.shape;
    }
    return *this;
}

size_t V7Data::RecursiveDynamicUsage() const
{
    return inner->recursive_dynamic_usage()
        + shape.pq_inputs.capacity() * sizeof(v7::PqInput)
        + shape.pq_outputs.capacity() * sizeof(v7::PqOutput)
        + shape.lockbox_deposits.capacity() * sizeof(v7::LockboxDeposit);
}

rust::Vec<uint8_t> V7Data::GetLegacyTransparent() const
{
    return CallV7Codec("v7::Tx::legacy_transparent", [&] { return inner->legacy_transparent(); });
}

rust::Box<sapling::Bundle> V7Data::GetSaplingBundle() const
{
    return CallV7Codec("v7::Tx::sapling_bundle", [&] { return inner->sapling_bundle(); });
}

rust::Box<orchard_bundle::Bundle> V7Data::GetOrchardBundle() const
{
    return CallV7Codec("v7::Tx::orchard_bundle", [&] { return inner->orchard_bundle(); });
}

rust::Box<orchard_bundle::Bundle> V7Data::GetIronwoodBundle() const
{
    return CallV7Codec("v7::Tx::ironwood_bundle", [&] { return inner->ironwood_bundle(); });
}
