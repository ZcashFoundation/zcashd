// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_RUST_INCLUDE_RUST_FFI_GUARD_H
#define ZCASH_RUST_INCLUDE_RUST_FFI_GUARD_H

#include "consensus/validation.h"
#include "tinyformat.h"

#include <rust/cxx.h>

#include <stdexcept>
#include <string_view>

// The Rust bridge catches panics at every consensus and mempool entry point
// (src/rust/src/ffi_guard.rs, decision D-16). A cxx function returns a caught panic as a
// rust::Error whose message starts with RUST_PANIC_PREFIX. An `extern "C"` function
// returns a distinct status instead, which its C++ wrapper throws as RustPanicError.

/** The prefix of every error that the Rust panic guard returns. */
static constexpr const char* RUST_PANIC_PREFIX = "Rust panic in ";

/** Thrown when an `extern "C"` Rust function reports a caught panic. */
class RustPanicError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/** Returns true if `e` is the error that the Rust panic guard returns for a caught panic. */
inline bool IsRustPanic(const rust::Error& e)
{
    return std::string_view(e.what()).rfind(RUST_PANIC_PREFIX, 0) == 0;
}

/**
 * Runs the check `f`, and maps a Rust panic that it throws to a local error in `state`.
 *
 * `CValidationState::Error` marks nothing invalid: a block stays retryable, and a mempool
 * transaction adds no DoS score. Any other exception propagates unchanged.
 */
template <typename F>
bool MapRustPanicToError(const char* caller, CValidationState& state, F&& f)
{
    try {
        return f();
    } catch (const RustPanicError& e) {
        return state.Error(strprintf("%s: %s", caller, e.what()));
    } catch (const rust::Error& e) {
        if (!IsRustPanic(e)) {
            throw;
        }
        return state.Error(strprintf("%s: %s", caller, e.what()));
    }
}

#endif // ZCASH_RUST_INCLUDE_RUST_FFI_GUARD_H
