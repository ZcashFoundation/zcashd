// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_FUZZING_NU8DIFF_NU8DIFF_TESTING_H
#define ZCASH_FUZZING_NU8DIFF_NU8DIFF_TESTING_H

#include <vector>

namespace nu8diff {

/**
 * Tells the library that the process state that `nu8diff_init` starts on its first
 * call (libsodium, the secp256k1 context, the signature and bundle caches) is already
 * running. zcash-gtest calls it, because its `main` starts that state, and a second
 * `ECC_Start` asserts.
 */
void SkipProcessStartForTesting();

/** Swaps the latest serialized undo data. Returns false if the undo stack is empty. */
bool SwapUndoForTesting(std::vector<unsigned char>& undo);

} // namespace nu8diff

#endif // ZCASH_FUZZING_NU8DIFF_NU8DIFF_TESTING_H
