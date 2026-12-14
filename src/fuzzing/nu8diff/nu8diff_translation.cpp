// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "util/system.h"

// Each zcashd binary defines the translation hook in its main file (src/bitcoind.cpp:24).
// libzcashd_nu8diff.so has no main file, so it defines the hook here. This file is the
// second member of libnu8diff.a: zcash-gtest, which defines its own hook, never pulls it.
const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;
