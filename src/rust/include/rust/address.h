// Copyright (c) 2021-2023 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_RUST_INCLUDE_RUST_ADDRESS_H
#define ZCASH_RUST_INCLUDE_RUST_ADDRESS_H

#include "rust/orchard/keys.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef bool (*orchard_receiver_t)(void* ua, OrchardRawAddressPtr* addr);
typedef bool (*raw_to_receiver_t)(void* ua, const unsigned char* raw);
typedef bool (*metadata_item_t)(
    void* ua,
    uint32_t typecode,
    const unsigned char* data,
    size_t len);
typedef bool (*unknown_receiver_t)(
    void* ua,
    uint32_t typecode,
    const unsigned char* data,
    size_t len);
typedef uint32_t (*get_typecode_t)(const void* ua, size_t index);
typedef size_t (*get_receiver_len_t)(const void* ua, size_t index);
typedef void (*get_receiver_t)(const void* ua, size_t index, unsigned char* data, size_t length);

/// Parses a unified address of Revision 0 or 2 from the given string, and writes its
/// revision (0 or 2) to `revision_out`. `pq_cb` receives a post-quantum receiver's 33
/// bytes; `metadata_cb` receives each metadata item's typecode and data.
bool zcash_address_parse_unified(
    const char* str,
    const char* network,
    void* ua,
    uint8_t* revision_out,
    orchard_receiver_t orchard_cb,
    raw_to_receiver_t sapling_cb,
    raw_to_receiver_t p2sh_cb,
    raw_to_receiver_t p2pkh_cb,
    raw_to_receiver_t pq_cb,
    unknown_receiver_t unknown_cb,
    metadata_item_t metadata_cb);

/// Serializes the given unified address of revision 0 or 2 to a string.
///
/// Returns nullptr if the unified address is invalid.
char* zcash_address_serialize_unified(
    const char* network,
    const void* ua,
    uint8_t revision,
    size_t receivers_len,
    get_typecode_t typecode_cb,
    get_receiver_len_t receiver_len_cb,
    get_receiver_t receiver_cb,
    size_t metadata_len,
    get_typecode_t metadata_typecode_cb,
    get_receiver_len_t metadata_len_cb,
    get_receiver_t metadata_cb);

/// Parses a PQ lookup string: a Revision 2 `tu` address whose only data item is one
/// post-quantum receiver. Writes the receiver's 33 bytes to `receiver_out`.
bool zcash_address_parse_pq_lookup(
    const char* str,
    const char* network,
    unsigned char* receiver_out);

/// Encodes the canonical PQ lookup string for the receiver whose 33 bytes are at
/// `receiver`. Free the result with `zcash_address_string_free`.
char* zcash_address_encode_pq_lookup(
    const char* network,
    const unsigned char* receiver);

/// Frees a string returned by `zcash_address_serialize_unified`.
void zcash_address_string_free(char* str);

#ifdef __cplusplus
}
#endif

#endif // ZCASH_RUST_INCLUDE_RUST_ADDRESS_H
