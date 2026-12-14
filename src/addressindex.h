// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2015 The Bitcoin Core developers
// Copyright (c) 2019-2023 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_ADDRESSINDEX_H
#define BITCOIN_ADDRESSINDEX_H

#include "uint256.h"
#include "amount.h"
#include "script/script.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>

struct CAddressUnspentKey {
    unsigned int type;
    uint160 hashBytes;
    uint256 txhash;
    size_t index;

    size_t GetSerializeSize(int nType, int nVersion) const {
        return 57;
    }
    template<typename Stream>
    void Serialize(Stream& s) const {
        ser_writedata8(s, type);
        hashBytes.Serialize(s);
        txhash.Serialize(s);
        ser_writedata32(s, index);
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        type = ser_readdata8(s);
        hashBytes.Unserialize(s);
        txhash.Unserialize(s);
        index = ser_readdata32(s);
    }

    CAddressUnspentKey(unsigned int addressType, uint160 addressHash, uint256 txid, size_t indexValue) {
        type = addressType;
        hashBytes = addressHash;
        txhash = txid;
        index = indexValue;
    }

    CAddressUnspentKey() {
        SetNull();
    }

    void SetNull() {
        type = 0;
        hashBytes.SetNull();
        txhash.SetNull();
        index = 0;
    }
};

struct CAddressUnspentValue {
    CAmount satoshis;
    CScript script;
    int blockHeight;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(satoshis);
        READWRITE(*(CScriptBase*)(&script));
        READWRITE(blockHeight);
    }

    CAddressUnspentValue(CAmount sats, CScript scriptPubKey, int height) {
        satoshis = sats;
        script = scriptPubKey;
        blockHeight = height;
    }

    CAddressUnspentValue() {
        SetNull();
    }

    void SetNull() {
        satoshis = -1;
        script.clear();
        blockHeight = 0;
    }

    bool IsNull() const {
        return (satoshis == -1);
    }
};

struct CAddressIndexKey {
    unsigned int type;
    uint160 hashBytes;
    int blockHeight;
    unsigned int txindex;
    uint256 txhash;
    size_t index;
    bool spending;

    size_t GetSerializeSize(int nType, int nVersion) const {
        return 66;
    }
    template<typename Stream>
    void Serialize(Stream& s) const {
        ser_writedata8(s, type);
        hashBytes.Serialize(s);
        // Heights are stored big-endian for key sorting in LevelDB
        ser_writedata32be(s, blockHeight);
        ser_writedata32be(s, txindex);
        txhash.Serialize(s);
        ser_writedata32(s, index);
        char f = spending;
        ser_writedata8(s, f);
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        type = ser_readdata8(s);
        hashBytes.Unserialize(s);
        blockHeight = ser_readdata32be(s);
        txindex = ser_readdata32be(s);
        txhash.Unserialize(s);
        index = ser_readdata32(s);
        char f = ser_readdata8(s);
        spending = f;
    }

    CAddressIndexKey(unsigned int addressType, uint160 addressHash, int height, int blockindex,
                     uint256 txid, size_t indexValue, bool isSpending) {
        type = addressType;
        hashBytes = addressHash;
        blockHeight = height;
        txindex = blockindex;
        txhash = txid;
        index = indexValue;
        spending = isSpending;
    }

    CAddressIndexKey() {
        SetNull();
    }

    void SetNull() {
        type = 0;
        hashBytes.SetNull();
        blockHeight = 0;
        txindex = 0;
        txhash.SetNull();
        index = 0;
        spending = false;
    }

};

struct CAddressIndexIteratorKey {
    unsigned int type;
    uint160 hashBytes;

    size_t GetSerializeSize(int nType, int nVersion) const {
        return 21;
    }
    template<typename Stream>
    void Serialize(Stream& s) const {
        ser_writedata8(s, type);
        hashBytes.Serialize(s);
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        type = ser_readdata8(s);
        hashBytes.Unserialize(s);
    }

    CAddressIndexIteratorKey(unsigned int addressType, uint160 addressHash) {
        type = addressType;
        hashBytes = addressHash;
    }

    CAddressIndexIteratorKey() {
        SetNull();
    }

    void SetNull() {
        type = 0;
        hashBytes.SetNull();
    }
};

struct CAddressIndexIteratorHeightKey {
    unsigned int type;
    uint160 hashBytes;
    int blockHeight;

    size_t GetSerializeSize(int nType, int nVersion) const {
        return 25;
    }
    template<typename Stream>
    void Serialize(Stream& s) const {
        ser_writedata8(s, type);
        hashBytes.Serialize(s);
        ser_writedata32be(s, blockHeight);
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        type = ser_readdata8(s);
        hashBytes.Unserialize(s);
        blockHeight = ser_readdata32be(s);
    }

    CAddressIndexIteratorHeightKey(unsigned int addressType, uint160 addressHash, int height) {
        type = addressType;
        hashBytes = addressHash;
        blockHeight = height;
    }

    CAddressIndexIteratorHeightKey() {
        SetNull();
    }

    void SetNull() {
        type = 0;
        hashBytes.SetNull();
        blockHeight = 0;
    }
};

struct CMempoolAddressDelta
{
    int64_t time;
    CAmount amount;
    uint256 prevhash;
    unsigned int prevout;

    CMempoolAddressDelta(int64_t t, CAmount a, uint256 hash, unsigned int out) {
        time = t;
        amount = a;
        prevhash = hash;
        prevout = out;
    }

    CMempoolAddressDelta(int64_t t, CAmount a) {
        time = t;
        amount = a;
        prevhash.SetNull();
        prevout = 0;
    }
};

struct CMempoolAddressDeltaKey
{
    int type;
    uint160 addressBytes;
    uint256 txhash;
    unsigned int index;
    int spending;

    CMempoolAddressDeltaKey(int addressType, uint160 addressHash, uint256 hash, unsigned int i, int s) {
        type = addressType;
        addressBytes = addressHash;
        txhash = hash;
        index = i;
        spending = s;
    }

    CMempoolAddressDeltaKey(int addressType, uint160 addressHash) {
        type = addressType;
        addressBytes = addressHash;
        txhash.SetNull();
        index = 0;
        spending = 0;
    }
};

struct CMempoolAddressDeltaKeyCompare
{
    bool operator()(const CMempoolAddressDeltaKey& a, const CMempoolAddressDeltaKey& b) const {
        if (a.type != b.type)
            return a.type < b.type;
        if (a.addressBytes != b.addressBytes)
            return a.addressBytes < b.addressBytes;
        if (a.txhash != b.txhash)
            return a.txhash < b.txhash;
        if (a.index != b.index)
            return a.index < b.index;
        return a.spending < b.spending;
    }
};

// PQ address index (nu8-338). Under -insightexplorer, zcashd-compat indexes each PQ coin of a
// v7 transaction (ZIP 248) under its 34-byte lookup key, `format || scheme || commitment`,
// which is the script that the coin stores. The rows mirror the transparent address index,
// keyed on the lookup key instead of a type and a 20-byte hash, in their own database
// prefixes, so the transparent rows keep their format. Zero-value coins get rows too, as in
// Zakura (zakura #2915, #2927).

/** The lookup key of a PQ coin: its script, `format || scheme || commitment`. */
typedef std::array<uint8_t, 34> CPqLookupKey;

/** Returns the lookup key of a PQ coin's script, which holds exactly 34 bytes. */
inline CPqLookupKey PqLookupKeyOf(const CScript& script)
{
    if (script.size() != 34) {
        throw std::runtime_error("PQ coin script must be 34 bytes");
    }
    CPqLookupKey key;
    std::copy(script.begin(), script.end(), key.begin());
    return key;
}

struct CPqAddressUnspentKey {
    CPqLookupKey key;
    uint256 txhash;
    uint32_t index;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(key);
        READWRITE(txhash);
        READWRITE(index);
    }

    CPqAddressUnspentKey(const CPqLookupKey& keyIn, const uint256& txid, uint32_t indexIn) :
        key(keyIn), txhash(txid), index(indexIn) {}

    CPqAddressUnspentKey() : key{}, index(0) {}
};

struct CPqAddressIndexKey {
    CPqLookupKey key;
    int blockHeight;
    unsigned int txindex;
    uint256 txhash;
    uint32_t index;
    bool spending;

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, key);
        // Heights are stored big-endian for key sorting in LevelDB
        ser_writedata32be(s, blockHeight);
        ser_writedata32be(s, txindex);
        txhash.Serialize(s);
        ser_writedata32(s, index);
        char f = spending;
        ser_writedata8(s, f);
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        ::Unserialize(s, key);
        blockHeight = ser_readdata32be(s);
        txindex = ser_readdata32be(s);
        txhash.Unserialize(s);
        index = ser_readdata32(s);
        char f = ser_readdata8(s);
        spending = f;
    }

    CPqAddressIndexKey(const CPqLookupKey& keyIn, int height, unsigned int blockindex,
                       const uint256& txid, uint32_t indexIn, bool isSpending) :
        key(keyIn), blockHeight(height), txindex(blockindex), txhash(txid), index(indexIn),
        spending(isSpending) {}

    CPqAddressIndexKey() : key{}, blockHeight(0), txindex(0), index(0), spending(false) {}
};

/** The prefix of the PQ address index and unspent index rows of one lookup key. */
struct CPqAddressIndexIteratorKey {
    CPqLookupKey key;

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, key);
    }

    explicit CPqAddressIndexIteratorKey(const CPqLookupKey& keyIn) : key(keyIn) {}
};

/** The prefix of the PQ address index rows of one lookup key from one height. */
struct CPqAddressIndexIteratorHeightKey {
    CPqLookupKey key;
    int blockHeight;

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, key);
        ser_writedata32be(s, blockHeight);
    }

    CPqAddressIndexIteratorHeightKey(const CPqLookupKey& keyIn, int height) :
        key(keyIn), blockHeight(height) {}
};

#endif // BITCOIN_ADDRESSINDEX_H
