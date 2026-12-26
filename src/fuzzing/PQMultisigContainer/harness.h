// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_FUZZING_PQMULTISIGCONTAINER_HARNESS_H
#define YCASH_FUZZING_PQMULTISIGCONTAINER_HARNESS_H

// The body of the PQMultisigContainer fuzz target, also run by test/pq_multisig_container_tests.cpp. Header-only, no Boost.
// The reader parses files from other people (spec 4.4), so it must refuse every input with one of its own errors.
//
//   byte 0   bits 0-1: the reader's network byte (3 is read as 2); bit 2: the rest is the text itself, else the rest is
//            the binary form and is base64-encoded; bit 3: append the SHA256 of the rest (binary form only), so that
//            a change gets past the checksum
//   then     the payload
//
// Properties, as negative return codes:
//   -1 an exception that is not pqmultisig::Error, or an error code the reader does not give
//   -2 a container that was read encodes to another text
//   -3 combining the container with itself gives another result than combining it alone, or another error
//   -4 combining it alone succeeds while a record is invalid, or fails while every record is valid
//   -5 finalizing gives another error than pqmultisig-incomplete, or a transaction of another shape

#include "crypto/sha256.h"
#include "pqmultisig_tx.h"
#include "util/strencodings.h"

#include <algorithm>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace pq_multisig_container_fuzz {

typedef std::vector<unsigned char> valtype;

inline bool KnownReaderError(const std::string& code)
{
    static const std::set<std::string> known = {"pqmultisig-container-malformed", "pqmultisig-container-version",
                                                "pqmultisig-container-network", "pqmultisig-container-shape"};
    return known.count(code) > 0;
}

/** The text that `data` stands for, and the reader's network byte. */
inline std::string Text(const valtype& data, uint8_t& network)
{
    if (data.empty()) {
        network = 2;
        return "";
    }
    network = std::min(data[0] & 3, 2);
    valtype payload(data.begin() + 1, data.end());
    if (data[0] & 4) return std::string(payload.begin(), payload.end());
    if (data[0] & 8) {
        unsigned char sum[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(payload.data(), payload.size()).Finalize(sum);
        payload.insert(payload.end(), std::begin(sum), std::end(sum));
    }
    return EncodeBase64(payload.data(), payload.size());
}

/** 0, or the property that failed. `error` gets the reader's error code, "" if it read the container. */
inline int Run(const valtype& data, std::string* error = nullptr)
{
    uint8_t network = 0;
    const std::string text = Text(data, network);
    pqmultisig::Container c;
    try {
        c = pqmultisig::DecodeContainer(text, network);
    } catch (const pqmultisig::Error& e) {
        if (error) *error = e.code;
        return KnownReaderError(e.code) ? 0 : -1;
    } catch (...) {
        return -1;
    }
    if (error) *error = "";
    try {
        if (c.Encode() != text) return -2;
        const std::vector<bool> valid = c.Validity();
        const bool allValid = std::all_of(valid.begin(), valid.end(), [](bool v) { return v; });
        std::string alone, twice;
        valtype aloneBody, twiceBody;
        try {
            aloneBody = pqmultisig::Combine({c}).Body();
        } catch (const pqmultisig::Error& e) {
            alone = e.code;
        }
        try {
            twiceBody = pqmultisig::Combine({c, c}).Body();
        } catch (const pqmultisig::Error& e) {
            twice = e.code;
        }
        if (alone != twice || aloneBody != twiceBody) return -3;
        if (allValid != alone.empty() || (!alone.empty() && alone != "pqmultisig-signature-invalid")) return -4;
        if (allValid && aloneBody != c.Body()) return -4;
        try {
            const CMutableTransaction tx = pqmultisig::Finalize(c);
            if (tx.vin.size() != c.tx.vin.size() || tx.vout.size() != c.tx.vout.size()) return -5;
            for (const CTxIn& in : tx.vin) {
                if (!in.scriptSig.IsPushOnly()) return -5;
            }
        } catch (const pqmultisig::Error& e) {
            if (e.code != "pqmultisig-incomplete") return -5;
        }
    } catch (...) {
        return -1;
    }
    return 0;
}

} // namespace pq_multisig_container_fuzz

#endif // YCASH_FUZZING_PQMULTISIGCONTAINER_HARNESS_H
