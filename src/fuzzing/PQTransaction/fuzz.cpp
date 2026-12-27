// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Fuzz target for whole transactions with shared signatures, Falcon multisig and Bonsai: the node's verdict against
// a model, with one and four check threads, an empty and a warm signature cache, the input checks in any order, the
// policy count of signature checks, and the beta6 path. Input grammar and properties: src/test/pq_tx_fuzz_harness.h.
// Corpus: input/, written by src/test/gen_pq_tx_corpus.py from the vector files; make check runs the same seeds
// (pq_tx_fuzz_tests).

#include "test/pq_tx_fuzz_harness.h"

#include "chainparams.h"
#include "crypto/sha256.h"
#include "key.h"

#include <sodium.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <vector>

static void InitOnce()
{
    static bool done = false;
    if (done) return;
    done = true;
    if (sodium_init() == -1) abort();
    SHA256AutoDetect();
    ECC_Start();
    SelectParams(CBaseChainParams::REGTEST);
}

int fuzz_PQTransaction(const std::vector<unsigned char>& data)
{
    InitOnce();
    int rc;
    try {
        rc = pq_tx_fuzz::Run(data);
    } catch (const std::exception& e) {
        fprintf(stderr, "PQTransaction: exception: %s\n", e.what());
        abort();
    }
    if (rc < 0) {
        fprintf(stderr, "PQTransaction: property %d violated\n", -rc);
        abort();
    }
    return 0;
}

#ifdef FUZZ_WITH_AFL

int main(int argc, char* argv[])
{
    FILE* f = fopen(argv[1], "rb");
    if (!f) return -1;
    std::vector<unsigned char> data;
    unsigned char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) data.insert(data.end(), buf, buf + n);
    fclose(f);
    return fuzz_PQTransaction(data);
}

#endif // FUZZ_WITH_AFL
#ifdef FUZZ_WITH_LIBFUZZER

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size)
{
    fuzz_PQTransaction(std::vector<unsigned char>(Data, Data + Size));
    return 0;
}

#endif
