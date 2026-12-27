// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Fuzz target for the Falcon multisig container reader (pqmultisig_tx.h). Input format and properties: harness.h.
// Corpus: input/, written by pq_multisig_container_tests (PQ_MULTISIG_CONTAINER_CORPUS_WRITE) from the static vectors,
// and replayed there. Add an input that failed here to the crashes/ directory, which the same test replays.

#include "fuzzing/PQMultisigContainer/harness.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <vector>

int fuzz_PQMultisigContainer(const std::vector<unsigned char>& data)
{
    int rc;
    try {
        rc = pq_multisig_container_fuzz::Run(data);
    } catch (const std::exception& e) {
        fprintf(stderr, "PQMultisigContainer: exception: %s\n", e.what());
        abort();
    }
    if (rc < 0) {
        fprintf(stderr, "PQMultisigContainer: property %d violated\n", -rc);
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
    return fuzz_PQMultisigContainer(data);
}

#endif // FUZZ_WITH_AFL
#ifdef FUZZ_WITH_LIBFUZZER

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size)
{
    fuzz_PQMultisigContainer(std::vector<unsigned char>(Data, Data + Size));
    return 0;
}

#endif
