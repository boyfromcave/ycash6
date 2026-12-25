// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Fuzz target for OP_CHECKPQSIG with scheme 0x03 (Bonsai): the interpreter and the real verifier against a second
// writing of the rule. Grammar and properties: harness.h.
// Corpus: input/, written by pq_bonsai_rule_tests (PQ_BONSAI_CORPUS_WRITE), which runs the same seeds and random inputs.
// pq_bonsai_rule_tests/fuzz_corpus_files runs every file of input/ and crashes/, so a file the weekly run adds is
// replayed by the unit tests. An input that failed here: put the file in crashes/; give it a row in Seeds() of
// src/test/pq_bonsai_rule_tests.cpp when its verdict should be pinned.

#include "fuzzing/PQBonsai/harness.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <vector>

int fuzz_PQBonsai(const std::vector<unsigned char>& data)
{
    int rc;
    try {
        rc = pq_bonsai_fuzz::Run(data);
    } catch (const std::exception& e) {
        fprintf(stderr, "PQBonsai: exception: %s\n", e.what());
        abort();
    }
    if (rc < 0) {
        fprintf(stderr, "PQBonsai: property %d violated\n", -rc);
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
    return fuzz_PQBonsai(data);
}

#endif // FUZZ_WITH_AFL
#ifdef FUZZ_WITH_LIBFUZZER

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size)
{
    fuzz_PQBonsai(std::vector<unsigned char>(Data, Data + Size));
    return 0;
}

#endif
