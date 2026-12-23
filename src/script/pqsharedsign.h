// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Signing of shared post-quantum signature groups (wallet side, never consensus). script/pqshared.h has the rule.

#ifndef YCASH_SCRIPT_PQSHAREDSIGN_H
#define YCASH_SCRIPT_PQSHAREDSIGN_H

#include "script/script.h"

#include <cstddef>
#include <stdint.h>
#include <string>
#include <vector>

class CKeyStore;
class CTxOut;
struct CMutableTransaction;

/** Sign each address with two or more inputs as one group, mark its inputs in `done` and verify the result. */
bool SignPQSharedGroups(const CKeyStore& keystore, CMutableTransaction& mtx, const std::vector<CTxOut>& spent,
                        uint32_t consensusBranchId, unsigned int flags, std::vector<bool>& done, std::string& error);

/** The input bytes of these coins: full size for the first coin of each address, 41 for each further one. */
size_t PQGroupInputBytes(const std::vector<CScript>& spentScripts);

#endif // YCASH_SCRIPT_PQSHAREDSIGN_H
