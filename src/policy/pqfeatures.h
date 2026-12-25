// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// First use of shared signatures, Falcon multisig and Bonsai (doc/pqready.md). Relay and template policy: never part of
// a block's verdict.

#ifndef YCASH_POLICY_PQFEATURES_H
#define YCASH_POLICY_PQFEATURES_H

#include "script/script.h"

#include <optional>
#include <string>
#include <vector>

class CCoinsView;
class CCoinsViewCache;
class CTxMemPool;
class CTransaction;
class CTxOut;

namespace Consensus { struct Params; }

/**
 * Why a node may not relay `tx`, or take it into the template of the block at nNextHeight: it uses a feature that is not
 * usable there (IsPQFeatureUsable). Nothing if it may. The mempool can hold such a transaction after a reorganisation
 * to below the first-use height, so every template asks. `spent` has the coin of each input, in input order.
 */
std::optional<std::string> PQFeatureRelayRefusal(const CTransaction& tx, const std::vector<CTxOut>& spent, const Consensus::Params& params, int nNextHeight);

/** The same with the coins read from `view`. Reads none when every feature of this node is usable at nNextHeight. */
std::optional<std::string> PQFeatureRelayRefusal(const CTransaction& tx, const CCoinsView& view, const Consensus::Params& params, int nNextHeight);

/**
 * The answer of the call above for CCoinsViewMemPool(&tip, pool), without a copy of a parent's outputs: an input costs
 * one lookup in the pool and, for a parent that is not there, one in `tip` (a read from disk only if the coins have
 * left its cache). For the announcement of a transaction, which asks once per peer.
 */
std::optional<std::string> PQFeatureRelayRefusal(const CTransaction& tx, const CCoinsViewCache& tip, const CTxMemPool& pool, const Consensus::Params& params, int nNextHeight);

/**
 * `hit` answers true for an opcode of a script that an input of `tx` runs: its scriptSig, the spent script and, for a
 * P2SH coin, the redeem script. It is given each opcode, executed or not, and the one before it (OP_INVALIDOPCODE for the
 * first). A script that does not parse is a hit if the byte 0xc2 or 0xc3 occurs from the failing opcode on.
 */
bool AnyInputOpcode(const CTransaction& tx, const std::vector<CTxOut>& spent, bool (*hit)(opcodetype op, opcodetype prev));

/**
 * An input of `tx` may check a Bonsai signature: a script it runs holds an OP_CHECKPQSIG not directly after OP_1 or OP_2.
 * Too wide on purpose: a scheme number that is computed or pushed as data counts. No height is asked.
 * False while !pq::BonsaiBuilt().
 */
bool HasPQBonsaiInput(const CTransaction& tx, const std::vector<CTxOut>& spent);

#endif // YCASH_POLICY_PQFEATURES_H
