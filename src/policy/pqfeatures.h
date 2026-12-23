// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// First use of shared signatures, Falcon multisig and Bonsai (doc/pqready.md). Relay and template policy: never part of
// a block's verdict.

#ifndef YCASH_POLICY_PQFEATURES_H
#define YCASH_POLICY_PQFEATURES_H

#include <optional>
#include <string>
#include <vector>

class CCoinsView;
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

/** One of these coins is <keyHash:32> OP_3 OP_CHECKPQSIG. A test of the form only, no height. False while !pq::BonsaiBuilt(). */
bool HasPQBonsaiInput(const std::vector<CTxOut>& spent);

#endif // YCASH_POLICY_PQFEATURES_H
