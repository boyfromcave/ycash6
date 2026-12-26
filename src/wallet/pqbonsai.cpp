// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The wallet's calls into Bonsai while this node has no Bonsai (pq::BonsaiBuilt() is false): each does nothing,
// as wallet/pqbonsai.h says. BZ-4 replaces these bodies when it builds the feature.

#include "wallet/pqbonsai.h"

bool SetPQBonsaiKey(CPQKey&, uint8_t, const CPQKey::Secret&, uint32_t)
{
    return false;
}

bool GetNewPQBonsaiKey(CWallet&, uint8_t, CPQKeyID&, std::string& error)
{
    error = "pqbonsai-not-active";
    return false;
}

void TopUpPQBonsaiKeys(CWallet&) {}

void NotePQBonsaiKeyUsed(CWallet&, const CPQKeyID&) {}

bool ExportPQBonsai(const CWallet&, std::ostream&)
{
    return false;
}

std::optional<bool> ImportPQBonsai(CWallet&, const std::string&, int64_t&, CPQKeyID*)
{
    return std::nullopt;
}
