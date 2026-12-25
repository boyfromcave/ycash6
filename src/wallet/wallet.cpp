// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/wallet.h"

#include <fcntl.h>
#include <unistd.h>

#include "asyncrpcqueue.h"
#include "checkpoints.h"
#include "coincontrol.h"
#include "core_io.h"
#include "crypto/pq/bonsai.h"
#include "crypto/sha256.h"
#include "crypto/pq/scheme.h"
#include "vault/act.h"
#include "vault/node.h"
#include "vault/state.h"
#include "vault/template.h"
#include "yellowback/payload.h"
#include "yellowback/wallet.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "consensus/consensus.h"
#include "fs.h"
#include "init.h"
#include "key_io.h"
#include "main.h"
#include "net.h"
#include "policy/policy.h"
#include "support/cleanse.h"
#include "random.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "script/pqmultisig.h"
#include "script/script.h"
#include "script/pqsharedsign.h"
#include "script/sign.h"
#include "timedata.h"
#include "util/moneystr.h"
#include "util/match.h"
#include "warnings.h"
#include "zcash/Address.hpp"
#include "zcash/JoinSplit.hpp"
#include "zcash/Note.hpp"
#include "zip317.h"
#include "crypter.h"
#include "wallet/asyncrpcoperation_common.h"
#include "wallet/asyncrpcoperation_saplingconsolidation.h"
#include "wallet/asyncrpcoperation_saplingmigration.h"
#include "wallet/yugenaccount.h"
#include "wallet/pqbonsai.h"
#include "wallet/pqmultisig.h"
#include "wallet/pqmultisigspend.h"

#include <algorithm>
#include <assert.h>
#include <numeric>
#include <variant>

#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/trim.hpp>
#include <fstream>
#include <boost/thread.hpp>

using namespace std;
using namespace libzcash;

CWallet* pwalletMain = NULL;
/** Transaction fee set by the user */
CFeeRate payTxFee(DEFAULT_TRANSACTION_FEE);
bool bSpendZeroConfChange = DEFAULT_SPEND_ZEROCONF_CHANGE;
bool fPayAtLeastCustomFee = true;
unsigned int nAnchorConfirmations = DEFAULT_ANCHOR_CONFIRMATIONS;
unsigned int nOrchardActionLimit = DEFAULT_ORCHARD_ACTION_LIMIT;

bool fTxDeleteEnabled = false;
bool fTxConflictDeleteEnabled = true;
int nDeleteInterval = DEFAULT_TX_DELETE_INTERVAL;
unsigned int nDeleteTransactionsAfterNBlocks = DEFAULT_TX_RETENTION_BLOCKS;
unsigned int nKeepLastNTransactions = DEFAULT_TX_RETENTION_LASTTX;

const char * DEFAULT_WALLET_DAT = "wallet.dat";

std::set<ReceiverType> CWallet::DefaultReceiverTypes(int nHeight) {
    std::set<ReceiverType> rt = {ReceiverType::P2PKH, ReceiverType::Sapling};
    // Orchard receivers are only valid once NU5 is active. On Ycash NU5 is
    // NO_ACTIVATION_HEIGHT, so this is never added there -- avoiding UAs that
    // advertise an unspendable Orchard receiver.
    if (Params().GetConsensus().NetworkUpgradeActive(nHeight, Consensus::UPGRADE_NU5)) {
        rt.insert(ReceiverType::Orchard);
    }
    return rt;
}

/** @defgroup mapWallet
 *
 * @{
 */

struct CompareValueOnly
{
    bool operator()(const pair<CAmount, pair<const CWalletTx*, unsigned int> >& t1,
                    const pair<CAmount, pair<const CWalletTx*, unsigned int> >& t2) const
    {
        return t1.first < t2.first;
    }
};

std::string JSOutPoint::ToString() const
{
    return strprintf("JSOutPoint(%s, %d, %d)", hash.ToString().substr(0,10), js, n);
}

std::string COutput::ToString() const
{
    return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString(), i, nDepth, FormatMoney(tx->vout[i].nValue));
}

const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    LOCK(cs_wallet);
    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return NULL;
    return &(it->second);
}

// Generate a new spending key and return its public payment address
libzcash::SproutPaymentAddress CWallet::GenerateNewSproutZKey()
{
    AssertLockHeld(cs_wallet); // mapSproutZKeyMetadata

    auto k = SproutSpendingKey::random();
    auto addr = k.address();

    // Check for collision, even though it is unlikely to ever occur
    if (CCryptoKeyStore::HaveSproutSpendingKey(addr))
        throw std::runtime_error("CWallet::GenerateNewSproutZKey(): Collision detected");

    // Create new metadata
    int64_t nCreationTime = GetTime();
    mapSproutZKeyMetadata[addr] = CKeyMetadata(nCreationTime);

    if (!AddSproutZKey(k))
        throw std::runtime_error("CWallet::GenerateNewSproutZKey(): AddSproutZKey failed");
    return addr;
}

// Generates a new Sapling spending key as a child of the legacy Sapling account,
// and returns its public payment address.
//
// The z_getnewaddress API must use the mnemonic HD seed, and fail if that seed
// is not present. The account index is determined by trial of values of
// mnemonicHDChain.GetLegacySaplingKeyCounter() until one is found that produces
// a valid Sapling key.
SaplingPaymentAddress CWallet::GenerateNewLegacySaplingZKey() {
    AssertLockHeld(cs_wallet);

    if (!mnemonicHDChain.has_value()) {
        throw std::runtime_error(
                "CWallet::GenerateNewLegacySaplingZKey(): Wallet is missing mnemonic seed metadata.");
    }
    CHDChain hdChain = mnemonicHDChain.value();   // the wallet's own counter moves once the file holds it

    // loop until we find an unused address index
    while (true) {
        auto generated = GenerateLegacySaplingZKey(hdChain.GetLegacySaplingKeyCounter());

        // advance the address index counter so that the next time we need to generate
        // a key we're pointing at a free index.
        hdChain.IncrementLegacySaplingKeyCounter();
        if (!generated.second) {
            // the key already existed, so try the next one
            continue;
        } else {
            // Update the persisted chain information
            if (fFileBacked && !CWalletDB(strWalletFile).WriteMnemonicHDChain(hdChain)) {
                throw std::runtime_error(
                        "CWallet::GenerateNewLegacySaplingZKey(): Writing HD chain model failed");
            }
            mnemonicHDChain = hdChain;

            return generated.first;
        }
    }
}

std::pair<SaplingPaymentAddress, bool> CWallet::GenerateLegacySaplingZKey(uint32_t addrIndex) {
    auto seedOpt = GetMnemonicSeed();
    if (!seedOpt.has_value()) {
        throw std::runtime_error(
                "CWallet::GenerateLegacySaplingZKey(): Wallet does not have a mnemonic seed.");
    }
    auto seed = seedOpt.value();

    auto xsk = libzcash::SaplingExtendedSpendingKey::Legacy(seed, BIP44CoinType(), addrIndex);
    auto extfvk = xsk.first.ToXFVK();
    auto addr = extfvk.DefaultAddress();
    // A key without its address: the write of the address failed, so it was not handed out.
    if (!HaveSaplingSpendingKey(extfvk) || !HaveSaplingIncomingViewingKey(addr)) {
        auto ivk = extfvk.ToIncomingViewingKey();
        if (!HaveSaplingSpendingKey(extfvk)) {
            CKeyMetadata keyMeta(GetTime());
            keyMeta.hdKeypath = xsk.second;
            keyMeta.seedFp = seed.Fingerprint();
            mapSaplingZKeyMetadata[ivk] = keyMeta;

            if (!AddSaplingZKey(xsk.first)) {
                throw std::runtime_error("CWallet::GenerateLegacySaplingZKey(): AddSaplingZKey failed.");
            }
        }

        if (!AddSaplingPaymentAddress(ivk, addr)) {
            throw std::runtime_error("CWallet::GenerateLegacySaplingZKey(): AddSaplingPaymentAddress failed.");
        };

        return std::make_pair(addr, true) ;
    } else {
        return std::make_pair(addr, false);
    }
}

// Add spending key to keystore
bool CWallet::AddSaplingZKey(const libzcash::SaplingExtendedSpendingKey &sk)
{
    AssertLockHeld(cs_wallet); // mapSaplingZKeyMetadata

    if (fFileBacked && !IsCrypted()) {
        auto ivk = sk.expsk.full_viewing_key().in_viewing_key();
        if (!CWalletDB(strWalletFile).WriteSaplingZKey(ivk, sk, mapSaplingZKeyMetadata[ivk])) {
            return false;
        }
    }

    return CCryptoKeyStore::AddSaplingSpendingKey(sk);
}

bool CWallet::AddSaplingFullViewingKey(const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    AssertLockHeld(cs_wallet);

    if (fFileBacked && !CWalletDB(strWalletFile).WriteSaplingExtendedFullViewingKey(extfvk)) {
        return false;
    }

    return CCryptoKeyStore::AddSaplingFullViewingKey(extfvk);
}

bool CWallet::HoldsSaplingAddress(
    const libzcash::SaplingIncomingViewingKey &ivk,
    const libzcash::SaplingPaymentAddress &addr) const
{
    libzcash::SaplingIncomingViewingKey held;
    return GetSaplingIncomingViewingKey(addr, held) && held == ivk;
}

// Add payment address -> incoming viewing key map entry
bool CWallet::AddSaplingPaymentAddress(
    const libzcash::SaplingIncomingViewingKey &ivk,
    const libzcash::SaplingPaymentAddress &addr)
{
    AssertLockHeld(cs_wallet); // mapSaplingZKeyMetadata

    if (HaveSaplingIncomingViewingKey(addr)) {
        // in the file already, and the database refuses a second record: another key for the address is an error
        return HoldsSaplingAddress(ivk, addr);
    }

    if (fFileBacked && !CWalletDB(strWalletFile).WriteSaplingPaymentAddress(addr, ivk)) {
        return false;
    }

    return CCryptoKeyStore::AddSaplingPaymentAddress(ivk, addr);
}

// Add spending key to keystore
bool CWallet::AddOrchardZKey(const libzcash::OrchardSpendingKey &sk)
{
    AssertLockHeld(cs_wallet); // orchardWallet

    if (IsCrypted()) {
        // encrypted storage of Orchard spending keys is not supported
        return false;
    }

    orchardWallet.AddSpendingKey(sk);

    if (!fFileBacked) {
        return true;
    }

    return true; // TODO ORCHARD: persist spending key
}

bool CWallet::AddOrchardFullViewingKey(const libzcash::OrchardFullViewingKey &fvk)
{
    AssertLockHeld(cs_wallet); // orchardWallet
    orchardWallet.AddFullViewingKey(fvk);

    if (!fFileBacked) {
        return true;
    }

    return true; // TODO ORCHARD: persist fvk
}

// Add Orchard payment address -> incoming viewing key map entry
bool CWallet::AddOrchardRawAddress(
    const libzcash::OrchardIncomingViewingKey &ivk,
    const libzcash::OrchardRawAddress &addr)
{
    AssertLockHeld(cs_wallet); // orchardWallet
    if (!orchardWallet.AddRawAddress(addr, ivk)) {
        // We should never add an Orchard raw address for which we don't know
        // the corresponding FVK.
        return false;
    };

    if (!fFileBacked) {
        return true;
    }

    return true; // TODO ORCHARD: ensure mapping will be recreated on wallet load
}

// Loads a payment address -> incoming viewing key map entry
// to the in-memory wallet's keystore.
bool CWallet::LoadOrchardRawAddress(
    const libzcash::OrchardRawAddress &addr,
    const libzcash::OrchardIncomingViewingKey &ivk)
{
    AssertLockHeld(cs_wallet); // orchardWallet
    return orchardWallet.AddRawAddress(addr, ivk);
}

// Returns a loader that can be used to read an Orchard note commitment
// tree from a stream into the Orchard wallet.
OrchardWalletNoteCommitmentTreeLoader CWallet::GetOrchardNoteCommitmentTreeLoader() {
    return OrchardWalletNoteCommitmentTreeLoader(orchardWallet);
}

// Add spending key to keystore and persist to disk
bool CWallet::AddSproutZKey(const libzcash::SproutSpendingKey &key)
{
    AssertLockHeld(cs_wallet); // mapSproutZKeyMetadata
    auto addr = key.address();

    if (fFileBacked && !IsCrypted() && !CWalletDB(strWalletFile).WriteZKey(addr, key, mapSproutZKeyMetadata[addr]))
        return false;
    if (!CCryptoKeyStore::AddSproutSpendingKey(key))
        return false;

    // check if we need to remove from viewing keys
    if (HaveSproutViewingKey(addr))
        RemoveSproutViewingKey(key.viewing_key());

    return true;
}

CPubKey CWallet::GenerateNewKey(bool external)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata

    if (!mnemonicHDChain.has_value()) {
        throw std::runtime_error(
                "CWallet::GenerateNewKey(): Wallet is missing mnemonic seed metadata.");
    }
    CHDChain hdChain = mnemonicHDChain.value();   // the wallet's own counter moves once the file holds it

    transparent::AccountKey accountKey = this->GetLegacyAccountKey();
    std::optional<CPubKey> pubkey = std::nullopt;
    do {
        auto index = hdChain.GetLegacyTKeyCounter(external);
        auto key = external ?
            accountKey.DeriveExternalSpendingKey(index) :
            accountKey.DeriveInternalSpendingKey(index);

        hdChain.IncrementLegacyTKeyCounter(external);
        if (key.has_value()) {
            const CPubKey held = key.value().GetPubKey();
            if (IsStoredLegacyTKeyAt(held.GetID(), external, index)) {
                // Review L-1: the file holds this index's key already, with its key path, though the counter is
                // at it: a mark wrote the keys up to a paid one and the counter write did not follow (a crash
                // between the writes, or a failed write). The key may have been paid: treat it as issued, i.e.
                // skip it (never hand it out, never write it again: the database refuses a second "key"/"ckey").
                LogPrintf("CWallet::GenerateNewKey(): the key at %s is stored already; skipping it\n",
                          transparent::AccountKey::KeyPath(BIP44CoinType(), ZCASH_LEGACY_ACCOUNT, external, index));
                continue;
            }
            if (IsHeldLegacyTKey(held.GetID())) {
                // Beta2: the lookahead holds this index already (the same key): issue it, i.e. write it now.
                if (!PersistLegacyTKey(held.GetID()))
                    throw std::runtime_error("CWallet::GenerateNewKey(): writing a held key failed");
                pubkey = held;
            } else {
                pubkey = AddTransparentSecretKey(
                    hdChain.GetSeedFingerprint(),
                    key.value(),
                    transparent::AccountKey::KeyPath(BIP44CoinType(), ZCASH_LEGACY_ACCOUNT, external, index)
                );
            }
        }
        // if we did not successfully generate a key, try again.
    } while (!pubkey.has_value());

    // Update the persisted chain information
    if (fFileBacked && !CWalletDB(strWalletFile).WriteMnemonicHDChain(hdChain)) {
        throw std::runtime_error("CWallet::GenerateNewKey(): Writing HD chain model failed");
    }
    mnemonicHDChain = hdChain;

    try {
        TopUpLegacyTKeys();   // beta2: the lookahead moves with the counter
    } catch (const std::runtime_error&) {
        if (!IsLocked()) throw;   // locked during the top-up: the key itself is issued and written
    }
    // The wallet was unlocked above, so a short window means that it locked before the top-up was done.
    if (LegacyTKeyLookaheadShort()) {
        LogPrintf("CWallet::GenerateNewKey(): the wallet was locked during the top-up of its transparent keys "
                  "(getwalletinfo lookahead_incomplete)\n");
        SetLegacyTKeyLookaheadIncomplete(std::max(nLegacyTKeyProcessedHeight, 0));
    }
    return pubkey.value();
}

// ---- beta2: the legacy transparent HD lookahead (seed-only restore of ECC coins) ----

uint32_t LegacyTKeyLookahead(int64_t keypool)
{
    const int64_t n = std::min<int64_t>(std::max<int64_t>(keypool, 0), 0x7FFFFFFE);
    return (uint32_t)n + 1;
}

uint32_t LegacyTKeyLookaheadEnd(uint32_t counter, uint32_t lookahead)
{
    const uint64_t end = (uint64_t)counter + lookahead;
    return (uint32_t)std::min<uint64_t>(end, 0x80000000ULL);   // non-hardened child indices only
}

std::optional<std::pair<bool, uint32_t>> ParseLegacyTKeyPath(const std::string& path, uint32_t coinType)
{
    const std::string prefix = transparent::AccountKey::KeyPath(coinType, ZCASH_LEGACY_ACCOUNT) + "/";
    if (path.size() < prefix.size() + 3 || path.compare(0, prefix.size(), prefix) != 0)
        return std::nullopt;
    const char chain = path[prefix.size()];
    if ((chain != '0' && chain != '1') || path[prefix.size() + 1] != '/')
        return std::nullopt;
    const std::string digits = path.substr(prefix.size() + 2);
    if (digits.empty() || digits.size() > 10 || (digits.size() > 1 && digits[0] == '0'))
        return std::nullopt;
    uint64_t value = 0;
    for (char c : digits) {
        if (c < '0' || c > '9')
            return std::nullopt;
        value = value * 10 + (uint64_t)(c - '0');
    }
    if (value > 0x7FFFFFFFULL)
        return std::nullopt;
    return std::make_pair(chain == '0', (uint32_t)value);
}

bool CWallet::IsStoredLegacyTKeyAt(const CKeyID& id, bool external, uint32_t index) const
{
    AssertLockHeld(cs_wallet);
    if (IsHeldLegacyTKey(id) || !HaveKey(id) || !mnemonicHDChain.has_value())
        return false;
    auto meta = mapKeyMetadata.find(id);
    return meta != mapKeyMetadata.end() &&
        meta->second.seedFp == mnemonicHDChain.value().GetSeedFingerprint() &&
        meta->second.hdKeypath == transparent::AccountKey::KeyPath(BIP44CoinType(), ZCASH_LEGACY_ACCOUNT, external, index);
}

bool CWallet::IsHeldLegacyTKey(const CKeyID& id) const
{
    AssertLockHeld(cs_wallet);
    return mapLegacyTKeyHeld.count(id) > 0;
}

bool CWallet::LegacyTKeyLookaheadShort() const
{
    AssertLockHeld(cs_wallet);
    if (!mnemonicHDChain.has_value())
        return false;
    const uint32_t n = LegacyTKeyLookahead(GetArg("-keypool", DEFAULT_KEYPOOL_SIZE));
    CHDChain chain = mnemonicHDChain.value();
    for (bool external : {false, true}) {
        if (nLegacyTKeyHeldEnd[external] < LegacyTKeyLookaheadEnd(chain.GetLegacyTKeyCounter(external), n))
            return true;
    }
    return false;
}

bool CWallet::PersistLegacyTKey(const CKeyID& id)
{
    AssertLockHeld(cs_wallet);
    if (!IsHeldLegacyTKey(id))
        return true;   // issued already
    if (fFileBacked) {
        CPubKey pubkey;
        if (!GetPubKey(id, pubkey))
            return false;
        if (!IsCrypted()) {
            CKey secret;
            if (!GetKey(id, secret) || !CWalletDB(strWalletFile).WriteKey(pubkey, secret.GetPrivKey(), mapKeyMetadata[id]))
                return false;
        } else {
            // An encrypted wallet writes the encrypted secret it holds: no unlock needed (a rescan of a locked wallet).
            std::vector<unsigned char> crypted;
            if (!GetCryptedKey(id, crypted) || !CWalletDB(strWalletFile).WriteCryptedKey(pubkey, crypted, mapKeyMetadata[id]))
                return false;
        }
    }
    mapLegacyTKeyHeld.erase(id);   // only now: a key the file lacks stays held, and a later call writes it
    return true;
}

void CWallet::LoadLegacyTLookahead(const CLegacyTLookahead& record)
{
    legacyTLookahead = record;
    fLegacyTLookaheadUnverified = true;
}

bool CWallet::HaveLegacyTLookahead() const
{
    AssertLockHeld(cs_wallet);
    return legacyTLookahead.has_value() && mnemonicHDChain.has_value() &&
        legacyTLookahead.value().seedFp == mnemonicHDChain.value().GetSeedFingerprint();
}

std::optional<std::pair<bool, uint32_t>> CWallet::LegacyTKeyPosition(const CKeyID& id) const
{
    AssertLockHeld(cs_wallet);
    if (!mnemonicHDChain.has_value())
        return std::nullopt;
    auto held = mapLegacyTKeyHeld.find(id);
    if (held != mapLegacyTKeyHeld.end())
        return held->second;
    auto meta = mapKeyMetadata.find(id);
    if (meta != mapKeyMetadata.end()) {
        if (meta->second.seedFp != mnemonicHDChain.value().GetSeedFingerprint())
            return std::nullopt;
        return ParseLegacyTKeyPath(meta->second.hdKeypath, BIP44CoinType());
    }
    LOCK(cs_KeyStore);
    auto watched = mapLegacyTKeyWatched.find(id);
    if (watched != mapLegacyTKeyWatched.end())
        return watched->second;
    return std::nullopt;
}

bool CWallet::IsLegacyTKeyWatched(const CScript& script) const
{
    LOCK(cs_KeyStore);
    if (mapLegacyTKeyWatched.empty())
        return false;
    txnouttype type;
    std::vector<std::vector<unsigned char>> sol;
    if (!Solver(script, type, sol))
        return false;
    if (type == TX_PUBKEYHASH)
        return mapLegacyTKeyWatched.count(CKeyID(uint160(sol[0]))) > 0;
    if (type == TX_PUBKEY)
        return mapLegacyTKeyWatched.count(CPubKey(sol[0]).GetID()) > 0;
    return false;
}

void CWallet::RebuildLegacyTKeyWatched()
{
    AssertLockHeld(cs_wallet);
    LOCK(cs_KeyStore);
    mapLegacyTKeyWatched.clear();
    nLegacyTKeyWatchedEnd[0] = nLegacyTKeyWatchedEnd[1] = 0;
    if (!HaveLegacyTLookahead())
        return;
    const CLegacyTLookahead& record = legacyTLookahead.value();
    for (bool external : {false, true}) {
        const std::vector<uint160>& ids = record.vIds[external];
        const uint32_t start = record.nStart[external];
        uint32_t end = start;
        for (size_t k = 0; k < ids.size(); k++) {
            const uint64_t index = (uint64_t)start + k;
            if (index >= 0x80000000ULL)
                break;   // never a hardened index (a damaged record)
            end = (uint32_t)index + 1;
            const CKeyID id(ids[k]);
            if (id.IsNull() || HaveKey(id))
                continue;   // a held or stored key is the wallet's already (and IsMine says so)
            mapLegacyTKeyWatched.emplace(id, std::make_pair(external, (uint32_t)index));
        }
        nLegacyTKeyWatchedEnd[external] = end;
    }
}

void CWallet::TopUpLegacyTKeys()
{
    LOCK(cs_wallet);
    if (!mnemonicHDChain.has_value())
        return;
    CHDChain chain = mnemonicHDChain.value();
    const uint32_t n = LegacyTKeyLookahead(GetArg("-keypool", DEFAULT_KEYPOOL_SIZE));
    if (IsLocked() || !GetMnemonicSeed().has_value()) {
        // Review 3 H-1: locked, the wallet cannot derive the lookahead. It watches the key IDs its last unlocked top-up
        // stored (legacytlookahead): a payment to one is its own coin, watch-only until walletpassphrase. The window
        // cannot move while locked (NoteLegacyTKeysUsed flags a payment that leaves it short).
        if (!fLegacyTKeyWatchedBuilt) {
            RebuildLegacyTKeyWatched();
            fLegacyTKeyWatchedBuilt = true;
        }
        return;
    }
    std::optional<transparent::AccountKey> accountKey;
    for (bool external : {false, true}) {
        const uint32_t counter = chain.GetLegacyTKeyCounter(external);
        const uint32_t end = LegacyTKeyLookaheadEnd(counter, n);
        uint32_t& heldEnd = nLegacyTKeyHeldEnd[external];
        for (uint32_t index = std::max(counter, heldEnd); index < end; index++) {
            if (!accountKey.has_value())
                accountKey = GetLegacyAccountKey();
            const std::optional<CKey> key = external ?
                accountKey.value().DeriveExternalSpendingKey(index) :
                accountKey.value().DeriveInternalSpendingKey(index);
            if (!key.has_value())
                continue;   // GenerateNewKey skips such an index too
            const CKeyID id = key.value().GetPubKey().GetID();
            if (HaveKey(id))
                continue;   // stored already (written by another build, or imported)
            mapLegacyTKeyHeld[id] = std::make_pair(external, index);   // before the add: AddKeyPubKey must not write it
            AddTransparentSecretKey(
                chain.GetSeedFingerprint(),
                key.value(),
                transparent::AccountKey::KeyPath(BIP44CoinType(), ZCASH_LEGACY_ACCOUNT, external, index));
            nKeyLookaheadGrowth++;
        }
        heldEnd = std::max(heldEnd, end);
    }

    // Review 3 H-1: the key IDs of the window, from the seed (the held keys, derived from it above or earlier; a key at
    // an index the window holds but stored already is derived again here), stored in clear for a locked start. No
    // chain code or public key is stored, and the account key above lives only for this call.
    std::map<std::pair<bool, uint32_t>, CKeyID> heldAt;
    for (const auto& [id, pos] : mapLegacyTKeyHeld)
        heldAt.emplace(pos, id);
    auto seedKeyId = [&](bool external, uint32_t index) -> uint160 {
        auto it = heldAt.find(std::make_pair(external, index));
        if (it != heldAt.end())
            return it->second;
        if (!accountKey.has_value())
            accountKey = GetLegacyAccountKey();
        const std::optional<CKey> key = external ?
            accountKey.value().DeriveExternalSpendingKey(index) :
            accountKey.value().DeriveInternalSpendingKey(index);
        return key.has_value() ? uint160(key.value().GetPubKey().GetID()) : uint160();   // null: no key at the index
    };
    CLegacyTLookahead fresh;
    fresh.seedFp = chain.GetSeedFingerprint();
    for (bool external : {false, true}) {
        const uint32_t counter = chain.GetLegacyTKeyCounter(external);
        const uint32_t end = LegacyTKeyLookaheadEnd(counter, n);
        fresh.nStart[external] = counter;
        for (uint32_t index = counter; index < end; index++)
            fresh.vIds[external].push_back(seedKeyId(external, index));
    }
    if (fLegacyTLookaheadUnverified && legacyTLookahead.has_value()) {
        // Review 3 LOW (integrity): the record comes from the file; it decides only which IDs a locked wallet watches,
        // never a key the wallet hands out (GenerateNewKey and the keypool derive from the seed). Checked once per load.
        const CLegacyTLookahead& stored = legacyTLookahead.value();
        size_t mismatched = 0;
        if (stored.seedFp != fresh.seedFp) {
            mismatched = stored.vIds[0].size() + stored.vIds[1].size();
        } else {
            for (bool external : {false, true}) {
                for (size_t k = 0; k < stored.vIds[external].size(); k++) {
                    const uint64_t index = (uint64_t)stored.nStart[external] + k;
                    if (index >= 0x80000000ULL || stored.vIds[external][k] != seedKeyId(external, (uint32_t)index))
                        mismatched++;
                }
            }
        }
        if (mismatched > 0)
            LogPrintf("TopUpLegacyTKeys: warning: the stored transparent lookahead (legacytlookahead) did not match the seed "
                      "(%u key IDs); rewritten from the seed\n", mismatched);
    }
    fLegacyTLookaheadUnverified = false;
    if (!legacyTLookahead.has_value() || legacyTLookahead.value() != fresh) {
        if (fFileBacked && !CWalletDB(strWalletFile).WriteLegacyTLookahead(fresh))
            LogPrintf("TopUpLegacyTKeys: error: writing the transparent lookahead's key IDs failed\n");
        legacyTLookahead = fresh;
    }
    accountKey.reset();
    RebuildLegacyTKeyWatched();   // the window is held now: nothing is only watched
    fLegacyTKeyWatchedBuilt = true;

    if (fLegacyTKeyLookaheadIncomplete) {
        // Review L-2/M-b: said once per unlock; the flag stays (getwalletinfo lookahead_incomplete) until a scan with the
        // lookahead held has read the blocks again (ScanForWalletTransactions).
        LogPrintf("TopUpLegacyTKeys: while the wallet was locked, a transaction at height %d paid an address of its seed that "
                  "left fewer than -keypool + 1 addresses it could watch beyond it, so a later payment past them may be missed; "
                  "it is found only by a scan from that height with the wallet unlocked: an import with rescan run while "
                  "unlocked, or the recovery phrase restored into a new wallet file (-wallet=<new file> -mnemonicfile=<file>); "
                  "an encrypted wallet's startup rescan (-rescan) runs locked\n",
                  nLegacyTKeyIncompleteFrom);
    }
}

void CWallet::NoteLegacyTKeysWatchedWhileLocked(const std::map<CKeyID, std::pair<bool, uint32_t>>& watched)
{
    AssertLockHeld(cs_wallet);
    if (watched.empty() || IsLocked())
        return;
    // Review 3 H-1: the wallet's transactions paying a key it watched while locked (each was added as a watch-only
    // coin) mark that key now that it holds it: the held keys up to it are written with their key paths, the counter
    // moves past it and the lookahead (and its stored key IDs) follows.
    std::vector<uint256> paying;
    for (const auto& [hash, wtx] : mapWallet) {
        for (const CTxOut& out : wtx.vout) {
            txnouttype type;
            std::vector<std::vector<unsigned char>> sol;
            if (!Solver(out.scriptPubKey, type, sol))
                continue;
            std::optional<CKeyID> id;
            if (type == TX_PUBKEYHASH)
                id = CKeyID(uint160(sol[0]));
            else if (type == TX_PUBKEY)
                id = CPubKey(sol[0]).GetID();
            if (id.has_value() && watched.count(id.value())) {
                paying.push_back(hash);
                break;
            }
        }
    }
    for (const uint256& hash : paying) {
        if (!NoteKeysUsed(mapWallet.at(hash), -1))
            LogPrintf("NoteLegacyTKeysWatchedWhileLocked: error: writing the keys transaction %s marks used failed\n", hash.ToString());
    }
    if (!paying.empty()) {
        LogPrintf("NoteLegacyTKeysWatchedWhileLocked: %u transaction(s) paid addresses the wallet watched while locked; "
                  "it holds their keys now\n", paying.size());
        MarkDirty();   // their outputs are spendable now, no longer watch-only
    }
}

void CWallet::SetLegacyTKeyLookaheadIncomplete(int nFromHeight)
{
    AssertLockHeld(cs_wallet);
    if (fLegacyTKeyLookaheadIncomplete && nLegacyTKeyIncompleteFrom <= nFromHeight)
        return;
    fLegacyTKeyLookaheadIncomplete = true;
    nLegacyTKeyIncompleteFrom = nFromHeight;
    if (fFileBacked && !CWalletDB(strWalletFile).WriteLegacyTKeyLookaheadIncomplete(nFromHeight))
        LogPrintf("SetLegacyTKeyLookaheadIncomplete: error: writing the flag failed\n");
}

void CWallet::ClearLegacyTKeyLookaheadIncomplete()
{
    AssertLockHeld(cs_wallet);
    if (!fLegacyTKeyLookaheadIncomplete)
        return;
    fLegacyTKeyLookaheadIncomplete = false;
    nLegacyTKeyIncompleteFrom = -1;
    if (fFileBacked && !CWalletDB(strWalletFile).EraseLegacyTKeyLookaheadIncomplete())
        LogPrintf("ClearLegacyTKeyLookaheadIncomplete: error: erasing the flag failed\n");
}

void CWallet::ForgetKeyPoolEntry(int64_t nIndex)
{
    AssertLockHeld(cs_wallet);
    auto it = mapKeyPoolKeyId.find(nIndex);
    if (it == mapKeyPoolKeyId.end())
        return;
    mapKeyPoolIndex.erase(it->second);
    mapKeyPoolKeyId.erase(it);
}

bool CWallet::MarkLegacyTKeyUsed(const CKeyID& id)
{
    AssertLockHeld(cs_wallet);
    if (!mnemonicHDChain.has_value())
        return true;
    auto meta = mapKeyMetadata.find(id);
    if (meta == mapKeyMetadata.end() || meta->second.seedFp != mnemonicHDChain.value().GetSeedFingerprint())
        return true;   // not a key of this wallet's seed (an imported or a pre-mnemonic key)
    const auto position = ParseLegacyTKeyPath(meta->second.hdKeypath, BIP44CoinType());
    if (!position.has_value())
        return true;
    const bool external = position.value().first;
    const uint32_t index = position.value().second;
    if (index >= 0x7FFFFFFF)
        return true;   // index + 1 must stay a non-hardened index
    bool moved = false;
    bool written = true;

    CHDChain& chain = mnemonicHDChain.value();
    if (index >= chain.GetLegacyTKeyCounter(external)) {
        // The wallet that used this key issued every index below it: keep the held keys up to it as issued keys.
        // They (and this key) are keys this wallet did not issue itself but re-found (review M-1: only these are
        // filed in the address book below, never a key this wallet handed out).
        std::vector<std::pair<CKeyID, std::pair<bool, uint32_t>>> issued;
        for (const auto& [heldId, pos] : mapLegacyTKeyHeld) {
            if (pos.first == external && pos.second <= index)
                issued.emplace_back(heldId, pos);
        }
        if (external) {
            for (const auto& entry : issued)
                setLegacyTKeyRefound.insert(entry.first);
            setLegacyTKeyRefound.insert(id);
        }
        // The keys are written before the counter (review L-1): a crash between the writes leaves keys at or past
        // the counter on disk, which GenerateNewKey skips as issued (IsStoredLegacyTKeyAt); the other order would
        // leave a counter past keys the file lacks, and their coins unseen after a restart.
        bool keysWritten = true;
        for (const auto& [heldId, pos] : issued) {
            if (!PersistLegacyTKey(heldId)) {
                LogPrintf("MarkLegacyTKeyUsed: error: cannot write the held key %s\n", KeyIO(Params()).EncodeDestination(heldId));
                keysWritten = false;   // review L-a: still held (PersistLegacyTKey), so a later mark writes it
            }
        }
        if (!keysWritten) {
            // Review L-a: the counter moves only once every key up to the paid one is in the file. Moved past a key the
            // file lacks, it would leave that key below the counter after a restart, never derived again, and its
            // coins unseen. The keys written stay (GenerateNewKey skips a stored key at the counter, review L-1); the
            // caller flags lookahead_incomplete, since a coin can be missed until a scan writes the key.
            LogPrintf("MarkLegacyTKeyUsed: error: the transparent counter is not moved past %s, a key the wallet file lacks\n",
                      KeyIO(Params()).EncodeDestination(id));
            written = false;
        } else {
            while (chain.GetLegacyTKeyCounter(external) <= index)
                chain.IncrementLegacyTKeyCounter(external);
            if (fFileBacked && !CWalletDB(strWalletFile).WriteMnemonicHDChain(chain)) {
                LogPrintf("MarkLegacyTKeyUsed: error: writing the HD chain failed\n");
                written = false;
            }
            moved = true;
        }
    }
    if (!external) {
        // Bitcoin Core's MarkReserveKeysAsUsed: the internal keys at or below this one leave the keypool (the wallet
        // that used it drew them first), so TopUpKeyPool refills it from past the key.
        const bool inPool = mapKeyPoolIndex.count(id) && setKeyPool.count(mapKeyPoolIndex[id]);
        if (moved || inPool) {
            std::vector<int64_t> drawn;
            for (int64_t nIndex : setKeyPool) {
                auto kit = mapKeyPoolKeyId.find(nIndex);
                if (kit == mapKeyPoolKeyId.end())
                    continue;
                auto kmeta = mapKeyMetadata.find(kit->second);
                if (kmeta == mapKeyMetadata.end())
                    continue;
                const auto kpos = ParseLegacyTKeyPath(kmeta->second.hdKeypath, BIP44CoinType());
                if (kpos.has_value() && !kpos.value().first && kpos.value().second <= index)
                    drawn.push_back(nIndex);
            }
            for (int64_t nIndex : drawn) {
                setKeyPool.erase(nIndex);
                KeepKey(nIndex);
            }
            if (!drawn.empty())
                moved = true;
        }
    } else if (setLegacyTKeyRefound.count(id) && !mapAddressBook.count(id)) {
        // A re-found, paid external address goes where getnewaddress put it in the wallet that issued it (review
        // M-1: a key this wallet issued itself keeps the address-book state it was issued with: getnewaddress filed
        // it; the vault RPCs' change and split keys, NewWalletKey, deliberately are not filed). The restore cannot
        // tell which of those the original wallet made of the key, nor a Yellowback holder key
        // (yed_getnewaddress's "yellowback-receive"): every re-found paid external key is filed as "receive".
        SetAddressBook(id, "", "receive");
    }
    if (!moved)
        return written;
    if (IsLocked()) {
        LogPrintf("MarkLegacyTKeyUsed: the wallet is locked, so it cannot hold the transparent keys after %s until it is unlocked "
                  "(walletpassphrase); NoteLegacyTKeysUsed sets getwalletinfo lookahead_incomplete if this leaves its window short\n",
                  KeyIO(Params()).EncodeDestination(id));
        return written;
    }
    try {
        TopUpKeyPool();
        TopUpLegacyTKeys();
    } catch (const std::runtime_error& e) {
        // The timer of walletpassphrase locks the wallet without cs_wallet, so also here: report the short window
        // (lookahead_incomplete); the next unlock tops it up.
        if (!IsLocked()) throw;
        LogPrintf("MarkLegacyTKeyUsed: the wallet was locked during the top-up of its transparent keys: %s\n", e.what());
        return false;
    }
    return written;
}

bool CWallet::NoteKeysUsed(const CTransaction& tx, int nHeight)
{
    AssertLockHeld(cs_wallet);
    // Beta2 (review M-3): a mark can bring in a key paid by an output read before it in the same transaction (one
    // transaction paying [far, near]: far is held only once near moved the window), so the outputs are read again
    // while a mark grows a lookahead. It ends: an output whose key moved a counter or drew the keypool moves
    // nothing the next time, and the outputs are finite.
    uint64_t growth;
    bool written = true;
    do {
        growth = nKeyLookaheadGrowth;
        NotePQKeysUsed(tx);
        written = NoteLegacyTKeysUsed(tx, nHeight) && written;
    } while (nKeyLookaheadGrowth != growth);
    return written;
}

bool CWallet::NoteLegacyTKeysUsed(const CTransaction& tx, int nHeight)
{
    AssertLockHeld(cs_wallet);
    if (!mnemonicHDChain.has_value())
        return true;
    const uint32_t n = LegacyTKeyLookahead(GetArg("-keypool", DEFAULT_KEYPOOL_SIZE));
    const bool locked = IsLocked() || !HaveMnemonicSeed();   // the wallet cannot derive its lookahead now
    bool written = true;
    bool marked = false;
    bool unknown = false;   // an output paying a transparent key the wallet neither holds nor watches
    std::optional<std::pair<CKeyID, int>> shortAfter;   // a paid key that leaves the locked wallet's window short
    for (const CTxOut& out : tx.vout) {
        txnouttype type;
        std::vector<std::vector<unsigned char>> sol;
        if (!Solver(out.scriptPubKey, type, sol))
            continue;
        std::optional<CKeyID> id;
        if (type == TX_PUBKEYHASH) {
            id = CKeyID(uint160(sol[0]));
        } else if (type == TX_PUBKEY) {
            id = CPubKey(sol[0]).GetID();
        }
        if (!id.has_value())
            continue;
        std::optional<std::pair<bool, uint32_t>> position;
        if (HaveKey(id.value())) {
            if (locked && nHeight >= 0)
                position = LegacyTKeyPosition(id.value());   // before the mark moves the counter
            marked = true;
            if (!MarkLegacyTKeyUsed(id.value()))
                written = false;
        } else {
            LOCK(cs_KeyStore);
            auto watched = mapLegacyTKeyWatched.find(id.value());
            if (watched != mapLegacyTKeyWatched.end()) {
                // Review 3 H-1: a payment to a key ID of the stored lookahead: the wallet's own coin, which it counts as
                // watch-only (IsMine) until walletpassphrase derives the key and marks it (NoteLegacyTKeysWatchedWhileLocked).
                position = watched->second;
                LogPrintf("NoteLegacyTKeysUsed: transaction %s pays %s, an address of this wallet's seed (index %u of the %s chain) "
                          "the locked wallet watches: a watch-only coin until the wallet is unlocked\n", tx.GetHash().ToString(),
                          KeyIO(Params()).EncodeDestination(id.value()), watched->second.second,
                          watched->second.first ? "external" : "internal");
            } else {
                unknown = true;
            }
        }
        if (!position.has_value() || !locked || nHeight < 0)
            continue;
        // Review 3 H-1: an unlocked wallet would move its window to the -keypool + 1 keys past this one; a locked one
        // cannot, so a later payment past the keys it holds or watches on this chain would be missed: flag that case,
        // and only it (a key already issued with a full window past it, an ordinary block, a single-copy wallet: none).
        const bool external = position.value().first;
        const uint32_t known = std::max(nLegacyTKeyHeldEnd[external], nLegacyTKeyWatchedEnd[external]);
        if (known > 0 && LegacyTKeyLookaheadEnd(position.value().second + 1, n) > known)
            shortAfter = std::make_pair(id.value(), (int)position.value().second);
    }
    // Unlocked at entry, the wallet has its full window after the marks, unless the timer of walletpassphrase (which
    // takes no cs_wallet) locked it before a top-up was done. The window itself is checked, not the lock state.
    if (!locked && marked && LegacyTKeyLookaheadShort())
        written = false;
    if (!written) {
        // Review L-a: a key or counter write failed (logged above): the mark path cannot throw to an RPC caller, so
        // the flag tells the user; a scan with the lookahead held writes the key again and clears it.
        LogPrintf("NoteLegacyTKeysUsed: error: a key of transaction %s could not be written, or the wallet was locked "
                  "during the top-up: getwalletinfo lookahead_incomplete set\n",
                  tx.GetHash().ToString());
        SetLegacyTKeyLookaheadIncomplete(std::max(nHeight, 0));
    }
    // getwalletinfo lookahead_incomplete (persisted, from the lowest such height): set only when the wallet may really
    // have missed a coin, for a mined transaction while locked: a payment that leaves fewer than -keypool + 1 keys the
    // wallet holds or watches beyond it on its chain (above). A wallet with neither (encrypted by an older release, or
    // by an intermediate build of this one, and not unlocked since, so no stored key IDs) cannot tell: it flags a block
    // it had not processed before (above its best block at load) with an output it cannot check.
    if (nHeight >= 0 && locked) {
        if (shortAfter.has_value()) {
            LogPrintf("NoteLegacyTKeysUsed: a transaction at height %d pays %s (index %d), which leaves fewer than -keypool + 1 "
                      "addresses the locked wallet can watch beyond it: a later payment past them may be missed "
                      "(getwalletinfo lookahead_incomplete)\n", nHeight, KeyIO(Params()).EncodeDestination(shortAfter.value().first),
                      shortAfter.value().second);
            SetLegacyTKeyLookaheadIncomplete(nHeight);
        } else if (unknown && !HaveLegacyTLookahead() && LegacyTKeyLookaheadShort() &&
                   nHeight > nLegacyTKeyProcessedHeight) {
            SetLegacyTKeyLookaheadIncomplete(nHeight);
        }
    }
    return written;
}

CPubKey CWallet::AddTransparentSecretKey(
        const uint256& seedFingerprint,
        const CKey& secret,
        const HDKeyPath& keyPath)
{
    CPubKey pubkey = secret.GetPubKey();
    assert(secret.VerifyPubKey(pubkey));

    // Create new metadata
    CKeyMetadata keyMeta(GetTime());
    keyMeta.hdKeypath = keyPath;
    keyMeta.seedFp = seedFingerprint;
    mapKeyMetadata[pubkey.GetID()] = keyMeta;
    if (nTimeFirstKey == 0 || keyMeta.nCreateTime < nTimeFirstKey)
        nTimeFirstKey = keyMeta.nCreateTime;

    if (!AddKeyPubKey(secret, pubkey))
        throw std::runtime_error("CWallet::GenerateNewKey(): AddKeyPubKey failed");

    return pubkey;
}

bool CWallet::AddKeyPubKey(
        const CKey& secret,
        const CPubKey &pubkey)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    if (fFileBacked && !IsCrypted() && !IsHeldLegacyTKey(pubkey.GetID()) &&   // beta2: a held lookahead key stays in memory
        !CWalletDB(strWalletFile).WriteKey(pubkey, secret.GetPrivKey(), mapKeyMetadata[pubkey.GetID()]))
        return false;
    if (!CCryptoKeyStore::AddKeyPubKey(secret, pubkey))
        return false;

    // check if we need to remove from watch-only
    CScript script;
    script = GetScriptForDestination(pubkey.GetID());
    if (HaveWatchOnly(script))
        RemoveWatchOnly(script);
    script = GetScriptForRawPubKey(pubkey);
    if (HaveWatchOnly(script))
        RemoveWatchOnly(script);

    return true;
}

bool CWallet::AddCryptedKey(const CPubKey &vchPubKey,
                            const vector<unsigned char> &vchCryptedSecret)
{
    if (fFileBacked) {
        LOCK(cs_wallet);
        const CKeyMetadata& meta = mapKeyMetadata[vchPubKey.GetID()];
        if (!IsHeldLegacyTKey(vchPubKey.GetID()) &&   // beta2: a held lookahead key stays in memory (also through EncryptWallet)
            !(pwalletdbEncryption ? pwalletdbEncryption->WriteCryptedKey(vchPubKey, vchCryptedSecret, meta)
                                  : CWalletDB(strWalletFile).WriteCryptedKey(vchPubKey, vchCryptedSecret, meta)))
            return false;
    }
    return CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret);
}


bool CWallet::AddCryptedSproutSpendingKey(
    const libzcash::SproutPaymentAddress &address,
    const libzcash::ReceivingKey &rk,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    if (fFileBacked) {
        LOCK(cs_wallet);
        if (!(pwalletdbEncryption ? pwalletdbEncryption->WriteCryptedZKey(address, rk, vchCryptedSecret, mapSproutZKeyMetadata[address])
                                  : CWalletDB(strWalletFile).WriteCryptedZKey(address, rk, vchCryptedSecret, mapSproutZKeyMetadata[address])))
            return false;
    }
    return CCryptoKeyStore::AddCryptedSproutSpendingKey(address, rk, vchCryptedSecret);
}

bool CWallet::AddCryptedSaplingSpendingKey(const libzcash::SaplingExtendedFullViewingKey &extfvk,
                                           const std::vector<unsigned char> &vchCryptedSecret)
{
    if (fFileBacked) {
        LOCK(cs_wallet);
        const CKeyMetadata& meta = mapSaplingZKeyMetadata[extfvk.ToIncomingViewingKey()];
        if (!(pwalletdbEncryption ? pwalletdbEncryption->WriteCryptedSaplingZKey(extfvk, vchCryptedSecret, meta)
                                  : CWalletDB(strWalletFile).WriteCryptedSaplingZKey(extfvk, vchCryptedSecret, meta)))
            return false;
    }
    return CCryptoKeyStore::AddCryptedSaplingSpendingKey(extfvk, vchCryptedSecret);
}

// ---- post-quantum keys (quantum plan §4.6) ----

static void NotePQIndex(std::map<uint8_t, uint32_t>& next, uint8_t scheme, uint32_t index)
{
    if (index == CPQKey::PQ_INDEX_NONE) return;
    uint32_t& n = next[scheme];
    if (index + 1 > n) n = index + 1;
}

bool CWallet::GetNewPQKey(uint8_t scheme, CPQKeyID& idOut)
{
    LOCK(cs_wallet);
    if (!pq::IsKnownScheme(scheme) || IsLocked())
        return false;
    // 6.20.0: the wallet's seed is its BIP39 MnemonicSeed; IKM = its raw seed (quantum spec, Q5 as implemented).
    const std::optional<MnemonicSeed> seed = GetMnemonicSeed();
    if (!seed.has_value())
        return false;
    const RawHDSeed raw = seed.value().RawSeed();
    // 6.20.0 (review B I-2): the next index is the next one *issued* (or seen in use, MarkPQKeyUsed), not the
    // next one held: the wallet holds PQ_KEY_LOOKAHEAD keys beyond it (TopUpPQKeys), and hands those out in
    // order (ycash-dd c308ea44c has the same lookahead).
    static const char* const NOT_STORED = "CWallet::GetNewPQKey(): writing the new post-quantum key to the wallet file failed";
    if (!SeedPQIssued(scheme)) {
        if (IsLocked()) return false;
        throw std::runtime_error(NOT_STORED);
    }
    const uint32_t index = PQIssued(scheme);
    if (index >= CPQKey::PQ_INDEX_NONE - 1)   // index + 1 must stay a real index
        return false;
    CPQKey key;
    if (!key.Set(scheme, DerivePQSeed(raw.data(), raw.size(), scheme, index), index))
        return false;
    if ((!HavePQKey(key.GetID()) && !AddPQKeyWithTime(key, GetTime())) || !SetPQIssued(scheme, index + 1)) {
        if (IsLocked()) return false;
        throw std::runtime_error(NOT_STORED);   // the next call issues this index
    }
    TopUpPQKeys(scheme);
    idOut = key.GetID();
    return true;
}

bool CWallet::IsOwnPQKey(const CPQKey& key) const
{
    AssertLockHeld(cs_wallet);
    if (key.Index() == CPQKey::PQ_INDEX_NONE)
        return false;
    const std::optional<MnemonicSeed> seed = GetMnemonicSeed();
    if (!seed.has_value())
        return false;
    const RawHDSeed raw = seed.value().RawSeed();
    return key.Seed() == DerivePQSeed(raw.data(), raw.size(), key.Scheme(), key.Index());
}

bool CWallet::SeedPQIssued(uint8_t scheme)
{
    AssertLockHeld(cs_wallet);
    if (mapPQIssued.count(scheme))
        return true;
    if (IsLocked())
        return false;
    // A wallet without the "pqissued" record predates the lookahead: continue one past the highest index of a
    // key of this wallet's own seed it holds (never reissue index 0; ignore an imported key's foreign index).
    // Quantum review F-1 (ycash-dd 90f175ca1); before it 6.20.0 started such a wallet at 0.
    uint32_t next = 0;
    for (const CPQKeyID& id : GetPQKeys()) {
        CPQKey key;
        if (id.scheme != scheme || !GetPQKey(id, key) || !IsOwnPQKey(key))
            continue;
        if (key.Index() + 1 > next) next = key.Index() + 1;
    }
    if (IsLocked())
        return false;   // locked during the loop: the next unlock writes the record
    return SetPQIssued(scheme, next);
}

uint32_t CWallet::PQIssued(uint8_t scheme) const
{
    AssertLockHeld(cs_wallet);
    // A wallet without the "pqissued" record predates the lookahead: every key it holds was issued, so the next
    // index is one past the highest held (mapPQNextIndex), and a new wallet starts at 0. (SeedPQIssued writes
    // the record from the wallet's own keys once it is unlocked; this is the locked wallet's answer.)
    auto it = mapPQIssued.find(scheme);
    if (it != mapPQIssued.end())
        return it->second;
    auto held = mapPQNextIndex.find(scheme);
    return held != mapPQNextIndex.end() ? held->second : 0;
}

bool CWallet::SetPQIssued(uint8_t scheme, uint32_t next)
{
    AssertLockHeld(cs_wallet);
    if (fFileBacked && !CWalletDB(strWalletFile).WritePQIssued(scheme, next))
        return false;
    mapPQIssued[scheme] = next;
    return true;
}

bool CWallet::LoadPQIssued(uint8_t scheme, uint32_t next)
{
    AssertLockHeld(cs_wallet);
    mapPQIssued[scheme] = next;
    return true;
}

void CWallet::TopUpPQKeys(std::optional<uint8_t> only)
{
    LOCK(cs_wallet);
    if (IsLocked())
        return;
    const std::optional<MnemonicSeed> seed = GetMnemonicSeed();
    if (!seed.has_value())
        return;
    const RawHDSeed raw = seed.value().RawSeed();
    // The (scheme, index) pairs held now (readable while locked; here the wallet is unlocked anyway).
    std::set<std::pair<uint8_t, uint32_t>> held;
    for (const CPQKeyID& id : GetPQKeys()) {
        std::vector<unsigned char> pk;
        uint32_t index;
        if (GetPQKeyInfo(id, pk, index) && index != CPQKey::PQ_INDEX_NONE) held.insert(std::make_pair(id.scheme, index));
    }
    for (uint8_t scheme : {pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512}) {
        if (only.has_value() && only.value() != scheme)
            continue;
        if (!SeedPQIssued(scheme)) {   // no lookahead without the record: its keys would later count as issued
            LogPrintf("TopUpPQKeys: cannot write the issued index of post-quantum scheme %d\n", (int)scheme);
            return;
        }
        const uint32_t issued = PQIssued(scheme);
        const uint32_t end = issued > CPQKey::PQ_INDEX_NONE - PQ_KEY_LOOKAHEAD ? CPQKey::PQ_INDEX_NONE : issued + PQ_KEY_LOOKAHEAD;
        for (uint32_t index = issued; index < end; index++) {
            if (held.count(std::make_pair(scheme, index)))
                continue;
            CPQKey key;
            if (!key.Set(scheme, DerivePQSeed(raw.data(), raw.size(), scheme, index), index) || !AddPQKeyWithTime(key, GetTime())) {
                LogPrintf("TopUpPQKeys: cannot derive or store post-quantum key %d:%u\n", (int)scheme, index);
                return;
            }
            nKeyLookaheadGrowth++;   // beta2: ScanForWalletTransactions re-checks earlier blocks for the new key
        }
    }
    // Scheme 3 keys are pqkey2 records of their own chain (00-integration.md §2.6), not this derivation.
    if (pq::BonsaiBuilt() && (!only.has_value() || only.value() == pq::SCHEME_BONSAI))
        TopUpPQBonsaiKeys(*this);
    // Co-signer keys of Falcon multisig: pqkey2 records (role 1) of their own derivation (wallet/pqmultisig.h).
    if (!only.has_value())
        TopUpPQCosignerKeys(*this);
}

void CWallet::MarkPQKeyUsed(const CPQKeyID& id)
{
    AssertLockHeld(cs_wallet);
    // A pqkey2 key (00-integration.md §2.6) has a chain of its own: a co-signer key never moves the receive counter,
    // a Bonsai key moves the Bonsai look-ahead.
    CPQKey2Meta meta;
    if (GetPQKey2Meta(id, meta)) {
        if (meta.role == PQKEY2_ROLE_OWN && id.scheme == pq::SCHEME_BONSAI && pq::BonsaiBuilt())
            NotePQBonsaiKeyUsed(*this, id);
        if (meta.role == PQKEY2_ROLE_COSIGNER)
            NotePQCosignerKeyUsed(*this, id);   // moves the co-signer counter, never the receive counter
        return;
    }
    std::vector<unsigned char> pk;
    uint32_t index;
    // index + 1 must stay a real index (never PQ_INDEX_NONE, which would stop GetNewPQKey for good)
    if (!GetPQKeyInfo(id, pk, index) || index >= CPQKey::PQ_INDEX_NONE - 1)
        return;
    if (index < PQIssued(id.scheme))
        return;
    // Only a key of this wallet's own seed moves the index (quantum review F-1): a key from another seed
    // says nothing about this seed's keys. importwallet stores such a key with PQ_INDEX_NONE; the check here
    // also covers a foreign key a wallet stored with its index before that rule, whenever the wallet can read
    // the secret. A locked wallet trusts the stored index (its keys come from its own derivation or an import
    // made while unlocked).
    // The lock state is read again after the reads. The timer of walletpassphrase locks without cs_wallet;
    // unlocking needs cs_wallet, held here.
    if (!IsLocked()) {
        CPQKey key;
        if ((!GetPQKey(id, key) || !IsOwnPQKey(key)) && !IsLocked())
            return;
    }
    if (!SetPQIssued(id.scheme, index + 1)) {
        // The key is paid: never issue it again, also when the file did not take the index (the load marks it again).
        LogPrintf("MarkPQKeyUsed: error: writing the issued index of post-quantum scheme %d failed\n", (int)id.scheme);
        mapPQIssued[id.scheme] = index + 1;
    }
    TopUpPQKeys(id.scheme);   // a locked wallet tops up at walletpassphrase
}

void CWallet::NotePQKeysUsed(const CTransaction& tx)
{
    AssertLockHeld(cs_wallet);
    for (const CTxOut& out : tx.vout) {
        txnouttype type;
        std::vector<std::vector<unsigned char>> sol;
        if (!Solver(out.scriptPubKey, type, sol))
            continue;
        std::optional<CPQKeyID> id;
        if (type == TX_PQPKH) {
            id = CPQKeyID(sol[0][0], uint256(sol[1]));
        } else if (type == TX_VAULT) {
            vault::VaultParams vp;
            if (vault::ParseVault(out.scriptPubKey, vp)) id = vp.owner;
        } else if (type == TX_VAULT_INTENT) {
            vault::IntentParams ip;
            if (vault::ParseIntent(out.scriptPubKey, ip)) id = ip.owner;
        } else if (type == TX_PQCHANNEL) {
            PQChannelParams cp;
            if (MatchPQChannel(out.scriptPubKey, cp)) id = cp.client;
        }
        if (id.has_value() && HavePQKey(id.value())) {
            MarkPQKeyUsed(id.value());
            if (type != TX_PQPKH) pqOwnerKeysSeen.insert(id.value());
            // Beta2: a key of this wallet paid by a TX_PQPKH output is filed in the address book when it is not yet
            // (a seed-only restore re-finds its keys by this rescan, with no address book), as getnewaddress files
            // it, so its receipts are receipts on the restored wallet as on the original, never change (IsChange).
            // A vault, intent or channel owner key stays out, as vault_getnewowner leaves it, also when someone pays
            // a TX_PQPKH output to it (its hash is public in the vault script; review m8): such a payment is still
            // the wallet's, counted in the balances and listed by listreceivedbyaddress (under "") and as a receipt
            // by listtransactions, which need no address-book entry for a payment from outside.
            // -regtestskippqfiling (regtest only) leaves the keys unfiled, as wallets before beta2 did (the load
            // test of FilePaidPQKeys).
            if (type == TX_PQPKH && !pqOwnerKeysSeen.count(id.value()) && !mapAddressBook.count(CTxDestination(id.value())) &&
                !(Params().NetworkIDString() == "regtest" && GetBoolArg("-regtestskippqfiling", false)))
                SetAddressBook(id.value(), "", "receive");
        }
    }
}

void CWallet::FilePaidPQKeys()
{
    AssertLockHeld(cs_wallet);
    std::vector<const CWalletTx*> ordered;
    for (const std::pair<const uint256, CWalletTx>& item : mapWallet) ordered.push_back(&item.second);
    std::sort(ordered.begin(), ordered.end(), [](const CWalletTx* a, const CWalletTx* b) { return a->nOrderPos < b->nOrderPos; });
    for (const CWalletTx* wtx : ordered) NotePQKeysUsed(*wtx);
}

bool CWallet::AddPQKey(const CPQKey& key)
{
    return AddPQKeyWithTime(key, GetTime());
}

bool CWallet::AddPQKeyWithTime(const CPQKey& key, int64_t nCreateTime)
{
    LOCK(cs_wallet);
    if (!key.IsValid())
        return false;
    mapPQKeyCreateTime[key.GetID()] = nCreateTime;
    if (fFileBacked && !IsCrypted()) {
        CPQKeyRecord rec;
        rec.index = key.Index();
        rec.pk = key.PubKey();
        rec.secret = key.Seed();
        rec.nCreateTime = nCreateTime;
        if (!CWalletDB(strWalletFile).WritePQKey(key.GetID(), rec))
            return false;
    }
    if (!CCryptoKeyStore::AddPQKey(key))     // encrypted: calls AddCryptedPQKey, which writes "cpqkey"
        return false;
    if (nCreateTime && (!nTimeFirstKey || nCreateTime < nTimeFirstKey))
        nTimeFirstKey = nCreateTime;
    // Beta2 (review L-6 / LOW-3): an output already in the wallet may pay this key (a lookahead top-up adds keys a
    // transaction in the wallet already paid); its cached credit was computed without it.
    MarkDirty();
    NotePQIndex(mapPQNextIndex, key.Scheme(), key.Index());
    return true;
}

bool CWallet::AddCryptedPQKey(const CPQKeyID& id, const CCryptedPQKey& crypted)
{
    if (fFileBacked) {
        LOCK(cs_wallet);
        CPQKeyRecord rec;
        rec.index = crypted.index;
        rec.pk = crypted.pk;
        rec.secret.assign(crypted.cryptedSeed.begin(), crypted.cryptedSeed.end());
        rec.nCreateTime = mapPQKeyCreateTime.count(id) ? mapPQKeyCreateTime[id] : 0;
        if (!(pwalletdbEncryption ? pwalletdbEncryption->WriteCryptedPQKey(id, rec)
                                  : CWalletDB(strWalletFile).WriteCryptedPQKey(id, rec)))
            return false;
    }
    return CCryptoKeyStore::AddCryptedPQKey(id, crypted);
}

bool CWallet::LoadPQKey(const CPQKey& key, int64_t nCreateTime)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::AddPQKey(key))
        return false;
    mapPQKeyCreateTime[key.GetID()] = nCreateTime;
    NotePQIndex(mapPQNextIndex, key.Scheme(), key.Index());
    if (nCreateTime && (!nTimeFirstKey || nCreateTime < nTimeFirstKey))
        nTimeFirstKey = nCreateTime;
    return true;
}

bool CWallet::LoadCryptedPQKey(const CPQKeyID& id, const CCryptedPQKey& crypted, int64_t nCreateTime)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::AddCryptedPQKey(id, crypted))
        return false;
    mapPQKeyCreateTime[id] = nCreateTime;
    NotePQIndex(mapPQNextIndex, id.scheme, crypted.index);
    if (nCreateTime && (!nTimeFirstKey || nCreateTime < nTimeFirstKey))
        nTimeFirstKey = nCreateTime;
    return true;
}

// ---- pqkey2 / cpqkey2, pqmultisig, pqsigcount (beta7 00-integration.md §2.6, IN-8) ----

static CPQKey2Record PQKey2RecordOf(const CPQKey2Meta& meta, int64_t nCreateTime)
{
    CPQKey2Record rec;
    rec.role = meta.role;
    rec.mode = meta.mode;
    rec.index = meta.index;
    rec.pk = meta.pk;
    rec.nCreateTime = nCreateTime;
    return rec;
}

bool CWallet::AddPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed, int64_t nCreateTime)
{
    LOCK(cs_wallet);
    if (!CheckPQKey2Seed(id, meta, seed))
        return false;
    mapPQKeyCreateTime[id] = nCreateTime;   // before the store: an encrypted store writes "cpqkey2" with it
    if (!CCryptoKeyStore::AddPQKey2(id, meta, seed))   // encrypted: AddCryptedPQKey2 writes "cpqkey2"
        return false;
    if (nCreateTime && (!nTimeFirstKey || nCreateTime < nTimeFirstKey))
        nTimeFirstKey = nCreateTime;
    MarkDirty();   // an output already in the wallet may pay this key
    if (!fFileBacked || IsCrypted())
        return true;
    CPQKey2Record rec = PQKey2RecordOf(meta, nCreateTime);
    rec.secret = seed;
    return CWalletDB(strWalletFile).WritePQKey2(id, rec);
}

bool CWallet::AddCryptedPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const std::vector<unsigned char>& cryptedSeed)
{
    if (!CCryptoKeyStore::AddCryptedPQKey2(id, meta, cryptedSeed))
        return false;
    if (!fFileBacked)
        return true;
    LOCK(cs_wallet);
    CPQKey2Record rec = PQKey2RecordOf(meta, mapPQKeyCreateTime.count(id) ? mapPQKeyCreateTime[id] : 0);
    rec.secret.assign(cryptedSeed.begin(), cryptedSeed.end());
    if (pwalletdbEncryption)
        return pwalletdbEncryption->WriteCryptedPQKey2(id, rec);
    return CWalletDB(strWalletFile).WriteCryptedPQKey2(id, rec);
}

bool CWallet::LoadPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed, int64_t nCreateTime)
{
    AssertLockHeld(cs_wallet);
    if (!CheckPQKey2Seed(id, meta, seed) || !LoadPlainPQKey2(id, meta, seed))
        return false;
    mapPQKeyCreateTime[id] = nCreateTime;   // no NotePQIndex: never the ordinary counter
    if (nCreateTime && (!nTimeFirstKey || nCreateTime < nTimeFirstKey))
        nTimeFirstKey = nCreateTime;
    return true;
}

bool CWallet::LoadCryptedPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const std::vector<unsigned char>& cryptedSeed, int64_t nCreateTime)
{
    AssertLockHeld(cs_wallet);
    // The seed is checked at the first unlock (CCryptoKeyStore::Unlock); here the public key must name the id.
    if (meta.pk.size() != pq::PubKeySize(id.scheme) || pq::KeyHash(id.scheme, meta.pk) != id.hash ||
        !CCryptoKeyStore::LoadCryptedPQKey2(id, meta, cryptedSeed))
        return false;
    mapPQKeyCreateTime[id] = nCreateTime;
    if (nCreateTime && (!nTimeFirstKey || nCreateTime < nTimeFirstKey))
        nTimeFirstKey = nCreateTime;
    return true;
}

/**
 * The form of a multisig policy, k || n || keyHash_1 .. keyHash_n with 1 <= k <= n <= 16 and the hashes strictly
 * ascending, and its hash SHA256("YcashPQMultisig1" || 0x02 || policy): the rules of ParsePQMultisigPolicy and
 * PQMultisigPolicyHash (script/pqmultisig.cpp, falcon-multisig.md §3.2), written again here so that the wallet does
 * not link the consensus object (the test binary test_pq_hooks replaces that object's switches).
 * src/test/pq_wallet_records_tests.cpp compares both with the consensus functions.
 */
static bool IsWellFormedPQMultisigPolicy(const std::vector<unsigned char>& policy)
{
    if (policy.size() < 2) return false;
    const size_t k = policy[0], n = policy[1];
    if (k < 1 || k > n || n > MAX_PQ_MULTISIG_KEYS || policy.size() != 2 + 32 * n) return false;
    for (size_t i = 1; i < n; i++) {
        const unsigned char* a = &policy[2 + 32 * (i - 1)];
        const unsigned char* b = &policy[2 + 32 * i];
        if (!std::lexicographical_compare(a, a + 32, b, b + 32)) return false;   // strictly ascending
    }
    return true;
}

static uint256 WalletPQMultisigPolicyHash(const std::vector<unsigned char>& policy)
{
    static const unsigned char TAG[] = {'Y', 'c', 'a', 's', 'h', 'P', 'Q', 'M', 'u', 'l', 't', 'i', 's', 'i', 'g', '1', pq::SCHEME_FN_DSA_512};
    uint256 hash;
    CSHA256().Write(TAG, sizeof(TAG)).Write(policy.data(), policy.size()).Finalize(hash.begin());
    return hash;
}

uint32_t CWallet::PQCosignerNext() const
{
    uint32_t next = 0;
    for (const CPQKeyID& id : GetPQKey2s(PQKEY2_ROLE_COSIGNER)) {
        CPQKey2Meta meta;
        if (GetPQKey2Meta(id, meta) && meta.index != CPQKey::PQ_INDEX_NONE && meta.index + 1 > next)
            next = meta.index + 1;
    }
    return next;
}

bool CWallet::AddPQMultisigPolicy(const CPQMultisigRecord& rec)
{
    LOCK(cs_wallet);
    if (!IsWellFormedPQMultisigPolicy(rec.policy))
        return false;
    const uint256 hash = WalletPQMultisigPolicyHash(rec.policy);
    if (fFileBacked && !CWalletDB(strWalletFile).WritePQMultisig(hash, rec))
        return false;
    mapPQMultisig[hash] = rec;
    return true;
}

bool CWallet::LoadPQMultisigPolicy(const uint256& policyHash, const CPQMultisigRecord& rec)
{
    AssertLockHeld(cs_wallet);
    if (!IsWellFormedPQMultisigPolicy(rec.policy) || WalletPQMultisigPolicyHash(rec.policy) != policyHash)
        return false;
    mapPQMultisig[policyHash] = rec;
    return true;
}

bool CWallet::SetPQSigCount(const CPQKeyID& id, const CPQSigCountRecord& rec)
{
    LOCK(cs_wallet);
    if (fFileBacked) {
        CWalletDB walletdb(strWalletFile, "r+", true);   // flushed when it closes, before this returns
        if (!walletdb.WritePQSigCount(id, rec))
            return false;
    }
    mapPQSigCount[id] = rec;
    return true;
}

void CWallet::LoadPQSigCount(const CPQKeyID& id, const CPQSigCountRecord& rec)
{
    AssertLockHeld(cs_wallet);
    mapPQSigCount[id] = rec;
}

libzcash::transparent::AccountKey CWallet::GetLegacyAccountKey() const {
    auto seedOpt = GetMnemonicSeed();
    if (!seedOpt.has_value()) {
        throw std::runtime_error(IsLocked() ?
                "Error: Please enter the wallet passphrase with walletpassphrase first." :
                "CWallet::GenerateNewKey(): Wallet does not have a mnemonic seed.");
    }
    auto seed = seedOpt.value();

    // All mnemonic seeds are checked at construction to ensure that we can obtain
    // a valid spending key for the account ZCASH_LEGACY_ACCOUNT;
    // therefore, the `value()` call here is safe.
    return transparent::AccountKey::ForAccount(
            seed,
            BIP44CoinType(),
            ZCASH_LEGACY_ACCOUNT).value();
}


std::pair<UnifiedFullViewingKey, libzcash::AccountId> CWallet::GenerateNewUnifiedSpendingKey() {
    AssertLockHeld(cs_wallet);

    if (!mnemonicHDChain.has_value()) {
        throw std::runtime_error(
                "CWallet::GenerateNewUnifiedSpendingKey(): Wallet is missing mnemonic seed metadata.");
    }

    CHDChain& hdChain = mnemonicHDChain.value();
    while (true) {
        auto accountId = hdChain.GetAccountCounter();
        auto generated = GenerateUnifiedSpendingKeyForAccount(accountId);
        auto account = hdChain.IncrementAccountCounter();
        if (!account.has_value()) {
            throw std::runtime_error(
                    "CWallet::GenerateNewUnifiedSpendingKey(): Already generated the maximum number of accounts (2^31 - 2) for this wallet's mnemonic phrase. Congratulations, you need to create a new wallet!");
        }

        if (generated.has_value()) {
            // Update the persisted chain information
            if (fFileBacked && !CWalletDB(strWalletFile).WriteMnemonicHDChain(hdChain)) {
                throw std::runtime_error(
                        "CWallet::GenerateNewUnifiedSpendingKey(): Writing HD chain model failed");
            }

            return std::make_pair(generated.value().ToFullViewingKey(), accountId);
        }
    }
}

std::optional<libzcash::ZcashdUnifiedSpendingKey>
        CWallet::GenerateUnifiedSpendingKeyForAccount(libzcash::AccountId accountId) {
    AssertLockHeld(cs_wallet); // mapUnifiedAccountKeys

    auto seed = GetMnemonicSeed();
    if (!seed.has_value()) {
        throw std::runtime_error(std::string(__func__) + ": Wallet has no mnemonic HD seed.");
    }

    auto usk = ZcashdUnifiedSpendingKey::ForAccount(seed.value(), BIP44CoinType(), accountId);
    if (usk.has_value()) {
        auto ufvk = usk.value().ToFullViewingKey();
        auto ufvkid = ufvk.GetKeyID(Params());

        ZcashdUnifiedAccountMetadata skmeta(seed.value().Fingerprint(), BIP44CoinType(), accountId, ufvkid);

        // We don't store the spending key directly; instead, we store each of
        // the spending key's components, in order to not violate invariants
        // with respect to the encryption of the wallet. We store each
        // component in the appropriate wallet subsystem, and store the
        // metadata that can be used to re-derive the spending key along with
        // the fingerprint of the associated full viewing key.

        // Set up the bidirectional maps between the account ID and the UFVK ID.
        auto metaKey = std::make_pair(skmeta.GetSeedFingerprint(), skmeta.GetAccountId());
        const auto [it, is_new_key] = mapUnifiedAccountKeys.insert({metaKey, skmeta.GetKeyID()});
        if (!is_new_key) {
            // key was already present, so just return the USK.
            return usk.value();
        }

        // We set up the UFVKAddressMetadata with the correct account ID (so we identify
        // the UFVK as corresponding to this account) and empty receivers data (as we
        // haven't generated any addresses yet). We don't need to persist this directly,
        // because we persist skmeta below, and mapUfvkAddressMetadata is populated in
        // LoadUnifiedAccountMetadata().
        mapUfvkAddressMetadata.insert({ufvkid, UFVKAddressMetadata(accountId)});

        // We do not explicitly add any transparent component to the keystore;
        // the secret keys that we need to store are the child spending keys
        // that are produced whenever we create a transparent address.

        // Create the function that we'll use to add Sapling keys
        // to the wallet.
        auto addSaplingKey = AddSpendingKeyToWallet(
            this, Params().GetConsensus(), GetTime(),
            libzcash::Zip32AccountKeyPath(BIP44CoinType(), accountId),
            skmeta.GetSeedFingerprint().GetHex(), true, false
        );

        // Add the Sapling spending key to the wallet
        auto saplingEsk = usk.value().GetSaplingKey();
        if (addSaplingKey(saplingEsk) == KeyNotAdded) {
            // If adding the Sapling key to the wallet failed, abort the process.
            throw std::runtime_error("CWalletDB::GenerateUnifiedSpendingKeyForAccount(): Unable to add Sapling spending key to the wallet.");
        }

        // Add the Sapling change spending key to the wallet
        auto saplingChangeEsk = saplingEsk.DeriveInternalKey();
        if (addSaplingKey(saplingChangeEsk) == KeyNotAdded) {
            // If adding the Sapling change key to the wallet failed, abort the process.
            throw std::runtime_error("CWalletDB::GenerateUnifiedSpendingKeyForAccount(): Unable to add Sapling change key to the wallet.");
        }

        // Associate the Sapling default change address with its IVK. We do this
        // here because there is only ever a single Sapling change receiver, and
        // it is never exposed to the user. External Sapling receivers are added
        // when the user calls z_getaddressforaccount.
        auto saplingXFVK = saplingEsk.ToXFVK();
        if (!AddSaplingPaymentAddress(saplingXFVK.GetChangeIVK(), saplingXFVK.GetChangeAddress())) {
            throw std::runtime_error("CWallet::GenerateUnifiedSpendingKeyForAccount(): Failed to add Sapling change address to the wallet.");
        };

        // Add Orchard spending key to the wallet
        auto orchardSk = usk.value().GetOrchardKey();
        orchardWallet.AddSpendingKey(orchardSk);

        // Associate the Orchard default change address with its IVK. We do this
        // here because there is only ever a single Orchard change receiver, and
        // it is never exposed to the user. External Orchard receivers are added
        // when the user calls z_getaddressforaccount.
        auto orchardInternalFvk = orchardSk.ToFullViewingKey().ToInternalIncomingViewingKey();
        if (!AddOrchardRawAddress(orchardInternalFvk, orchardInternalFvk.Address(0))) {
            throw std::runtime_error("CWallet::GenerateUnifiedSpendingKeyForAccount(): Failed to add Orchard change address to the wallet.");
        };

        auto zufvk = ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(Params(), ufvk);
        if (!CCryptoKeyStore::AddUnifiedFullViewingKey(zufvk)) {
            throw std::runtime_error("CWalletDB::GenerateUnifiedSpendingKeyForAccount(): Failed to add UFVK to the keystore.");
        }

        if (fFileBacked) {
            auto walletdb = CWalletDB(strWalletFile);
            if (!( walletdb.WriteUnifiedFullViewingKey(ufvk) &&
                   walletdb.WriteUnifiedAccountMetadata(skmeta)
                 )) {
                throw std::runtime_error("CWalletDB::GenerateUnifiedSpendingKeyForAccount(): walletdb write failed.");
            }
        }

        return usk;
    } else {
        return std::nullopt;
    }
}

bool CWallet::AddUnifiedFullViewingKey(const libzcash::UnifiedFullViewingKey &ufvk)
{
    AssertLockHeld(cs_wallet);

    auto zufvk = ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(Params(), ufvk);
    auto keyId = ufvk.GetKeyID(Params());
    if (!CCryptoKeyStore::AddUnifiedFullViewingKey(zufvk)) {
        return false;
    }

    if (!fFileBacked) {
        return true;
    }

    return CWalletDB(strWalletFile).WriteUnifiedFullViewingKey(ufvk);
}

std::optional<ZcashdUnifiedFullViewingKey> CWallet::GetUnifiedFullViewingKeyByAccount(libzcash::AccountId accountId) const {
    if (!mnemonicHDChain.has_value()) {
        throw std::runtime_error(
                "CWallet::GetUnifiedFullViewingKeyByAccount(): Wallet is missing mnemonic seed metadata.");
    }

    auto seedfp = mnemonicHDChain.value().GetSeedFingerprint();
    auto entry = mapUnifiedAccountKeys.find(std::make_pair(seedfp, accountId));
    if (entry != mapUnifiedAccountKeys.end()) {
        return CCryptoKeyStore::GetUnifiedFullViewingKey(entry->second);
    } else {
        return std::nullopt;
    }
}

WalletUAGenerationResult ToWalletUAGenerationResult(UnifiedAddressGenerationResult result) {
    return examine(result, match {
        [](const UnifiedAddressGenerationError& err) {
            return WalletUAGenerationResult(err);
        },
        [](const std::pair<UnifiedAddress, diversifier_index_t>& addrPair) {
            return WalletUAGenerationResult(addrPair);
        }
    });
}

WalletUAGenerationResult CWallet::GenerateUnifiedAddress(
    const libzcash::AccountId& accountId,
    const std::set<libzcash::ReceiverType>& receiverTypes,
    std::optional<libzcash::diversifier_index_t> j)
{
    bool searchDiversifiers = !j.has_value();
    if (!libzcash::HasShielded(receiverTypes)) {
        return UnifiedAddressGenerationError::ShieldedReceiverNotFound;
    }

    // The wallet must be unlocked in order to generate new transparent UA
    // receivers, because we need to be able to add the secret key for the
    // external child address at the diversifier index to the wallet's
    // transparent backend in order to be able to detect transactions as
    // ours rather than considering them as watch-only.
    bool hasTransparent = receiverTypes.find(ReceiverType::P2PKH) != receiverTypes.end();
    if (hasTransparent) {
        // A preemptive check to ensure that the user has not specified an
        // invalid transparent child index. If we search from a valid transparent
        // child index into invalid child index space.
        if (j.has_value() && !j.value().ToTransparentChildIndex().has_value()) {
            return UnifiedAddressGenerationError::InvalidTransparentChildIndex;
        }

        if (IsCrypted() || !GetMnemonicSeed().has_value()) {
            return WalletUAGenerationError::WalletEncrypted;
        }
    }

    auto ufvk = GetUnifiedFullViewingKeyByAccount(accountId);
    if (ufvk.has_value()) {
        auto ufvkid = ufvk.value().GetKeyID();

        // Check whether an address has already been generated for any provided
        // diversifier index. Return that address, or set the diversifier index
        // at which we'll begin searching for the next available diversified
        // address.
        auto metadata = mapUfvkAddressMetadata.find(ufvkid);
        if (metadata != mapUfvkAddressMetadata.end()) {
            if (j.has_value()) {
                auto receivers = metadata->second.GetReceivers(j.value());
                if (receivers.has_value()) {
                    // Ensure that the set of receiver types being requested is
                    // the same as the set of receiver types that was previously
                    // generated. If they match, simply return that address.
                    if (receivers.value() == receiverTypes) {
                        return ToWalletUAGenerationResult(ufvk.value().Address(j.value(), receiverTypes));
                    } else {
                        return WalletUAGenerationError::ExistingAddressMismatch;
                    }
                }
            } else {
                // Set the diversifier index to one greater than the last used
                // diversifier
                j = metadata->second.GetNextDiversifierIndex();
                if (!j.has_value()) {
                    return UnifiedAddressGenerationError::DiversifierSpaceExhausted;
                }
            }
        } else {
            // Begin searching from the zero diversifier index if we haven't
            // yet generated an address from the specified UFVK and no
            // diversifier index has been specified.
            if (!j.has_value()) {
                j = libzcash::diversifier_index_t(0);
            }
        }

        // Find a working diversifier and construct the associated address.
        // At this point, we know that `j` will contain a value.
        auto addressGenerationResult = searchDiversifiers ?
            ufvk.value().FindAddress(j.value(), receiverTypes) :
            ufvk.value().Address(j.value(), receiverTypes);

        if (std::holds_alternative<UnifiedAddressGenerationError>(addressGenerationResult)) {
            return std::get<UnifiedAddressGenerationError>(addressGenerationResult);
        }

        auto address = std::get<std::pair<UnifiedAddress, diversifier_index_t>>(addressGenerationResult);

        assert(mapUfvkAddressMetadata[ufvkid].SetReceivers(address.second, receiverTypes));
        if (hasTransparent) {
            // We must construct and add the transparent spending key associated
            // with the external and internal transparent child addresses to the
            // transparent keystore. This call to `value` will succeed because
            // this key must have been previously generated.
            auto usk = GenerateUnifiedSpendingKeyForAccount(accountId).value();
            auto accountKey = usk.GetTransparentKey();
            // this .value is known to be safe from the earlier check
            auto childIndex = address.second.ToTransparentChildIndex().value();
            auto externalKey = accountKey.DeriveExternalSpendingKey(childIndex);

            if (!externalKey.has_value()) {
                return UnifiedAddressGenerationError::NoAddressForDiversifier;
            }

            AddTransparentSecretKey(
                mnemonicHDChain.value().GetSeedFingerprint(),
                externalKey.value(),
                transparent::AccountKey::KeyPath(BIP44CoinType(), accountId, true, childIndex)
            );

            // We do not add the change address for the transparent key, because
            // we do not send transparent change when using unified accounts.

            // Writing this data is handled by `CWalletDB::WriteUnifiedAddressMetadata` below.
            assert(
                CCryptoKeyStore::AddTransparentReceiverForUnifiedAddress(
                    ufvkid, address.second, address.first
                )
            );
        }

        // If the address has a Sapling component, add an association between
        // that address and the Sapling IVK corresponding to the ufvk
        auto hasSapling = receiverTypes.find(ReceiverType::Sapling) != receiverTypes.end();
        if (hasSapling) {
            auto dfvk = ufvk.value().GetSaplingKey();
            auto saplingAddress = address.first.GetSaplingReceiver();
            assert (dfvk.has_value() && saplingAddress.has_value());

            AddSaplingPaymentAddress(dfvk.value().ToIncomingViewingKey(), saplingAddress.value());
        }

        // If the address has an Orchard component, add an association between
        // that address and the Orchard IVK corresponding to the ufvk
        auto hasOrchard = receiverTypes.find(ReceiverType::Orchard) != receiverTypes.end();
        if (hasOrchard) {
            auto fvk = ufvk.value().GetOrchardKey();
            auto orchardReceiver = address.first.GetOrchardReceiver();
            assert (fvk.has_value() && orchardReceiver.has_value());

            AddOrchardRawAddress(fvk.value().ToIncomingViewingKey(), orchardReceiver.value());
        }

        // Save the metadata for the generated address so that we can re-derive
        // it in the future.
        ZcashdUnifiedAddressMetadata addrmeta(ufvkid, address.second, receiverTypes);
        if (fFileBacked && !CWalletDB(strWalletFile).WriteUnifiedAddressMetadata(addrmeta)) {
            throw std::runtime_error(
                    "CWallet::AddUnifiedAddress(): Writing unified address metadata failed");
        }

        return address;
    } else {
        return WalletUAGenerationError::NoSuchAccount;
    }
}

bool CWallet::LoadUnifiedFullViewingKey(const libzcash::UnifiedFullViewingKey &key)
{
    return CCryptoKeyStore::AddUnifiedFullViewingKey(
        ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(Params(), key)
    );
}

bool CWallet::LoadUnifiedAccountMetadata(const ZcashdUnifiedAccountMetadata &skmeta)
{
    AssertLockHeld(cs_wallet); // mapUnifiedAccountKeys
    auto metaKey = std::make_pair(skmeta.GetSeedFingerprint(), skmeta.GetAccountId());
    mapUnifiedAccountKeys.insert({metaKey, skmeta.GetKeyID()});
    return mapUfvkAddressMetadata[skmeta.GetKeyID()].SetAccountId(skmeta.GetAccountId());
}

bool CWallet::LoadUnifiedAddressMetadata(const ZcashdUnifiedAddressMetadata &addrmeta)
{
    AssertLockHeld(cs_wallet);

    return mapUfvkAddressMetadata[addrmeta.GetKeyID()].SetReceivers(
                addrmeta.GetDiversifierIndex(),
                addrmeta.GetReceiverTypes());
}

std::pair<PaymentAddress, RecipientType> CWallet::GetPaymentAddressForRecipient(
        const uint256& txid,
        const libzcash::RecipientAddress& recipient) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    auto self = this;

    int nHeight = chainActive.Height();
    auto wtxPtr = mapWallet.find(txid);
    if (wtxPtr != mapWallet.end()) {
        const CBlockIndex* pTxIndex{nullptr};
        if (wtxPtr->second.GetDepthInMainChain(pTxIndex, std::nullopt) > 0) {
            nHeight = pTxIndex->nHeight;
        }
    }

    auto ufvk = self->GetUFVKForReceiver(RecipientAddressToReceiver(recipient));
    std::pair<PaymentAddress, RecipientType> defaultAddress = examine(recipient, match {
        [&](const CKeyID& addr) {
            auto ua = self->FindUnifiedAddressByReceiver(addr);
            if (ua.has_value()) {
                // we do not generate unified addresses for change keys
                return std::make_pair(PaymentAddress{ua.value()}, RecipientType::WalletExternalAddress);
            }

            // If it's in the address book, it's a legacy external address
            if (mapAddressBook.count(addr)) {
                return std::make_pair(PaymentAddress{addr}, RecipientType::WalletExternalAddress);
            }

            if (::IsMine(*this, addr)) {
                // For keys that are ours, check if they are legacy change keys. Anything that has an
                // internal BIP-44 keypath is a post-mnemonic internal address.
                auto keyMeta = mapKeyMetadata.find(addr);
                if (keyMeta == mapKeyMetadata.end() || keyMeta->second.hdKeypath == "") {
                    return std::make_pair(PaymentAddress{addr}, RecipientType::LegacyChangeAddress);
                } else if (IsInternalKeyPath(44, BIP44CoinType(), keyMeta->second.hdKeypath)) {
                    return std::make_pair(PaymentAddress{addr}, RecipientType::WalletInternalAddress);
                } else {
                    return std::make_pair(PaymentAddress{addr}, RecipientType::WalletExternalAddress);
                }
            }

            // It really doesn't appear to be ours, so treat it as a counterparty address.
            return std::make_pair(PaymentAddress{addr}, RecipientType::CounterpartyAddress);
        },
        [&](const CScriptID& addr) {
            auto ua = self->FindUnifiedAddressByReceiver(addr);
            if (ua.has_value()) {
                return std::make_pair(PaymentAddress{ua.value()}, RecipientType::WalletExternalAddress);
            } else if (HaveCScript(addr)) {
                // we never generate internal p2sh addresses, so all are wallet external
                return std::make_pair(PaymentAddress{addr}, RecipientType::WalletExternalAddress);
            }

            return std::make_pair(PaymentAddress{addr}, RecipientType::CounterpartyAddress);
        },
        [&](const SaplingPaymentAddress& addr) {
            auto ua = self->FindUnifiedAddressByReceiver(addr);
            if (ua.has_value()) {
                // UAs are always external addresses
                return std::make_pair(PaymentAddress{ua.value()}, RecipientType::WalletExternalAddress);
            }

            if (ufvk.has_value() && ufvk->GetSaplingKey().has_value()) {
                auto saplingKey = ufvk->GetSaplingKey().value();
                auto j = saplingKey.DecryptDiversifier(addr);
                if (j.has_value()) {
                    // external addresses correspond to UAs.
                    if (j.value().second) {
                        // std::get is safe here because we know we have a valid Sapling diversifier index
                        auto defaultUA = std::get<std::pair<UnifiedAddress, diversifier_index_t>>(
                                ufvk->Address(j.value().first, CWallet::DefaultReceiverTypes(nHeight)));
                        return std::make_pair(PaymentAddress{defaultUA.first}, RecipientType::WalletExternalAddress);
                    } else {
                        return std::make_pair(PaymentAddress{addr}, RecipientType::WalletInternalAddress);
                    }
                }
            }

            // legacy Sapling keys that we recognize are all external addresses
            libzcash::SaplingIncomingViewingKey ivk;
            if (GetSaplingIncomingViewingKey(addr, ivk)) {
                return std::make_pair(PaymentAddress{addr}, RecipientType::WalletExternalAddress);
            }

            // We don't produce internal change addresses for legacy Sapling
            // addresses, so this must be a counterparty address
            return std::make_pair(PaymentAddress{addr}, RecipientType::CounterpartyAddress);
        },
        [&](const OrchardRawAddress& addr) {
            auto ua = self->FindUnifiedAddressByReceiver(addr);
            if (ua.has_value()) {
                // UAs are always external addresses
                return std::make_pair(PaymentAddress{ua.value()}, RecipientType::WalletExternalAddress);
            } else if (ufvk.has_value() && ufvk->GetOrchardKey().has_value()) {
                auto orchardKey = ufvk->GetOrchardKey().value();
                auto j = orchardKey.DecryptDiversifier(addr);
                if (j.has_value()) {
                    if (j.value().second) {
                        // Attempt to reproduce the original unified address
                        auto genResult = ufvk->Address(j.value().first, CWallet::DefaultReceiverTypes(nHeight));
                        auto defaultUA = std::get_if<std::pair<UnifiedAddress, diversifier_index_t>>(&genResult);
                        if (defaultUA != nullptr) {
                            return std::make_pair(PaymentAddress{defaultUA->first}, RecipientType::WalletExternalAddress);
                        }
                    } else {
                        return std::make_pair(PaymentAddress{UnifiedAddress::ForSingleReceiver(addr)}, RecipientType::WalletInternalAddress);
                    }
                }
            }

            return std::make_pair(PaymentAddress{UnifiedAddress::ForSingleReceiver(addr)}, RecipientType::CounterpartyAddress);
        }
    });

    auto recipientsPtr = sendRecipients.find(txid);
    if (recipientsPtr == sendRecipients.end()) {
        // we haven't sent to this address, so look up internally what kind
        // it is & attempt to reproduce the address as the user originally
        // saw it.
        return defaultAddress;
    } else {
        // search the list of recipient mappings for one corresponding to
        // our recipient, and return the known UA if it exists; otherwise
        // just use the default.
        for (const auto& mapping : recipientsPtr->second) {
            if (mapping.address == recipient && mapping.ua.has_value()) {
                // use the recipient type from the default address, but ensure that we use
                // the cached address value to which we actually sent the funds
                return std::make_pair(PaymentAddress{mapping.ua.value()}, defaultAddress.second);
            }
        }
        return defaultAddress;
    }
}

bool CWallet::IsInternalRecipient(const libzcash::RecipientAddress& recipient) const
{
    auto self = this;
    return examine(recipient, match {
        [&](const CKeyID& addr) {
            // we never send transparent change when sending to or from a
            // unified address
            return false;
        },
        [&](const CScriptID& addr) {
            // we never use P2SH for change or shielding
            return false;
        },
        [&](const SaplingPaymentAddress& addr) {
            auto ufvk = self->GetUFVKForReceiver(addr);
            if (ufvk.has_value()) {
                auto changeAddr = ufvk->GetChangeAddress(SaplingChangeRequest());
                if (changeAddr.has_value()) {
                    return changeAddr.value() == recipient;
                }
            }
            return false;
        },
        [&](const OrchardRawAddress& addr) {
            auto ufvk = self->GetUFVKForReceiver(addr);
            if (ufvk.has_value()) {
                auto changeAddr = ufvk->GetChangeAddress(OrchardChangeRequest());
                if (changeAddr.has_value()) {
                    return changeAddr.value() == recipient;
                }
            }
            return false;
        }
    });
}

void CWallet::LoadRecipientMapping(const uint256& txid, const RecipientMapping& mapping) {
    sendRecipients[txid].push_back(mapping);
}

bool CWallet::LoadCaches()
{
    AssertLockHeld(cs_wallet);

    auto seed = GetMnemonicSeed();

    // Restore unified key metadata
    for (auto account = mapUnifiedAccountKeys.begin(); account != mapUnifiedAccountKeys.end(); ++account) {
        auto ufvkId = account->second;
        auto ufvk = GetUnifiedFullViewingKey(ufvkId);

        if (!seed.has_value()) {
            LogPrintf("%s: Error: Mnemonic seed was not loaded despite an account existing in the wallet.\n",
                __func__);
            return false;
        }

        if (ufvk.has_value()) {
            auto metadata = mapUfvkAddressMetadata.find(ufvkId);
            if (metadata != mapUfvkAddressMetadata.end()) {
                auto accountId = metadata->second.GetAccountId();
                if (!accountId.has_value()) {
                    LogPrintf("%s: Error: Address records exist for an account that was not loaded in the wallet.\n",
                        __func__);
                    return false;
                }
                auto usk = ZcashdUnifiedSpendingKey::ForAccount(seed.value(), BIP44CoinType(), accountId.value());
                if (!usk.has_value()) {
                    LogPrintf("%s: Error: Unable to generate a unified spending key for an account.\n",
                        __func__);
                    return false;
                }

                // add Orchard spending key to the orchard wallet
                {
                    auto orchardSk = usk.value().GetOrchardKey();
                    orchardWallet.AddSpendingKey(orchardSk);

                    // Associate the Orchard default change address with its IVK
                    auto orchardInternalIvk = orchardSk.ToFullViewingKey().ToInternalIncomingViewingKey();
                    if (!AddOrchardRawAddress(orchardInternalIvk, orchardInternalIvk.Address(0))) {
                        LogPrintf("%s: Error: Unable to generate a default internal address.\n",
                            __func__);
                        return false;
                    }
                }

                // restore unified addresses that have been previously generated to the
                // keystore
                for (const auto &[j, receiverTypes] : metadata->second.GetKnownReceiverSetsByDiversifierIndex()) {
                    bool restored = examine(ufvk.value().Address(j, receiverTypes), match {
                        [&](const UnifiedAddressGenerationError& err) {
                            LogPrintf("%s: Error: Unable to generate a unified address.\n",
                                __func__);
                            return false;
                        },
                        [&](const std::pair<UnifiedAddress, diversifier_index_t>& addr) {
                            // Associate the orchard address with our IVK, if there's
                            // an orchard receiver present in this address.
                            auto orchardFvk = ufvk.value().GetOrchardKey();
                            auto orchardReceiver = addr.first.GetOrchardReceiver();

                            if (orchardFvk.has_value() && orchardReceiver.has_value()) {
                                if (!AddOrchardRawAddress(orchardFvk.value().ToIncomingViewingKey(), orchardReceiver.value())) {
                                    LogPrintf("%s: Error: Unable to add Orchard address -> IVK mapping.\n",
                                        __func__);
                                    return false;
                                }
                            }

                            return CCryptoKeyStore::AddTransparentReceiverForUnifiedAddress(
                                    ufvkId, addr.second, addr.first);
                        }
                    });

                    // failure to restore the generated address is an error
                    if (!restored) return false;
                }
            } else {
                // Loaded an account, but didn't initialize
                // `mapUfvkAddressMetadata` for the corresponding viewing key.
                LogPrintf("%s: Error: UFVK address map not initialized despite an account existing.\n",
                    __func__);
                return false;
            }
        } else {
            LogPrintf("%s: Error: Unified viewing key missing for an account.\n",
                __func__);
            return false;
        }
    }

    // Sapling legacy addresses were not directly added to the keystore; instead,
    // the default address for each key was automatically added to the in-memory
    // keystore, but not persisted. Following the addition of unified addresses,
    // all addresses must be written to the wallet database explicitly.
    auto mnemonicSeed = GetMnemonicSeed();
    for (const auto& [saplingIvk, keyMeta] : mapSaplingZKeyMetadata) {
        // This condition only applies for keys derived from the legacy seed
        // or from imported keys.
        if (!mnemonicSeed.has_value() || keyMeta.seedFp != mnemonicSeed.value().Fingerprint()) {
            SaplingExtendedFullViewingKey extfvk;
            if (GetSaplingFullViewingKey(saplingIvk, extfvk)) {
                // only add the association with the default address if it
                // does not already exist
                auto defaultAddress = extfvk.DefaultAddress();
                if (!HaveSaplingIncomingViewingKey(defaultAddress)) {
                    // restore the address to the keystore and persist it so that
                    // the database state is consistent.
                    if (!AddSaplingPaymentAddress(saplingIvk, defaultAddress)) {
                        LogPrintf("%s: Error: Failed to write legacy Sapling payment address to the wallet database.\n",
                            __func__);
                        return false;
                    }
                }
            }
        }
    }

    // Restore decrypted Orchard notes.
    for (const auto& [_, walletTx] : mapWallet) {
        if (!walletTx.orchardTxMeta.empty()) {
            if (!orchardWallet.LoadWalletTx(walletTx, walletTx.orchardTxMeta)) {
                LogPrintf("%s: Error: Failed to decrypt previously decrypted notes for txid %s.\n",
                    __func__, walletTx.GetHash().GetHex());
                return false;
            }
        }
    }

    return true;
}

void CWallet::LoadKeyMetadata(const CPubKey &pubkey, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    if (meta.nCreateTime && (!nTimeFirstKey || meta.nCreateTime < nTimeFirstKey))
        nTimeFirstKey = meta.nCreateTime;

    mapKeyMetadata[pubkey.GetID()] = meta;
}

void CWallet::LoadZKeyMetadata(const SproutPaymentAddress &addr, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapSproutZKeyMetadata
    mapSproutZKeyMetadata[addr] = meta;
}

bool CWallet::LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret)
{
    return CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret);
}

bool CWallet::LoadCryptedZKey(const libzcash::SproutPaymentAddress &addr, const libzcash::ReceivingKey &rk, const std::vector<unsigned char> &vchCryptedSecret)
{
    return CCryptoKeyStore::AddCryptedSproutSpendingKey(addr, rk, vchCryptedSecret);
}

bool CWallet::LoadCryptedSaplingZKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk,
    const std::vector<unsigned char> &vchCryptedSecret)
{
     return CCryptoKeyStore::AddCryptedSaplingSpendingKey(extfvk, vchCryptedSecret);
}

void CWallet::LoadSaplingZKeyMetadata(const libzcash::SaplingIncomingViewingKey &ivk, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapSaplingZKeyMetadata
    mapSaplingZKeyMetadata[ivk] = meta;
}

bool CWallet::LoadSaplingZKey(const libzcash::SaplingExtendedSpendingKey &key)
{
    return CCryptoKeyStore::AddSaplingSpendingKey(key);
}

bool CWallet::LoadSaplingFullViewingKey(const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    return CCryptoKeyStore::AddSaplingFullViewingKey(extfvk);
}

bool CWallet::LoadSaplingPaymentAddress(
    const libzcash::SaplingPaymentAddress &addr,
    const libzcash::SaplingIncomingViewingKey &ivk)
{
    return CCryptoKeyStore::AddSaplingPaymentAddress(ivk, addr);
}

bool CWallet::LoadZKey(const libzcash::SproutSpendingKey &key)
{
    return CCryptoKeyStore::AddSproutSpendingKey(key);
}

bool CWallet::AddSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    if (fFileBacked && !CWalletDB(strWalletFile).WriteSproutViewingKey(vk)) {
        return false;
    }
    if (!CCryptoKeyStore::AddSproutViewingKey(vk)) {
        return false;
    }
    nTimeFirstKey = 1; // No birthday information for viewing keys.
    return true;
}

bool CWallet::RemoveSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::RemoveSproutViewingKey(vk)) {
        return false;
    }
    if (fFileBacked) {
        if (!CWalletDB(strWalletFile).EraseSproutViewingKey(vk)) {
            return false;
        }
    }

    return true;
}

bool CWallet::LoadSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    return CCryptoKeyStore::AddSproutViewingKey(vk);
}

bool CWallet::AddCScript(const CScript& redeemScript)
{
    if (redeemScript.size() <= MAX_SCRIPT_ELEMENT_SIZE &&   // the keystore refuses a longer one
        fFileBacked && !CWalletDB(strWalletFile).WriteCScript(Hash160(redeemScript), redeemScript))
        return false;
    return CCryptoKeyStore::AddCScript(redeemScript);
}

bool CWallet::LoadCScript(const CScript& redeemScript)
{
    /* A sanity check was added in pull #3843 to avoid adding redeemScripts
     * that never can be redeemed. However, old wallets may still contain
     * these. Do not add them to the wallet and warn. */
    KeyIO keyIO(Params());
    if (redeemScript.size() > MAX_SCRIPT_ELEMENT_SIZE)
    {
        std::string strAddr = keyIO.EncodeDestination(CScriptID(redeemScript));
        LogPrintf("%s: Warning: This wallet contains a redeemScript of size %i which exceeds maximum size %i thus can never be redeemed. Do not use address %s.\n",
            __func__, redeemScript.size(), MAX_SCRIPT_ELEMENT_SIZE, strAddr);
        return true;
    }

    return CCryptoKeyStore::AddCScript(redeemScript);
}

bool CWallet::AddWatchOnly(const CScript &dest)
{
    if (fFileBacked && !CWalletDB(strWalletFile).WriteWatchOnly(dest))
        return false;
    if (!CCryptoKeyStore::AddWatchOnly(dest))
        return false;
    nTimeFirstKey = 1; // No birthday information for watch-only keys.
    NotifyWatchonlyChanged(true);
    return true;
}

bool CWallet::RemoveWatchOnly(const CScript &dest)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::RemoveWatchOnly(dest))
        return false;
    if (!HaveWatchOnly())
        NotifyWatchonlyChanged(false);
    if (fFileBacked)
        if (!CWalletDB(strWalletFile).EraseWatchOnly(dest))
            return false;

    return true;
}

bool CWallet::LoadWatchOnly(const CScript &dest)
{
    return CCryptoKeyStore::AddWatchOnly(dest);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase)
{
    CCrypter crypter;
    CKeyingMaterial vMasterKey;

    {
        LOCK(cs_wallet);
        for (const MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, vMasterKey))
                continue; // try another master key
            if (CCryptoKeyStore::Unlock(vMasterKey)) {
                // Now that the wallet is decrypted, ensure we have an HD seed.
                // https://github.com/zcash/zcash/issues/3607
                if (!this->HaveMnemonicSeed()) {
                    this->GenerateNewSeed();
                }
                // beta7 (IN-8 step 5): pqkey2 records a version without them left in plain text when it encrypted
                // the wallet are encrypted now (the load warned about them).
                if (!PlainPQKey2sInCryptedStore().empty()) {
                    const size_t n = PlainPQKey2sInCryptedStore().size();
                    if (EncryptPlainPQKey2s())
                        LogPrintf("Unlock: encrypted %u post-quantum keys the wallet held in plain text\n", (unsigned)n);
                    else
                        LogPrintf("Unlock: could not encrypt the post-quantum keys the wallet holds in plain text; trying again at the next unlock\n");
                }
                TopUpPQKeys();   // 6.20.0 (review B I-2): the lookahead a locked wallet could not derive
                std::map<CKeyID, std::pair<bool, uint32_t>> watched;
                {
                    LOCK(cs_KeyStore);
                    watched = mapLegacyTKeyWatched;
                }
                TopUpLegacyTKeys();   // beta2: and the transparent one
                NoteLegacyTKeysWatchedWhileLocked(watched);   // review 3 H-1: the coins it saw while locked
                return true;
            }
        }
    }
    return false;
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    bool fWasLocked = IsLocked();

    {
        LOCK(cs_wallet);
        Lock();

        CCrypter crypter;
        CKeyingMaterial vMasterKey;
        for (MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, vMasterKey))
                return false;
            if (CCryptoKeyStore::Unlock(vMasterKey))
            {
                CMasterKey changed = pMasterKey.second;   // replaces the old one once the file holds it
                int64_t nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, changed.vchSalt, changed.nDeriveIterations, changed.nDerivationMethod);
                changed.nDeriveIterations = changed.nDeriveIterations * (100 / ((double)(GetTimeMillis() - nStartTime)));

                nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, changed.vchSalt, changed.nDeriveIterations, changed.nDerivationMethod);
                changed.nDeriveIterations = (changed.nDeriveIterations + changed.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime))) / 2;

                if (changed.nDeriveIterations < 25000)
                    changed.nDeriveIterations = 25000;

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, changed.vchSalt, changed.nDeriveIterations, changed.nDerivationMethod))
                    return false;
                if (!crypter.Encrypt(vMasterKey, changed.vchCryptedKey))
                    return false;
                if (!CWalletDB(strWalletFile).WriteMasterKey(pMasterKey.first, changed)) {
                    if (fWasLocked)
                        Lock();
                    throw std::runtime_error("CWallet::ChangeWalletPassphrase(): writing the master key to the wallet file failed; the old passphrase stays in use");
                }
                pMasterKey.second = changed;
                LogPrintf("Wallet passphrase changed to an nDeriveIterations of %i\n", changed.nDeriveIterations);
                if (fWasLocked)
                    Lock();
                return true;
            }
        }
    }

    return false;
}

void CWallet::ChainTipAdded(const CBlockIndex *pindex,
                            const CBlock *pblock,
                            MerkleFrontiers frontiers,
                            bool performOrchardWalletUpdates)
{
    const auto chainParams = Params();
    IncrementNoteWitnesses(
            chainParams.GetConsensus(),
            pindex, pblock,
            frontiers, performOrchardWalletUpdates);
    UpdateSaplingNullifierNoteMapForBlock(pblock);

    // SetBestChain() can be expensive for large wallets, so do only
    // this sometimes; the wallet state will be brought up to date
    // during rescanning on startup.
    int64_t nNow = GetTimeMicros();
    if (nLastSetChain == 0) {
        // Don't flush during startup.
        nLastSetChain = nNow;
    }
    if (++nSetChainUpdates >= WITNESS_WRITE_UPDATES ||
        nLastSetChain + (int64_t)WITNESS_WRITE_INTERVAL * 1000000 < nNow ||
        (chainParams.NetworkIDString() == CBaseChainParams::REGTEST && mapArgs.count("-regtestwalletsetbestchaineveryblock")))
    {
        nLastSetChain = nNow;
        nSetChainUpdates = 0;
        CBlockLocator loc;
        {
            // The locator must be derived from the pindex used to increment
            // the witnesses above; pindex can be behind chainActive.Tip().
            LOCK(cs_main);
            loc = chainActive.GetLocator(pindex);
        }
        SetBestChain(loc);
    }
}

void CWallet::ChainTip(const CBlockIndex *pindex,
                       const CBlock *pblock,
                       // If this is None, it indicates a rollback and we will decrement the
                       // witnesses / rewind the tree
                       std::optional<MerkleFrontiers> added)
{
    const auto& consensus = Params().GetConsensus();
    if (added.has_value()) {
        ChainTipAdded(pindex, pblock, added.value(), true);
        ReleasePQMultisigLocks(*this, pindex->nHeight);   // pqmultisig_newtx's coin locks (wallet/pqmultisigspend.h)
        // Review 3 (M-c LOW): a restore made during initial block download completes its scan only at a start after
        // the sync; once the node is out of it, say so where the user looks (getinfo errors, the GUI status bar).
        // Review 4 (LOW): IsInitialBlockDownload takes cs_main until it has latched to false, which wallet sync must not
        // do on every block (see below). The node cannot leave IBD before its tip is within nMaxTipAge of now, so ask
        // only for a block that recent, or once every 1000 blocks (a node that left IBD and then fell behind, or a
        // notification queue running behind the tip); no lock otherwise.
        if (RestoreInProgress() && !fWalletRestoreWarned &&
            (pblock->GetBlockTime() >= GetTime() - nMaxTipAge || pindex->nHeight % 1000 == 0)) {
            if (!IsInitialBlockDownload(consensus)) {
                fWalletRestoreWarned = true;
                SetWalletRestorePending(true);
                LogPrintf("The wallet's restore from its recovery phrase has not completed its scan of older blocks: restart the node to finish it\n");
            }
        }
        // Prevent migration transactions from being created when node is syncing after launch,
        // and also when node wakes up from suspension/hibernation and incoming blocks are old.
        // We do not call IsInitialBlockDownload() because during IBD that locks on cs_main,
        // which we must not do during wallet sync. However, IBD does not end until the chain
        // tip is within nMaxTipAge of the current time, so we use that as a proxy.
        const int64_t hibernationOld = 3 * 60 * 60;
        if (pblock->GetBlockTime() > GetTime() - std::min(nMaxTipAge, hibernationOld))
        {
            RunSaplingMigration(pindex->nHeight);
            RunSaplingConsolidation(pindex->nHeight);
            // deletetx: every nDeleteInterval blocks, purge fully-spent +
            // deeply-confirmed wtxes. Same hibernation guard as the Sapling
            // migration -- we don't want to thrash the wallet during catch-up.
            if (fTxDeleteEnabled &&
                nDeleteInterval > 0 &&
                pindex->nHeight % nDeleteInterval == 0) {
                DeleteWalletTransactions(pindex);
            }
        }
    } else {
        DecrementNoteWitnesses(consensus, pindex);
        UpdateSaplingNullifierNoteMapForBlock(pblock);
    }

    auto hash = tfm::format("%s", pindex->GetBlockHash().ToString());
    auto height = tfm::format("%d", pindex->nHeight);
    auto kind = tfm::format("%s", added.has_value() ? "connect" : "disconnect");

    TracingInfo("wallet", "CWallet::ChainTip: processed block",
        "hash", hash.c_str(),
        "height", height.c_str(),
        "kind", kind.c_str());
}

void CWallet::RunSaplingMigration(int blockHeight) {
    if (!Params().GetConsensus().NetworkUpgradeActive(blockHeight, Consensus::UPGRADE_SAPLING)) {
        return;
    }
    // need cs_wallet to call CommitTransaction()
    LOCK2(cs_main, cs_wallet);
    if (!fSaplingMigrationEnabled) {
        return;
    }
    // Sapling no-deposit (doc/yugen-node.md): a migration transaction moves Sprout value into Sapling, which
    // no transaction may do from the height. No batch is made whose target block is at or above it, and none is
    // sent into it; logged once. Sprout funds leave through z_sendmany to a transparent or post-quantum address.
    {
        const Consensus::Params& consensus = Params().GetConsensus();
        const int batchHeight = blockHeight % 100 == 95 ? blockHeight + 5 : blockHeight + 1;
        if (IsSaplingNoDepositActive(consensus, batchHeight)) {
            static std::atomic<bool> fLogged{false};
            if (!fLogged.exchange(true)) {
                LogPrintf("Sapling no-deposit: the Sprout to Sapling migration (-migration) stops from height %d; "
                          "move Sprout funds with z_sendmany to a transparent or post-quantum address\n",
                          consensus.nSaplingNoDepositHeight);
            }
            pendingSaplingMigrationTxs.clear();
            return;
        }
    }
    // The migration transactions to be sent in a particular batch can take
    // significant time to generate, and this time depends on the speed of the user's
    // computer. If they were generated only after a block is seen at the target
    // height minus 1, then this could leak information. Therefore, for target
    // height N, implementations SHOULD start generating the transactions at around
    // height N-5
    if (blockHeight % 100 == 95) {
        std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
        std::shared_ptr<AsyncRPCOperation> lastOperation = q->getOperationForId(saplingMigrationOperationId);
        if (lastOperation != nullptr) {
            lastOperation->cancel();
        }
        pendingSaplingMigrationTxs.clear();
        auto targetHeight = blockHeight + 5;
        auto anchorBlockIndex = chainActive[blockHeight - 5];
        assert(anchorBlockIndex != nullptr);
        auto saplingAnchor = anchorBlockIndex->hashFinalSaplingRoot;
        std::shared_ptr<AsyncRPCOperation> operation(new AsyncRPCOperation_saplingmigration(targetHeight, saplingAnchor));
        saplingMigrationOperationId = operation->getId();
        q->addOperation(operation);
    } else if (blockHeight % 100 == 99) {
        std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
        std::shared_ptr<AsyncRPCOperation> lastOperation = q->getOperationForId(saplingMigrationOperationId);
        if (lastOperation != nullptr) {
            lastOperation->cancel();
        }
        for (const CTransaction& transaction : pendingSaplingMigrationTxs) {
            // Send the transaction
            CWalletTx wtx(this, transaction);
            CValidationState state;
            if (!CommitTransaction(wtx, std::nullopt, state)) {
                LogPrintf("Error: The Sapling migration transaction was rejected! Reason given: %s", state.GetRejectReason());
            }
        }
        pendingSaplingMigrationTxs.clear();
    }
}

void CWallet::AddPendingSaplingMigrationTx(const CTransaction& tx) {
    LOCK(cs_wallet);
    pendingSaplingMigrationTxs.push_back(tx);
}

void CWallet::RunSaplingConsolidation(int blockHeight) {
    if (!Params().GetConsensus().NetworkUpgradeActive(blockHeight, Consensus::UPGRADE_SAPLING)) {
        return;
    }
    // need cs_wallet to call CommitTransaction()
    LOCK2(cs_main, cs_wallet);
    if (!fSaplingConsolidationEnabled) {
        return;
    }
    // Phase-offset from RunSaplingMigration (95/99) so the two async
    // operations never contend on the AsyncRPCQueue: build the batch at
    // height N where N%100==45, commit it at N%100==49. The build is
    // started a few blocks early so its duration does not leak via the
    // height at which the txs appear, mirroring the migration rationale.
    if (blockHeight % 100 == 45) {
        std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
        std::shared_ptr<AsyncRPCOperation> lastOperation = q->getOperationForId(saplingConsolidationOperationId);
        if (lastOperation != nullptr) {
            lastOperation->cancel();
        }
        pendingSaplingConsolidationTxs.clear();
        auto targetHeight = blockHeight + 5;
        auto anchorBlockIndex = chainActive[blockHeight - 5];
        assert(anchorBlockIndex != nullptr);
        auto saplingAnchor = anchorBlockIndex->hashFinalSaplingRoot;
        std::shared_ptr<AsyncRPCOperation> operation(new AsyncRPCOperation_saplingconsolidation(targetHeight, saplingAnchor));
        saplingConsolidationOperationId = operation->getId();
        q->addOperation(operation);
    } else if (blockHeight % 100 == 49) {
        std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
        std::shared_ptr<AsyncRPCOperation> lastOperation = q->getOperationForId(saplingConsolidationOperationId);
        if (lastOperation != nullptr) {
            lastOperation->cancel();
        }
        for (const CTransaction& transaction : pendingSaplingConsolidationTxs) {
            CWalletTx wtx(this, transaction);
            CValidationState state;
            if (!CommitTransaction(wtx, std::nullopt, state)) {
                LogPrintf("Error: The Sapling consolidation transaction was rejected! Reason given: %s", state.GetRejectReason());
            }
        }
        pendingSaplingConsolidationTxs.clear();
    }
}

void CWallet::AddPendingSaplingConsolidationTx(const CTransaction& tx) {
    LOCK(cs_wallet);
    pendingSaplingConsolidationTxs.push_back(tx);
}

void CWallet::SetBestChain(const CBlockLocator& loc)
{
    CWalletDB walletdb(strWalletFile);
    SetBestChainINTERNAL(walletdb, loc);
}

std::optional<uint256> CWallet::GetPersistedBestBlock()
{
    AssertLockHeld(cs_wallet);

    CWalletDB walletdb(strWalletFile);
    CBlockLocator locator;
    if (walletdb.ReadBestBlock(locator)) {
        if (!locator.vHave.empty()) {
            return locator.vHave[0];
        }
    }

    // The wallet has never persisted a best block to disk.
    return std::nullopt;
}

std::set<std::pair<libzcash::SproutPaymentAddress, uint256>> CWallet::GetSproutNullifiers(
        const std::set<libzcash::SproutPaymentAddress>& addresses) {
    std::set<std::pair<libzcash::SproutPaymentAddress, uint256>> nullifierSet;
    if (!addresses.empty()) {
        for (const auto& txPair : mapWallet) {
            for (const auto & noteDataPair : txPair.second.mapSproutNoteData) {
                auto & noteData = noteDataPair.second;
                auto & nullifier = noteData.nullifier;
                auto & address = noteData.address;
                if (nullifier && addresses.count(address) > 0) {
                    nullifierSet.insert(std::make_pair(address, nullifier.value()));
                }
            }
        }
    }

    return nullifierSet;
}

std::set<std::pair<libzcash::SaplingPaymentAddress, libzcash::nullifier_t>> CWallet::GetSaplingNullifiers(
        const std::set<libzcash::SaplingPaymentAddress>& addresses) {
    std::set<std::pair<libzcash::SaplingPaymentAddress, libzcash::nullifier_t>> nullifierSet;
    if (!addresses.empty()) {
        // Sapling ivk -> list of addrs map
        // (There may be more than one diversified address for a given ivk.)
        std::map<libzcash::SaplingIncomingViewingKey, std::vector<libzcash::SaplingPaymentAddress>> ivkMap;
        for (const auto & addr : addresses) {
            libzcash::SaplingIncomingViewingKey ivk;
            this->GetSaplingIncomingViewingKey(addr, ivk);
            ivkMap[ivk].push_back(addr);
        }

        for (const auto& txPair : mapWallet) {
            for (const auto& noteDataPair : txPair.second.mapSaplingNoteData) {
                auto & noteData = noteDataPair.second;
                auto & nullifier = noteData.nullifier;
                auto & ivk = noteData.ivk;
                if (nullifier && ivkMap.count(ivk) > 0) {
                    for (const auto & addr : ivkMap[ivk]) {
                        nullifierSet.insert(std::make_pair(addr, nullifier->GetRawBytes()));
                    }
                }
            }
        }
    }

    return nullifierSet;
}

bool CWallet::IsNoteSproutChange(
        const std::set<std::pair<libzcash::SproutPaymentAddress, uint256>> & nullifierSet,
        const libzcash::SproutPaymentAddress& address,
        const JSOutPoint & jsop)
{
    // A Note is marked as "change" if the address that received it
    // also spent Notes in the same transaction. This will catch,
    // for instance:
    // - Change created by spending fractions of Notes (because
    //   z_sendmany sends change to the originating z-address).
    // - "Chaining Notes" used to connect JoinSplits together.
    // - Notes created by consolidation transactions (e.g. using
    //   z_mergetoaddress).
    // - Notes sent from one address to itself.
    for (const JSDescription & jsd : mapWallet[jsop.hash].vJoinSplit) {
        for (const uint256 & nullifier : jsd.nullifiers) {
            if (nullifierSet.count(std::make_pair(address, nullifier))) {
                return true;
            }
        }
    }
    return false;
}

bool CWallet::IsNoteSaplingChange(
        const std::set<std::pair<libzcash::SaplingPaymentAddress, libzcash::nullifier_t>> & nullifierSet,
        const libzcash::SaplingPaymentAddress& address,
        const SaplingOutPoint & op)
{
    // Check against the wallet's change address for the associated unified account.
    if (this->IsInternalRecipient(address)) {
        return true;
    }

    // A Note is marked as "change" if the address that received it
    // also spent Notes in the same transaction. This will catch,
    // for instance:
    // - Change created by spending fractions of Notes (because
    //   z_sendmany sends change to the originating z-address).
    // - Notes created by consolidation transactions (e.g. using
    //   z_mergetoaddress).
    // - Notes sent from one address to itself.
    for (const auto& spend : mapWallet[op.hash].GetSaplingSpends()) {
        if (nullifierSet.count(std::make_pair(address, spend.nullifier()))) {
            return true;
        }
    }
    return false;
}

bool CWallet::SetMinVersion(enum WalletFeature nVersion, CWalletDB* pwalletdbIn, bool fExplicit)
{
    LOCK(cs_wallet); // nWalletVersion
    if (nWalletVersion >= nVersion)
        return true;

    // when doing an explicit upgrade, if we pass the max version permitted, upgrade all the way
    if (fExplicit && nVersion > nWalletMaxVersion)
            nVersion = FEATURE_LATEST;

    nWalletVersion = nVersion;

    if (nVersion > nWalletMaxVersion)
        nWalletMaxVersion = nVersion;

    if (fFileBacked)
    {
        CWalletDB* pwalletdb = pwalletdbIn ? pwalletdbIn : new CWalletDB(strWalletFile);
        if (nWalletVersion > 40000)
            pwalletdb->WriteMinVersion(nWalletVersion);
        if (!pwalletdbIn)
            delete pwalletdb;
    }

    return true;
}

bool CWallet::SetMaxVersion(int nVersion)
{
    LOCK(cs_wallet); // nWalletVersion, nWalletMaxVersion
    // cannot downgrade below current version
    if (nWalletVersion > nVersion)
        return false;

    nWalletMaxVersion = nVersion;

    return true;
}

set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    set<uint256> result;
    AssertLockHeld(cs_wallet);

    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    for (const CTxIn& txin : wtx.vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }

    std::pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range_n;

    for (const JSDescription& jsdesc : wtx.vJoinSplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            if (mapTxSproutNullifiers.count(nullifier) <= 1) {
                continue;  // No conflict if zero or one spends
            }
            range_n = mapTxSproutNullifiers.equal_range(nullifier);
            for (TxNullifiers::const_iterator it = range_n.first; it != range_n.second; ++it) {
                // TODO: Take into account transaction expiry for v4 transactions; see #5585
                result.insert(it->second);
            }
        }
    }

    std::pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range_o;

    for (const auto& spend : wtx.GetSaplingSpends()) {
        const uint256 nullifier = uint256::FromRawBytes(spend.nullifier());
        if (mapTxSaplingNullifiers.count(nullifier) <= 1) {
            continue;  // No conflict if zero or one spends
        }
        range_o = mapTxSaplingNullifiers.equal_range(nullifier);
        for (TxNullifiers::const_iterator it = range_o.first; it != range_o.second; ++it) {
            // TODO: Take into account transaction expiry; see #5585
            result.insert(it->second);
        }
    }

    for (const uint256& nullifier : wtx.GetOrchardBundle().GetNullifiers()) {
        auto potential_spends = orchardWallet.GetPotentialSpendsFromNullifier(nullifier);

        if (potential_spends.size() <= 1) {
            continue;  // No conflict if zero or one spends
        }
        for (const uint256 txid : potential_spends) {
            // TODO: Take into account transaction expiry; see #5585
            result.insert(txid);
        }
    }

    return result;
}

void CWallet::Flush(bool shutdown)
{
    bitdb.Flush(shutdown);
}

bool static UIError(const std::string &str)
{
    uiInterface.ThreadSafeMessageBox(str, "", CClientUIInterface::MSG_ERROR);
    return false;
}

void static UIWarning(const std::string &str)
{
    uiInterface.ThreadSafeMessageBox(str, "", CClientUIInterface::MSG_WARNING);
}

static std::string AmountErrMsg(const char * const optname, const std::string& strValue)
{
    return strprintf(_("Invalid amount for -%s=<amount>: '%s'"), optname, strValue);
}

static bool g_walletSalvaged = false;

bool CWallet::Verify()
{
    std::string walletFile = GetArg("-wallet", DEFAULT_WALLET_DAT);

    LogPrintf("Using wallet %s\n", walletFile);
    uiInterface.InitMessage(_("Verifying wallet..."));

    fs::path wallet_file_path(walletFile);
    if (walletFile != wallet_file_path.filename().string()) {
        fs::path path(walletFile);
        if (path.is_absolute()) {
            if (!fs::exists(path.parent_path())) {
                return UIError(strprintf(_("Absolute path %s does not exist"), walletFile));
            }
        } else {
            fs::path full_path = GetDataDir() / path;
            if (!fs::exists(full_path.parent_path())) {
                return UIError(strprintf(_("Relative path %s does not exist"), walletFile));
            }
        }
    }

    if (!bitdb.Open(GetDataDir()))
    {
        // try moving the database env out of the way
        fs::path pathDatabase = GetDataDir() / "database";
        fs::path pathDatabaseBak = GetDataDir() / strprintf("database.%d.bak", GetTime());
        try {
            fs::rename(pathDatabase, pathDatabaseBak);
            LogPrintf("Moved old %s to %s. Retrying.\n", pathDatabase.string(), pathDatabaseBak.string());
        } catch (const fs::filesystem_error&) {
            // failure is ok (well, not really, but it's not worse than what we started with)
        }

        // try again
        if (!bitdb.Open(GetDataDir())) {
            // if it still fails, it probably means we can't even create the database env
            return UIError(strprintf(_("Error initializing wallet database environment %s!"), GetDataDir()));
        }
    }

    if (GetBoolArg("-salvagewallet", false))
    {
        // Recover readable keypairs:
        if (!CWalletDB::Recover(bitdb, walletFile, true))
            return false;
        g_walletSalvaged = true;
    }

    if (fs::exists(GetDataDir() / walletFile))
    {
        CDBEnv::VerifyResult r = bitdb.Verify(walletFile, CWalletDB::Recover);
        if (r == CDBEnv::RECOVER_OK)
        {
            g_walletSalvaged = true;
            UIWarning(strprintf(_("Warning: Wallet file corrupt, data salvaged!"
                                         " Original %s saved as %s in %s; if"
                                         " your balance or transactions are incorrect you should"
                                         " restore from a backup."),
                walletFile, "wallet.{timestamp}.bak", GetDataDir()));
        }
        if (r == CDBEnv::RECOVER_FAIL)
            return UIError(strprintf(_("%s corrupt, salvage failed"), walletFile));
    }

    return true;
}

template <class T>
void CWallet::SyncMetaData(pair<typename TxSpendMap<T>::iterator, typename TxSpendMap<T>::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = NULL;
    for (typename TxSpendMap<T>::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        int n = mapWallet[hash].nOrderPos;
        if (n < nMinOrderPos)
        {
            nMinOrderPos = n;
            copyFrom = &mapWallet[hash];
        }
    }
    // Now copy data from copyFrom to rest:
    for (typename TxSpendMap<T>::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        CWalletTx* copyTo = &mapWallet[hash];
        if (copyFrom == copyTo) continue;
        copyTo->mapValue = copyFrom->mapValue;
        // mapSproutNoteData and mapSaplingNoteData not copied on purpose
        // (it is always set correctly for each CWalletTx)
        copyTo->vOrderForm = copyFrom->vOrderForm;
        // fTimeReceivedIsTxTime not copied on purpose
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        copyTo->fFromMe = copyFrom->fFromMe;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

//
// Zcash transaction output selectors
//

std::optional<ZTXOSelector> CWallet::ZTXOSelectorForAccount(
    libzcash::AccountId account,
    bool requireSpendingKey,
    TransparentCoinbasePolicy transparentCoinbasePolicy,
    std::set<libzcash::ReceiverType> receiverTypes) const
{
    if (mnemonicHDChain.has_value() &&
        mapUnifiedAccountKeys.count(
            std::make_pair(mnemonicHDChain.value().GetSeedFingerprint(), account)
        ) > 0)
    {
        return ZTXOSelector(
                AccountZTXOPattern(account, receiverTypes),
                requireSpendingKey,
                transparentCoinbasePolicy);
    } else {
        return std::nullopt;
    }
}

std::optional<ZTXOSelector> CWallet::ZTXOSelectorForAddress(
        const libzcash::PaymentAddress& addr,
        bool requireSpendingKey,
        TransparentCoinbasePolicy transparentCoinbasePolicy,
        std::optional<UnifiedAccountSpendingPolicy> spendingPolicy) const
{
    auto self = this;
    std::optional<ZTXOPattern> pattern = std::nullopt;
    examine(addr, match {
        [&](const CKeyID& addr) {
            if (!requireSpendingKey || self->HaveKey(addr)) {
                pattern = addr;
            }
        },
        [&](const CScriptID& addr) {
            if (!requireSpendingKey || self->HaveCScript(addr)) {
                pattern = addr;
            }
        },
        [&](const libzcash::SaplingPaymentAddress& addr) {
            if (!requireSpendingKey || self->HaveSaplingSpendingKeyForAddress(addr)) {
                pattern = addr;
            }
        },
        [&](const libzcash::SproutPaymentAddress& addr) {
            if (!requireSpendingKey || self->HaveSproutSpendingKey(addr)) {
                pattern = addr;
            }
        },
        [&](const libzcash::UnifiedAddress& ua) {
            auto ufvkId = GetUFVKIdForAddress(ua);
            if (ufvkId.has_value()) {
                // TODO: at present, the `false` value for the `requireSpendingKey` argument
                // is not respected for unified addresses, because we have no notion of
                // an account for which we do not control the spending key. An alternate
                // approach would be to use the UFVK directly in the case that we cannot
                // determine a local account.
                auto accountId = this->GetUnifiedAccountId(ufvkId.value());
                if (accountId.has_value()) {
                    if (spendingPolicy.has_value()) {
                        auto receiverTypes = ua.GetKnownReceiverTypes();
                        switch (spendingPolicy.value()) {
                            case UnifiedAccountSpendingPolicy::ShieldedWithSingleTransparentAddress:
                                // NB: If we only allow sending from a single transparent receiver,
                                //     we check if the UA even has transparent receivers. If so, we
                                //     use the UA directly, but if not, we can use the account
                                //     without selecting any transparent receivers, and without
                                //     worrying that the UA had a transparent receiver that we
                                //     should have used.
                                if (receiverTypes.find(ReceiverType::P2SH) != receiverTypes.end() ||
                                    receiverTypes.find(ReceiverType::P2PKH) != receiverTypes.end())
                                {
                                    pattern = ua;
                                } else {
                                    pattern = AccountZTXOPattern(accountId.value(), receiverTypes);
                                }
                                break;
                            case UnifiedAccountSpendingPolicy::ShieldedOnly:
                                receiverTypes.erase(ReceiverType::P2SH);
                                receiverTypes.erase(ReceiverType::P2PKH);
                                [[fallthrough]];
                            case UnifiedAccountSpendingPolicy::AnyAddresses:
                                pattern = AccountZTXOPattern(accountId.value(), receiverTypes);
                                break;
                        }
                    } else {
                        pattern = ua;
                    }
                }
            }
        }
    });

    if (pattern.has_value()) {
        return ZTXOSelector(pattern.value(), requireSpendingKey, transparentCoinbasePolicy);
    } else {
        return std::nullopt;
    }
}

std::optional<ZTXOSelector> CWallet::ZTXOSelectorForViewingKey(
        const libzcash::ViewingKey& vk,
        bool requireSpendingKey,
        TransparentCoinbasePolicy transparentCoinbasePolicy) const
{
    auto self = this;
    std::optional<ZTXOPattern> pattern = std::nullopt;
    examine(vk, match {
        [&](const libzcash::SaplingExtendedFullViewingKey& vk) {
            if (!requireSpendingKey || self->HaveSaplingSpendingKey(vk)) {
                pattern = vk;
            }
        },
        [&](const libzcash::SproutViewingKey& vk) {
            if (!requireSpendingKey || self->HaveSproutSpendingKey(vk.address())) {
                pattern = vk;
            }
        },
        [&](const libzcash::UnifiedFullViewingKey& ufvk) {
            auto ufvkId = ufvk.GetKeyID(Params());
            auto accountId = this->GetUnifiedAccountId(ufvkId);
            if (accountId.has_value()) {
                pattern = AccountZTXOPattern(accountId.value(), ufvk.GetKnownReceiverTypes());
            } else {
                pattern = ufvk;
            }
        }
    });

    if (pattern.has_value()) {
        return ZTXOSelector(pattern.value(), requireSpendingKey, transparentCoinbasePolicy);
    } else {
        return std::nullopt;
    }
}

ZTXOSelector CWallet::LegacyTransparentZTXOSelector(bool requireSpendingKey, TransparentCoinbasePolicy transparentCoinbasePolicy) {
    return ZTXOSelector(
            AccountZTXOPattern(ZCASH_LEGACY_ACCOUNT, {ReceiverType::P2PKH, ReceiverType::P2SH}),
            requireSpendingKey,
            transparentCoinbasePolicy);
}

std::optional<libzcash::AccountId> CWallet::FindAccountForSelector(const ZTXOSelector& selector) const {
    auto self = this;
    std::optional<libzcash::AccountId> result{};
    examine(selector.GetPattern(), match {
        [&](const CKeyID& addr) {
            auto meta = self->GetUFVKMetadataForReceiver(addr);
            if (meta.has_value()) {
                result = self->GetUnifiedAccountId(meta.value().GetUFVKId());
            }
        },
        [&](const CScriptID& addr) {
            auto meta = self->GetUFVKMetadataForReceiver(addr);
            if (meta.has_value()) {
                result = self->GetUnifiedAccountId(meta.value().GetUFVKId());
            }
        },
        [&](const libzcash::SproutPaymentAddress& addr) { },
        [&](const libzcash::SproutViewingKey& vk) { },
        [&](const libzcash::SaplingPaymentAddress& addr) {
            auto meta = GetUFVKMetadataForReceiver(addr);
            if (meta.has_value()) {
                result = self->GetUnifiedAccountId(meta.value().GetUFVKId());
            }
        },
        [&](const libzcash::SaplingExtendedFullViewingKey& vk) {
            auto ufvkid = GetUFVKIdForViewingKey(vk);
            if (ufvkid.has_value()) {
                result = self->GetUnifiedAccountId(ufvkid.value());
            }
        },
        [&](const libzcash::UnifiedAddress& addr) {
            auto ufvkId = GetUFVKIdForAddress(addr);
            if (ufvkId.has_value()) {
                result = self->GetUnifiedAccountId(ufvkId.value());
            }
        },
        [&](const libzcash::UnifiedFullViewingKey& vk) {
            result = self->GetUnifiedAccountId(vk.GetKeyID(Params()));
        },
        [&](const AccountZTXOPattern& acct) {
            if (self->mnemonicHDChain.has_value() &&
                self->mapUnifiedAccountKeys.count(
                    std::make_pair(self->mnemonicHDChain.value().GetSeedFingerprint(), acct.GetAccountId())
                ) > 0) {
                result = acct.GetAccountId();
            }
        }
    });
    return result;
}

// SelectorMatchesAddress is overloaded for:
// Transparent
bool CWallet::SelectorMatchesAddress(
        const ZTXOSelector& selector,
        const CTxDestination& address) const {
    auto self = this;
    return examine(selector.GetPattern(), match {
        [&](const CKeyID& keyId) {
            CTxDestination keyIdDest = keyId;
            return address == keyIdDest;
        },
        [&](const CScriptID& scriptId) {
            CTxDestination scriptIdDest = scriptId;
            return address == scriptIdDest;
        },
        [&](const libzcash::SproutPaymentAddress& addr) { return false; },
        [&](const libzcash::SproutViewingKey& vk) { return false; },
        [&](const libzcash::SaplingPaymentAddress& addr) { return false; },
        [&](const libzcash::SaplingExtendedFullViewingKey& extfvk) { return false; },
        [&](const libzcash::UnifiedAddress& uaSelector) {
            // for a UA selector when matching transparent addresses, we only match addresses
            // that explicitly appear as receivers in the UA.
            for (const auto& receiver : uaSelector) {
                bool matches = examine(receiver, match {
                    [&](const libzcash::OrchardRawAddress& orchardAddr) { return false; },
                    [&](const libzcash::SaplingPaymentAddress& saplingAddr) { return false; },
                    [&](const libzcash::UnknownReceiver& receiver) { return false; },
                    [&](const CScriptID& scriptId) {
                        CTxDestination scriptIdDest = scriptId;
                        return address == scriptIdDest;
                    },
                    [&](const CKeyID& keyId) {
                        CTxDestination keyIdDest = keyId;
                        return address == keyIdDest;
                    }
                });
                if (matches) return true;
            }
            return false;
        },
        [&](const libzcash::UnifiedFullViewingKey& ufvk) {
            auto meta = self->GetUFVKMetadataForAddress(address);
            return (meta.has_value() && meta.value().GetUFVKId() == ufvk.GetKeyID(Params()));
        },
        [&](const AccountZTXOPattern& acct) {
            if (acct.IncludesP2PKH() || acct.IncludesP2SH()) {
                auto meta = self->GetUFVKMetadataForAddress(address);
                if (meta.has_value()) {
                    // use the coin if the account id corresponding to the UFVK is
                    // the payment source account.
                    return self->GetUnifiedAccountId(meta.value().GetUFVKId()) == std::optional(acct.GetAccountId());
                } else {
                    // The legacy account is treated as a single pool of
                    // transparent funds, reproducing wallet behavior prior to
                    // the advent of unified addresses.
                    return acct.GetAccountId() == ZCASH_LEGACY_ACCOUNT;
                }
            }
            return false;
        }
    });
}
// Sprout
bool CWallet::SelectorMatchesAddress(
        const ZTXOSelector& selector,
        const libzcash::SproutPaymentAddress& a0) const {
    return examine(selector.GetPattern(), match {
        [&](const libzcash::SproutPaymentAddress& a1) { return a0 == a1; },
        [&](const libzcash::SproutViewingKey& vk) { return a0 == vk.address(); },
        [&](const auto& addr) { return false; },
    });
}
// Sapling
bool CWallet::SelectorMatchesAddress(
        const ZTXOSelector& selector,
        const libzcash::SaplingPaymentAddress& a0) const {
    auto self = this;
    return examine(selector.GetPattern(), match {
        [&](const CKeyID& keyId) { return false; },
        [&](const CScriptID& scriptId) { return false; },
        [&](const libzcash::SproutPaymentAddress& addr) { return false; },
        [&](const libzcash::SproutViewingKey& vk) { return false; },
        [&](const libzcash::SaplingPaymentAddress& a1) {
            return a0 == a1;
        },
        [&](const libzcash::SaplingExtendedFullViewingKey& extfvk) {
            auto j = extfvk.DecryptDiversifier(a0);
            return j.has_value();
        },
        [&](const libzcash::UnifiedAddress& ua) {
            const auto a0Meta = self->GetUFVKMetadataForReceiver(a0);
            auto saplingReceiver = ua.GetSaplingReceiver();
            if (saplingReceiver.has_value()) {
                const auto uaMeta = self->GetUFVKMetadataForReceiver(saplingReceiver.value());
                // if the Sapling address is derived from any UFVK corresponding to
                // the Sapling component of the unified address, we consider that a
                // match
                return  a0Meta.has_value() && uaMeta.has_value() &&
                        a0Meta.value().GetUFVKId() == uaMeta.value().GetUFVKId();
            }
            return false;
        },
        [&](const libzcash::UnifiedFullViewingKey& ufvk) {
            auto saplingKey = ufvk.GetSaplingKey();
            if (saplingKey.has_value()) {
                auto j = saplingKey.value().DecryptDiversifier(a0);
                return j.has_value();
            } else {
                return false;
            }
        },
        [&](const AccountZTXOPattern& acct) {
            if (acct.IncludesSapling()) {
                const auto meta = self->GetUFVKMetadataForReceiver(a0);
                if (meta.has_value()) {
                    // use the coin if the account id corresponding to the UFVK is
                    // the payment source account.
                    return self->GetUnifiedAccountId(meta.value().GetUFVKId()) == std::optional(acct.GetAccountId());
                } else {
                    return false;
                }
            }
            return false;
        }
    });
}

tl::expected<RecipientAddress, AccountChangeAddressFailure>
CWallet::GenerateChangeAddressForAccount(
        libzcash::AccountId accountId,
        std::set<OutputPool> changeOptions)
{
    AssertLockHeld(cs_wallet);

    if (accountId == ZCASH_LEGACY_ACCOUNT) {
        // We only call this method with this account ID for legacy transparent addresses.
        for (OutputPool t : changeOptions) {
            if (t == OutputPool::Transparent) {
                try {
                    return GenerateNewKey(false).GetID();
                } catch (const std::runtime_error&) {
                    if (!IsLocked()) throw;
                    throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
                }
            }
        }
        return tl::make_unexpected(AccountChangeAddressFailure::TransparentChangeNotPermitted);
    } else {
        auto ufvk = this->GetUnifiedFullViewingKeyByAccount(accountId);
        if (ufvk.has_value()) {
            // changeOptions is sorted in preference order, so return
            // the first (and therefore most preferred) change address that
            // we're able to generate.
            for (OutputPool t : changeOptions) {
                std::optional<RecipientAddress> changeAddr;
                switch (t) {
                case OutputPool::Orchard:
                    changeAddr = ufvk.value().GetChangeAddress(OrchardChangeRequest());
                    break;
                case OutputPool::Sapling:
                    changeAddr = ufvk.value().GetChangeAddress(SaplingChangeRequest());
                    break;
                case OutputPool::Transparent:
                    // UFVKs must have a shielded component, so we would only
                    // reach this point if changeOptions contained no shielded
                    // options. But we prefer to opportunistically shield funds
                    // where possible, so we don't produce transparent change
                    // addresses for accounts.
                    break;
                }
                if (changeAddr.has_value()) {
                    return changeAddr.value();
                }
            }
            return tl::make_unexpected(AccountChangeAddressFailure::DisjointReceivers);
        } else {
            return tl::make_unexpected(AccountChangeAddressFailure::NoSuchAccount);
        }
    }
}

SpendableInputs CWallet::FindSpendableInputs(
        ZTXOSelector selector,
        uint32_t minDepth,
        const std::optional<int>& asOfHeight) const {
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    KeyIO keyIO(Params());

    bool selectTransparent{selector.SelectsTransparent()};
    bool selectSprout{selector.SelectsSprout()};
    bool selectSapling{selector.SelectsSapling()};
    bool selectOrchard{selector.SelectsOrchard()};

    SpendableInputs unspent;
    for (auto const& [wtxid, wtx] : mapWallet) {
        bool isCoinbase = wtx.IsCoinBase();
        auto nDepth = wtx.GetDepthInMainChain(asOfHeight);

        // Filter the transactions before checking for coins
        if (!CheckFinalTx(wtx)) continue;
        if (nDepth < 0 || nDepth < minDepth) continue;

        if (selectTransparent && (
            (
                // Only select coinbase transparent utxos if spend restrictions are met.
                isCoinbase &&
                selector.transparentCoinbasePolicy != TransparentCoinbasePolicy::Disallow &&
                wtx.GetBlocksToMaturity(asOfHeight) <= 0
            ) || (
                // Only select non-coinbase transparent utxos if we are allowed to.
                !isCoinbase &&
                selector.transparentCoinbasePolicy != TransparentCoinbasePolicy::Require
            )
        )) {
            for (int i = 0; i < wtx.vout.size(); i++) {
                const auto& output = wtx.vout[i];
                isminetype mine = IsMine(output);

                // skip spent utxos
                if (IsSpent(wtxid, i, asOfHeight)) continue;
                // skip utxos that don't belong to the wallet
                if (mine == ISMINE_NO) continue;
                // skip utxos that for which we don't have the spending keys, if
                // spending keys are required
                bool isSpendable = (mine & ISMINE_SPENDABLE) != ISMINE_NO || (mine & ISMINE_WATCH_SOLVABLE) != ISMINE_NO;
                if (selector.RequireSpendingKeys() && !isSpendable) continue;
                // skip locked utxos
                if (IsLockedCoin(wtxid, i)) continue;
                // skip zero-valued utxos
                if (output.nValue == 0) continue;

                // check to see if the coin conforms to the payment source
                CTxDestination address;
                bool hasDestination = ExtractDestination(output.scriptPubKey, address);
                // A TX_PQPKH coin is never selected here (ANY_TADDR and the ECC selectors spend ECC coins only;
                // "*" takes none, D-7): a post-quantum from address of z_sendmany is spent through
                // WalletTxBuilder::PreparePQTransaction, z_mergetoaddress and z_shieldcoinbase name its coins (beta2 D-2,
                // D-6; beta4 item 7a).
                bool isSelectable =
                    hasDestination && !IsPQKeyDestination(address) && this->SelectorMatchesAddress(selector, address);
                if (isSelectable) {
                    unspent.utxos.emplace_back(
                            &wtx,
                            i,
                            hasDestination ? std::optional(address) : std::nullopt,
                            nDepth,
                            true,
                            isCoinbase);
                }
            }
        }

        if (selectSprout) {
            for (auto const& [jsop, nd] : wtx.mapSproutNoteData) {
                SproutPaymentAddress pa = nd.address;

                // skip note which has been spent
                if (nd.nullifier.has_value() && IsSproutSpent(nd.nullifier.value(), asOfHeight)) continue;
                // skip notes which don't match the source
                if (!this->SelectorMatchesAddress(selector, pa)) continue;
                // skip notes for which we don't have the spending key
                if (selector.RequireSpendingKeys() && !this->HaveSproutSpendingKey(pa)) continue;
                // skip locked notes
                if (IsLockedNote(jsop)) continue;

                // Get cached decryptor
                ZCNoteDecryption decryptor;
                if (!GetNoteDecryptor(pa, decryptor)) {
                    // Note decryptors are created when the wallet is loaded, so it should always exist
                    throw std::runtime_error(strprintf(
                                "Could not find note decryptor for payment address %s",
                                keyIO.EncodePaymentAddress(pa)));
                }

                // determine amount of funds in the note
                int i = jsop.js; // Index into CTransaction.vJoinSplit
                auto hSig = ZCJoinSplit::h_sig(
                    wtx.vJoinSplit[i].randomSeed,
                    wtx.vJoinSplit[i].nullifiers,
                    wtx.joinSplitPubKey);

                try {
                    int j = jsop.n; // Index into JSDescription.ciphertexts
                    SproutNotePlaintext plaintext = SproutNotePlaintext::decrypt(
                            decryptor,
                            wtx.vJoinSplit[i].ciphertexts[j],
                            wtx.vJoinSplit[i].ephemeralKey,
                            hSig,
                            (unsigned char) j);

                    unspent.sproutNoteEntries.push_back(SproutNoteEntry {
                        jsop, pa, plaintext.note(pa), plaintext.memo(), nDepth });

                } catch (const note_decryption_failed &err) {
                    // Couldn't decrypt with this spending key
                    throw std::runtime_error(strprintf(
                            "Could not decrypt note for payment address %s",
                            keyIO.EncodePaymentAddress(pa)));
                } catch (const std::exception &exc) {
                    // Unexpected failure
                    throw std::runtime_error(strprintf(
                            "Error while decrypting note for payment address %s: %s",
                            keyIO.EncodePaymentAddress(pa), exc.what()));
                }
            }
        }

        if (selectSapling) {
            for (auto const& [op, nd] : wtx.mapSaplingNoteData) {
                auto optDecrypted = wtx.DecryptSaplingNote(Params(), op);

                // The transaction would not have entered the wallet unless
                // its plaintext had been successfully decrypted previously.
                assert(optDecrypted != std::nullopt);
                SaplingNotePlaintext notePt;
                SaplingPaymentAddress pa;
                std::tie(notePt, pa) = optDecrypted.value();

                // skip notes which have been spent
                if (nd.nullifier.has_value() && IsSaplingSpent(nd.nullifier.value(), asOfHeight)) continue;
                // skip notes which do not match the source
                if (!this->SelectorMatchesAddress(selector, pa)) continue;
                // skip notes if we don't have the spending key
                if (selector.RequireSpendingKeys() && !this->HaveSaplingSpendingKeyForAddress(pa)) continue;
                // skip locked notes
                if (IsLockedNote(op)) continue;

                auto note = notePt.note(nd.ivk).value();
                unspent.saplingNoteEntries.push_back(SaplingNoteEntry {
                    op, pa, note, notePt.memo(), nDepth });
            }
        }
    }

    if (selectOrchard) {
        // for Orchard, we select both the internal and external IVKs.
        auto orchardIvks = examine(selector.GetPattern(), match {
            [&](const libzcash::UnifiedAddress& selectorUA) -> std::vector<OrchardIncomingViewingKey> {
                auto orchardReceiver = selectorUA.GetOrchardReceiver();
                if (orchardReceiver.has_value()) {
                    auto meta = GetUFVKMetadataForReceiver(orchardReceiver.value());
                    if (meta.has_value()) {
                        auto ufvk = GetUnifiedFullViewingKey(meta.value().GetUFVKId());
                        if (ufvk.has_value()) {
                            auto fvk = ufvk->GetOrchardKey();
                            if (fvk.has_value()) {
                                return {fvk->ToIncomingViewingKey(), fvk->ToInternalIncomingViewingKey()};
                            }
                        }
                    }
                }
                return {};
            },
            [&](const libzcash::UnifiedFullViewingKey& ufvk) -> std::vector<OrchardIncomingViewingKey> {
                auto fvk = ufvk.GetOrchardKey();
                if (fvk.has_value()) {
                    return {fvk->ToIncomingViewingKey(), fvk->ToInternalIncomingViewingKey()};
                }
                return {};
            },
            [&](const AccountZTXOPattern& acct) -> std::vector<OrchardIncomingViewingKey> {
                auto ufvk = GetUnifiedFullViewingKeyByAccount(acct.GetAccountId());
                if (ufvk.has_value()) {
                    auto fvk = ufvk->GetOrchardKey();
                    if (fvk.has_value()) {
                        return {fvk->ToIncomingViewingKey(), fvk->ToInternalIncomingViewingKey()};
                    }
                }
                return {};
            },
            [&](const auto& addr) -> std::vector<OrchardIncomingViewingKey> { return {}; }
        });

        for (const auto& ivk : orchardIvks) {
            std::vector<OrchardNoteMetadata> incomingNotes;
            orchardWallet.GetFilteredNotes(incomingNotes, ivk, true, true);

            for (auto& noteMeta : incomingNotes) {
                if (IsOrchardSpent(noteMeta.GetOutPoint(), asOfHeight)) {
                    continue;
                }

                auto mit = mapWallet.find(noteMeta.GetOutPoint().hash);

                // We should never get an outpoint from the Orchard wallet where
                // the transaction does not exist in the main wallet.
                assert(mit != mapWallet.end());

                int confirmations = mit->second.GetDepthInMainChain(asOfHeight);
                if (confirmations < 0) continue;
                if (confirmations >= minDepth) {
                    noteMeta.SetConfirmations(confirmations);
                    unspent.orchardNoteMetadata.push_back(noteMeta);
                }
            }
        }
    }

    return unspent;
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const uint256& hash, unsigned int n, const std::optional<int>& asOfHeight) const
{
    const COutPoint outpoint(hash, n);
    pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it)
    {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain(asOfHeight) >= 0) {
            return true; // Spent
        }
    }
    // Wallets learn of connected blocks asynchronously (ThreadNotifyWallets). Between a block
    // that mines one of our spends being connected and the wallet being notified of it, the
    // spend is in neither the mempool nor (for the wallet) a block, so it reads as conflicted
    // and the coin as unspent. If the chain's UTXO set no longer holds the coin, it is spent,
    // unless the coin is an output of a mempool transaction (unconfirmed, so never in the UTXO set).
    if (range.first != range.second && !asOfHeight.has_value() && pcoinsTip != nullptr) {
        AssertLockHeld(cs_main);
        CCoins coins;
        if ((!pcoinsTip->GetCoins(hash, coins) || !coins.IsAvailable(n)) && !mempool.exists(hash)) {
            return true;
        }
    }
    return false;
}

/**
 * Note is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSproutSpent(const uint256& nullifier, const std::optional<int>& asOfHeight) const {
    LOCK(cs_main);
    pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range;
    range = mapTxSproutNullifiers.equal_range(nullifier);

    for (TxNullifiers::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain(asOfHeight) >= 0) {
            return true; // Spent
        }
    }
    // As in IsSpent: a known spender mined in a block the wallet is not yet notified of.
    if (range.first != range.second && !asOfHeight.has_value() && pcoinsTip != nullptr && pcoinsTip->GetNullifier(nullifier, SPROUT)) {
        return true;
    }
    return false;
}

bool CWallet::IsSaplingSpent(const uint256& nullifier, const std::optional<int>& asOfHeight) const {
    LOCK(cs_main);
    pair<TxNullifiers::const_iterator, TxNullifiers::const_iterator> range;
    range = mapTxSaplingNullifiers.equal_range(nullifier);

    for (TxNullifiers::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain(asOfHeight) >= 0) {
            return true; // Spent
        }
    }
    // As in IsSpent: a known spender mined in a block the wallet is not yet notified of.
    if (range.first != range.second && !asOfHeight.has_value() && pcoinsTip != nullptr && pcoinsTip->GetNullifier(nullifier, SAPLING)) {
        return true;
    }
    return false;
}

bool CWallet::IsOrchardSpent(const OrchardOutPoint& outpoint, const std::optional<int>& asOfHeight) const {
    for (const auto& txid : orchardWallet.GetPotentialSpends(outpoint)) {
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(txid);
        if (mit != mapWallet.end() && mit->second.GetDepthInMainChain(asOfHeight) >= 0) {
            return true; // Spent
        }
    }
    return false;
}

void CWallet::AddToTransparentSpends(const COutPoint& outpoint, const uint256& wtxid)
{
    mapTxSpends.insert(make_pair(outpoint, wtxid));

    pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData<COutPoint>(range);
}

void CWallet::AddToSproutSpends(const uint256& nullifier, const uint256& wtxid)
{
    mapTxSproutNullifiers.insert(make_pair(nullifier, wtxid));

    pair<TxNullifiers::iterator, TxNullifiers::iterator> range;
    range = mapTxSproutNullifiers.equal_range(nullifier);
    SyncMetaData<uint256>(range);
}

void CWallet::AddToSaplingSpends(const uint256& nullifier, const uint256& wtxid)
{
    mapTxSaplingNullifiers.insert(make_pair(nullifier, wtxid));

    pair<TxNullifiers::iterator, TxNullifiers::iterator> range;
    range = mapTxSaplingNullifiers.equal_range(nullifier);
    SyncMetaData<uint256>(range);
}

void CWallet::AddToSpends(const uint256& wtxid)
{
    assert(mapWallet.count(wtxid));
    CWalletTx& thisTx = mapWallet[wtxid];
    if (thisTx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : thisTx.vin) {
        AddToTransparentSpends(txin.prevout, wtxid);
    }
    for (const JSDescription& jsdesc : thisTx.vJoinSplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            AddToSproutSpends(nullifier, wtxid);
        }
    }
    for (const auto& spend : thisTx.GetSaplingSpends()) {
        AddToSaplingSpends(uint256::FromRawBytes(spend.nullifier()), wtxid);
    }

    // for Orchard, the effects of this operation are performed by
    // AddNotesIfInvolvingMe and LoadCaches
}

// ---------------------------------------------------------------------------
// Spend-index teardown + spend-depth queries used by the deletetx purge.
//
// The Remove* family is the counterpart to AddTo*Spends: it walks each spend
// multimap and erases every entry whose value (the spending wtxid) matches.
// Linear in map size per call, but only invoked from DeleteTransactions
// which is itself bounded by MAX_DELETE_TX_SIZE per pass.
//
// The GetXxxSpendDepth family is a depth-returning sibling of IsXxxSpent
// used to decide whether a spend is old enough that the spending wtx (and
// the spent note) can be forgotten.
// ---------------------------------------------------------------------------

void CWallet::RemoveFromTransparentSpends(const uint256& wtxid)
{
    AssertLockHeld(cs_wallet);
    auto it = mapTxSpends.cbegin();
    while (it != mapTxSpends.cend()) {
        if (it->second == wtxid) {
            it = mapTxSpends.erase(it);
        } else {
            ++it;
        }
    }
}

void CWallet::RemoveFromSproutSpends(const uint256& wtxid)
{
    AssertLockHeld(cs_wallet);
    auto it = mapTxSproutNullifiers.cbegin();
    while (it != mapTxSproutNullifiers.cend()) {
        if (it->second == wtxid) {
            it = mapTxSproutNullifiers.erase(it);
        } else {
            ++it;
        }
    }
}

void CWallet::RemoveFromSaplingSpends(const uint256& wtxid)
{
    AssertLockHeld(cs_wallet);
    auto it = mapTxSaplingNullifiers.cbegin();
    while (it != mapTxSaplingNullifiers.cend()) {
        if (it->second == wtxid) {
            it = mapTxSaplingNullifiers.erase(it);
        } else {
            ++it;
        }
    }
}

void CWallet::RemoveFromSpends(const uint256& wtxid)
{
    RemoveFromTransparentSpends(wtxid);
    RemoveFromSproutSpends(wtxid);
    RemoveFromSaplingSpends(wtxid);
}

unsigned int CWallet::GetSpendDepth(const uint256& hash, unsigned int n) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    const COutPoint outpoint(hash, n);
    auto range = mapTxSpends.equal_range(outpoint);
    for (auto it = range.first; it != range.second; ++it) {
        const auto mit = mapWallet.find(it->second);
        if (mit != mapWallet.end()) {
            const int depth = mit->second.GetDepthInMainChain(std::nullopt);
            if (depth >= 0) return depth;
        }
    }
    return 0;
}

unsigned int CWallet::GetSproutSpendDepth(const uint256& nullifier) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    auto range = mapTxSproutNullifiers.equal_range(nullifier);
    for (auto it = range.first; it != range.second; ++it) {
        const auto mit = mapWallet.find(it->second);
        if (mit != mapWallet.end()) {
            const int depth = mit->second.GetDepthInMainChain(std::nullopt);
            if (depth >= 0) return depth;
        }
    }
    return 0;
}

unsigned int CWallet::GetSaplingSpendDepth(const uint256& nullifier) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    auto range = mapTxSaplingNullifiers.equal_range(nullifier);
    for (auto it = range.first; it != range.second; ++it) {
        const auto mit = mapWallet.find(it->second);
        if (mit != mapWallet.end()) {
            const int depth = mit->second.GetDepthInMainChain(std::nullopt);
            if (depth >= 0) return depth;
        }
    }
    return 0;
}

void CWallet::AddToEx(const uint256& wtxid, bool fFromLoadWallet)
{
    setExWallet.emplace(wtxid);
    if (!fFromLoadWallet && fFileBacked) {
        CWalletDB walletdb(strWalletFile, "r+", false);
        walletdb.WriteExTx(wtxid);
    }
}

// ---------------------------------------------------------------------------
// Atomic-swap wallet methods.
//
// All operate on mapAtomicSwaps keyed by swap-id ("<contractTxid>:<vout>").
// Adds/updates also write the "atomicswap" walletdb record; Load* is the
// memory-only flavour used by the walletdb load handler at startup.
// ---------------------------------------------------------------------------

bool CWallet::AddAtomicSwap(const CAtomicSwapInfo& swapInfo)
{
    LOCK(cs_wallet);
    const std::string swapId = swapInfo.GetSwapId();
    mapAtomicSwaps[swapId] = swapInfo;
    if (!fFileBacked) {
        return true;
    }
    CWalletDB walletdb(strWalletFile);
    return walletdb.WriteAtomicSwap(swapId, swapInfo);
}

bool CWallet::UpdateAtomicSwap(const CAtomicSwapInfo& swapInfo)
{
    LOCK(cs_wallet);
    const std::string swapId = swapInfo.GetSwapId();
    if (mapAtomicSwaps.find(swapId) == mapAtomicSwaps.end()) {
        return false;
    }
    mapAtomicSwaps[swapId] = swapInfo;
    if (!fFileBacked) {
        return true;
    }
    CWalletDB walletdb(strWalletFile);
    return walletdb.WriteAtomicSwap(swapId, swapInfo);
}

void CWallet::LoadVaultBuild(const COutPoint& templ, const CMutableTransaction& mtx)
{
    LOCK(cs_wallet);
    mapVaultBuilds[templ] = mtx;
    for (const CTxIn& in : mtx.vin)
        if (in.prevout != templ) setLockedCoins.insert(in.prevout);
}

bool IsVaultSetMemberKey(const CPubKey& key)
{
    auto snap = vault::TipSnapshot();
    if (!snap) return false;
    for (const vault::SetId& id : vault::ListSets(snap->Base()))
        for (const auto& m : snap->GetMembers(id))
            if (m.first == key) return true;
    return false;
}

bool ImportVaultSetSigs(CWallet& wallet, const std::vector<VaultSetSigRecord>& recs, int& added, int& present,
                        std::string& conflict)
{
    added = present = 0;
    CWalletDB walletdb(wallet.strWalletFile);
    std::vector<const VaultSetSigRecord*> fresh;
    std::map<std::pair<uint256, COutPoint>, std::pair<uint8_t, uint256>> batch;
    for (const VaultSetSigRecord& r : recs) {
        uint8_t role = 0;
        uint256 sighash;
        const auto key = std::make_pair(r.setId, r.prevout);
        auto b = batch.find(key);
        if (b != batch.end() || walletdb.ReadVaultSetSig(r.setId, r.prevout, role, sighash)) {
            if (b != batch.end()) { role = b->second.first; sighash = b->second.second; }
            if (role != r.role || sighash != r.sighash) {
                conflict = strprintf("set-sign-once: the record for set %s, prevout %s (role %d, sighash %s) conflicts with (role %d, sighash %s): "
                                     "two signing histories for one key are never merged; nothing was imported",
                                     r.setId.GetHex(), r.prevout.ToString(), (int)r.role, HexStr(r.sighash.begin(), r.sighash.end()),
                                     (int)role, HexStr(sighash.begin(), sighash.end()));
                return false;
            }
            present++;
            continue;
        }
        batch[key] = std::make_pair(r.role, r.sighash);
        fresh.push_back(&r);
    }
    for (const VaultSetSigRecord* r : fresh) {
        if (!walletdb.WriteVaultSetSig(r->setId, r->prevout, r->role, r->sighash)) {
            conflict = "set-sign-once: cannot write a record to the wallet";
            return false;
        }
        added++;
    }
    return true;
}

bool MarkVaultKeyImported(CWallet& wallet, const CPubKey& key)
{
    CWalletDB walletdb(wallet.strWalletFile);
    if (IsVaultSetMemberKey(key)) return walletdb.WriteVaultSignRestored();
    LOCK(wallet.cs_wallet);
    const CKeyID id = key.GetID();
    if (wallet.setVaultPendingKeys.count(id)) return true;
    if (!walletdb.WriteVaultPendingKey(id)) return false;
    wallet.setVaultPendingKeys.insert(id);
    return true;
}

bool CWallet::SetVaultRecipient(const uint256& recipientHash, const CScript& dest)
{
    AssertLockHeld(cs_wallet);
    auto it = mapVaultRecipients.find(recipientHash);
    if (it != mapVaultRecipients.end() && it->second == dest) return true;
    if (!CWalletDB(strWalletFile).WriteVaultRecipient(recipientHash, dest)) return false;
    mapVaultRecipients[recipientHash] = dest;
    return true;
}

bool CWallet::VaultKeyJoined(const CKeyID& id)
{
    AssertLockHeld(cs_wallet);
    CWalletDB walletdb(strWalletFile);
    if (!walletdb.WriteVaultSignRestored()) {   // the key stays pending: VaultSignHistoryMissing tries again
        LogPrintf("vault: an imported key joined a set, but the restore marker could not be written to %s\n", strWalletFile);
        return false;
    }
    walletdb.EraseVaultPendingKey(id);
    setVaultPendingKeys.erase(id);
    return true;
}

bool CWallet::VaultSignHistoryMissing(const std::set<CKeyID>& members)
{
    AssertLockHeld(cs_wallet);
    for (const CKeyID& id : members)
        if (setVaultPendingKeys.count(id) && !VaultKeyJoined(id)) return true;
    return CWalletDB(strWalletFile).ReadVaultSignRestored();
}

void CWallet::VaultCheckJoins(const CTransaction& tx, const CBlock* pblock)
{
    AssertLockHeld(cs_wallet);
    if (!pblock || setVaultPendingKeys.empty()) return;
    for (const CTxOut& o : tx.vout) {
        if (!vault::IsActOutput(o.scriptPubKey)) continue;
        vault::Act act;
        if (vault::DecodeAct(o.scriptPubKey, act) || act.type != vault::ACT_SET_JOIN) continue;
        const CKeyID id = act.join.memberKey.GetID();
        if (!setVaultPendingKeys.count(id)) continue;
        if (!VaultKeyJoined(id)) continue;
        LogPrintf("vault: an imported key joined set %s (tx %s): the wallet has no sign-once history for it; restore marker set "
                  "(set_signunlock / set_signcancel refuse until set_acknowledgerestore)\n", act.join.setId.GetHex(), tx.GetHash().GetHex());
    }
}

bool CWallet::MarkYedHeld()
{
    if (fYedHeld.exchange(true)) return true;
    if (!fFileBacked) return true;
    if (!CWalletDB(strWalletFile).WriteYedHeld()) {
        fYedHeld = false;   // try again at the next YED output or holder key
        LogPrintf("yellowback: could not write the has-held-YED marker to %s\n", strWalletFile);
        return false;
    }
    LogPrintf("yellowback: this wallet now holds YED or a YED holder key; marker \"yedheld\" written to %s\n", strWalletFile);
    return true;
}

bool WalletHoldsVaultMemberKey(const CWallet& wallet)
{
    auto snap = vault::TipSnapshot();
    if (!snap) return false;
    for (const vault::SetId& id : vault::ListSets(snap->Base()))
        for (const auto& m : snap->GetMembers(id))
            if (wallet.HaveKey(m.first.GetID())) return true;
    return false;
}

bool CWallet::LoadAtomicSwap(const CAtomicSwapInfo& swapInfo)
{
    // Called from CWalletDB::ReadKeyValue under cs_wallet (held by LoadWallet);
    // do not re-lock here.
    AssertLockHeld(cs_wallet);
    mapAtomicSwaps[swapInfo.GetSwapId()] = swapInfo;
    return true;
}

bool CWallet::GetAtomicSwap(const std::string& swapId, CAtomicSwapInfo& swapInfo) const
{
    LOCK(cs_wallet);
    auto it = mapAtomicSwaps.find(swapId);
    if (it == mapAtomicSwaps.end()) {
        return false;
    }
    swapInfo = it->second;
    return true;
}

std::vector<CAtomicSwapInfo> CWallet::ListAtomicSwaps() const
{
    LOCK(cs_wallet);
    std::vector<CAtomicSwapInfo> swaps;
    swaps.reserve(mapAtomicSwaps.size());
    for (const auto& [swapId, info] : mapAtomicSwaps) {
        swaps.push_back(info);
    }
    return swaps;
}

bool CWallet::EraseAtomicSwap(const std::string& swapId)
{
    LOCK(cs_wallet);
    mapAtomicSwaps.erase(swapId);
    if (!fFileBacked) {
        return true;
    }
    CWalletDB walletdb(strWalletFile);
    return walletdb.EraseAtomicSwap(swapId);
}

// ---------------------------------------------------------------------------
// deletetx: periodic purge of fully-spent + deeply-confirmed wallet
// transactions.
//
// Ported from the YCASH_WR build family. Primary audience is mining pools,
// whose wallets accumulate one coinbase wtx per mined block; without this,
// mapWallet grows monotonically forever and wallet.dat with it.
//
// Conservative Orchard handling: any wtx with non-empty orchardTxMeta is
// skipped. The Orchard wallet is Rust-side and does not yet have a
// remove-by-txid binding. Pool workflows (coinbase + transparent payouts)
// don't touch Orchard, so this is not a real constraint today; revisit if
// NU5 activates and pools start handling Orchard funds.
//
// Schema note: a purge writes "extx" tombstone records into walletdb so a
// rescan does not re-add the same wtxes. The tombstones are
// forward-compatible (older builds skip unknown record types) but not
// backward-compatible -- a downgrade would lose the tombstones and the
// wallet would bloat back to its pre-purge size on rescan.
// ---------------------------------------------------------------------------

void CWallet::ReorderWalletTransactions(
        std::map<std::pair<int,int>, const uint256>& mapSorted,
        int64_t& maxOrderPos)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    int maxSortNumber = chainActive.Tip()->nHeight + 1;
    for (const auto& [wtxid, wtx] : mapWallet) {
        maxOrderPos = std::max(maxOrderPos, wtx.nOrderPos);
        int confirms = wtx.GetDepthInMainChain(std::nullopt);
        if (confirms > 0) {
            int wtxHeight = mapBlockIndex[wtx.hashBlock]->nHeight;
            mapSorted.emplace(std::make_pair(std::make_pair(wtxHeight, wtx.nIndex), wtxid));
        } else {
            // Unconfirmed wtxes get pushed past all confirmed ones; their
            // relative order is preserved by the maxSortNumber counter.
            mapSorted.emplace(std::make_pair(std::make_pair(maxSortNumber, 0), wtxid));
            ++maxSortNumber;
        }
    }
}

void CWallet::UpdateWalletTransactionOrder(
        const std::map<std::pair<int,int>, const uint256>& mapSorted,
        bool resetOrder)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    int64_t previousPosition = 0;
    std::map<const uint256, const int64_t> mapUpdatedPos;
    for (const auto& [key, wtxid] : mapSorted) {
        auto itmw = mapWallet.find(wtxid);
        assert(itmw != mapWallet.end());
        const CWalletTx& wtx = itmw->second;
        if (wtx.nOrderPos <= previousPosition || resetOrder) {
            ++previousPosition;
            mapUpdatedPos.emplace(wtxid, previousPosition);
        } else {
            previousPosition = wtx.nOrderPos;
        }
    }

    CWalletDB walletdb(strWalletFile, "r+", false);
    for (const auto& [wtxid, orderpos] : mapUpdatedPos) {
        LogPrint("deletetx", "Reorder Tx - Updating position to %d for tx %s\n",
                 orderpos, wtxid.ToString());
        auto itmw = mapWallet.find(wtxid);
        assert(itmw != mapWallet.end());
        itmw->second.nOrderPos = orderpos;
        walletdb.WriteTx(itmw->second);
    }
    nOrderPosNext = previousPosition + 1;
    CWalletDB(strWalletFile).WriteOrderPosNext(nOrderPosNext);
    LogPrint("deletetx", "Reorder Tx - %d txes reordered, next position %d\n",
             (int)mapUpdatedPos.size(), nOrderPosNext);
}

unsigned int CWallet::DeleteTransactions(
        const std::vector<uint256>& removeTxs,
        const std::vector<uint256>& removeExpiredTxs)
{
    AssertLockHeld(cs_wallet);

    if (removeTxs.empty() && removeExpiredTxs.empty()) {
        return 0;
    }

    unsigned int nRemoved = 0;
    CWalletDB walletdb(strWalletFile, "r+", false);

    // Expired / conflicted / orphaned: not in main chain, so we erase them
    // entirely. No tombstone is written (a future rescan won't see them
    // again anyway -- they were never in the chain), but the spend-index
    // entries must be torn down to free the bookkeeping memory.
    for (const uint256& txid : removeExpiredTxs) {
        auto itmw = mapWallet.find(txid);
        if (itmw == mapWallet.end()) continue;
        const bool fRemoveFromSpends = !itmw->second.IsCoinBase();
        if (mapWallet.erase(txid)) {
            if (fRemoveFromSpends) {
                RemoveFromSpends(txid);
            }
            if (walletdb.EraseTx(txid)) {
                ++nRemoved;
                LogPrint("deletetx", "Deleted expired/conflicted wtx %s\n", txid.ToString());
            } else {
                LogPrintf("DeleteTransactions: failed to erase expired wtx %s from walletdb\n",
                          txid.ToString());
            }
        }
    }

    // Fully spent + deeply confirmed: erase and tombstone. The tombstone
    // prevents a later rescan from re-discovering and re-adding the wtx,
    // which would silently undo the purge.
    for (const uint256& txid : removeTxs) {
        if (mapWallet.erase(txid)) {
            AddToEx(txid, /*fFromLoadWallet=*/false);
            if (walletdb.EraseTx(txid)) {
                ++nRemoved;
                LogPrint("deletetx", "Deleted spent wtx %s\n", txid.ToString());
            } else {
                LogPrintf("DeleteTransactions: failed to erase spent wtx %s from walletdb\n",
                          txid.ToString());
            }
        }
    }

    return nRemoved;
}

void CWallet::DeleteWalletTransactions(const CBlockIndex* pindex)
{
    if (!pindex || !fTxDeleteEnabled) {
        return;
    }

    LOCK2(cs_main, cs_wallet);

    // Refuse to operate on a wallet that is still small enough to be the
    // last-N retention window itself.
    if (mapWallet.size() <= nKeepLastNTransactions) {
        return;
    }

    int64_t nTime1 = GetTimeMicros();
    LogPrint("deletetx", "DeleteWalletTransactions() enter at height %d\n", pindex->nHeight);

    const int nDeleteAfter = (int)nDeleteTransactionsAfterNBlocks;

    // Sort wallet by (blockHeight, txIndex) so the retention window means
    // "newest by chain order" rather than "newest by wallet insertion order".
    std::map<std::pair<int,int>, const uint256> mapSorted;
    int64_t maxOrderPos = 0;
    ReorderWalletTransactions(mapSorted, maxOrderPos);

    // If nOrderPos values have drifted far beyond the wtx count (e.g. after
    // many purge cycles), reset them. Otherwise just patch where needed.
    UpdateWalletTransactionOrder(mapSorted, maxOrderPos > int64_t(mapSorted.size()) * 10);

    std::vector<uint256> removeTxs;
    std::vector<uint256> removeExpiredTxs;
    int txConflictCount = 0;
    int txUnConfirmed = 0;
    int txCount = 0;

    for (const auto& [key, wtxid] : mapSorted) {
        auto itmw = mapWallet.find(wtxid);
        assert(itmw != mapWallet.end());
        const CWalletTx* pwtx = &(itmw->second);
        ++txCount;

        const int wtxDepth = pwtx->GetDepthInMainChain(std::nullopt);
        if (wtxDepth == 0) {
            ++txUnConfirmed;
        }

        // Conservative Orchard guard: any wtx the wallet has Orchard
        // bookkeeping for is left alone. Pool wtxes (coinbases + transparent
        // payouts) never trip this; only Orchard-using wallets do.
        if (!pwtx->orchardTxMeta.empty()) {
            continue;
        }

        // Newer than the retention window: keep.
        if (wtxDepth < nDeleteAfter && wtxDepth >= 0) {
            continue;
        }

        bool deleteTx = true;

        if (wtxDepth == -1) {
            // Not in main chain -- conflicted, expired, or orphaned.
            if (!fTxConflictDeleteEnabled) {
                continue;
            }
            if (IsExpiredTx(*pwtx, pindex->nHeight)) {
                removeExpiredTxs.push_back(wtxid);
                ++txConflictCount;
            } else if (pwtx->IsCoinBase()) {
                auto mi_orphan = mapBlockIndex.find(pwtx->hashBlock);
                if (mi_orphan != mapBlockIndex.end()) {
                    const CBlockIndex* pindex_orphan = mi_orphan->second;
                    if (pindex->nHeight > pindex_orphan->nHeight + COINBASE_MATURITY) {
                        removeExpiredTxs.push_back(wtxid);
                        ++txConflictCount;
                    }
                } else {
                    // Block index gone entirely -- safe to drop.
                    removeExpiredTxs.push_back(wtxid);
                    ++txConflictCount;
                }
            } else if (pwtx->nExpiryHeight == 0) {
                // "Ghost" tx: not coinbase, not in chain, no expiry. Drop.
                removeExpiredTxs.push_back(wtxid);
                ++txConflictCount;
            }
            continue;
        }

        // Confirmed and old enough: now do the spent-ness checks.

        // Sapling: any of our notes still unspent (or spent too recently)?
        for (const auto& [op, nd] : pwtx->mapSaplingNoteData) {
            if (!nd.nullifier ||
                GetSaplingSpendDepth(nd.nullifier.value()) <= nDeleteTransactionsAfterNBlocks) {
                deleteTx = false;
                break;
            }
        }
        if (!deleteTx) continue;

        // Sapling: do we still have parents in the wallet?
        for (const auto& spend : pwtx->GetSaplingSpends()) {
            const libzcash::nullifier_t nullifier = spend.nullifier();
            if (IsSaplingNullifierFromMe(nullifier)) {
                auto it = mapSaplingNullifiersToNotes.find(nullifier);
                if (it == mapSaplingNullifiersToNotes.end()) continue;
                const uint256& parentHash = it->second.hash;
                if (parentHash != wtxid && GetWalletTx(parentHash) != nullptr) {
                    if (std::find(removeTxs.begin(), removeTxs.end(), parentHash) == removeTxs.end()) {
                        deleteTx = false;
                        break;
                    }
                }
            }
        }
        if (!deleteTx) continue;

        // Sprout: spent recently?
        for (const auto& [op, nd] : pwtx->mapSproutNoteData) {
            if (!nd.nullifier ||
                GetSproutSpendDepth(nd.nullifier.value()) <= nDeleteTransactionsAfterNBlocks) {
                deleteTx = false;
                break;
            }
        }
        if (!deleteTx) continue;

        // Sprout: still have parents?
        for (const auto& jsdesc : pwtx->vJoinSplit) {
            for (const uint256& nullifier : jsdesc.nullifiers) {
                if (IsSproutNullifierFromMe(nullifier)) {
                    auto it = mapSproutNullifiersToNotes.find(nullifier);
                    if (it == mapSproutNullifiersToNotes.end()) continue;
                    const uint256& parentHash = it->second.hash;
                    if (parentHash != wtxid && GetWalletTx(parentHash) != nullptr) {
                        if (std::find(removeTxs.begin(), removeTxs.end(), parentHash) == removeTxs.end()) {
                            deleteTx = false;
                            break;
                        }
                    }
                }
            }
            if (!deleteTx) break;
        }
        if (!deleteTx) continue;

        // Transparent: any of our outputs still unspent (or spent too recently)?
        for (unsigned int i = 0; i < pwtx->vout.size(); ++i) {
            if (IsMine(pwtx->vout[i])) {
                if (GetSpendDepth(wtxid, i) <= nDeleteTransactionsAfterNBlocks) {
                    deleteTx = false;
                    break;
                }
            }
        }
        if (!deleteTx) continue;

        // Transparent: still have parents?
        for (const CTxIn& txin : pwtx->vin) {
            const uint256& parentHash = txin.prevout.hash;
            if (parentHash != wtxid && GetWalletTx(parentHash) != nullptr) {
                if (std::find(removeTxs.begin(), removeTxs.end(), parentHash) == removeTxs.end()) {
                    deleteTx = false;
                    break;
                }
            }
        }
        if (!deleteTx) continue;

        // Honour the "always keep last N" floor. We're walking in chain-order,
        // so the position of this wtx from the end of mapSorted is the count
        // of newer wtxes plus the conflicted/unconfirmed offsets that don't
        // count toward retention.
        if (mapSorted.size() - txCount <
            nKeepLastNTransactions + txConflictCount + txUnConfirmed) {
            continue;
        }

        if (removeTxs.size() < (size_t)MAX_DELETE_TX_SIZE) {
            removeTxs.push_back(wtxid);
        }
        if (removeTxs.size() == (size_t)MAX_DELETE_TX_SIZE) {
            break;
        }
    }

    const size_t nExpired = removeExpiredTxs.size();
    const size_t nSpent = removeTxs.size();
    const unsigned int nRemoved = DeleteTransactions(removeTxs, removeExpiredTxs);
    if (nRemoved > 0) {
        LogPrintf("DeleteWalletTransactions: marked %zu expired + %zu spent, removed %u; "
                  "mapWallet size now %zu\n",
                  nExpired, nSpent, nRemoved, mapWallet.size());
    }

    // Online BDB compaction: once enough wtxes have been freed, ask BDB to
    // return empty pages to the free list and (with DB_FREE_SPACE) truncate
    // the file end. This is what keeps wallet.dat actually shrinking on a
    // long-running pool node without requiring a restart.
    nDeletedTxes += nRemoved;
    if (fFileBacked && nDeletedTxes >= COMPACT_THRESHOLD) {
        CWalletDB walletdb(strWalletFile, "r+", false);
        if (walletdb.PageCompact()) {
            LogPrintf("DeleteWalletTransactions: wallet.dat compacted after %u purges\n",
                      nDeletedTxes);
        }
        nDeletedTxes = 0;
    }

    const int64_t nTime2 = GetTimeMicros();
    LogPrint("deletetx", "DeleteWalletTransactions() leave after %.2f ms\n",
             (nTime2 - nTime1) * 0.001);
}

void CWallet::ClearNoteWitnessCache()
{
    LOCK(cs_wallet);
    for (std::pair<const uint256, CWalletTx>& wtxItem : mapWallet) {
        for (mapSproutNoteData_t::value_type& item : wtxItem.second.mapSproutNoteData) {
            item.second.witnesses.clear();
            item.second.witnessHeight = -1;
        }
        for (mapSaplingNoteData_t::value_type& item : wtxItem.second.mapSaplingNoteData) {
            item.second.witnesses.clear();
            item.second.witnessHeight = -1;
        }
    }
    nWitnessCacheSize = 0;
    nWitnessTop = -1;

    // This resets spentness information in addition to the Orchard note witness
    // caches, which is fine because it will be recovered during the reindex or
    // rescan that called `ClearNoteWitnessCache()`.
    orchardWallet.Reset();
}

template<typename NoteDataMap>
static void UpdateSpentHeightAndMaybePruneWitnesses(NoteDataMap& noteDataMap, int indexHeight, const uint256& nullifier)
{
    for (auto& [k, nd] : noteDataMap) {
        // If the note has no witnesses, then either the note has not been mined
        // (and thus cannot be spent at this height), or has been spent for long
        // enough that we will never unspend it. Either way, we can skip the
        // spentness check and pruning.
        if (nd.witnesses.empty()) continue;

        // Update spent heights on Sprout and Sapling note data. We know here that
        // the block is in the main chain (or else this function wouldn't have been
        // called with it), so any nullifier that appears in it is by definition a
        // spend. If the note has no nullifier, we can't do a spentness check.
        if (nd.nullifier.has_value() && nd.nullifier.value() == nullifier) {
            nd.spentHeight = indexHeight;
        }

        // Prune witnesses for notes spent more than WITNESS_CACHE_SIZE blocks ago,
        // so we stop updating their witnesses. This is safe to do because we know
        // we won't roll back more than WITNESS_CACHE_SIZE blocks due to checks
        // elsewhere in the code.
        if (nd.spentHeight.has_value() && nd.spentHeight.value() + WITNESS_CACHE_SIZE < indexHeight) {
            nd.witnesses.clear();
            nd.witnessHeight = -1;
        }
    }
}

template<typename NoteDataMap>
static void CopyPreviousWitnesses(NoteDataMap& noteDataMap, int indexHeight, int64_t nWitnessCacheSize)
{
    for (auto& [k, nd] : noteDataMap) {
        // Only increment witnesses that are behind the current height
        if (nd.witnessHeight < indexHeight) {
            // Check the validity of the cache
            // The only time a note witnessed above the current height
            // would be invalid here is during a reindex when blocks
            // have been decremented, and we are incrementing the blocks
            // immediately after.
            assert(nWitnessCacheSize >= nd.witnesses.size());
            // `witnessHeight` should only be in one of two cases:
            // - -1, indicating that this note does not need to track witnesses.
            //   This may be because the note is not mined, or because the note
            //   was spent long enough ago that its witness cache was cleared.
            // - The height prior to the current height, indicating that this
            //   note is being actively incremented.
            assert((nd.witnessHeight == -1) || (nd.witnessHeight == indexHeight - 1));
            // Copy the witness for the previous block if we have one
            if (nd.witnesses.size() > 0) {
                nd.witnesses.push_front(nd.witnesses.front());
            }
            if (nd.witnesses.size() > WITNESS_CACHE_SIZE) {
                nd.witnesses.pop_back();
            }
        }
    }
}

template<typename NoteData>
static void AppendNoteCommitment(NoteData& nd, int indexHeight, int64_t nWitnessCacheSize, const uint256& note_commitment)
{
    // No empty witnesses can reach here. Before any append, the note must be already witnessed.
    if (nd.witnessHeight < indexHeight && nd.witnesses.size() > 0) {
        // Check the validity of the cache
        // See comment in CopyPreviousWitnesses about validity.
        assert(nWitnessCacheSize >= (int64_t) nd.witnesses.size());
        nd.witnesses.front().append(note_commitment);
    }
}

template<typename NoteData, typename Witness>
static void WitnessMyNoteIfNecessary(NoteData& nd, int indexHeight, int64_t nWitnessCacheSize, const Witness& witness)
{
    // A cache with room left starts at the note's block. If that is above indexHeight, it belongs to a replaced block.
    if (nd.witnesses.size() < WITNESS_CACHE_SIZE && nd.witnessHeight - (int64_t) nd.witnesses.size() >= indexHeight) {
        nd.witnesses.clear();
        nd.witnessHeight = -1;
    }
    if (nd.witnessHeight < indexHeight) {
        if (!nd.witnesses.empty()) {
            // We think this can happen because we write out the
            // witness cache state after every block increment or
            // decrement, but the block index itself is written in
            // batches. So if the node crashes in between these two
            // operations, it is possible for IncrementNoteWitnesses
            // to be called again on previously-cached blocks. This
            // doesn't affect existing cached notes because of the
            // NoteData::witnessHeight checks. See #1378 for details.
            LogPrintf("Inconsistent witness cache state found\n- Cache size: %d\n- Top (height %d): %s\n- New (height %d): %s\n",
                    nd.witnesses.size(),
                    nd.witnessHeight,
                    nd.witnesses.front().root().GetHex(),
                    indexHeight,
                    witness.root().GetHex());
            nd.witnesses.clear();
        }
        nd.witnesses.push_front(witness);
        // Set height to one less than pindex so it gets incremented
        nd.witnessHeight = indexHeight - 1;
        // Check the validity of the cache
        // See comment in CopyPreviousWitnesses about validity.
        assert(nWitnessCacheSize >= (int64_t) nd.witnesses.size());
    }
}

template<typename NoteDataMap>
static void UpdateWitnessHeights(NoteDataMap& noteDataMap, int indexHeight, int64_t nWitnessCacheSize)
{
    for (auto& [k, nd] : noteDataMap) {
        // At this point, we can be in one of three cases:
        // - Notes with a witnessHeight greater than indexHeight are not updated
        //   (as this is a rescan).
        // - All newly and actively witnessed notes will have a witness height
        //   below indexHeight and at least one witness, for which we need to
        //   set the note's witnessHeight accurately.
        // - Any note we are not witnessing because either it hasn't been mined
        //   yet or it was spent more than WITNESS_CACHE_SIZE blocks ago, is
        //   guaranteed to have no witnesses and a witnessHeight of -1.
        if (nd.witnessHeight < indexHeight) {
            if (nd.witnesses.empty()) {
                assert(nd.witnessHeight == -1);
            } else {
                nd.witnessHeight = indexHeight;
            }
            // Check the validity of the cache
            // See comment in CopyPreviousWitnesses about validity.
            assert(nWitnessCacheSize >= (int64_t) nd.witnesses.size());
        }
    }
}

template<typename NoteData, typename OutPoint>
static void IncrementNoteWitnesses(std::map<OutPoint, NoteData>& noteDataMap,
                                   const std::vector<uint256>& noteCommitments,
                                   const std::vector<uint256>& nullifiers,
                                   int chainHeight,
                                   int nPrevWitnessCacheSize,
                                   int nWitnessCacheSize)
{
    if (noteDataMap.empty()) return; // Nothing to do

    // Update spentness information for notes. This will never, in practice,
    // prune witnesses for new notes witnessed in this block.
    for (const auto& nullifier : nullifiers) {
        ::UpdateSpentHeightAndMaybePruneWitnesses(noteDataMap, chainHeight, nullifier);
    }

    // For any notes that still have stored witnesses (and thus are still being
    // incremented), copy their previous witness so we have a starting point to
    // which we can append this block's commitments.
    ::CopyPreviousWitnesses(noteDataMap, chainHeight, nPrevWitnessCacheSize);

    // Append new notes commitments.
    for (const auto& noteComm : noteCommitments) {
        for (auto& item : noteDataMap) {
            ::AppendNoteCommitment(item.second, chainHeight, nWitnessCacheSize, noteComm);
        }
    }

    // Set last processed height.
    ::UpdateWitnessHeights(noteDataMap, chainHeight, nWitnessCacheSize);
}


template<typename NoteDataMap, typename Tree>
static void DropWitnessesOffChain(NoteDataMap& noteDataMap, int indexHeight, const std::vector<uint256>& noteCommitments, const Tree& tree, std::optional<uint256>& root, int& nTop, int& nRewound, int& nDropped)
{
    for (auto& item : noteDataMap) {
        auto& nd = item.second;
        nTop = std::max(nTop, nd.witnessHeight);
        const int64_t nAbove = (int64_t) nd.witnessHeight - indexHeight;
        if (nAbove < 0 || nAbove >= (int64_t) nd.witnesses.size()) continue;
        const auto cached = std::next(nd.witnesses.begin(), nAbove);
        const auto previous = std::next(cached);
        bool fOnChain;
        if (previous != nd.witnesses.end()) {
            auto expected = *previous;
            for (const uint256& noteCommitment : noteCommitments) expected.append(noteCommitment);
            // The roots decide: operator== also compares cursor_depth, which differs between a witness read from
            // disk and the same one built by append. A witness's root is computed from its note's path, so equal
            // roots mean a path that is valid for the block's tree.
            fOnChain = expected == *cached || expected.root() == cached->root();
        } else {
            if (!root) {
                Tree after = tree;
                for (const uint256& noteCommitment : noteCommitments) after.append(noteCommitment);
                root = after.root();
            }
            fOnChain = cached->root() == *root;
        }
        if (fOnChain) continue;
        nd.witnesses.erase(nd.witnesses.begin(), previous);
        nd.witnessHeight = nd.witnesses.empty() ? -1 : indexHeight - 1;
        nd.witnesses.empty() ? nDropped++ : nRewound++;
    }
}

void CWallet::IncrementNoteWitnesses(
        const Consensus::Params& consensus,
        const CBlockIndex* pindex,
        const CBlock* pblockIn,
        MerkleFrontiers& frontiers,
        bool performOrchardWalletUpdates)
{
    LOCK(cs_wallet);
    int chainHeight = pindex->nHeight;

    // Set the update cache flag.
    int64_t nPrevWitnessCacheSize = nWitnessCacheSize;
    nWitnessCacheSize = std::min(nWitnessCacheSize + 1, (int64_t) WITNESS_CACHE_SIZE);

    // Read the block from disk if we don't already have it.
    const CBlock* pblock {pblockIn};
    CBlock block;
    if (!pblock) {
        if (!ReadBlockFromDisk(block, pindex, consensus)) {
            throw std::runtime_error(
                strprintf("Can't read block %d from disk (%s)", pindex->nHeight, pindex->GetBlockHash().GetHex()));
        }
        pblock = &block;
    }

    // A cache can reach this block already: after a rescan, or when the wallet was written ahead of the chain. Its
    // witnesses are right as long as they agree with the blocks of the active chain.
    if (chainHeight <= nWitnessTop) {
        std::vector<uint256> sprout, sapling;
        for (const CTransaction& tx : pblock->vtx) {
            for (const JSDescription& jsdesc : tx.vJoinSplit) sprout.insert(sprout.end(), jsdesc.commitments.begin(), jsdesc.commitments.end());
            for (const auto& output : tx.GetSaplingOutputs()) sapling.emplace_back(uint256::FromRawBytes(output.cmu()));
        }
        std::optional<uint256> sproutRoot, saplingRoot;
        int nRewound = 0, nDropped = 0;
        nWitnessTop = -1;
        for (std::pair<const uint256, CWalletTx>& wtxItem : mapWallet) {
            ::DropWitnessesOffChain(wtxItem.second.mapSproutNoteData, chainHeight, sprout, frontiers.sprout, sproutRoot, nWitnessTop, nRewound, nDropped);
            ::DropWitnessesOffChain(wtxItem.second.mapSaplingNoteData, chainHeight, sapling, frontiers.sapling, saplingRoot, nWitnessTop, nRewound, nDropped);
        }
        if (nRewound + nDropped > 0) {
            LogPrintf("Note witnesses: the wallet's chain differs from the active one at height %d: %d notes rewound to the block "
                      "before, %d without a witness (the next start scans for those mined below it)\n", chainHeight, nRewound, nDropped);
        }
    }
    nWitnessTop = std::max(nWitnessTop, chainHeight);

    // We want to minimise the number of times we loop over both the entire block,
    // and the entire wallet. The strategy we use to achieve this is to first loop
    // over the block, witnessing new notes as we go, and at the same time we cache
    // the information necessary to increment the witnesses for existing notes.
    // This costs us memory (bounded by the block size) in exchange for only needing
    // to loop over mapWallet in a single location (plus some lookups that are
    // sublinear in the size of the wallet).
    std::vector<uint256> noteCommitmentsSprout;
    std::vector<uint256> nullifiersSprout;
    std::vector<std::pair<CWalletTx*, SproutNoteData*>> inBlockNotesSprout;
    std::vector<uint256> noteCommitmentsSapling;
    std::vector<uint256> nullifiersSapling;
    std::vector<std::pair<CWalletTx*, SaplingNoteData*>> inBlockNotesSapling;

    // 1) Loop over the block txs and gather the note commitments ordered.
    // If the tx is from this wallet, witness it and append the next block note commitments on top.
    for (const CTransaction& tx : pblock->vtx) {
        if (tx.vJoinSplit.empty() && tx.GetSaplingSpendsCount() == 0 && tx.GetSaplingOutputsCount() == 0) continue;
        auto hash = tx.GetHash();
        auto txInWallet = mapWallet.find(hash);

        // Sprout
        for (size_t i = 0; i < tx.vJoinSplit.size(); i++) {
            const JSDescription& jsdesc = tx.vJoinSplit[i];
            for (uint8_t j = 0; j < jsdesc.commitments.size(); j++) {
                const uint256& note_commitment = jsdesc.commitments[j];
                frontiers.sprout.append(note_commitment);
                noteCommitmentsSprout.emplace_back(note_commitment);
                nullifiersSprout.emplace_back(jsdesc.nullifiers[j]);

                // Append note commitment to the notes belonging to the wallet found in this block.
                // This is done here to append only the notes that occur after the witness.
                for (auto& item : inBlockNotesSprout) {
                    ::AppendNoteCommitment(*(item.second), pindex->nHeight, nWitnessCacheSize, note_commitment);
                }

                // For each note in the transaction that is for this wallet, witness it for the
                // first time and add it to the list of notes we're tracking from this block.
                if (txInWallet != mapWallet.end()) {
                    CWalletTx* wtx = &txInWallet->second;
                    auto ndIt = wtx->mapSproutNoteData.find({hash, i, j});
                    if (ndIt != wtx->mapSproutNoteData.end()) {
                        SproutNoteData* nd = &ndIt->second;
                        ::WitnessMyNoteIfNecessary(*nd, chainHeight, nWitnessCacheSize, frontiers.sprout.witness());
                        inBlockNotesSprout.emplace_back(std::make_pair(wtx, nd));
                    }
                }
            }
        }
        // Sapling
        for (const auto& spend : tx.GetSaplingSpends()) {
            nullifiersSapling.emplace_back(uint256::FromRawBytes(spend.nullifier()));
        }
        uint32_t i = 0;
        for (const auto& output : tx.GetSaplingOutputs()) {
            const uint256& note_commitment = uint256::FromRawBytes(output.cmu());
            frontiers.sapling.append(note_commitment);
            noteCommitmentsSapling.emplace_back(note_commitment);

            // Append note commitment to the notes belonging to the wallet found in this block.
            // This is done here to append only the notes that occur after the witness.
            for (auto& item : inBlockNotesSapling) {
                ::AppendNoteCommitment(*(item.second), chainHeight, nWitnessCacheSize, note_commitment);
            }

            // For each note in the transaction that is for this wallet, witness it for the
            // first time and add it to the list of notes we're tracking from this block.
            if (txInWallet != mapWallet.end()) {
                CWalletTx* wtx = &txInWallet->second;
                auto ndIt = wtx->mapSaplingNoteData.find({hash, i});
                if (ndIt != wtx->mapSaplingNoteData.end()) {
                    SaplingNoteData* nd = &ndIt->second;
                    ::WitnessMyNoteIfNecessary(*nd, chainHeight, nWitnessCacheSize, frontiers.sapling.witness());
                    inBlockNotesSapling.emplace_back(std::make_pair(wtx, nd));
                }
            }
            i++;
        }
    }

    // 2) Update witness heights for notes witnessed in this block. This means
    //    that when we run the incrementing logic again over the entire wallet
    //    below, the notes we found in this wallet will be skipped, due to the
    //    same witnessHeight logic we use to skip existing notes when rescanning.
    for (auto& item : inBlockNotesSapling) {
        ::UpdateWitnessHeights(item.first->mapSaplingNoteData, chainHeight, nWitnessCacheSize);
    }
    for (auto& item : inBlockNotesSprout) {
        ::UpdateWitnessHeights(item.first->mapSproutNoteData, chainHeight, nWitnessCacheSize);
    }

    // 3) Apply the information we collected to the existing notes in the
    //    wallet that we are tracking. Step (2) above ensures that we won't
    //    attempt to re-update the notes discovered in this block even though
    //    we iterate over all of mapWallet.
    for (auto& it : mapWallet) {
        CWalletTx& wtx = it.second;
        // Sprout
        ::IncrementNoteWitnesses(wtx.mapSproutNoteData,
                                 noteCommitmentsSprout,
                                 nullifiersSprout,
                                 chainHeight,
                                 nPrevWitnessCacheSize,
                                 nWitnessCacheSize);
        // Sapling
        ::IncrementNoteWitnesses(wtx.mapSaplingNoteData,
                                 noteCommitmentsSapling,
                                 nullifiersSapling,
                                 chainHeight,
                                 nPrevWitnessCacheSize,
                                 nWitnessCacheSize);
    }

    // If we're at or beyond NU5 activation, initialize if necessary and then
    // update the Orchard note commitment tree.
    if (performOrchardWalletUpdates && consensus.NetworkUpgradeActive(pindex->nHeight, Consensus::UPGRADE_NU5)) {
        if (!orchardWallet.GetLastCheckpointHeight().has_value()) {
            orchardWallet.InitNoteCommitmentTree(frontiers.orchard);
        }
        assert(orchardWallet.CheckpointNoteCommitmentTree(pindex->nHeight));

        assert(orchardWallet.AppendNoteCommitments(pindex->nHeight, *pblock));

        // This assertion slows scanning for blocks with few shielded transactions by an
        // order of magnitude. It is only intended as a consistency check between the node
        // and wallet computing trees. Commented out until we have figured out what is
        // causing the slowness and fixed it.
        // https://github.com/zcash/zcash/issues/6052
        //assert(pindex->hashFinalOrchardRoot == orchardWallet.GetLatestAnchor());
    }

    // For performance reasons, we write out the witness cache in
    // CWallet::SetBestChain() (which also ensures that overall consistency
    // of the wallet.dat is maintained).
}

template<typename NoteDataMap>
static void DecrementNoteWitnesses(NoteDataMap& noteDataMap, int indexHeight, int64_t nWitnessCacheSize)
{
    for (auto& item : noteDataMap) {
        auto* nd = &(item.second);
        // The block that spent the note is being removed: do not prune its witnesses.
        if (nd->spentHeight.has_value() && nd->spentHeight.value() >= indexHeight) nd->spentHeight.reset();
        // Only decrement witnesses that are not above the current height
        if (nd->witnessHeight <= indexHeight) {
            // Check the validity of the cache
            // See comment below (this would be invalid if there were a
            // prior decrement).
            assert(nWitnessCacheSize >= nd->witnesses.size());
            // `witnessHeight` should only be in one of two cases:
            // - -1, indicating that this note does not need to track witnesses.
            //   This may be because the note is not mined, or because the note
            //   was spent long enough ago that its witness cache was cleared.
            // - The current height, indicating that this note is being actively
            //   decremented.
            assert((nd->witnessHeight == -1) || (nd->witnessHeight == indexHeight));
            if (nd->witnesses.size() > 0) {
                nd->witnesses.pop_front();
            }
            if (nd->witnesses.empty()) {
                // We are in one of three cases:
                // - We weren't tracking witnesses, so we continue to not do so.
                // - The note has been unmined (and we popped the last witnees
                //   we were tracking), so we stop tracking witnesses.
                // - A rollback greater than nWitnessCacheSize has occurred, in
                //   which case CWallet::DecrementNoteWitnesses will fail an
                //   assertion after this function returns (as expected, because
                //   wallet assumptions are broken and we cannot progress).
                nd->witnessHeight = -1;
            } else {
                // indexHeight is the height of the block being removed, so
                // the new witness cache height is one below it.
                nd->witnessHeight = indexHeight - 1;
            }
        }
        // Check the validity of the cache
        // Technically if there are notes witnessed above the current
        // height, their cache will now be invalid (relative to the new
        // value of nWitnessCacheSize). However, this would only occur
        // during a reindex, and by the time the reindex reaches the tip
        // of the chain again, the existing witness caches will be valid
        // again.
        // We don't set nWitnessCacheSize to zero at the start of the
        // reindex because the on-disk blocks had already resulted in a
        // chain that didn't trigger the assertion below.
        if (nd->witnessHeight < indexHeight) {
            // Subtract 1 to compare to what nWitnessCacheSize will be after
            // decrementing.
            assert((nWitnessCacheSize - 1) >= nd->witnesses.size());
        }
    }
}

void CWallet::DecrementNoteWitnesses(const Consensus::Params& consensus, const CBlockIndex* pindex)
{
    LOCK(cs_wallet);
    bool hasSprout = false;
    bool hasSapling = false;
    for (std::pair<const uint256, CWalletTx>& wtxItem : mapWallet) {
        hasSprout |= !wtxItem.second.mapSproutNoteData.empty();
        ::DecrementNoteWitnesses(wtxItem.second.mapSproutNoteData, pindex->nHeight, nWitnessCacheSize);
        hasSapling |= !wtxItem.second.mapSaplingNoteData.empty();
        ::DecrementNoteWitnesses(wtxItem.second.mapSaplingNoteData, pindex->nHeight, nWitnessCacheSize);
    }
    if (nWitnessCacheSize > 0) {
        nWitnessCacheSize -= 1;
    }
    // TODO: If nWitnessCache is zero, we need to regenerate the caches (#1302);
    // however, if we have never observed Sprout or Sapling notes, this is okay
    // because then the witness cache size can remain at 0.
    assert(!(hasSprout || hasSapling) || nWitnessCacheSize > 0);

    // ORCHARD: rewind to the last checkpoint.
    if (consensus.NetworkUpgradeActive(pindex->nHeight, Consensus::UPGRADE_NU5)) {
        // pindex->nHeight is the height of the block being removed, so we rewind
        // to the previous block height
        uint32_t uResultHeight{0};
        assert(pindex->nHeight >= 1);
        assert(orchardWallet.Rewind(pindex->nHeight - 1, uResultHeight));
        assert(uResultHeight == pindex->nHeight - 1);
        // If we have no checkpoints after the rewind, then the latest anchor of the
        // wallet's Orchard note commitment tree will be in an indeterminate state and it
        // will be overwritten in the next `IncrementNoteWitnesses` call, so we can skip
        // the check against `hashFinalOrchardRoot`.
        auto walletLastCheckpointHeight = orchardWallet.GetLastCheckpointHeight();
        if (walletLastCheckpointHeight.has_value()) {
            assert(pindex->pprev->hashFinalOrchardRoot == orchardWallet.GetLatestAnchor());
        }
    }

    // For performance reasons, we write out the witness cache in
    // CWallet::SetBestChain() (which also ensures that overall consistency
    // of the wallet.dat is maintained).
}

struct NoteWitnessCheck {
    int nRewound = 0;   // notes
    int64_t nDepth = 0; // the deepest rewind, in blocks
    int nDropped = 0;
    int nKept = 0;
};

template<typename NoteDataMap, typename IsSpent>
static bool CheckNoteWitnesses(NoteDataMap& noteDataMap, int nHeight, const uint256& root, bool fMined, const IsSpent& isSpent, NoteWitnessCheck& check)
{
    bool fMissing = false;
    for (auto& item : noteDataMap) {
        auto& nd = item.second;
        const int64_t nAbove = (int64_t) nd.witnessHeight - nHeight;
        if (!nd.witnesses.empty()) {
            if (nAbove >= (int64_t) nd.witnesses.size()) {
                // Nothing to compare at nHeight: IncrementNoteWitnesses does it at the first block the cache covers.
                if (fMined) {
                    check.nKept++;
                    continue;
                }
                nd.witnesses.clear();
            } else if (nAbove < 0 || std::next(nd.witnesses.begin(), nAbove)->root() != root) {
                nd.witnesses.clear();
            } else if (nAbove > 0) {
                nd.witnesses.erase(nd.witnesses.begin(), std::next(nd.witnesses.begin(), nAbove));
                nd.witnessHeight = nHeight;
                check.nRewound++;
                check.nDepth = std::max(check.nDepth, nAbove);
            }
            if (nd.witnesses.empty()) check.nDropped++;
        }
        if (nd.witnesses.empty()) {
            nd.witnessHeight = -1;
            fMissing |= fMined && !isSpent(nd.nullifier);
        }
    }
    return fMissing;
}

CBlockIndex* CWallet::CheckNoteWitnesses(const CBlockIndex* pindex)
{
    LOCK2(cs_main, cs_wallet);
    const uint256 saplingRoot = Params().GetConsensus().NetworkUpgradeActive(pindex->nHeight, Consensus::UPGRADE_SAPLING) ?
        pindex->hashFinalSaplingRoot : SaplingMerkleTree::empty_root();
    const CBlockIndex* pindexNext = chainActive.Next(pindex);
    const uint256 sproutRoot = pindexNext ? pindexNext->hashSproutAnchor : pcoinsTip->GetBestAnchor(SPROUT);
    auto isSpentIn = [&](const TxNullifiers& spends, const std::optional<uint256>& nullifier) {
        if (!nullifier) return false;
        const auto range = spends.equal_range(*nullifier);
        for (auto it = range.first; it != range.second; ++it) {
            const auto mit = mapWallet.find(it->second);
            if (mit != mapWallet.end() && mit->second.GetDepthInMainChain(std::nullopt) > 0) return true;
        }
        return false;
    };
    NoteWitnessCheck check;
    CBlockIndex* pindexFirst = nullptr;
    for (std::pair<const uint256, CWalletTx>& wtxItem : mapWallet) {
        CWalletTx& wtx = wtxItem.second;
        if (wtx.mapSproutNoteData.empty() && wtx.mapSaplingNoteData.empty()) continue;
        const auto mi = mapBlockIndex.find(wtx.hashBlock);
        CBlockIndex* pindexMined = mi != mapBlockIndex.end() && chainActive.Contains(mi->second) ? mi->second : nullptr;
        const bool fMined = pindexMined && pindexMined->nHeight <= pindex->nHeight;
        bool fMissing = ::CheckNoteWitnesses(wtx.mapSproutNoteData, pindex->nHeight, sproutRoot, fMined,
            [&](const std::optional<uint256>& nullifier) { return isSpentIn(mapTxSproutNullifiers, nullifier); }, check);
        fMissing |= ::CheckNoteWitnesses(wtx.mapSaplingNoteData, pindex->nHeight, saplingRoot, fMined,
            [&](const std::optional<uint256>& nullifier) { return isSpentIn(mapTxSaplingNullifiers, nullifier); }, check);
        if (fMissing && (!pindexFirst || pindexMined->nHeight < pindexFirst->nHeight)) pindexFirst = pindexMined;
    }
    if (check.nRewound + check.nDropped + check.nKept > 0) {
        LogPrintf("Note witnesses: %d notes rewound to height %d (up to %d blocks), %d dropped, %d kept above it until the chain reaches them\n",
                  check.nRewound, pindex->nHeight, check.nDepth, check.nDropped, check.nKept);
    }
    return pindexFirst;
}

bool CWallet::CanScanFrom(const CBlockIndex* pindexFirst) const
{
    AssertLockHeld(cs_main);
    // The scan skips the blocks before these limits.
    const int64_t nBirthday = nForceBirthday ? nForceBirthday : nTimeFirstKey;
    if (nBirthday && pindexFirst->GetBlockTime() < nBirthday - TIMESTAMP_WINDOW) return false;
    if (fSkipScanPreFork && pindexFirst->nHeight < Params().GetConsensus().vUpgrades[Consensus::UPGRADE_YCASH].nActivationHeight) return false;
    // The Orchard tree cannot be rewound to any block.
    if (orchardWallet.GetLastCheckpointHeight().has_value()) return false;
    for (const CBlockIndex* pindex = chainActive.Tip(); fPruneMode && pindex && pindex->nHeight >= pindexFirst->nHeight; pindex = pindex->pprev) {
        if (!(pindex->nStatus & BLOCK_HAVE_DATA)) return false;
    }
    return true;
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    if (IsCrypted())
        return false;

    CKeyingMaterial vMasterKey;

    vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetRandBytes(&vMasterKey[0], WALLET_CRYPTO_KEY_SIZE);

    CMasterKey kMasterKey;

    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetRandBytes(&kMasterKey.vchSalt[0], WALLET_CRYPTO_SALT_SIZE);

    CCrypter crypter;
    int64_t nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = 2500000 / ((double)(GetTimeMillis() - nStartTime));

    nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + kMasterKey.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    LogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK(cs_wallet);
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;
        if (fFileBacked)
        {
            assert(!pwalletdbEncryption);
            pwalletdbEncryption = new CWalletDB(strWalletFile);
            if (!pwalletdbEncryption->TxnBegin() || !pwalletdbEncryption->WriteMasterKey(nMasterKeyMaxID, kMasterKey)) {
                // Nothing is encrypted yet, and without this record no key could be read again.
                delete pwalletdbEncryption;   // aborts the transaction
                pwalletdbEncryption = NULL;
                mapMasterKeys.erase(nMasterKeyMaxID--);
                return false;
            }
        }

        if (!EncryptKeys(vMasterKey))
        {
            if (fFileBacked) {
                pwalletdbEncryption->TxnAbort();
                delete pwalletdbEncryption;
            }
            // We now probably have half of our keys encrypted in memory, and half not...
            // die and let the user reload the unencrypted wallet.
            assert(false);
        }

        // Encryption was introduced in version 0.4.0
        SetMinVersion(FEATURE_WALLETCRYPT, pwalletdbEncryption, true);

        if (fFileBacked)
        {
            if (!pwalletdbEncryption->TxnCommit()) {
                delete pwalletdbEncryption;
                // We now have keys encrypted in memory, but not on disk...
                // die to avoid confusion and let the user reload the unencrypted wallet.
                assert(false);
            }

            delete pwalletdbEncryption;
            pwalletdbEncryption = NULL;
        }

        Lock();
        Unlock(strWalletPassphrase);
        // TODO: migrate to a new mnemonic when encrypting an unencrypted wallet?
        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        CDB::Rewrite(strWalletFile);

    }
    NotifyStatusChanged(this);

    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    CWalletDB walletdb(strWalletFile);

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx into a sorted-by-time multimap.
    typedef std::multimap<int64_t, CWalletTx*> TxItems;
    TxItems txByTime;

    for (auto &entry : mapWallet)
    {
        CWalletTx *wtx = &entry.second;
        txByTime.insert(std::make_pair(wtx->nTimeReceived, wtx));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second;
        int64_t& nOrderPos = pwtx->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (!walletdb.WriteTx(*pwtx))
                return DB_LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for(const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (!walletdb.WriteTx(*pwtx))
                return DB_LOAD_FAIL;
        }
    }
    walletdb.WriteOrderPosNext(nOrderPosNext);

    return DB_LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(CWalletDB *pwalletdb)
{
    AssertLockHeld(cs_wallet); // nOrderPosNext
    int64_t nRet = nOrderPosNext++;
    if (pwalletdb) {
        pwalletdb->WriteOrderPosNext(nOrderPosNext);
    } else {
        CWalletDB(strWalletFile).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet)
            item.second.MarkDirty();
    }
}

/**
 * Ensure that every note in the wallet (for which we possess a spending key)
 * has a cached nullifier.
 */
bool CWallet::UpdateNullifierNoteMap()
{
    {
        LOCK(cs_wallet);

        if (IsLocked())
            return false;

        ZCNoteDecryption dec;
        for (std::pair<const uint256, CWalletTx>& wtxItem : mapWallet) {
            for (mapSproutNoteData_t::value_type& item : wtxItem.second.mapSproutNoteData) {
                if (!item.second.nullifier) {
                    if (GetNoteDecryptor(item.second.address, dec)) {
                        auto i = item.first.js;
                        auto hSig = ZCJoinSplit::h_sig(
                            wtxItem.second.vJoinSplit[i].randomSeed,
                            wtxItem.second.vJoinSplit[i].nullifiers,
                            wtxItem.second.joinSplitPubKey);
                        item.second.nullifier = GetSproutNoteNullifier(
                            wtxItem.second.vJoinSplit[i],
                            item.second.address,
                            dec,
                            hSig,
                            item.first.n);
                    }
                }
            }

            // TODO: Sapling.  This method is only called from RPC walletpassphrase, which is currently unsupported
            // as RPC encryptwallet is hidden behind two flags: -developerencryptwallet -experimentalfeatures

            UpdateNullifierNoteMapWithTx(wtxItem.second);
        }
    }
    return true;
}

/**
 * Update mapSproutNullifiersToNotes and mapSaplingNullifiersToNotes
 * with the cached nullifiers in this tx.
 */
void CWallet::UpdateNullifierNoteMapWithTx(const CWalletTx& wtx)
{
    {
        LOCK(cs_wallet);
        for (const mapSproutNoteData_t::value_type& item : wtx.mapSproutNoteData) {
            if (item.second.nullifier) {
                mapSproutNullifiersToNotes[*item.second.nullifier] = item.first;
            }
        }

        for (const mapSaplingNoteData_t::value_type& item : wtx.mapSaplingNoteData) {
            if (item.second.nullifier) {
                mapSaplingNullifiersToNotes[item.second.nullifier->GetRawBytes()] = item.first;
            }
        }
    }
}

/**
 * Update mapSaplingNullifiersToNotes, computing the nullifier from a cached witness if necessary.
 */
void CWallet::UpdateSaplingNullifierNoteMapWithTx(CWalletTx& wtx) {
    LOCK(cs_wallet);

    for (mapSaplingNoteData_t::value_type &item : wtx.mapSaplingNoteData) {
        SaplingOutPoint op = item.first;
        SaplingNoteData nd = item.second;

        if (nd.witnesses.empty()) {
            // The Sapling nullifier depends upon the position of the note in the
            // note commitment tree.
            //
            // If there are no witnesses, erase the nullifier and associated mapping.
            if (item.second.nullifier) {
                mapSaplingNullifiersToNotes.erase(item.second.nullifier->GetRawBytes());
            }
            item.second.nullifier = std::nullopt;
        }
        else {
            uint64_t position = nd.witnesses.front().position();
            auto extfvk = mapSaplingFullViewingKeys.at(nd.ivk);

            auto optDecrypted = wtx.DecryptSaplingNote(Params(), op);

            // The transaction would not have entered the wallet unless
            // its plaintext had been successfully decrypted previously.
            assert(optDecrypted != std::nullopt);
            SaplingNotePlaintext notePt;
            std::tie(notePt, std::ignore) = optDecrypted.value();

            auto optNote = notePt.note(nd.ivk);
            assert(optNote != std::nullopt);

            auto optNullifier = optNote.value().nullifier(extfvk.fvk, position);
            // This should not happen.  If it does, maybe the position has been corrupted or miscalculated?
            assert(optNullifier != std::nullopt);
            uint256 nullifier = optNullifier.value();
            mapSaplingNullifiersToNotes[nullifier.GetRawBytes()] = op;
            item.second.nullifier = nullifier;
        }
    }
}

/**
 * Iterate over transactions in a block and update the cached Sapling nullifiers
 * for transactions which belong to the wallet.
 */
void CWallet::UpdateSaplingNullifierNoteMapForBlock(const CBlock *pblock) {
    LOCK(cs_wallet);

    for (const CTransaction& tx : pblock->vtx) {
        auto hash = tx.GetHash();
        bool txIsOurs = mapWallet.count(hash);
        if (txIsOurs) {
            UpdateSaplingNullifierNoteMapWithTx(mapWallet[hash]);
        }
    }
}

void CWallet::LoadWalletTx(const CWalletTx& wtxIn) {
    uint256 hash = wtxIn.GetHash();
    mapWallet[hash] = wtxIn;
    CWalletTx& wtx = mapWallet[hash];
    wtx.BindWallet(this);
    wtxOrdered.insert(make_pair(wtx.nOrderPos, &wtx));
    UpdateNullifierNoteMapWithTx(mapWallet[hash]);
    AddToSpends(hash);
}

bool CWallet::AddToWallet(const CWalletTx& wtxIn, CWalletDB* pwalletdb, const int64_t* pblockTime)
{
    { // additional scope left in place for backport whitespace compatibility
        uint256 hash = wtxIn.GetHash();

        // mapBlockIndex is a boost::unordered_map. Its first insert (genesis, on the
        // main thread) allocates a 112-byte bucket array — 13 buckets plus a sentinel,
        // one pointer each. A later insert rehashes and frees that array. generate()
        // does the insert on an HTTP worker while ThreadNotifyWallets is in here on
        // the notifier thread with cs_wallet held and without cs_main, so a lookup of
        // the block hash is a use-after-free of the bucket array (read at a bucket
        // slot). The notifier already holds the block and passes its header time,
        // which is what CBlockIndex::GetBlockTime() would return. Callers that do
        // not pass it take cs_main before cs_wallet; CommitTransaction already holds
        // cs_main.
        std::optional<int64_t> blockTime;
        bool blockUnknown = false;
        if (!wtxIn.hashBlock.IsNull()) {
            if (pblockTime) {
                blockTime = *pblockTime;
            } else {
                LOCK(cs_main);
                BlockMap::iterator mi = mapBlockIndex.find(wtxIn.hashBlock);
                if (mi != mapBlockIndex.end() && mi->second)
                    blockTime = mi->second->GetBlockTime();
                else
                    blockUnknown = true;
            }
        }

        LOCK(cs_wallet);
        // Inserts only if not already there, returns tx inserted or tx found
        pair<map<uint256, CWalletTx>::iterator, bool> ret = mapWallet.insert(make_pair(hash, wtxIn));
        CWalletTx& wtx = (*ret.first).second;
        wtx.BindWallet(this);
        UpdateNullifierNoteMapWithTx(wtx);
        bool fInsertedNew = ret.second;
        if (fInsertedNew)
        {
            wtx.nTimeReceived = GetTime();
            wtx.nOrderPos = IncOrderPosNext(pwalletdb);
            wtxOrdered.insert(make_pair(wtx.nOrderPos, &wtx));

            wtx.nTimeSmart = wtx.nTimeReceived;
            if (blockTime)
            {
                int64_t latestNow = wtx.nTimeReceived;
                int64_t latestEntry = 0;
                {
                    // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
                    int64_t latestTolerated = latestNow + 300;
                    const TxItems & txOrdered = wtxOrdered;
                    for (TxItems::const_reverse_iterator it = txOrdered.rbegin(); it != txOrdered.rend(); ++it)
                    {
                        CWalletTx *const pwtx = (*it).second;
                        if (pwtx == &wtx)
                            continue;
                        int64_t nSmartTime;
                        nSmartTime = pwtx->nTimeSmart;
                        if (!nSmartTime)
                            nSmartTime = pwtx->nTimeReceived;
                        if (nSmartTime <= latestTolerated)
                        {
                            latestEntry = nSmartTime;
                            if (nSmartTime > latestNow)
                                latestNow = nSmartTime;
                            break;
                        }
                    }
                }

                int64_t blocktime = *blockTime;
                wtx.nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
            }
            else if (blockUnknown)
                LogPrintf("AddToWallet(): found %s in block %s not in index\n",
                         wtxIn.GetHash().ToString(),
                         wtxIn.hashBlock.ToString());
            AddToSpends(hash);
        }

        bool fUpdated = false;
        if (!fInsertedNew)
        {
            // Merge
            if (!wtxIn.hashBlock.IsNull() && wtxIn.hashBlock != wtx.hashBlock)
            {
                wtx.hashBlock = wtxIn.hashBlock;
                fUpdated = true;
            }
            if (wtxIn.nIndex != -1 && (wtxIn.nIndex != wtx.nIndex))
            {
                wtx.nIndex = wtxIn.nIndex;
                fUpdated = true;
            }
            if (UpdatedNoteData(wtxIn, wtx)) {
                fUpdated = true;
            }
            if (wtxIn.fFromMe && wtxIn.fFromMe != wtx.fFromMe)
            {
                wtx.fFromMe = wtxIn.fFromMe;
                fUpdated = true;
            }
            // A Yugen bundle's record view (yugenwallet::SetRecordView): set when its block connects, cleared when
            // it disconnects (the coins its deposits spent are the wallet's again, its record outputs gone).
            if (wtxIn.IsYugenBundle() && !(wtxIn.vin == wtx.vin && wtxIn.vout == wtx.vout))
            {
                for (const CTxIn& txin : wtx.vin) {
                    auto range = mapTxSpends.equal_range(txin.prevout);
                    for (auto it = range.first; it != range.second;) {
                        if (it->second == hash) it = mapTxSpends.erase(it); else ++it;
                    }
                    auto prev = mapWallet.find(txin.prevout.hash);
                    if (prev != mapWallet.end()) prev->second.MarkDirty();
                }
                static_cast<CTransaction&>(wtx) = static_cast<const CTransaction&>(wtxIn);
                AddToSpends(hash);
                fUpdated = true;
            }
        }
        if (wtx.IsYugenBundle()) {
            if (yugenwallet::HasRecordView(wtx)) wtx.mapValue["yugenview"] = yugenwallet::RecordViewHex(wtx);
            else wtx.mapValue.erase("yugenview");
        }

        //// debug print
        LogPrintf("AddToWallet %s  %s%s\n", wtxIn.GetHash().ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""));

        // Write to disk
        if (fInsertedNew || fUpdated)
            if (!pwalletdb->WriteTx(wtx))
                return false;

        // Break debit/credit balance caches:
        wtx.MarkDirty();

        // Notify UI of new or updated transaction
        NotifyTransactionChanged(this, hash, fInsertedNew ? CT_NEW : CT_UPDATED);

        // notify an external script when a wallet transaction comes in or is updated
        std::string strCmd = GetArg("-walletnotify", "");

        if ( !strCmd.empty())
        {
            boost::replace_all(strCmd, "%s", wtxIn.GetHash().GetHex());
            boost::thread t(runCommand, strCmd); // thread runs free
        }
    }
    return true;
}

bool CWallet::UpdatedNoteData(const CWalletTx& wtxIn, CWalletTx& wtx)
{
    bool unchangedSproutFlag = (wtxIn.mapSproutNoteData.empty() || wtxIn.mapSproutNoteData == wtx.mapSproutNoteData);
    if (!unchangedSproutFlag) {
        auto tmp = wtxIn.mapSproutNoteData;
        // Ensure we keep any cached witnesses we may already have
        for (const std::pair <JSOutPoint, SproutNoteData> nd : wtx.mapSproutNoteData) {
            // Require that wtxIn's data is a superset of wtx's data. This holds
            // because viewing keys are _never_ deleted from the wallet, so the
            // number of detected notes can only increase.
            assert(tmp.count(nd.first) == 1);

            if (nd.second.witnesses.size() > 0) {
                tmp.at(nd.first).witnesses.assign(
                        nd.second.witnesses.cbegin(), nd.second.witnesses.cend());
            }
            tmp.at(nd.first).witnessHeight = nd.second.witnessHeight;
        }
        // Now copy over the updated note data
        wtx.mapSproutNoteData = tmp;
    }

    bool unchangedSaplingFlag = (wtxIn.mapSaplingNoteData.empty() || wtxIn.mapSaplingNoteData == wtx.mapSaplingNoteData);
    if (!unchangedSaplingFlag) {
        auto tmp = wtxIn.mapSaplingNoteData;
        // Ensure we keep any cached witnesses we may already have

        for (const std::pair <SaplingOutPoint, SaplingNoteData> nd : wtx.mapSaplingNoteData) {
            // Require that wtxIn's data is a superset of wtx's data. This holds
            // because viewing keys are _never_ deleted from the wallet, so the
            // number of detected notes can only increase.
            assert(tmp.count(nd.first) == 1);

            if (nd.second.witnesses.size() > 0) {
                tmp.at(nd.first).witnesses.assign(
                        nd.second.witnesses.cbegin(), nd.second.witnesses.cend());
            }
            tmp.at(nd.first).witnessHeight = nd.second.witnessHeight;
        }

        // Now copy over the updated note data
        wtx.mapSaplingNoteData = tmp;
    }

    bool unchangedOrchardFlag = (wtxIn.orchardTxMeta.empty() || wtxIn.orchardTxMeta == wtx.orchardTxMeta);
    if (!unchangedOrchardFlag) {
        wtx.orchardTxMeta = wtxIn.orchardTxMeta;
    }

    return !unchangedSproutFlag || !unchangedSaplingFlag || !unchangedOrchardFlag;
}

WalletDecryptedNotes CWallet::TryDecryptShieldedOutputs(const CTransaction& tx)
{
    // Sprout
    auto sproutNoteData = FindMySproutNotes(tx);

    // Sapling is trial decrypted in Rust.
    mapSaplingNoteData_t saplingNoteData;
    SaplingIncomingViewingKeyMap saplingViewingKeysToAdd;

    // Orchard
    // TODO: Trial decryption of Orchard notes alongside Sprout and Sapling will
    // be implemented after batching is implemented, as then we can just handle
    // everything in Rust.

    return WalletDecryptedNotes {
        .sproutNoteData = sproutNoteData,
        .saplingNoteDataAndAddressesToAdd = std::make_pair(saplingNoteData, saplingViewingKeysToAdd),
    };
}

/**
 * Add a transaction to the wallet, or update it.
 * pblock is optional, but should be provided if the transaction is known to be in a block.
 * If fUpdate is true, existing transactions will be updated.
 *
 * If pblock is null, this transaction has either recently entered the mempool from the
 * network, is re-entering the mempool after a block was disconnected, or is exiting the
 * mempool because it conflicts with another transaction. In all these cases, if there is
 * an existing wallet transaction, the wallet transaction's Merkle branch data is _not_
 * updated; instead, the transaction being in the mempool or conflicted is determined on
 * the fly in CMerkleTx::GetDepthInMainChain().
 */
bool CWallet::AddToWalletIfInvolvingMe(
        const Consensus::Params& consensus,
        const CTransaction& tx,
        const CBlock* pblock,
        const int nHeight,
        WalletDecryptedNotes decryptedNotes,
        bool fUpdate)
{
    { // extra scope left in place for backport whitespace compatibility
        AssertLockHeld(cs_wallet);

        // 6.20.0 (review B I-2): an output paying (or owned by) a PQ key the wallet holds ahead of its next index
        // marks that key used, so the lookahead moves past it and GetNewPQKey never hands it out again. Rescans
        // see every block's transactions here, so a wallet restored from its seed re-finds its PQ keys.
        // Beta2: likewise an output paying a transparent key of the seed's legacy account the wallet holds ahead of
        // its counter, or one in its keypool (seed-only restore of ECC coins; TopUpLegacyTKeys).
        if (!NoteKeysUsed(tx, pblock ? nHeight : -1)) {
            // Review L-1: a key or the HD chain counter could not be written. The in-memory state is right, and a
            // key written past a counter left behind is skipped as issued (GenerateNewKey), so the wallet goes on.
            LogPrintf("AddToWalletIfInvolvingMe: error: writing the keys %s marks used failed (see above)\n",
                      tx.GetHash().ToString());
        }

        // Check whether the transaction is already known by the wallet.
        bool fExisted = mapWallet.count(tx.GetHash()) != 0;
        if (fExisted && !fUpdate) return false;

        // Sprout
        auto sproutNoteData = decryptedNotes.sproutNoteData;

        // Sapling
        auto saplingNoteData = decryptedNotes.saplingNoteDataAndAddressesToAdd.first;
        auto saplingAddressesToAdd = decryptedNotes.saplingNoteDataAndAddressesToAdd.second;
        for (const auto &addressToAdd : saplingAddressesToAdd) {
            // Add mapping between address and IVK for easy future lookup.
            if (!AddSaplingPaymentAddress(addressToAdd.second, addressToAdd.first)) {
                return false;
            }
        }

        // Orchard
        std::optional<OrchardWalletTxMeta> orchardTxMeta;
        if (consensus.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_NU5)) {
            orchardTxMeta = orchardWallet.AddNotesIfInvolvingMe(tx);
        }

        if (fExisted || IsMine(tx) || IsFromMe(tx) ||
            sproutNoteData.size() > 0 ||
            saplingNoteData.size() > 0 ||
            orchardTxMeta.has_value())
        {
            CWalletTx wtx(this, tx);

            if (sproutNoteData.size() > 0) {
                wtx.SetSproutNoteData(sproutNoteData);
            }

            if (saplingNoteData.size() > 0) {
                wtx.SetSaplingNoteData(saplingNoteData);
            }

            if (orchardTxMeta.has_value()) {
                wtx.SetOrchardTxMeta(orchardTxMeta.value());
            }

            // Get merkle branch if transaction was found in a block
            if (pblock)
                wtx.SetMerkleBranch(*pblock);

            // Do not flush the wallet here for performance reasons; this is
            // safe, as in case of a crash, we rescan the necessary blocks on
            // startup through our SetBestChain-mechanism
            CWalletDB walletdb(strWalletFile, "r+", false);

            // Header time of the block we already hold. AddToWallet must not
            // look hashBlock up in mapBlockIndex from this thread (see there).
            const int64_t* pblockTime = nullptr;
            int64_t blockTime = 0;
            if (pblock) {
                blockTime = pblock->GetBlockTime();
                pblockTime = &blockTime;
            }
            return AddToWallet(wtx, &walletdb, pblockTime);
        }
        return false;
    }
}

rust::Box<wallet::BatchScanner> WalletBatchScanner::CreateBatchScanner(CWallet* pwallet) {
    LOCK(pwallet->cs_KeyStore);

    auto network = Params().RustNetwork();

    // TODO: Pass the map across the FFI once cxx supports it.
    std::vector<std::array<uint8_t, 32>> ivks;
    for (const auto& it : pwallet->mapSaplingFullViewingKeys) {
        SaplingIncomingViewingKey ivk = it.first;
        ivks.push_back(ivk.GetRawBytes());
    }

    return wallet::init_batch_scanner(
        *network,
        {ivks.data(), ivks.size()});
}

bool WalletBatchScanner::AddToWalletIfInvolvingMe(
    const Consensus::Params& consensus,
    const CTransaction& tx,
    const CBlock* pblock,
    const int nHeight,
    bool fUpdate)
{
    AssertLockHeld(pwallet->cs_wallet);

    auto decryptedNotesForTx = decryptedNotes.find(tx.GetHash());
    if (decryptedNotesForTx == decryptedNotes.end()) {
        throw std::logic_error("Called WalletBatchScanner::AddToWalletIfInvolvingMe with a tx that wasn't passed to AddTransaction");
    }
    auto decryptedNotes = decryptedNotesForTx->second;

    // Fill in the details about decrypted Sapling notes.
    uint256 blockTag;
    if (pblock) {
        blockTag = pblock->GetHash();
    }
    auto batchResults = inner->collect_results(blockTag.GetRawBytes(), tx.GetHash().GetRawBytes());
    for (auto decrypted : batchResults->get_sapling()) {
        SaplingIncomingViewingKey ivk(uint256::FromRawBytes(decrypted.ivk));
        libzcash::SaplingPaymentAddress addr(
            decrypted.diversifier,
            uint256::FromRawBytes(decrypted.pk_d));

        decryptedNotes.saplingNoteDataAndAddressesToAdd.first.insert(
            std::make_pair(
                SaplingOutPoint(uint256::FromRawBytes(decrypted.txid), decrypted.output),
                SaplingNoteData(ivk)));

        // Only track the recipient -> ivk mappings the wallet doesn't have.
        if (pwallet->mapSaplingIncomingViewingKeys.count(addr) == 0) {
            decryptedNotes.saplingNoteDataAndAddressesToAdd.second.insert(
                std::make_pair(addr, ivk));
        }
    }

    return pwallet->AddToWalletIfInvolvingMe(
        consensus, tx, pblock, nHeight, decryptedNotes, fUpdate);
}

//
// BatchScanner APIs
//

void WalletBatchScanner::AddTransaction(
    const CTransaction &tx,
    const std::vector<unsigned char> &txBytes,
    const uint256 &blockTag,
    const int nHeight)
{
    // -ignorespam: opt-in, deliberately blunt wallet-intake shield against
    // shielded-output spam. If a tx has at least -spamoutputslimit shielded
    // outputs (Sapling outputs + Orchard actions), drop it here -- BEFORE any
    // trial decryption -- so the per-output Sprout/Sapling decryption cost of
    // a spam transaction is never paid. This is the only location where the
    // skip actually avoids that cost: the Rust batch scanner trial-decrypts
    // upstream of AddToWalletIfInvolvingMe, so a later reject there would be
    // cosmetic.
    //
    // The reject is unconditional by design. We cannot cheaply tell whether
    // the tx involves us without the decryption we are trying to avoid, and
    // IsFromMe needs cs_wallet, which is not held on the validation path that
    // feeds this scanner. An operator expecting a large shielded send/receive
    // must disable -ignorespam (and rescan) -- the option is a last-resort
    // blunt instrument, complementary to the per-Sapling-output mempool fee
    // floor. Ported (architecture-adapted) from ycash-official 43cd747b1 +
    // 2e9857989 + a88a9d4a2.
    //
    // An (empty) decryptedNotes entry is still inserted for a dropped tx:
    // the rescan/notify path calls AddToWalletIfInvolvingMe for every tx and
    // requires a matching entry. Empty -> nothing of ours -> not recorded.
    if (fIgnoreSpam) {
        size_t nShieldedOutputs =
            tx.GetSaplingOutputsCount() + tx.GetOrchardBundle().GetNumActions();
        if (nShieldedOutputs >= (size_t)nSpamOutputsLimit) {
            LogPrint("antispam",
                "Antispam filter discarded tx %s with %d shielded outputs at height %d (before trial decryption)\n",
                tx.GetHash().ToString(), nShieldedOutputs, nHeight);
            decryptedNotes.insert(std::make_pair(tx.GetHash(), WalletDecryptedNotes()));
            return;
        }
    }

    // Decrypt Sprout outputs immediately.
    decryptedNotes.insert(
        std::make_pair(tx.GetHash(), pwallet->TryDecryptShieldedOutputs(tx)));

    // Yugen: the Rust parser has no Yugen format and a Yugen transaction has no Sapling outputs.
    if (tx.fOverwintered && tx.nVersionGroupId == YUGEN_VERSION_GROUP_ID) return;

    // Queue Sapling outputs for trial decryption.
    inner->add_transaction(blockTag.GetRawBytes(), {txBytes.data(), txBytes.size()}, nHeight);
}

void WalletBatchScanner::Flush() {
    inner->flush();
}

void WalletBatchScanner::SyncTransaction(
    const CTransaction &tx,
    const CBlock *pblock,
    const int nHeight)
{
    // -skipscanprefork: ignore transactions in blocks mined before the Ycash
    // fork height. Ported from ycash-official bba25af08. Lets operators with
    // post-fork-only wallets avoid scanning the inherited Zcash prefix.
    if (fSkipScanPreFork) {
        auto ycashHeight = Params().GetConsensus().GetActivationHeight(Consensus::UPGRADE_YCASH);
        if (ycashHeight.has_value() && nHeight < ycashHeight.value()) {
            return; // Skip txes from pre-fork blocks
        }
    }

    // A Yugen bundle is read as its record view (its applied records' coins and outputs; cs_main before cs_wallet).
    const CTransaction view = yugenwallet::MinedRecordView(tx, pblock);

    LOCK(pwallet->cs_wallet);
    pwallet->VaultCheckJoins(tx, pblock);   // S3: an imported key's SET_JOIN sets the restore marker (07/F-5)

    if (!AddToWalletIfInvolvingMe(Params().GetConsensus(), view, pblock, nHeight, true)) {
        return; // Not one of ours
    }

    pwallet->MarkAffectedTransactionsDirty(view);
}

BatchScanner* CWallet::GetBatchScanner()
{
    LOCK(cs_wallet);

    // Rebuild the batch scanner to update its set of IVKs.
    delete validationInterfaceBatchScanner;
    validationInterfaceBatchScanner = new WalletBatchScanner(this);

    return validationInterfaceBatchScanner;
}

void CWallet::MarkAffectedTransactionsDirty(const CTransaction& tx)
{
    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    for (const CTxIn& txin : tx.vin)
    {
        if (mapWallet.count(txin.prevout.hash))
            mapWallet[txin.prevout.hash].MarkDirty();
    }
    for (const JSDescription& jsdesc : tx.vJoinSplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            if (mapSproutNullifiersToNotes.count(nullifier) &&
                mapWallet.count(mapSproutNullifiersToNotes[nullifier].hash)) {
                mapWallet[mapSproutNullifiersToNotes[nullifier].hash].MarkDirty();
            }
        }
    }

    for (const auto& spend : tx.GetSaplingSpends()) {
        auto it = mapSaplingNullifiersToNotes.find(spend.nullifier());
        if (it != mapSaplingNullifiersToNotes.end()) {
            auto itTx = mapWallet.find(it->second.hash);
            if (itTx != mapWallet.end()) {
                itTx->second.MarkDirty();
            }
        }
    }
}

void CWallet::EraseFromWallet(const uint256 &hash)
{
    if (!fFileBacked)
        return;
    {
        LOCK(cs_wallet);
        if (mapWallet.erase(hash))
            CWalletDB(strWalletFile).EraseTx(hash);
    }
    return;
}

bool CWallet::EraseUnbroadcastTx(const uint256& txid)
{
    AssertLockHeld(cs_wallet);
    std::map<uint256, CWalletTx>::iterator it = mapWallet.find(txid);
    if (it == mapWallet.end()) return true;
    // One wallet-database handle for every erase below, opened before anything changes (review L-1): if opening
    // throws, nothing has changed.
    std::optional<CWalletDB> walletdb;
    if (fFileBacked) walletdb.emplace(strWalletFile);
    // The wallet file first: if its record stays, everything stays, so memory shows what a restart would load.
    if (walletdb && !walletdb->EraseTx(txid)) return false;
    const CWalletTx& wtx = it->second;
    // Cached balances: the outputs this transaction spent become spendable again (reads the nullifier maps below
    // before they change; the spent notes belong to other transactions).
    MarkAffectedTransactionsDirty(wtx);
    // mapTxSpends, mapTxSproutNullifiers, mapTxSaplingNullifiers: every entry whose value is this txid. A stale one
    // makes the next transaction spending the same coin run SyncMetaData, whose mapWallet[] would recreate this
    // txid as an empty CWalletTx with no wallet bound (review H-1: RelayWalletTransaction asserts on it).
    RemoveFromSpends(txid);
    // mapSproutNullifiersToNotes, mapSaplingNullifiersToNotes: entries naming this transaction's own notes (set only
    // once a note's position is known, so normally none for an unmined transaction).
    for (auto n = mapSproutNullifiersToNotes.begin(); n != mapSproutNullifiersToNotes.end();) {
        if (n->second.hash == txid) n = mapSproutNullifiersToNotes.erase(n);
        else ++n;
    }
    for (auto n = mapSaplingNullifiersToNotes.begin(); n != mapSaplingNullifiersToNotes.end();) {
        if (n->second.hash == txid) n = mapSaplingNullifiersToNotes.erase(n);
        else ++n;
    }
    // wtxOrdered: AddToWallet keeps a pointer into mapWallet there.
    for (TxItems::iterator o = wtxOrdered.begin(); o != wtxOrdered.end();) {
        if (o->second == &it->second) o = wtxOrdered.erase(o);
        else ++o;
    }
    // sendRecipients and its "recipientmapping" records (review L-2: SendTransaction saves them before the commit).
    std::map<uint256, std::vector<RecipientMapping>>::iterator r = sendRecipients.find(txid);
    if (r != sendRecipients.end()) {
        for (const RecipientMapping& m : r->second) {
            if (walletdb && m.ua.has_value() && !walletdb->EraseRecipientMapping(txid, m.address)) {
                LogPrintf("EraseUnbroadcastTx: could not erase a recipient mapping of %s (display only)\n", txid.ToString());
            }
        }
        sendRecipients.erase(r);
    }
    // Nothing else names it: the Orchard wallet records notes only from AddToWalletIfInvolvingMe, which a commit does
    // not call (and a Vault-era transaction is v4, with no Orchard actions); there is no mapRequestCount; setExWallet
    // holds only deleted transactions; locked coins and notes name the inputs' outpoints and belong to the operation
    // that built the transaction, which releases them; Yellowback's yecLocks are taken only after an accepted commit.
    mapWallet.erase(it);
    return true;
}


/**
 * Returns a nullifier if the SpendingKey is available
 * Throws std::runtime_error if the decryptor doesn't match this note
 */
std::optional<uint256> CWallet::GetSproutNoteNullifier(const JSDescription &jsdesc,
                                                         const libzcash::SproutPaymentAddress &address,
                                                         const ZCNoteDecryption &dec,
                                                         const uint256 &hSig,
                                                         uint8_t n) const
{
    std::optional<uint256> ret;
    auto note_pt = libzcash::SproutNotePlaintext::decrypt(
        dec,
        jsdesc.ciphertexts[n],
        jsdesc.ephemeralKey,
        hSig,
        (unsigned char) n);
    auto note = note_pt.note(address);

    // Check note plaintext against note commitment
    if (note.cm() != jsdesc.commitments[n]) {
        throw libzcash::note_decryption_failed();
    }

    // SpendingKeys are only available if:
    // - We have them (this isn't a viewing key)
    // - The wallet is unlocked
    libzcash::SproutSpendingKey key;
    if (GetSproutSpendingKey(address, key)) {
        ret = note.nullifier(key);
    }
    return ret;
}

/**
 * Finds all output notes in the given transaction that have been sent to
 * PaymentAddresses in this wallet.
 *
 * It should never be necessary to call this method with a CWalletTx, because
 * the result of FindMySproutNotes (for the addresses available at the time) will
 * already have been cached in CWalletTx.mapSproutNoteData.
 */
mapSproutNoteData_t CWallet::FindMySproutNotes(const CTransaction &tx) const
{
    LOCK(cs_KeyStore);
    uint256 hash = tx.GetHash();

    mapSproutNoteData_t noteData;
    for (size_t i = 0; i < tx.vJoinSplit.size(); i++) {
        auto hSig = ZCJoinSplit::h_sig(
            tx.vJoinSplit[i].randomSeed,
            tx.vJoinSplit[i].nullifiers,
            tx.joinSplitPubKey);
        for (uint8_t j = 0; j < tx.vJoinSplit[i].ciphertexts.size(); j++) {
            for (const NoteDecryptorMap::value_type& item : mapNoteDecryptors) {
                try {
                    auto address = item.first;
                    JSOutPoint jsoutpt {hash, i, j};
                    auto nullifier = GetSproutNoteNullifier(
                        tx.vJoinSplit[i],
                        address,
                        item.second,
                        hSig, j);
                    if (nullifier) {
                        SproutNoteData nd {address, *nullifier};
                        noteData.insert(std::make_pair(jsoutpt, nd));
                    } else {
                        SproutNoteData nd {address};
                        noteData.insert(std::make_pair(jsoutpt, nd));
                    }
                    break;
                } catch (const note_decryption_failed &err) {
                    // Couldn't decrypt with this decryptor
                } catch (const std::exception &exc) {
                    // Unexpected failure
                    LogPrintf("FindMySproutNotes(): Unexpected error while testing decrypt:\n");
                    LogPrintf("%s\n", exc.what());
                }
            }
        }
    }
    return noteData;
}


/**
 * Finds all output notes in the given transaction that have been sent to
 * SaplingPaymentAddresses in this wallet.
 *
 * It should never be necessary to call this method with a CWalletTx, because
 * the result of FindMySaplingNotes (for the addresses available at the time) will
 * already have been cached in CWalletTx.mapSaplingNoteData.
 */
std::pair<mapSaplingNoteData_t, SaplingIncomingViewingKeyMap> CWallet::FindMySaplingNotes(
    const CChainParams& params,
    const CTransaction &tx,
    int height) const
{
    LOCK(cs_KeyStore);
    uint256 hash = tx.GetHash();

    mapSaplingNoteData_t noteData;
    SaplingIncomingViewingKeyMap viewingKeysToAdd;

    // Protocol Spec: 4.19 Block Chain Scanning (Sapling)
    uint32_t i = 0;
    for (const auto& output : tx.GetSaplingOutputs()) {
        bool found = false;
        // First pass: try every full viewing key. FVKs subsume the ivk capability
        // and are the common case (any address generated by this wallet has an FVK).
        for (auto it = mapSaplingFullViewingKeys.begin(); it != mapSaplingFullViewingKeys.end(); ++it) {
            SaplingIncomingViewingKey ivk = it->first;

            try {
                auto decrypted = wallet::try_sapling_note_decryption(
                    *params.RustNetwork(),
                    height,
                    ivk.GetRawBytes(),
                    {
                        output.cv(),
                        output.cmu(),
                        output.ephemeral_key(),
                        output.enc_ciphertext(),
                        output.out_ciphertext(),
                    });

                SaplingPaymentAddress address(
                    decrypted->recipient_d(),
                    uint256::FromRawBytes(decrypted->recipient_pk_d()));
                if (mapSaplingIncomingViewingKeys.count(address) == 0) {
                    viewingKeysToAdd[address] = ivk;
                }
                // We don't cache the nullifier here as computing it requires knowledge of the note position
                // in the commitment tree, which can only be determined when the transaction has been mined.
                SaplingOutPoint op {hash, i};
                SaplingNoteData nd;
                nd.ivk = ivk;
                noteData.insert(std::make_pair(op, nd));
                found = true;
                break;
            } catch (const rust::Error &e) {
                continue;
            }
        }

        // Second pass: try ivk-only entries (imported via z_importivk) that
        // are NOT also covered by an FVK from the first pass. Without this,
        // imported viewing keys would be inert -- their addresses would never
        // see incoming notes during scanning. Mirrors ycash-official.
        if (!found) {
            for (const auto& [addr, ivk] : mapSaplingIncomingViewingKeys) {
                // Skip ivks that the FVK pass already tried.
                if (mapSaplingFullViewingKeys.count(ivk) > 0) {
                    continue;
                }

                try {
                    auto decrypted = wallet::try_sapling_note_decryption(
                        *params.RustNetwork(),
                        height,
                        ivk.GetRawBytes(),
                        {
                            output.cv(),
                            output.cmu(),
                            output.ephemeral_key(),
                            output.enc_ciphertext(),
                            output.out_ciphertext(),
                        });

                    SaplingOutPoint op {hash, i};
                    SaplingNoteData nd;
                    nd.ivk = ivk;
                    noteData.insert(std::make_pair(op, nd));
                    break;
                } catch (const rust::Error &e) {
                    continue;
                }
            }
        }
        ++i;
    }

    return std::make_pair(noteData, viewingKeysToAdd);
}

bool CWallet::IsSproutNullifierFromMe(const uint256& nullifier) const
{
    {
        LOCK(cs_wallet);
        if (mapSproutNullifiersToNotes.count(nullifier) &&
                mapWallet.count(mapSproutNullifiersToNotes.at(nullifier).hash)) {
            return true;
        }
    }
    return false;
}

bool CWallet::IsSaplingNullifierFromMe(const libzcash::nullifier_t& nullifier) const
{
    {
        LOCK(cs_wallet);
        auto it = mapSaplingNullifiersToNotes.find(nullifier);
        if (it != mapSaplingNullifiersToNotes.end() && mapWallet.count(it->second.hash)) {
            return true;
        }
    }
    return false;
}

bool CWallet::GetSproutNoteWitnesses(const std::vector<JSOutPoint>& notes,
                                     unsigned int confirmations,
                                     std::vector<std::optional<SproutWitness>>& witnesses,
                                     uint256 &final_anchor) const
{
    LOCK(cs_wallet);
    witnesses.resize(notes.size());
    std::optional<uint256> rt;
    int i = 0;
    for (JSOutPoint note : notes) {
        if (mapWallet.count(note.hash) &&
                mapWallet.at(note.hash).mapSproutNoteData.count(note) &&
                mapWallet.at(note.hash).mapSproutNoteData.at(note).witnesses.size() > 0) {
            auto noteWitnesses = mapWallet.at(note.hash).mapSproutNoteData.at(note).witnesses;
            auto it = noteWitnesses.cbegin(), end = noteWitnesses.cend();
            for (int i = 1; i < confirmations; i++) {
                if (it == end) return false;
                ++it;
            }
            if (it == end) return false;
            witnesses[i] = *it;
            if (!rt) {
                rt = witnesses[i]->root();
            } else if (*rt != witnesses[i]->root()) {
                // The caches of two notes can end at different blocks while the chain catches up with a wallet that
                // is ahead of it: the caller reports an error.
                LogPrintf("Note witnesses: the notes of this spend have witnesses of different blocks, none is used\n");
                return false;
            }
        }
        i++;
    }
    // All returned witnesses have the same anchor
    if (rt) {
        final_anchor = *rt;
    }
    return true;
}

bool CWallet::GetSaplingNoteWitnesses(const std::vector<SaplingOutPoint>& notes,
                                      unsigned int confirmations,
                                      std::vector<std::optional<SaplingWitness>>& witnesses,
                                      uint256 &final_anchor) const
{
    LOCK(cs_wallet);
    witnesses.resize(notes.size());
    std::optional<uint256> rt;
    int i = 0;
    for (SaplingOutPoint note : notes) {
        if (mapWallet.count(note.hash) &&
                mapWallet.at(note.hash).mapSaplingNoteData.count(note) &&
                mapWallet.at(note.hash).mapSaplingNoteData.at(note).witnesses.size() > 0) {
            auto noteWitnesses = mapWallet.at(note.hash).mapSaplingNoteData.at(note).witnesses;
            auto it = noteWitnesses.cbegin(), end = noteWitnesses.cend();
            for (int i = 1; i < confirmations; i++) {
                if (it == end) return false;
                ++it;
            }
            if (it == end) return false;
            witnesses[i] = *it;
            if (!rt) {
                rt = witnesses[i]->root();
            } else if (*rt != witnesses[i]->root()) {
                // The caches of two notes can end at different blocks while the chain catches up with a wallet that
                // is ahead of it: the caller reports an error.
                LogPrintf("Note witnesses: the notes of this spend have witnesses of different blocks, none is used\n");
                return false;
            }
        }
        i++;
    }
    // All returned witnesses have the same anchor
    if (rt) {
        final_anchor = *rt;
    }
    return true;
}

std::vector<std::pair<libzcash::OrchardSpendingKey, orchard::SpendInfo>> CWallet::GetOrchardSpendInfo(
    const std::vector<OrchardNoteMetadata>& orchardNoteMetadata,
    unsigned int confirmations,
    const uint256& anchor) const
{
    AssertLockHeld(cs_wallet);
    return orchardWallet.GetSpendInfo(orchardNoteMetadata, confirmations, anchor);
}

isminetype CWallet::IsMine(const CTxIn &txin) const
{
    {
        LOCK(cs_wallet);
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.vout.size())
                return IsMine(prev.vout[txin.prevout.n]);
        }
    }
    return ISMINE_NO;
}

CAmount CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter) const
{
    {
        LOCK(cs_wallet);
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.vout.size())
                if (IsMine(prev.vout[txin.prevout.n]) & filter)
                    return prev.vout[txin.prevout.n].nValue;
        }
    }
    return 0;
}

isminetype CWallet::IsMine(const CTxOut& txout) const
{
    const isminetype mine = ::IsMine(*this, txout.scriptPubKey);
    if (mine != ISMINE_NO)
        return mine;
    // Review 3 H-1: a payment to a key ID of the stored transparent lookahead, seen while the wallet is locked: its own
    // coin, counted as watch-only (no key, no public key: unsolvable, never spent) until walletpassphrase derives the key.
    return IsLegacyTKeyWatched(txout.scriptPubKey) ? ISMINE_WATCH_UNSOLVABLE : ISMINE_NO;
}

CAmount CWallet::GetCredit(const CTxOut& txout, const isminefilter& filter) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error("CWallet::GetCredit(): value out of range");
    return ((IsMine(txout) & filter) ? txout.nValue : 0);
}

bool CWallet::IsChange(const CTxOut& txout) const
{
    // Addresses must be ours to be change
    if (!::IsMine(*this, txout.scriptPubKey))
        return false;

    // Only p2pkh addresses are used for change
    CTxDestination address;
    if (!ExtractDestination(txout.scriptPubKey, address))
        return true;

    LOCK(cs_wallet);
    // Any payment to a script that is in the address book is not change.
    if (mapAddressBook.count(address))
        return false;

    // We look to key metadata to determine whether the address was generated
    // using an internal key path. This could fail to identify some legacy
    // change addresses as change outputs.
    return examine(address, match {
        [&](const CKeyID& key) {
            auto keyMetaIt = mapKeyMetadata.find(key);
            return
                // If we don't have key metadata, it's a legacy address that is not
                // in the address book, so we judge it to be change.
                keyMetaIt == mapKeyMetadata.end() ||
                keyMetaIt->second.hdKeypath == "" ||
                // If we do have non-null key metadata, we inspect the metadata to
                // make our determination
                IsInternalKeyPath(44, BIP44CoinType(), keyMetaIt->second.hdKeypath);
        },
        [&](const auto& other) { return false; }
    });
}

CAmount CWallet::GetChange(const CTxOut& txout) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error("CWallet::GetChange(): value out of range");
    return (IsChange(txout) ? txout.nValue : 0);
}

bool CWallet::IsMine(const CTransaction& tx) const
{
    for (const CTxOut& txout : tx.vout)
        if (IsMine(txout))
            return true;
    return false;
}

bool CWallet::IsFromMe(const CTransaction& tx) const
{
    if (GetDebit(tx, ISMINE_ALL) > 0) {
        return true;
    }
    for (const JSDescription& jsdesc : tx.vJoinSplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            if (IsSproutNullifierFromMe(nullifier)) {
                return true;
            }
        }
    }
    for (const auto& spend : tx.GetSaplingSpends()) {
        if (IsSaplingNullifierFromMe(spend.nullifier())) {
            return true;
        }
    }
    for (const auto& action : tx.GetOrchardBundle().GetDetails()->actions()) {
        if (orchardWallet.IsNullifierFromMe(action.nullifier())) {
            return true;
        }
    }
    return false;
}

CAmount CWallet::GetDebit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    for (const CTxIn& txin : tx.vin)
    {
        nDebit += GetDebit(txin, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error("CWallet::GetDebit(): value out of range");
    }
    return nDebit;
}

CAmount CWallet::GetCredit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nCredit = 0;
    for (const CTxOut& txout : tx.vout)
    {
        nCredit += GetCredit(txout, filter);
        if (!MoneyRange(nCredit))
            throw std::runtime_error("CWallet::GetCredit(): value out of range");
    }
    return nCredit;
}

CAmount CWallet::GetChange(const CTransaction& tx) const
{
    CAmount nChange = 0;
    for (const CTxOut& txout : tx.vout)
    {
        nChange += GetChange(txout);
        if (!MoneyRange(nChange))
            throw std::runtime_error("CWallet::GetChange(): value out of range");
    }
    return nChange;
}

bool CWallet::IsHDFullyEnabled() const
{
    // Only Sapling addresses are HD for now
    return false;
}

void CWallet::GenerateNewSeed(Language language)
{
    LOCK(cs_wallet);

    auto legacySeed = GetLegacyHDSeed();
    auto seed = legacySeed.has_value() ?
        MnemonicSeed::FromLegacySeed(legacySeed.value(), BIP44CoinType(), language) :
        MnemonicSeed::Random(BIP44CoinType(), language, WALLET_MNEMONIC_ENTROPY_LENGTH);

    int64_t nCreationTime = GetTime();

    // If the wallet is encrypted and locked, this will fail.
    if (!SetMnemonicSeed(seed))
        throw std::runtime_error(std::string(__func__) + ": SetHDSeed failed");

    // store the key creation time together with
    // the child index counter in the database
    // as a hdchain object
    CHDChain newHdChain(seed.Fingerprint(), nCreationTime);
    SetMnemonicHDChain(newHdChain, false);

    // Now that we can derive keys deterministically, clear out the legacy
    // transparent keypool of all randomly-generated keys, and fill it with
    // internal keys (for use as change addresses or miner outputs).
    NewKeyPool();
}

bool CWallet::SetMnemonicSeed(const MnemonicSeed& seed)
{
    LOCK(cs_wallet);
    if (HaveMnemonicSeed()) {
        return false;   // as the keystore: a seed is never replaced
    }
    if (fFileBacked) {
        CWalletDB(strWalletFile).WriteNetworkInfo(networkIdString);
        if (!IsCrypted() && !CWalletDB(strWalletFile).WriteMnemonicSeed(seed)) {
            return false;
        }
    }
    return CCryptoKeyStore::SetMnemonicSeed(seed);
}

bool CWallet::SetCryptedMnemonicSeed(const uint256& seedFp, const std::vector<unsigned char> &vchCryptedSecret)
{
    if (!IsCrypted() || HaveMnemonicSeed()) {
        return false;   // as the keystore: a seed is never replaced
    }
    if (fFileBacked) {
        LOCK(cs_wallet);
        if (!(pwalletdbEncryption ? pwalletdbEncryption->WriteCryptedMnemonicSeed(seedFp, vchCryptedSecret)
                                  : CWalletDB(strWalletFile).WriteCryptedMnemonicSeed(seedFp, vchCryptedSecret)))
            return false;
    }
    return CCryptoKeyStore::SetCryptedMnemonicSeed(seedFp, vchCryptedSecret);
}

bool CWallet::VerifyMnemonicSeed(const SecureString& mnemonic) {
    LOCK(cs_wallet);

    auto seed = GetMnemonicSeed();
    if (seed.has_value() && mnemonicHDChain.has_value() && seed.value().GetMnemonic() == mnemonic) {
        CHDChain& hdChain = mnemonicHDChain.value();
        hdChain.SetMnemonicSeedBackupConfirmed();
        // Update the persisted chain information
        if (fFileBacked && !CWalletDB(strWalletFile).WriteMnemonicHDChain(hdChain)) {
            throw std::runtime_error(
                    "CWallet::VerifyMnemonicSeed(): Writing HD chain model failed");
        }
        return true;
    } else {
        return false;
    }
}

bool CWallet::MnemonicVerified() {
    return mnemonicHDChain.has_value() && mnemonicHDChain.value().IsMnemonicSeedBackupConfirmed();
}

void CWallet::SetHasExternalImports() {
    LOCK(cs_wallet);
    if (fHasExternalImports) {
        return;
    }
    if (fFileBacked && !CWalletDB(strWalletFile).WriteHasExternalImports(true)) {
        throw std::runtime_error(
                "CWallet::SetHasExternalImports(): writing external-imports flag failed");
    }
    fHasExternalImports = true;
    LogPrintf("Wallet now contains imported keys outside the ZIP-32 derivation tree; "
              "the recovery phrase alone will not back up these keys.\n");
}

HDSeed CWallet::GetHDSeedForRPC() const {
    auto seed = GetMnemonicSeed();
    if (!seed.has_value()) {
        if (IsLocked())
            throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
        throw JSONRPCError(RPC_WALLET_ERROR, "HD seed not found");
    }
    return seed.value();
}

// TODO: make private
void CWallet::SetMnemonicHDChain(const CHDChain& chain, bool memonly)
{
    LOCK(cs_wallet);
    if (!memonly && fFileBacked && !CWalletDB(strWalletFile).WriteMnemonicHDChain(chain))
        throw std::runtime_error(std::string(__func__) + ": writing chain failed");

    mnemonicHDChain = chain;
}

bool CWallet::CheckNetworkInfo(std::pair<std::string, std::string> readNetworkInfo) const
{
    LOCK(cs_wallet);
    std::pair<string, string> networkInfo(PACKAGE_NAME, networkIdString);
    return readNetworkInfo == networkInfo;
}

uint32_t CWallet::BIP44CoinType() const {
    return Params(networkIdString).BIP44CoinType();
}


bool CWallet::SetYugenSeed(const CKeyingMaterial& seed)
{
    LOCK(cs_wallet);   // before cs_KeyStore: the background thread comes here without a lock
    if (HaveYugenSeed()) return false;   // as the keystore: a seed is never replaced
    if (fFileBacked && !IsCrypted() && !CWalletDB(strWalletFile).WriteYugenSeed(YugenSeedFingerprint(seed), seed)) return false;
    if (!CCryptoKeyStore::SetYugenSeed(seed)) return false;
    fYugenSeedUnconfirmed = true;
    return true;
}

bool CWallet::DropYugenSeed()
{
    LOCK(cs_wallet);
    const auto rec = CryptedYugenSeedRecord();
    const auto held = GetYugenSeed();
    if (!rec.has_value() && !held.has_value()) return true;
    const uint256 fp = rec.has_value() ? rec->first : YugenSeedFingerprint(held.value());
    if (fFileBacked && !CWalletDB(strWalletFile).EraseYugenSeed(fp)) return false;
    ClearYugenSeed();
    return true;
}

static void FullSyncPath(const fs::path& p)
{
    int fd = open(p.string().c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
#ifdef __APPLE__
    if (fcntl(fd, F_FULLFSYNC) != 0) fsync(fd);  // fsync on macOS leaves the data in the drive's cache
#else
    fsync(fd);
#endif
    close(fd);
}

bool CWallet::YugenSeedDurable()
{
    if (!fFileBacked) return true;
    LOCK(cs_wallet);
    if (!HaveYugenSeed()) return false;
    if (pwalletdbEncryption) return false;  // inside encryptwallet's transaction: not committed yet
    if (bitdb.dbenv == nullptr) return false;
    if (bitdb.dbenv->log_flush(nullptr) != 0) return false;
    if (bitdb.dbenv->txn_checkpoint(0, 0, 0) != 0) return false;
    if (bitdb.dbenv->log_flush(nullptr) != 0) return false;
    FullSyncPath(GetDataDir() / strWalletFile);
    try {
        for (fs::directory_iterator it(GetDataDir() / "database"), end; it != end; ++it) FullSyncPath(it->path());
    } catch (const fs::filesystem_error&) {}
    FullSyncPath(GetDataDir() / "database");
    FullSyncPath(GetDataDir());
    CKeyingMaterial plain;
    std::vector<unsigned char> crypted;
    bool same = false;
    {
        CWalletDB db(strWalletFile, "r");
        if (IsCrypted()) {
            const auto rec = CryptedYugenSeedRecord();
            if (rec.has_value() && db.ReadYugenSeed(rec->first, plain, crypted)) same = crypted == rec->second;
        } else {
            const auto held = GetYugenSeed();
            if (held.has_value() && db.ReadYugenSeed(YugenSeedFingerprint(held.value()), plain, crypted))
                same = plain == held.value();
        }
    }
    if (same) fYugenSeedUnconfirmed = false;
    return same;
}

bool CWallet::SetCryptedYugenSeed(const uint256& seedFp, const std::vector<unsigned char>& vchCryptedSecret)
{
    if (!IsCrypted() || HaveYugenSeed()) return false;   // as the keystore: a seed is never replaced
    if (fFileBacked) {
        LOCK(cs_wallet);
        if (!(pwalletdbEncryption ? pwalletdbEncryption->WriteCryptedYugenSeed(seedFp, vchCryptedSecret)
                                  : CWalletDB(strWalletFile).WriteCryptedYugenSeed(seedFp, vchCryptedSecret))) return false;
    }
    return CCryptoKeyStore::SetCryptedYugenSeed(seedFp, vchCryptedSecret);
}

bool CWallet::LoadYugenSeed(const CKeyingMaterial& seed)
{
    return CCryptoKeyStore::SetYugenSeed(seed);
}

bool CWallet::LoadCryptedYugenSeed(const uint256& seedFp, const std::vector<unsigned char>& seed)
{
    return CCryptoKeyStore::SetCryptedYugenSeed(seedFp, seed);
}

bool CWallet::LoadMnemonicSeed(const MnemonicSeed& seed)
{
    return CBasicKeyStore::SetMnemonicSeed(seed);
}

bool CWallet::LoadLegacyHDSeed(const HDSeed& seed)
{
    return CBasicKeyStore::SetLegacyHDSeed(seed);
}

bool CWallet::LoadCryptedMnemonicSeed(const uint256& seedFp, const std::vector<unsigned char>& seed)
{
    return CCryptoKeyStore::SetCryptedMnemonicSeed(seedFp, seed);
}

bool CWallet::LoadCryptedLegacyHDSeed(const uint256& seedFp, const std::vector<unsigned char>& seed)
{
    return CCryptoKeyStore::SetCryptedLegacyHDSeed(seedFp, seed);
}

void CWalletTx::SetSproutNoteData(const mapSproutNoteData_t& noteData)
{
    mapSproutNoteData.clear();
    for (const std::pair<JSOutPoint, SproutNoteData> nd : noteData) {
        if (nd.first.js < vJoinSplit.size() &&
                nd.first.n < vJoinSplit[nd.first.js].ciphertexts.size()) {
            // Store the address and nullifier for the Note
            mapSproutNoteData[nd.first] = nd.second;
        } else {
            // If FindMySproutNotes() was used to obtain noteData,
            // this should never happen
            throw std::logic_error("CWalletTx::SetSproutNoteData(): Invalid note");
        }
    }
}

void CWalletTx::SetSaplingNoteData(const mapSaplingNoteData_t& noteData)
{
    mapSaplingNoteData.clear();
    for (const std::pair<SaplingOutPoint, SaplingNoteData> nd : noteData) {
        if (nd.first.n < GetSaplingOutputsCount()) {
            mapSaplingNoteData[nd.first] = nd.second;
        } else {
            throw std::logic_error("CWalletTx::SetSaplingNoteData(): Invalid note");
        }
    }
}

void CWalletTx::SetOrchardTxMeta(OrchardWalletTxMeta txMeta)
{
    auto numActions = GetOrchardBundle().GetNumActions();
    for (const auto& [action_idx, ivk] : txMeta.GetMyActionIVKs()) {
        if (action_idx >= numActions) {
            throw std::logic_error("CWalletTx::SetOrchardTxMeta(): Invalid action index");
        }
    }
    for (uint32_t action_idx : txMeta.GetActionsSpendingMyNotes()) {
        if (action_idx >= numActions) {
            throw std::logic_error("CWalletTx::SetOrchardTxMeta(): Invalid action index");
        }
    }
    orchardTxMeta = txMeta;
}

std::pair<SproutNotePlaintext, SproutPaymentAddress> CWalletTx::DecryptSproutNote(
    JSOutPoint jsop) const
{
    LOCK(pwallet->cs_wallet);

    auto nd = this->mapSproutNoteData.at(jsop);
    SproutPaymentAddress pa = nd.address;

    KeyIO keyIO(Params());
    // Get cached decryptor
    ZCNoteDecryption decryptor;
    if (!pwallet->GetNoteDecryptor(pa, decryptor)) {
        // Note decryptors are created when the wallet is loaded, so it should always exist
        throw std::runtime_error(strprintf(
            "Could not find note decryptor for payment address %s",
            keyIO.EncodePaymentAddress(pa)));
    }

    auto hSig = ZCJoinSplit::h_sig(
        this->vJoinSplit[jsop.js].randomSeed,
        this->vJoinSplit[jsop.js].nullifiers,
        this->joinSplitPubKey);
    try {
        SproutNotePlaintext plaintext = SproutNotePlaintext::decrypt(
                decryptor,
                this->vJoinSplit[jsop.js].ciphertexts[jsop.n],
                this->vJoinSplit[jsop.js].ephemeralKey,
                hSig,
                (unsigned char) jsop.n);

        return std::make_pair(plaintext, pa);
    } catch (const note_decryption_failed &err) {
        // Couldn't decrypt with this spending key
        throw std::runtime_error(strprintf(
            "Could not decrypt note for payment address %s",
            keyIO.EncodePaymentAddress(pa)));
    } catch (const std::exception &exc) {
        // Unexpected failure
        throw std::runtime_error(strprintf(
            "Error while decrypting note for payment address %s: %s",
            keyIO.EncodePaymentAddress(pa), exc.what()));
    }
}

std::optional<std::pair<
    SaplingNotePlaintext,
    SaplingPaymentAddress>> CWalletTx::DecryptSaplingNote(const CChainParams& params, SaplingOutPoint op) const
{
    // Check whether we can decrypt this SaplingOutPoint
    if (this->mapSaplingNoteData.count(op) == 0) {
        return std::nullopt;
    }

    auto outputs = GetSaplingOutputs();
    auto& output = outputs[op.n];
    auto nd = this->mapSaplingNoteData.at(op);

    try {
        auto decrypted = wallet::try_sapling_note_decryption(
            *params.RustNetwork(),
            // Canopy activation is inside the ZIP 212 grace period,
            // and so this allows both v1 and v2 note plaintexts.
            params.GetConsensus().vUpgrades[Consensus::UPGRADE_CANOPY].nActivationHeight,
            nd.ivk.GetRawBytes(),
            {
                output.cv(),
                output.cmu(),
                output.ephemeral_key(),
                output.enc_ciphertext(),
                output.out_ciphertext(),
            });

        return SaplingNotePlaintext::from_rust(std::move(decrypted));
    } catch (const rust::Error &e) {
        assert(false);
    }
}

std::optional<std::pair<
    SaplingNotePlaintext,
    SaplingPaymentAddress>> CWalletTx::RecoverSaplingNote(const CChainParams& params, SaplingOutPoint op, std::set<uint256>& ovks) const
{
    auto outputs = GetSaplingOutputs();
    auto& output = outputs[op.n];

    for (auto ovk : ovks) {
        try {
            auto decrypted = wallet::try_sapling_output_recovery(
                *params.RustNetwork(),
                // Canopy activation is inside the ZIP 212 grace period,
                // and so this allows both v1 and v2 note plaintexts.
                params.GetConsensus().vUpgrades[Consensus::UPGRADE_CANOPY].nActivationHeight,
                ovk.GetRawBytes(),
                {
                    output.cv(),
                    output.cmu(),
                    output.ephemeral_key(),
                    output.enc_ciphertext(),
                    output.out_ciphertext(),
                });

            return SaplingNotePlaintext::from_rust(std::move(decrypted));
        } catch (const rust::Error &e) {
            // Try decrypting with the next ovk
        }
    }

    // Couldn't recover with any of the provided OutgoingViewingKeys
    return std::nullopt;
}

OrchardActions CWalletTx::RecoverOrchardActions(const std::vector<uint256>& ovks) const
{
    return pwallet->orchardWallet.GetTxActions(*this, ovks);
}


int64_t CWalletTx::GetTxTime() const
{
    int64_t n = nTimeSmart;
    return n ? n : nTimeReceived;
}

// GetAmounts will determine the transparent debits and credits for a given wallet tx.
void CWalletTx::GetAmounts(std::list<COutputEntry>& listReceived,
                           std::list<COutputEntry>& listSent, CAmount& nFee, const isminefilter& filter) const
{
    nFee = 0;
    listReceived.clear();
    listSent.clear();

    // Is this tx sent/signed by me?
    CAmount nDebit = GetDebit(filter);
    bool isFromMyTaddr = nDebit > 0; // debit>0 means we signed/sent this transaction

    // Compute fee if we sent this transaction.
    if (isFromMyTaddr) {
        CAmount nValueOut = GetValueOut();  // transparent outputs plus all Sprout vpub_old and negative Sapling valueBalance
        CAmount nValueIn = GetShieldedValueIn();
        nFee = nDebit - nValueOut + nValueIn;
    }

    // Create output entry for vpub_old/new, if we sent utxos from this transaction
    if (isFromMyTaddr) {
        CAmount myVpubOld = 0;
        CAmount myVpubNew = 0;
        for (const JSDescription& js : vJoinSplit) {
            bool fMyJSDesc = false;

            // Check input side
            for (const uint256& nullifier : js.nullifiers) {
                if (pwallet->IsSproutNullifierFromMe(nullifier)) {
                    fMyJSDesc = true;
                    break;
                }
            }

            // Check output side
            if (!fMyJSDesc) {
                for (const std::pair<JSOutPoint, SproutNoteData> nd : this->mapSproutNoteData) {
                    if (nd.first.js < vJoinSplit.size() && nd.first.n < vJoinSplit[nd.first.js].ciphertexts.size()) {
                        fMyJSDesc = true;
                        break;
                    }
                }
            }

            if (fMyJSDesc) {
                myVpubOld += js.vpub_old;
                myVpubNew += js.vpub_new;
            }

            if (!MoneyRange(js.vpub_old) || !MoneyRange(js.vpub_new) || !MoneyRange(myVpubOld) || !MoneyRange(myVpubNew)) {
                 throw std::runtime_error("CWalletTx::GetAmounts: value out of range");
            }
        }

        // Create an output for the value taken from or added to the transparent value pool by JoinSplits
        if (myVpubOld > myVpubNew) {
            COutputEntry output = {CNoDestination(), myVpubOld - myVpubNew, (int)vout.size()};
            listSent.push_back(output);
        } else if (myVpubNew > myVpubOld) {
            COutputEntry output = {CNoDestination(), myVpubNew - myVpubOld, (int)vout.size()};
            listReceived.push_back(output);
        }
    }

    // If we sent utxos from this transaction, create output for value taken from (negative valueBalanceSapling)
    // or added (positive valueBalanceSapling) to the transparent value pool by Sapling shielding and unshielding.
    if (isFromMyTaddr) {
        if (GetValueBalanceSapling() < 0) {
            COutputEntry output = {CNoDestination(), -GetValueBalanceSapling(), (int) vout.size()};
            listSent.push_back(output);
        } else if (GetValueBalanceSapling() > 0) {
            COutputEntry output = {CNoDestination(), GetValueBalanceSapling(), (int) vout.size()};
            listReceived.push_back(output);
        }
    }

    // Sent/received.
    for (unsigned int i = 0; i < vout.size(); ++i)
    {
        const CTxOut& txout = vout[i];
        isminetype fIsMine = pwallet->IsMine(txout);
        // Only need to handle txouts if AT LEAST one of these is true:
        //   1) they debit from us (sent)
        //   2) the output is to us (received)
        if (nDebit > 0)
        {
            // Don't report 'change' txouts
            if (pwallet->IsChange(txout))
                continue;
        }
        else if (!(fIsMine & filter))
            continue;

        // In either case, we need to get the destination address
        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address))
        {
            LogPrintf("CWalletTx::GetAmounts: Unknown transaction type found, txid %s\n",
                     this->GetHash().ToString());
            address = CNoDestination();
        }

        COutputEntry output = {address, txout.nValue, (int)i};

        // If we are debited by the transaction, add the output as a "sent" entry
        if (nDebit > 0)
            listSent.push_back(output);

        // If we are receiving the output, add it as a "received" entry
        if (fIsMine & filter)
            listReceived.push_back(output);
    }

}

void CWallet::WitnessNoteCommitment(std::vector<uint256> commitments,
                                    std::vector<std::optional<SproutWitness>>& witnesses,
                                    uint256 &final_anchor)
{
    witnesses.resize(commitments.size());
    SproutMerkleTree tree;
    AssertLockHeld(cs_main);
    CBlockIndex* pindex = chainActive.Genesis();

    while (pindex) {
        CBlock block;
        if (!ReadBlockFromDisk(block, pindex, Params().GetConsensus())) {
            // CWallet::WitnessNoteCommitment is only called from the deprecated RPC
            // methods `zc_raw_receive` and `zc_raw_joinsplit`.
            throw std::runtime_error(
                strprintf("Can't read block %d from disk (%s)", pindex->nHeight, pindex->GetBlockHash().GetHex()));
        }

        for (const CTransaction& tx : block.vtx)
        {
            for (const JSDescription& jsdesc : tx.vJoinSplit)
            {
                for (const uint256 &note_commitment : jsdesc.commitments)
                {
                    tree.append(note_commitment);

                    for (std::optional<SproutWitness>& wit : witnesses) {
                        if (wit) {
                            wit->append(note_commitment);
                        }
                    }

                    size_t i = 0;
                    for (uint256& commitment : commitments) {
                        if (note_commitment == commitment) {
                            witnesses.at(i) = tree.witness();
                        }
                        i++;
                    }
                }
            }
        }

        uint256 current_anchor = tree.root();

        // Consistency check: we should be able to find the current tree
        // in our CCoins view.
        SproutMerkleTree dummy_tree;
        assert(pcoinsTip->GetSproutAnchorAt(current_anchor, dummy_tree));

        pindex = chainActive.Next(pindex);
    }

    // TODO: #93; Select a root via some heuristic.
    final_anchor = tree.root();

    for (std::optional<SproutWitness>& wit : witnesses) {
        if (wit) {
            assert(final_anchor == wit->root());
        }
    }
}

/**
 * Scan the block chain (starting in pindexStart) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated.
 */
// Beta2 (review M-a), regtest only: -stoprescanat=<pass>:<height> requests a shutdown when pass <pass> of a scan (1 the
// main pass, 2 and on the re-passes) reaches block <height>, so a test interrupts a scan, a restore's among them, at a
// known block instead of racing a signal.
static std::optional<std::pair<int, int>> RescanStopAt()
{
    if (Params().NetworkIDString() != "regtest" || !mapArgs.count("-stoprescanat"))
        return std::nullopt;
    const std::string value = GetArg("-stoprescanat", "");
    const size_t colon = value.find(':');
    int pass, height;
    if (colon == std::string::npos || !ParseInt32(value.substr(0, colon), &pass) || !ParseInt32(value.substr(colon + 1), &height))
        return std::nullopt;
    return std::make_pair(pass, height);
}

static void RescanStopHook(const std::optional<std::pair<int, int>>& stopAt, int pass, int height)
{
    if (stopAt.has_value() && stopAt.value() == std::make_pair(pass, height) && !ShutdownRequested()) {
        LogPrintf("ScanForWalletTransactions(): -stoprescanat: shutdown requested at height %d (pass %d)\n", height, pass);
        StartShutdown();
    }
}

std::optional<int> CWallet::ScanForWalletTransactions(
        CBlockIndex* pindexStart,
        bool fUpdate,
        bool isInitScan)
{
    assert(pindexStart != nullptr);
    int myTransactionsFound = 0;
    int64_t nNow = GetTime();
    const CChainParams& chainParams = Params();
    const auto& consensus = chainParams.GetConsensus();

    CBlockIndex* pindex = pindexStart;

    std::vector<uint256> myTxHashes;

    {
        LOCK2(cs_main, cs_wallet);

        // -forcebirthday: let an operator override the wallet birthday
        // (nTimeFirstKey) with an explicit Unix timestamp, so a rescan can
        // skip ahead to a known-relevant point instead of starting from the
        // oldest key. Ported from ycash-official d1f0455aa.
        int64_t nWalletBirthday = nTimeFirstKey;
        if (nForceBirthday) {
            nWalletBirthday = nForceBirthday;
            LogPrintf("ScanForWalletTransactions(): Alternative wallet birthday %d forced instead of %d\n",
                      nWalletBirthday, nTimeFirstKey);
        }

        // There is no need to read and scan blocks that were created before
        // our wallet birthday (as adjusted for block time variability).
        // If there is an Orchard wallet checkpoint, the rewind point must not
        // be advanced past the last Orchard wallet checkpoint height.
        auto optOrchardCheckpointHeight = orchardWallet.GetLastCheckpointHeight();
        while (chainActive.Next(pindex) != NULL && nWalletBirthday && pindex->GetBlockTime() < nWalletBirthday - TIMESTAMP_WINDOW &&
               (!optOrchardCheckpointHeight.has_value() || pindex->nHeight < optOrchardCheckpointHeight.value())) {
            pindex = chainActive.Next(pindex);
        }

        // -skipscanprefork: additionally skip blocks mined before the Ycash
        // fork height. The Orchard-checkpoint bound is preserved here too: the
        // rewind point must never advance past the last Orchard checkpoint.
        // (In practice the Ycash fork height is far below NU5, so this guard is
        // never the binding constraint, but it is kept so the invariant holds
        // regardless of activation heights.) Ported from ycash-official
        // bba25af08.
        if (fSkipScanPreFork) {
            auto ycashHeight = consensus.GetActivationHeight(Consensus::UPGRADE_YCASH);
            if (ycashHeight.has_value()) {
                while (chainActive.Next(pindex) != NULL && pindex->nHeight < ycashHeight.value() &&
                       (!optOrchardCheckpointHeight.has_value() || pindex->nHeight < optOrchardCheckpointHeight.value())) {
                    pindex = chainActive.Next(pindex);
                }
            }
        }

        // Attempt to rewind the orchard wallet to the rescan point if the wallet has any
        // checkpoints. Note data will be restored by the calls to AddToWalletIfInvolvingMe,
        // and then the call to `ChainTipAdded` that later occurs for each block will restore
        // the witness data that is being removed in the rewind here.
        auto nu5_height = chainParams.GetConsensus().GetActivationHeight(Consensus::UPGRADE_NU5);
        bool performOrchardWalletUpdates{false};
        if (optOrchardCheckpointHeight.has_value()) {
            // We have a checkpoint, so attempt to rewind the Orchard wallet at most as
            // far as the NU5 activation block.
            // If there's no activation height, we shouldn't have a checkpoint already,
            // and this is a programming error.
            assert(nu5_height.has_value());
            // Only attempt to perform scans for Orchard during wallet initialization,
            // since we do not support Orchard key import.
            if (isInitScan) {
                int rewindHeight = std::max(nu5_height.value(), pindex->nHeight - 1);
                LogPrintf(
                        "CWallet::ScanForWalletTransactions(): Rewinding Orchard wallet to height %d; current is %d",
                        rewindHeight,
                        optOrchardCheckpointHeight.value());
                uint32_t uResultHeight{0};
                if (orchardWallet.Rewind(rewindHeight, uResultHeight)) {
                    // rewind was successful or a no-op, so perform Orchard wallet updates
                    assert(uResultHeight == rewindHeight);
                    performOrchardWalletUpdates = true;
                } else {
                    // Orchard witnesses will not be able to be correctly updated, because we
                    // can't rewind far enough. This is an unrecoverable failure; it means that we
                    // can't get back to a valid wallet state without resetting the wallet all
                    // the way back to NU5 activation.

                    throw std::runtime_error("CWallet::ScanForWalletTransactions(): Orchard wallet is out of sync. Please restart your node with -rescan.");
                }
            }
        } else if (isInitScan && pindexStart->nHeight < nu5_height) {
            // If it's the initial scan and we're starting below the nu5 activation
            // height, we're effectively rescanning from genesis and so it's safe
            // to update the note commitment tree as we progress.
            performOrchardWalletUpdates = true;
        }

        if (pindex) {
            LogPrintf("ScanForWalletTransactions(): Actual scanning started at height %d\n", pindex->nHeight);
        }

        // Create a rescan-specific batch scanner for the wallet.
        auto batchScanner = WalletBatchScanner(this);

        ShowProgress(_("Rescanning..."), 0); // show rescan progress in GUI as dialog or on splashscreen, if -rescan on startup
        double dProgressStart = Checkpoints::GuessVerificationProgress(chainParams.Checkpoints(), pindex, false);
        double dProgressTip = Checkpoints::GuessVerificationProgress(chainParams.Checkpoints(), chainActive.Tip(), false);

        // Beta2 (seed-only restore of ECC coins): a key the lookahead derives while this scan runs (an output paying a
        // held key moved the window) may have been paid, or its coin spent, in a block the scan has passed: a
        // restored wallet's keys are used in the order the original wallet issued them, not in chain order. If the
        // lookahead grew during the scan, the scanned blocks are read again after it (the re-pass, see below).
        CBlockIndex* pindexScanStart = pindex;
        const uint64_t growthAtScanStart = nKeyLookaheadGrowth;
        // Review L-2: a scan with the full lookahead held, from at or below the height the flag dates from, reads
        // every block a locked wallet may have missed a payment in: it clears the flag, if the wallet is still
        // unlocked at the end (the timer of walletpassphrase locks without cs_wallet; unlocking needs cs_wallet).
        const bool lookaheadFull = mnemonicHDChain.has_value() && !IsLocked() && !LegacyTKeyLookaheadShort();
        if (pindex && LegacyTKeyLookaheadShort()) {
            LogPrintf("ScanForWalletTransactions(): the wallet is locked, so it does not hold its transparent key lookahead: "
                      "a coin sent to an address of its seed it has not issued is not found (%s)\n",
                      HaveLegacyTLookahead() ? "it watches the next addresses by their stored key IDs: getwalletinfo lookahead_incomplete says if a payment leaves them short"
                                                : "it cannot tell whether one is paid until it is unlocked once");
        }
        const std::optional<std::pair<int, int>> stopAt = RescanStopAt();
        while (pindex)
        {
            RescanStopHook(stopAt, 1, pindex->nHeight);
            // Allow the rescan to be interrupted on a block boundary.
            if (ShutdownRequested()) {
                LogPrintf("ScanForWalletTransactions(): interrupted by a shutdown request at height %d (pass 1)\n", pindex->nHeight);
                return std::nullopt;
            }

            if (pindex->nHeight % 100 == 0 && dProgressTip - dProgressStart > 0.0)
                ShowProgress(_("Rescanning..."), std::max(1, std::min(99, (int)((Checkpoints::GuessVerificationProgress(chainParams.Checkpoints(), pindex, false) - dProgressStart) / (dProgressTip - dProgressStart) * 100))));

            CBlock block;
            if (!ReadBlockFromDisk(block, pindex, consensus)) {
                throw std::runtime_error(
                    strprintf("Can't read block %d from disk (%s)", pindex->nHeight, pindex->GetBlockHash().GetHex()));
            }
            for (CTransaction& tx : block.vtx) {
                CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
                ssTx << tx;
                std::vector<unsigned char> txBytes(ssTx.begin(), ssTx.end());
                batchScanner.AddTransaction(tx, txBytes, pindex->GetBlockHash(), pindex->nHeight);
            }
            batchScanner.Flush();
            for (CTransaction& tx : block.vtx)
            {
                if (batchScanner.AddToWalletIfInvolvingMe(consensus, yugenwallet::MinedRecordView(tx, &block), &block, pindex->nHeight, fUpdate)) {
                    myTxHashes.push_back(tx.GetHash());
                    myTransactionsFound++;
                    // -forcebirthday companion diagnostic: on the first wallet
                    // tx seen during an explicit -rescan, report the height and
                    // block time so the operator knows the appropriate
                    // -forcebirthday value for future rescans. Ported from
                    // ycash-official d1f0455aa, re-anchored from the old
                    // YCASH_WR ret++ point to the modern found-tx path.
                    if (myTransactionsFound == 1 && GetBoolArg("-rescan", false)) {
                        LogPrintf("ScanForWalletTransactions(): The first significant wtx appeared at height %d. Appropriate \"wallet birthday\" would be %d\n",
                                  pindex->nHeight, pindex->GetBlockTime());
                    }
                }
            }

            MerkleFrontiers frontiers;
            // This should never fail: we should always be able to get the tree
            // state on the path to the tip of our chain
            assert(pcoinsTip->GetSproutAnchorAt(pindex->hashSproutAnchor, frontiers.sprout));
            if (pindex->pprev) {
                if (consensus.NetworkUpgradeActive(pindex->pprev->nHeight,  Consensus::UPGRADE_SAPLING)) {
                    assert(pcoinsTip->GetSaplingAnchorAt(pindex->pprev->hashFinalSaplingRoot, frontiers.sapling));
                }
                if (consensus.NetworkUpgradeActive(pindex->pprev->nHeight,  Consensus::UPGRADE_NU5)) {
                    assert(pcoinsTip->GetOrchardAnchorAt(pindex->pprev->hashFinalOrchardRoot, frontiers.orchard));
                }
            }
            // Increment note witness caches
            ChainTipAdded(pindex, &block, frontiers, performOrchardWalletUpdates);

            pindex = chainActive.Next(pindex);
            if (GetTime() >= nNow + 60) {
                nNow = GetTime();
                LogPrintf(
                        "Still rescanning. At block %d. Progress=%f\n",
                        pindex->nHeight,
                        Checkpoints::GuessVerificationProgress(chainParams.Checkpoints(), pindex));
            }
        }

        // Beta2: the re-pass. A key the lookahead derived at height h was not known to the blocks before h (nor to the
        // transactions before it in block h), and a coin found by a re-pass can be spent in any later block, up to the
        // tip: so each pass reads the WHOLE scanned range again, from the scan start to the tip, for transactions the
        // wallet does not have yet that pay or spend its keys (AddToWalletIfInvolvingMe: IsMine, or IsFromMe through
        // the coins found so far, which records the spend in mapTxSpends). A block holds its transactions in spending
        // order and a pass reads the blocks in chain order, so a pass sees every spend of a coin it finds. Passes go
        // on while the previous one grew the lookahead, and stop after one that did not (review L-b, below).
        // Termination: the lookahead grows only when an output in the range pays a key at or past a chain's counter
        // (the counter then moves past it and stays there): the keys it can reach are bounded by the outputs in the
        // range, the gap limit (-keypool) apart. Each pass only adds
        // transparent transactions: a transaction with Sapling, Sprout or Orchard data of this wallet was found by the
        // main pass (its notes are trial-decrypted there), and the note witnesses advanced there, so ChainTipAdded is
        // not repeated. The cost: a restore reads its blocks about twice (the main pass and one re-pass), more when the
        // wallet used keys far out of chain order; a scan during which the lookahead does not grow reads them once.
        int repass = 0;
        bool again = pindexScanStart != nullptr && nKeyLookaheadGrowth != growthAtScanStart;
        while (again) {
            if (ShutdownRequested()) return std::nullopt;
            repass++;
            const int pass = repass + 1;
            LogPrintf("ScanForWalletTransactions(): the key lookahead moved during the scan; re-checking heights %d to %d (pass %d)\n",
                      pindexScanStart->nHeight, chainActive.Height(), pass);
            // Review M-a: a pass reads the whole range (on mainnet, the chain from genesis), so it reports progress and
            // stops at a block boundary on a shutdown request, as the main pass does; a restore's marker stays set, so
            // the next start runs the restore's scan again (InitLoadWallet).
            const std::string passLabel = strprintf("%s (%s %d)", _("Rescanning..."), _("pass"), pass);
            ShowProgress(passLabel, 0);
            const double dPassStart = Checkpoints::GuessVerificationProgress(chainParams.Checkpoints(), pindexScanStart, false);
            const uint64_t growthBefore = nKeyLookaheadGrowth;
            int added = 0;
            for (CBlockIndex* p = pindexScanStart; p != nullptr; p = chainActive.Next(p)) {
                RescanStopHook(stopAt, pass, p->nHeight);
                if (ShutdownRequested()) {
                    LogPrintf("ScanForWalletTransactions(): interrupted by a shutdown request at height %d (pass %d)\n", p->nHeight, pass);
                    return std::nullopt;
                }
                if (p->nHeight % 100 == 0 && dProgressTip - dPassStart > 0.0)
                    ShowProgress(passLabel, std::max(1, std::min(99, (int)((Checkpoints::GuessVerificationProgress(chainParams.Checkpoints(), p, false) - dPassStart) / (dProgressTip - dPassStart) * 100))));
                if (GetTime() >= nNow + 60) {
                    nNow = GetTime();
                    LogPrintf("Still rescanning (pass %d). At block %d. Progress=%f\n", pass, p->nHeight,
                              Checkpoints::GuessVerificationProgress(chainParams.Checkpoints(), p));
                }
                CBlock block;
                if (!ReadBlockFromDisk(block, p, consensus)) {
                    throw std::runtime_error(
                        strprintf("Can't read block %d from disk (%s)", p->nHeight, p->GetBlockHash().GetHex()));
                }
                for (const CTransaction& tx : block.vtx) {
                    if (tx.GetOrchardBundle().IsPresent())
                        continue;
                    if (mapWallet.count(tx.GetHash())) {
                        // Review M-3: a transaction the wallet already has (one of its outputs, or a Sapling note,
                        // made it ours) can also pay a key held only now: mark it, so the counter moves past it
                        // and the key is written; its output counts as ours from now on (MarkDirty below).
                        NoteKeysUsed(tx, p->nHeight);
                        continue;
                    }
                    // NoteLegacyTKeysUsed/NotePQKeysUsed run inside, as in the main pass.
                    if (AddToWalletIfInvolvingMe(consensus, yugenwallet::MinedRecordView(tx, &block), &block, p->nHeight, WalletDecryptedNotes(), false)) {
                        myTxHashes.push_back(tx.GetHash());
                        myTransactionsFound++;
                        added++;
                    }
                }
            }
            const bool grew = nKeyLookaheadGrowth != growthBefore;
            LogPrintf("ScanForWalletTransactions(): the re-check found %d more transaction(s)%s\n", added,
                      grew ? "; the lookahead grew again" : "");
            if (added > 0 || grew)
                MarkDirty();   // cached credits and debits: coins just found, and outputs of keys just held
            // Review L-b: a pass that added transactions but did not grow the lookahead is the last. Proof: the next
            // pass would read the same blocks with the same keys, so it could add only a transaction this pass skipped
            // that is ours through a coin this pass found (IsFromMe). This pass found every coin it added before it
            // reached any spend of it: a spend lies in a later block, or later in the same block (a block holds its
            // transactions in spending order), and the pass reads in that order, so it added the spend too, then the
            // spends of that spend, and so on. A key enters the lookahead only with a growth (TopUpLegacyTKeys,
            // TopUpPQKeys, the public-only window of a locked wallet; GenerateNewKey issues a key the lookahead holds
            // already), and a transaction this pass had already passed when a key was added is read again only after
            // a growth. The case of an added transaction whose inputs spend a re-found coin and whose other outputs pay
            // a key inside the window that this pass skipped earlier cannot arise: a key inside the window at the
            // start of the pass is recognised wherever the pass meets it, and one that entered the window during the
            // pass came with a growth. (Orchard transactions are skipped by every pass; Ycash has no Orchard.)
            again = grew;
        }

        if (fLegacyTKeyLookaheadIncomplete && lookaheadFull && !IsLocked() && pindexScanStart != nullptr &&
            pindexScanStart->nHeight <= nLegacyTKeyIncompleteFrom) {
            LogPrintf("ScanForWalletTransactions(): the scan from height %d held the full transparent key lookahead: "
                      "lookahead_incomplete cleared\n", pindexScanStart->nHeight);
            ClearLegacyTKeyLookaheadIncomplete();
        }

        // After rescanning, persist Sapling & Orchard note data that might have changed,
        // e.g. nullifiers. Do not flush the wallet here for performance reasons.
        CWalletDB walletdb(strWalletFile, "r+", false);
        for (auto hash : myTxHashes) {
            CWalletTx wtx = mapWallet[hash];
            if (!wtx.mapSaplingNoteData.empty() || !wtx.orchardTxMeta.empty()) {
                if (!walletdb.WriteTx(wtx)) {
                    LogPrintf(
                            "Rescanning... WriteToDisk failed to update Sapling/Orchard note data for tx: %s\n",
                            hash.ToString());
                }
            }
        }

        ShowProgress(_("Rescanning..."), 100); // hide progress dialog in GUI
    }
    return myTransactionsFound;
}

void CWallet::ReacceptWalletTransactions()
{
    // If transactions aren't being broadcasted, don't let them into local mempool either
    if (!fBroadcastTransactions)
        return;
    LOCK2(cs_main, cs_wallet);
    std::map<int64_t, CWalletTx*> mapSorted;

    // Sort pending wallet transactions based on their initial wallet insertion order
    for (std::pair<const uint256, CWalletTx>& item : mapWallet)
    {
        const uint256& wtxid = item.first;
        CWalletTx& wtx = item.second;
        assert(wtx.GetHash() == wtxid);

        int nDepth = wtx.GetDepthInMainChain(std::nullopt);

        if (!wtx.IsCoinBase() && nDepth < 0) {
            mapSorted.insert(std::make_pair(wtx.nOrderPos, &wtx));
        }
    }

    // Try to add wallet transactions to memory pool
    for (std::pair<const int64_t, CWalletTx*>& item : mapSorted) {
        CWalletTx& wtx = *(item.second);
        CValidationState state;
        // A transaction this wallet already committed is not re-judged against a price-dependent cap that has since
        // moved (a halt, a price change): a PQ or Yellowback transaction within the absolute -yellowbackmaxtxfee is
        // reaccepted without the -maxtxfee absurd-fee check (review: D-Q-26 / A-2 reaccept).
        wtx.AcceptToMemoryPool(state, false, !OwnTxFeeWithinCeiling(wtx));
    }
}

bool CWalletTx::RelayWalletTransaction()
{
    assert(pwallet->GetBroadcastTransactions());
    if (!IsCoinBase())
    {
        if (GetDepthInMainChain(std::nullopt) == 0) {
            LogPrintf("Relaying wtx %s\n", GetHash().ToString());
            RelayTransaction((CTransaction)*this);
            return true;
        }
    }
    return false;
}

set<uint256> CWalletTx::GetConflicts() const
{
    set<uint256> result;
    if (pwallet != NULL)
    {
        uint256 myHash = GetHash();
        result = pwallet->GetConflicts(myHash);
        result.erase(myHash);
    }
    return result;
}

CAmount CWalletTx::GetDebit(const isminefilter& filter) const
{
    if (vin.empty())
        return 0;

    CAmount debit = 0;
    if(filter & ISMINE_SPENDABLE)
    {
        if (fDebitCached)
            debit += nDebitCached;
        else
        {
            nDebitCached = pwallet->GetDebit(*this, ISMINE_SPENDABLE);
            fDebitCached = true;
            debit += nDebitCached;
        }
    }
    if(filter & ISMINE_WATCH_ONLY)
    {
        if(fWatchDebitCached)
            debit += nWatchDebitCached;
        else
        {
            nWatchDebitCached = pwallet->GetDebit(*this, ISMINE_WATCH_ONLY);
            fWatchDebitCached = true;
            debit += nWatchDebitCached;
        }
    }
    return debit;
}

CAmount CWalletTx::GetCredit(const std::optional<int>& asOfHeight, const isminefilter& filter) const
{
    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity(asOfHeight) > 0)
        return 0;

    int64_t credit = 0;
    if (filter & ISMINE_SPENDABLE)
    {
        // GetBalance can assume transactions in mapWallet won't change
        if (fCreditCached)
            credit += nCreditCached;
        else
        {
            nCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
            fCreditCached = true;
            credit += nCreditCached;
        }
    }
    if (filter & ISMINE_WATCH_ONLY)
    {
        if (fWatchCreditCached)
            credit += nWatchCreditCached;
        else
        {
            nWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
            fWatchCreditCached = true;
            credit += nWatchCreditCached;
        }
    }
    return credit;
}

CAmount CWalletTx::GetImmatureCredit(const std::optional<int>& asOfHeight, bool fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity(asOfHeight) > 0 && IsInMainChain(asOfHeight))
    {
        if (fUseCache && fImmatureCreditCached)
            return nImmatureCreditCached;
        nImmatureCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
        fImmatureCreditCached = true;
        return nImmatureCreditCached;
    }

    return 0;
}

CAmount CWalletTx::GetAvailableCredit(const std::optional<int>& asOfHeight, bool fUseCache, const isminefilter& filter) const
{
    if (pwallet == nullptr)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity(asOfHeight) > 0)
        return 0;

    CAmount* cache = nullptr;
    bool* cache_used = nullptr;

    if (filter == ISMINE_SPENDABLE) {
        cache = &nAvailableCreditCached;
        cache_used = &fAvailableCreditCached;
    } else if (filter == ISMINE_WATCH_ONLY) {
        cache = &nAvailableWatchCreditCached;
        cache_used = &fAvailableWatchCreditCached;
    }

    // Beta2 (review LOW-8): the cache holds the credit at the tip. An as-of-height read neither uses it nor writes it;
    // upstream did both, so getbalance with asOfHeight could answer the tip's value, or leave its own past value for
    // a later plain getbalance (which then counted a coin spent since that height).
    if (asOfHeight.has_value()) {
        cache = nullptr;
        cache_used = nullptr;
    }

    if (fUseCache && cache_used && *cache_used) {
        return *cache;
    }

    CAmount nCredit = 0;
    uint256 hashTx = GetHash();
    for (unsigned int i = 0; i < vout.size(); i++)
    {
        if (!pwallet->IsSpent(hashTx, i, asOfHeight))
        {
            const CTxOut &txout = vout[i];
            nCredit += pwallet->GetCredit(txout, filter);
            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
        }
    }

    if (cache) {
        *cache = nCredit;
        *cache_used = true;
    }
    return nCredit;
}

CAmount CWalletTx::GetImmatureWatchOnlyCredit(const std::optional<int>& asOfHeight, const bool fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity(asOfHeight) > 0 && IsInMainChain(asOfHeight))
    {
        if (fUseCache && fImmatureWatchCreditCached)
            return nImmatureWatchCreditCached;
        nImmatureWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
        fImmatureWatchCreditCached = true;
        return nImmatureWatchCreditCached;
    }

    return 0;
}

CAmount CWalletTx::GetChange() const
{
    if (fChangeCached)
        return nChangeCached;
    nChangeCached = pwallet->GetChange(*this);
    fChangeCached = true;
    return nChangeCached;
}

bool CWalletTx::IsFromMe(const isminefilter& filter) const
{
    if (GetDebit(filter) > 0) {
        return true;
    }
    for (const JSDescription& jsdesc : vJoinSplit) {
        for (const uint256& nullifier : jsdesc.nullifiers) {
            if (pwallet->IsSproutNullifierFromMe(nullifier)) {
                return true;
            }
        }
    }
    for (const auto& spend : GetSaplingSpends()) {
        if (pwallet->IsSaplingNullifierFromMe(spend.nullifier())) {
            return true;
        }
    }
    for (const auto& action : GetOrchardBundle().GetDetails()->actions()) {
        if (pwallet->orchardWallet.IsNullifierFromMe(action.nullifier())) {
            return true;
        }
    }
    return false;
}

bool CWalletTx::IsTrusted(const std::optional<int>& asOfHeight) const
{
    // Quick answer in most cases
    if (!CheckFinalTx(*this))
        return false;
    int nDepth = GetDepthInMainChain(asOfHeight);
    if (nDepth >= 1)
        return true;
    if (asOfHeight.has_value() && nDepth == 0)
        // don’t trust mempool tx if using `asOfHeight`
        return false;
    if (nDepth < 0)
        return false;
    if (!bSpendZeroConfChange || !IsFromMe(ISMINE_ALL)) // using wtx's cached debit
        return false;

    // Trusted if all inputs are from us and are in the mempool:
    for (const CTxIn& txin : vin)
    {
        // Transactions not sent by us: not trusted
        const CWalletTx* parent = pwallet->GetWalletTx(txin.prevout.hash);
        if (parent == NULL)
            return false;
        const CTxOut& parentOut = parent->vout[txin.prevout.n];
        if (pwallet->IsMine(parentOut) != ISMINE_SPENDABLE)
            return false;
    }
    return true;
}

std::vector<uint256> CWallet::ResendWalletTransactionsBefore(int64_t nTime)
{
    std::vector<uint256> result;

    LOCK(cs_wallet);
    // Sort them in chronological order
    multimap<unsigned int, CWalletTx*> mapSorted;
    for (std::pair<const uint256, CWalletTx>& item : mapWallet)
    {
        CWalletTx& wtx = item.second;
        // Don't rebroadcast if newer than nTime:
        if (wtx.nTimeReceived > nTime)
            continue;
        mapSorted.insert(make_pair(wtx.nTimeReceived, &wtx));
    }
    for (std::pair<const unsigned int, CWalletTx*>& item : mapSorted)
    {
        CWalletTx& wtx = *item.second;
        if (wtx.RelayWalletTransaction())
            result.push_back(wtx.GetHash());
    }
    return result;
}

void CWallet::ResendWalletTransactions(int64_t nBestBlockTime)
{
    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (GetTime() < nNextResend || !fBroadcastTransactions)
        return;
    bool fFirst = (nNextResend == 0);
    nNextResend = GetTime() + GetRand(30 * 60);
    if (fFirst)
        return;

    // Only do it if there's been a new block since last time
    if (nBestBlockTime < nLastResend)
        return;
    nLastResend = GetTime();

    // Rebroadcast unconfirmed txes older than 5 minutes before the last
    // block was found:
    std::vector<uint256> relayed = ResendWalletTransactionsBefore(nBestBlockTime-5*60);
    if (!relayed.empty())
        LogPrintf("%s: rebroadcast %u unconfirmed transactions\n", __func__, relayed.size());
}

/** @} */ // end of mapWallet




/** @defgroup Actions
 *
 * @{
 */


CAmount CWallet::GetBalance(const std::optional<int>& asOfHeight, const isminefilter& filter, const int min_depth) const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            if (pcoin->IsTrusted(asOfHeight) && pcoin->GetDepthInMainChain(asOfHeight) >= min_depth) {
                nTotal += pcoin->GetAvailableCredit(asOfHeight, true, filter);
            }
        }
    }

    return nTotal;
}

CAmount CWallet::GetUnconfirmedTransparentBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            if (!CheckFinalTx(*pcoin) || (!pcoin->IsTrusted(std::nullopt) && pcoin->GetDepthInMainChain(std::nullopt) == 0))
                nTotal += pcoin->GetAvailableCredit(std::nullopt);
        }
    }
    return nTotal;
}

CAmount CWallet::GetImmatureBalance(const std::optional<int>& asOfHeight) const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (const auto& entry : mapWallet)
        {
            const CWalletTx* pcoin = &entry.second;
            nTotal += pcoin->GetImmatureCredit(asOfHeight);
        }
    }
    return nTotal;
}

// Calculate total balance in a different way from GetBalance. The biggest
// difference is that GetBalance sums up all unspent TxOuts paying to the
// wallet, while this sums up both spent and unspent TxOuts paying to the
// wallet, and then subtracts the values of TxIns spending from the wallet. This
// also has fewer restrictions on which unconfirmed transactions are considered
// trusted.
CAmount CWallet::GetLegacyBalance(const isminefilter& filter, int minDepth) const
{
    LOCK2(cs_main, cs_wallet);

    CAmount balance = 0;
    for (const auto& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        const int depth = wtx.GetDepthInMainChain(std::nullopt);
        if (depth < 0 || !CheckFinalTx(wtx) || wtx.GetBlocksToMaturity(std::nullopt) > 0) {
            continue;
        }

        // Loop through tx outputs and add incoming payments. For outgoing txs,
        // treat change outputs specially, as part of the amount debited.
        CAmount debit = wtx.GetDebit(filter);
        const bool outgoing = debit > 0;
        for (const CTxOut& out : wtx.vout) {
            if (outgoing && IsChange(out)) {
                debit -= out.nValue;
            } else if (IsMine(out) & filter && depth >= minDepth) {
                balance += out.nValue;
            }
        }

        // For outgoing txs, subtract amount debited.
        if (outgoing) {
            balance -= debit;
        }
    }

    return balance;
}

void CWallet::AvailableCoins(vector<COutput>& vCoins,
                             const std::optional<int>& asOfHeight,
                             bool fOnlyConfirmed,
                             const CCoinControl *coinControl,
                             bool fIncludeZeroValue,
                             bool fIncludeCoinBase,
                             bool fOnlySpendable,
                             int nMinDepth,
                             const std::set<CTxDestination>& onlyFilterByDests) const
{
    assert(nMinDepth >= 0);
    assert(!asOfHeight.has_value() || nMinDepth > 0);
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    vCoins.clear();

    {
        for (const auto& [wtxid, pcoin] : mapWallet) {
            if (!CheckFinalTx(pcoin))
                continue;

            if (fOnlyConfirmed && !pcoin.IsTrusted(asOfHeight))
                continue;

            if (pcoin.IsCoinBase() && !fIncludeCoinBase)
                continue;

            bool isCoinbase = pcoin.IsCoinBase();
            if (isCoinbase && pcoin.GetBlocksToMaturity(asOfHeight) > 0)
                continue;

            int nDepth = pcoin.GetDepthInMainChain(asOfHeight);
            if (nDepth < nMinDepth)
                continue;

            for (unsigned int i = 0; i < pcoin.vout.size(); i++) {
                const auto& output = pcoin.vout[i];
                isminetype mine = IsMine(output);

                bool isSpendable = ((mine & ISMINE_SPENDABLE) != ISMINE_NO) ||
                                    (coinControl && coinControl->fAllowWatchOnly && (mine & ISMINE_WATCH_SOLVABLE) != ISMINE_NO);

                if (fOnlySpendable && !isSpendable)
                    continue;

                CTxDestination address;
                bool hasDestination = ExtractDestination(output.scriptPubKey, address);

                // Filter by specific destinations if needed
                if (!onlyFilterByDests.empty()) {
                    if (!hasDestination || onlyFilterByDests.count(address) == 0) {
                        continue;
                    }
                }

                if (!(IsSpent(wtxid, i, asOfHeight)) && mine != ISMINE_NO &&
                    !IsLockedCoin(wtxid, i) && (pcoin.vout[i].nValue > 0 || fIncludeZeroValue) &&
                    (!coinControl || !coinControl->HasSelected() || coinControl->fAllowOtherInputs || coinControl->IsSelected(wtxid, i)))
                    vCoins.emplace_back(
                            &pcoin,
                            i,
                            hasDestination ? std::optional(address) : std::nullopt,
                            nDepth,
                            isSpendable,
                            isCoinbase);
            }
        }
    }
}

static void ApproximateBestSubset(vector<pair<CAmount, pair<const CWalletTx*,unsigned int> > >vValue, const CAmount& nTotalLower, const CAmount& nTargetValue,
                                  vector<char>& vfBest, CAmount& nBest, int iterations = 1000)
{
    vector<char> vfIncluded;

    vfBest.assign(vValue.size(), true);
    nBest = nTotalLower;

    FastRandomContext insecure_rand;

    for (int nRep = 0; nRep < iterations && nBest != nTargetValue; nRep++)
    {
        vfIncluded.assign(vValue.size(), false);
        CAmount nTotal = 0;
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < vValue.size(); i++)
            {
                //The solver here uses a randomized algorithm,
                //the randomness serves no real security purpose but is just
                //needed to prevent degenerate behavior and it is important
                //that the rng is fast. We do not use a constant random sequence,
                //because there may be some privacy improvement by making
                //the selection random.
                if (nPass == 0 ? insecure_rand.randbool() : !vfIncluded[i])
                {
                    nTotal += vValue[i].first;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue)
                    {
                        fReachedTarget = true;
                        if (nTotal < nBest)
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                        }
                        nTotal -= vValue[i].first;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
}

bool CWallet::SelectCoinsMinConf(const CAmount& nTargetValue, int nConfMine, int nConfTheirs, vector<COutput> vCoins,
                                 set<pair<const CWalletTx*,unsigned int> >& setCoinsRet, CAmount& nValueRet)
{
    setCoinsRet.clear();
    nValueRet = 0;

    // List of values less than target
    pair<CAmount, pair<const CWalletTx*,unsigned int> > coinLowestLarger;
    coinLowestLarger.first = std::numeric_limits<CAmount>::max();
    coinLowestLarger.second.first = NULL;
    vector<pair<CAmount, pair<const CWalletTx*,unsigned int> > > vValue;
    CAmount nTotalLower = 0;

    std::shuffle(vCoins.begin(), vCoins.end(), ZcashRandomEngine());

    for (const COutput &output : vCoins)
    {
        if (!output.fSpendable)
            continue;

        const CWalletTx *pcoin = output.tx;

        if (output.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        int i = output.i;
        CAmount n = pcoin->vout[i].nValue;

        pair<CAmount,pair<const CWalletTx*,unsigned int> > coin = make_pair(n,make_pair(pcoin, i));

        if (n == nTargetValue)
        {
            setCoinsRet.insert(coin.second);
            nValueRet += coin.first;
            return true;
        }
        else if (n < nTargetValue + MIN_CHANGE)
        {
            vValue.push_back(coin);
            nTotalLower += n;
        }
        else if (n < coinLowestLarger.first)
        {
            coinLowestLarger = coin;
        }
    }

    if (nTotalLower == nTargetValue)
    {
        for (unsigned int i = 0; i < vValue.size(); ++i)
        {
            setCoinsRet.insert(vValue[i].second);
            nValueRet += vValue[i].first;
        }
        return true;
    }

    if (nTotalLower < nTargetValue)
    {
        if (coinLowestLarger.second.first == NULL)
            return false;
        setCoinsRet.insert(coinLowestLarger.second);
        nValueRet += coinLowestLarger.first;
        return true;
    }

    // Solve subset sum by stochastic approximation
    sort(vValue.rbegin(), vValue.rend(), CompareValueOnly());
    vector<char> vfBest;
    CAmount nBest;

    ApproximateBestSubset(vValue, nTotalLower, nTargetValue, vfBest, nBest);
    if (nBest != nTargetValue && nTotalLower >= nTargetValue + MIN_CHANGE)
        ApproximateBestSubset(vValue, nTotalLower, nTargetValue + MIN_CHANGE, vfBest, nBest);

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (coinLowestLarger.second.first &&
        ((nBest != nTargetValue && nBest < nTargetValue + MIN_CHANGE) || coinLowestLarger.first <= nBest))
    {
        setCoinsRet.insert(coinLowestLarger.second);
        nValueRet += coinLowestLarger.first;
    }
    else {
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
            {
                setCoinsRet.insert(vValue[i].second);
                nValueRet += vValue[i].first;
            }

        LogPrint("selectcoins", "SelectCoins() best subset: ");
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
                LogPrint("selectcoins", "%s ", FormatMoney(vValue[i].first));
        LogPrint("selectcoins", "total %s\n", FormatMoney(nBest));
    }

    return true;
}

/** The PQREADY coinbase rule as the wallet's transparent selection reads it: coinbase must still be shielded
 *  before it is spent in the next block (Params::fCoinbaseMustBeShielded, until step 2 releases every coinbase
 *  coin: IsPQCoinbaseStep2Active). */
static bool CoinbaseMustBeShieldedNext()
{
    AssertLockHeld(cs_main);   // chainActive (its twin in wallet_tx_builder.cpp asserts it too)
    const Consensus::Params& consensus = Params().GetConsensus();
    return consensus.fCoinbaseMustBeShielded && !IsPQCoinbaseStep2Active(consensus, chainActive.Height() + 1);
}

CAmount CWallet::PQSelectableValue(std::string* yedRefusal) const
{
    // the post-quantum coins SelectCoins leaves out when it may add coins (coinbase as SelectCoins), counted only where
    // z_sendmany from their address would spend them (review LOW-2): confirmed (its default minconf 1), Falcon coins
    // only once Falcon is active at the next block, and no Yellowback outpoint (YellowbackInputRefusal). When every
    // post-quantum coin is such an outpoint, *yedRefusal names them (the refusal z_sendmany would give).
    if (yedRefusal) yedRefusal->clear();
    vector<COutput> coins;
    AvailableCoins(coins, std::nullopt, true, nullptr, false, true);
    const bool falcon = IsPQFalconActive(Params().GetConsensus(), chainActive.Height() + 1);
    const bool shieldCoinbase = Params().GetConsensus().fCoinbaseMustBeShielded;
    std::vector<COutPoint> candidates;
    std::map<COutPoint, CAmount> values;
    for (const COutput& o : coins) {
        const CScript& spk = o.tx->vout[o.i].scriptPubKey;
        if (!o.fSpendable || o.nDepth < 1 || !IsPQInputScript(spk)) continue;
        // coinbase where it must be shielded, unless the PQREADY coinbase rule has released this coin
        if (o.tx->IsCoinBase() && shieldCoinbase && !IsCoinbaseShieldingWaived(Params().GetConsensus(), chainActive.Height() + 1, spk)) continue;
        CTxDestination dest;
        if (!falcon && ExtractDestination(spk, dest) && std::holds_alternative<CPQKeyID>(dest) &&
            std::get<CPQKeyID>(dest).scheme == pq::SCHEME_FN_DSA_512) continue;
        const COutPoint op(o.tx->GetHash(), o.i);
        candidates.push_back(op);
        values[op] = o.tx->vout[o.i].nValue;
    }
    std::vector<COutPoint> refused;
    const std::string refusal = YellowbackInputRefusal(candidates, false, &refused);
    CAmount value = 0;
    for (const COutPoint& op : candidates)
        if (std::find(refused.begin(), refused.end(), op) == refused.end()) value += values[op];
    if (value == 0 && yedRefusal) *yedRefusal = refusal;
    return value;
}

CAmount CWallet::PQCoinbaseLeftOut() const
{
    if (!Params().GetConsensus().fCoinbaseMustBeShielded) return 0;     // PQSelectableValue counts it there
    vector<COutput> coins;
    AvailableCoins(coins, std::nullopt, true, nullptr, false, true);
    CAmount value = 0;
    for (const COutput& o : coins) {
        if (IsCoinbaseShieldingWaived(Params().GetConsensus(), chainActive.Height() + 1, o.tx->vout[o.i].scriptPubKey)) continue;   // the PQREADY coinbase rule
        if (o.fSpendable && o.tx->IsCoinBase() && IsPQInputScript(o.tx->vout[o.i].scriptPubKey)) value += o.tx->vout[o.i].nValue;
    }
    return value;
}

std::string CWallet::YedLeftOutOfSelection(const CCoinControl* coinControl) const
{
    if (yellowback::g_yellowbackWallet || (coinControl && !coinControl->fAllowOtherInputs)) return "";
    vector<COutput> coins;
    AvailableCoins(coins, std::nullopt, true, coinControl, false, !CoinbaseMustBeShieldedNext());
    std::vector<COutPoint> candidates, refused;
    for (const COutput& o : coins) {
        if (coinControl && coinControl->IsSelected(o.tx->GetHash(), o.i)) continue;   // a named input is the caller's
        if (IsPQInputScript(o.tx->vout[o.i].scriptPubKey)) continue;                  // never selected (audit M-1)
        candidates.emplace_back(o.tx->GetHash(), o.i);
    }
    YellowbackInputRefusal(candidates, false, &refused);
    if (refused.empty()) return "";
    std::string list;
    for (const COutPoint& o : refused) list += (list.empty() ? "" : ", ") + o.hash.GetHex() + ":" + std::to_string(o.n);
    return strprintf("this wallet also holds %u output(s) that may carry YED, which no send spends as plain YEC while Yellowback "
                     "is not live: %s (its transaction's payload may give it YED, which would burn; to spend it deliberately, name "
                     "the outpoint in a raw transaction)",
                     (unsigned)refused.size(), list);
}

bool CWallet::SelectCoins(const CAmount& nTargetValue, set<pair<const CWalletTx*,unsigned int> >& setCoinsRet, CAmount& nValueRet,  bool& fOnlyCoinbaseCoinsRet, bool& fNeedCoinbaseCoinsRet, const CCoinControl* coinControl) const
{
    // Output parameter fOnlyCoinbaseCoinsRet is set to true when the only available coins are coinbase utxos.
    vector<COutput> vCoinsNoCoinbase, vCoinsWithCoinbase;
    AvailableCoins(vCoinsNoCoinbase, std::nullopt, true, coinControl, false, false);
    AvailableCoins(vCoinsWithCoinbase, std::nullopt, true, coinControl, false, true);

    // Beta2 (audit M-1, the lead architect's decision; review LOW-1): where the wallet chooses coins -- sendtoaddress,
    // sendmany, the atomic-swap calls, and the inputs fundrawtransaction adds -- only ordinary (ECC) coins are selected.
    // A post-quantum coin is spent by naming its address in z_sendmany, which returns the change to it and signs with
    // no lock held; CreateTransaction would move its change to an ECC key and sign post-quantum inputs under cs_main
    // and cs_wallet. A post-quantum input the caller names (fundrawtransaction's own inputs) stays. Filtered before the
    // coinbase flags below, so that they do not count post-quantum coins (review LOW-3).
    if (!coinControl || coinControl->fAllowOtherInputs) {
        auto pqNotNamed = [coinControl](const COutput& o) {
            return IsPQInputScript(o.tx->vout[o.i].scriptPubKey) && !(coinControl && coinControl->IsSelected(o.tx->GetHash(), o.i));
        };
        vCoinsNoCoinbase.erase(std::remove_if(vCoinsNoCoinbase.begin(), vCoinsNoCoinbase.end(), pqNotNamed), vCoinsNoCoinbase.end());
        vCoinsWithCoinbase.erase(std::remove_if(vCoinsWithCoinbase.begin(), vCoinsWithCoinbase.end(), pqNotNamed), vCoinsWithCoinbase.end());
    }
    // Beta2 item 9: where Yellowback is not live there is no YED coin lock to keep a YED output out of AvailableCoins,
    // so an output whose own Yellowback payload gives it YED is left out here instead (YellowbackInputRefusal), with or
    // without the wallet's "yedheld" mark; the send uses the other coins. An input the caller names stays.
    if (!yellowback::g_yellowbackWallet) {
        std::vector<COutPoint> candidates, refused;
        for (const COutput& o : vCoinsWithCoinbase) {
            if (!(coinControl && coinControl->IsSelected(o.tx->GetHash(), o.i))) candidates.emplace_back(o.tx->GetHash(), o.i);
        }
        YellowbackInputRefusal(candidates, false, &refused);
        if (!refused.empty()) {
            auto yed = [&refused](const COutput& o) {
                return std::find(refused.begin(), refused.end(), COutPoint(o.tx->GetHash(), o.i)) != refused.end();
            };
            vCoinsNoCoinbase.erase(std::remove_if(vCoinsNoCoinbase.begin(), vCoinsNoCoinbase.end(), yed), vCoinsNoCoinbase.end());
            vCoinsWithCoinbase.erase(std::remove_if(vCoinsWithCoinbase.begin(), vCoinsWithCoinbase.end(), yed), vCoinsWithCoinbase.end());
        }
    }
    fOnlyCoinbaseCoinsRet = vCoinsNoCoinbase.size() == 0 && vCoinsWithCoinbase.size() > 0;

    // If coinbase utxos can only be sent to zaddrs, exclude any coinbase utxos from coin selection.
    bool fShieldCoinbase = CoinbaseMustBeShieldedNext();
    vector<COutput> vCoins = (fShieldCoinbase) ? vCoinsNoCoinbase : vCoinsWithCoinbase;

    // Output parameter fNeedCoinbaseCoinsRet is set to true if coinbase utxos need to be spent to meet target amount
    if (fShieldCoinbase && vCoinsWithCoinbase.size() > vCoinsNoCoinbase.size()) {
        CAmount value = 0;
        for (const COutput& out : vCoinsNoCoinbase) {
            if (!out.fSpendable) {
                continue;
            }
            value += out.tx->vout[out.i].nValue;
        }
        if (value <= nTargetValue) {
            CAmount valueWithCoinbase = 0;
            for (const COutput& out : vCoinsWithCoinbase) {
                if (!out.fSpendable) {
                    continue;
                }
                valueWithCoinbase += out.tx->vout[out.i].nValue;
            }
            fNeedCoinbaseCoinsRet = (valueWithCoinbase >= nTargetValue);
        }
    }

    // coin control -> return all selected outputs (we want all selected to go into the transaction for sure)
    if (coinControl && coinControl->HasSelected() && !coinControl->fAllowOtherInputs)
    {
        for (const COutput& out : vCoins)
        {
            if (!out.fSpendable)
                 continue;
            nValueRet += out.tx->vout[out.i].nValue;
            setCoinsRet.insert(make_pair(out.tx, out.i));
        }
        return (nValueRet >= nTargetValue);
    }

    // calculate value from preset inputs and store them
    set<pair<const CWalletTx*, uint32_t> > setPresetCoins;
    CAmount nValueFromPresetInputs = 0;

    std::vector<COutPoint> vPresetInputs;
    if (coinControl)
        coinControl->ListSelected(vPresetInputs);
    for (const COutPoint& outpoint : vPresetInputs)
    {
        map<uint256, CWalletTx>::const_iterator it = mapWallet.find(outpoint.hash);
        if (it != mapWallet.end())
        {
            const CWalletTx* pcoin = &it->second;
            // Clearly invalid input, fail
            if (pcoin->vout.size() <= outpoint.n)
                return false;
            nValueFromPresetInputs += pcoin->vout[outpoint.n].nValue;
            setPresetCoins.insert(make_pair(pcoin, outpoint.n));
        } else
            return false; // TODO: Allow non-wallet inputs
    }

    // remove preset inputs from vCoins
    for (vector<COutput>::iterator it = vCoins.begin(); it != vCoins.end() && coinControl && coinControl->HasSelected();)
    {
        if (setPresetCoins.count(make_pair(it->tx, it->i)))
            it = vCoins.erase(it);
        else
            ++it;
    }

    bool res = nTargetValue <= nValueFromPresetInputs ||
        SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 1, 6, vCoins, setCoinsRet, nValueRet) ||
        SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 1, 1, vCoins, setCoinsRet, nValueRet) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, vCoins, setCoinsRet, nValueRet));

    // because SelectCoinsMinConf clears the setCoinsRet, we now add the possible inputs to the coinset
    setCoinsRet.insert(setPresetCoins.begin(), setPresetCoins.end());

    // add preset inputs to the total value selected
    nValueRet += nValueFromPresetInputs;

    return res;
}

bool CWallet::FundTransaction(CMutableTransaction& tx, CAmount &nFeeRet, int& nChangePosRet, std::string& strFailReason, bool includeWatching)
{
    vector<CRecipient> vecSend;

    // Turn the txout set into a CRecipient vector
    for (const CTxOut& txOut : tx.vout)
    {
        CRecipient recipient = {txOut.scriptPubKey, txOut.nValue, false};
        vecSend.push_back(recipient);
    }

    CCoinControl coinControl;
    coinControl.fAllowOtherInputs = true;
    coinControl.fAllowWatchOnly = includeWatching;
    for (const CTxIn& txin : tx.vin)
        coinControl.Select(txin.prevout);

    CReserveKey reservekey(this);
    CWalletTx wtx;

    if (!CreateTransaction(vecSend, wtx, reservekey, nFeeRet, nChangePosRet, strFailReason, &coinControl, false))
        return false;

    if (nChangePosRet != -1)
        tx.vout.insert(tx.vout.begin() + nChangePosRet, wtx.vout[nChangePosRet]);

    // Add new txins (keeping original txin scriptSig/order)
    for (const CTxIn& txin : wtx.vin)
    {
        bool found = false;
        for (const CTxIn& origTxIn : tx.vin)
        {
            if (txin.prevout.hash == origTxIn.prevout.hash && txin.prevout.n == origTxIn.prevout.n)
            {
                found = true;
                break;
            }
        }
        if (!found)
            tx.vin.push_back(txin);
    }

    return true;
}

bool CWallet::CreateTransaction(const vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet,
                                int& nChangePosRet, std::string& strFailReason, const CCoinControl* coinControl, bool sign)
{
    CAmount nValue = 0;
    unsigned int nSubtractFeeFromAmount = 0;
    for (const CRecipient& recipient : vecSend)
    {
        if (nValue < 0 || recipient.nAmount < 0)
        {
            strFailReason = _("Transaction amounts must be positive");
            return false;
        }
        nValue += recipient.nAmount;

        if (recipient.fSubtractFeeFromAmount)
            nSubtractFeeFromAmount++;
    }
    if (vecSend.empty() || nValue < 0)
    {
        strFailReason = _("Transaction amounts must be positive");
        return false;
    }

    wtxNew.fTimeReceivedIsTxTime = true;
    wtxNew.BindWallet(this);
    LOCK(cs_main);
    int nextBlockHeight = chainActive.Height() + 1;
    CMutableTransaction txNew = CreateNewContextualCMutableTransaction(
        Params().GetConsensus(), nextBlockHeight, nPreferredTxVersion < ZIP225_MIN_TX_VERSION);

    // Activates after Overwinter network upgrade
    if (Params().GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_OVERWINTER)) {
        if (txNew.nExpiryHeight >= TX_EXPIRY_HEIGHT_THRESHOLD){
            strFailReason = _("nExpiryHeight must be less than TX_EXPIRY_HEIGHT_THRESHOLD.");
            return false;
        }
    }

    unsigned int max_tx_size = MAX_TX_SIZE_AFTER_SAPLING;
    if (!Params().GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_SAPLING)) {
        max_tx_size = MAX_TX_SIZE_BEFORE_SAPLING;
    }

    // Discourage fee sniping.
    //
    // However because of a off-by-one-error in previous versions we need to
    // neuter it by setting nLockTime to at least one less than nBestHeight.
    // Secondly currently propagation of transactions created for block heights
    // corresponding to blocks that were just mined may be iffy - transactions
    // aren't re-accepted into the mempool - we additionally neuter the code by
    // going ten blocks back. Doesn't yet do anything for sniping, but does act
    // to shake out wallet bugs like not showing nLockTime'd transactions at
    // all.
    txNew.nLockTime = std::max(0, chainActive.Height() - 10);

    // Secondly occasionally randomly pick a nLockTime even further back, so
    // that transactions that are delayed after signing for whatever reason,
    // e.g. high-latency mix networks and some CoinJoin implementations, have
    // better privacy.
    if (GetRandInt(10) == 0)
        txNew.nLockTime = std::max(0, (int)txNew.nLockTime - GetRandInt(100));

    assert(txNew.nLockTime <= (unsigned int)chainActive.Height());
    assert(txNew.nLockTime < LOCKTIME_THRESHOLD);

    {
        // cs_main already taken above
        LOCK(cs_wallet);
        {
            nFeeRet = 0;
            // Start with no fee and loop until there is enough fee
            while (true)
            {
                txNew.vin.clear();
                txNew.vout.clear();
                wtxNew.fFromMe = true;
                nChangePosRet = -1;
                bool fFirst = true;

                CAmount nTotalValue = nValue;
                if (nSubtractFeeFromAmount == 0)
                    nTotalValue += nFeeRet;

                // vouts to the payees
                for (const CRecipient& recipient : vecSend)
                {
                    CTxOut txout(recipient.nAmount, recipient.scriptPubKey);

                    if (recipient.fSubtractFeeFromAmount)
                    {
                        txout.nValue -= nFeeRet / nSubtractFeeFromAmount; // Subtract fee equally from each selected recipient

                        if (fFirst) // first receiver pays the remainder not divisible by output count
                        {
                            fFirst = false;
                            txout.nValue -= nFeeRet % nSubtractFeeFromAmount;
                        }
                    }

                    // A post-quantum (TX_PQPKH) recipient's dust is priced with its real spend size, as policy does
                    // (6.20.0: the fixed dust rate, policy.cpp IsStandardTx).
                    if (txout.nValue < GetPQDustThreshold(txout, CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE)))
                    {
                        if (recipient.fSubtractFeeFromAmount && nFeeRet > 0)
                        {
                            if (txout.nValue < 0)
                                strFailReason = _("The transaction amount is too small to pay the fee");
                            else
                                strFailReason = _("The transaction amount is too small to send after the fee has been deducted");
                        }
                        else
                            strFailReason = _("Transaction amount too small");
                        return false;
                    }
                    txNew.vout.push_back(txout);
                }

                // Choose coins to use
                set<pair<const CWalletTx*,unsigned int> > setCoins;
                CAmount nValueIn = 0;
                bool fOnlyCoinbaseCoins = false;
                bool fNeedCoinbaseCoins = false;
                if (!SelectCoins(nTotalValue, setCoins, nValueIn, fOnlyCoinbaseCoins, fNeedCoinbaseCoins, coinControl))
                {
                    // the post-quantum coins the selection left out are named whether or not coinbase is involved (review
                    // LOW-3: neither refusal hides the other)
                    std::string pqYedRefusal;
                    const CAmount pqValue = (!coinControl || coinControl->fAllowOtherInputs) ? PQSelectableValue(&pqYedRefusal) : 0;
                    const bool coinbase = (fOnlyCoinbaseCoins && CoinbaseMustBeShieldedNext()) || fNeedCoinbaseCoins;
                    if (pqValue > 0) {
                        strFailReason = strprintf("Insufficient funds in ordinary transparent addresses; this wallet also holds %s YEC at "
                                                  "post-quantum addresses: send from one with z_sendmany, which returns the change to it",
                                                  FormatMoney(pqValue));
                        if (coinbase) strFailReason += "; its coinbase funds can only be spent after they have been sent to a zaddr";
                    } else if (!pqYedRefusal.empty() && !coinbase) {
                        strFailReason = pqYedRefusal;
                    } else if (fOnlyCoinbaseCoins && CoinbaseMustBeShieldedNext()) {
                        strFailReason = _("Coinbase funds can only be sent to a zaddr");
                    } else if (fNeedCoinbaseCoins) {
                        strFailReason = _("Insufficient funds, coinbase funds can only be spent after they have been sent to a zaddr");
                    } else {
                        strFailReason = _("Insufficient funds");
                        // review WALLET-FOLLOW-REVIEW-2 LOW-4: say why getbalance and listunspent count more
                        const std::string yed = YedLeftOutOfSelection(coinControl);
                        if (!yed.empty()) strFailReason += "; " + yed;
                    }
                    // Beta4 (REPORT item 7): getbalance counts mining rewards paid to a post-quantum address, which no
                    // transparent send can spend; say what moves them.
                    const CAmount pqCoinbase = (!coinControl || coinControl->fAllowOtherInputs) ? PQCoinbaseLeftOut() : 0;
                    if (pqCoinbase > 0) {
                        strFailReason += strprintf("; this wallet also holds %s YEC of mining rewards (coinbase) at post-quantum "
                                                   "addresses, which can only be sent to a shielded (Sapling) address, with no "
                                                   "change: send them with z_sendmany from the address that holds them, which "
                                                   "names the exact amount to send", FormatMoney(pqCoinbase));
                    }
                    return false;
                }
                // Beta2, the Yellowback second check (review m2): a YED token, vault or carrier whose coin lock was
                // removed (yed_unlockcoin) is never spent as plain YEC; consensus would burn its YED. Nothing to
                // check where Yellowback is not live; otherwise index lookups of the selected coins only. No other
                // coin is tried: lock it again (yed_lockcoins) to spend the rest.
                {
                    std::vector<COutPoint> selected;
                    for (const std::pair<const CWalletTx*, unsigned int>& pcoin : setCoins) {
                        // an input the caller named (fundrawtransaction's own inputs) is the caller's choice
                        if (coinControl && coinControl->IsSelected(pcoin.first->GetHash(), pcoin.second)) continue;
                        selected.emplace_back(pcoin.first->GetHash(), pcoin.second);
                    }
                    const std::string refusal = YellowbackInputRefusal(selected, false);
                    if (!refusal.empty()) {
                        strFailReason = refusal;
                        return false;
                    }
                }

                CAmount nChange = nValueIn - nValue;
                if (nSubtractFeeFromAmount == 0)
                    nChange -= nFeeRet;

                if (nChange > 0)
                {
                    // Fill a vout to ourself
                    // TODO: pass in scriptChange instead of reservekey so
                    // change transaction isn't always pay-to-bitcoin-address
                    CScript scriptChange;

                    // coin control: send change to custom address
                    if (coinControl && !std::get_if<CNoDestination>(&coinControl->destChange))
                    {
                        scriptChange = GetScriptForDestination(coinControl->destChange);
                    }
                    else
                    {
                        // no coin control
                        // -sendchangeback: return change to the address of the
                        // largest-value input being spent, so an operator finds
                        // change on an address it already uses rather than on a
                        // freshly generated one. Ported from ycash-official
                        // 31bacc765.
                        CTxDestination changeAddr = CNoDestination();
                        if (GetBoolArg("-sendchangeback", DEFAULT_SEND_CHANGE_BACK))
                        {
                            CAmount nMaxOutValue = 0;
                            for (const std::pair<const CWalletTx*, unsigned int>& pcoin : setCoins)
                            {
                                if (pcoin.first->vout[pcoin.second].nValue > nMaxOutValue)
                                {
                                    CTxDestination dest;
                                    if (ExtractDestination(pcoin.first->vout[pcoin.second].scriptPubKey, dest))
                                    {
                                        changeAddr = dest;
                                        nMaxOutValue = pcoin.first->vout[pcoin.second].nValue;
                                    }
                                }
                            }

                            if (!std::get_if<CNoDestination>(&changeAddr))
                            {
                                scriptChange = GetScriptForDestination(changeAddr);
                            }
                        }

                        // no coin control and either -sendchangeback off or no
                        // input destination could be extracted: send change to
                        // a newly generated address.
                        if (std::get_if<CNoDestination>(&changeAddr))
                        {
                            // Note: We use a new key here to keep it from being obvious which side is the change.
                            //  The drawback is that by not reusing a previous key, the change may be lost if a
                            //  backup is restored, if the backup doesn't have the new private key for the change.
                            //  If we reused the old key, it would be possible to add code to look for and
                            //  rediscover unknown transactions that were written with keys of ours to recover
                            //  post-backup change.

                            // Reserve a new key pair from key pool
                            CPubKey vchPubKey;
                            if (!reservekey.GetReservedKey(vchPubKey)) {
                                // The key pool is empty and the wallet is locked.
                                strFailReason = _("Keypool ran out, please call keypoolrefill first");
                                return false;
                            }

                            scriptChange = GetScriptForDestination(vchPubKey.GetID());
                        }
                    }

                    CTxOut newTxOut(nChange, scriptChange);
                    // Review B-4: -sendchangeback returns change to the largest input's address, which may be a
                    // post-quantum (TX_PQPKH) one; its dust is priced with its real spend size, as policy does.
                    const CAmount nChangeDust = GetPQDustThreshold(newTxOut, CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE));

                    // We do not move dust-change to fees, because the sender would end up paying more than requested.
                    // This would be against the purpose of the all-inclusive feature.
                    // So instead we raise the change and deduct from the recipient.
                    if (nSubtractFeeFromAmount > 0 && newTxOut.nValue < nChangeDust)
                    {
                        CAmount nDust = nChangeDust - newTxOut.nValue;
                        newTxOut.nValue += nDust; // raise change until no more dust
                        for (unsigned int i = 0; i < vecSend.size(); i++) // subtract from first recipient
                        {
                            if (vecSend[i].fSubtractFeeFromAmount)
                            {
                                txNew.vout[i].nValue -= nDust;
                                if (txNew.vout[i].IsDust())
                                {
                                    strFailReason = _("The transaction amount is too small to send after the fee has been deducted");
                                    return false;
                                }
                                break;
                            }
                        }
                    }

                    // Never create dust outputs; if we would, just
                    // add the dust to the fee.
                    if (newTxOut.nValue < nChangeDust)
                    {
                        nFeeRet += nChange;
                        reservekey.ReturnKey();
                    }
                    else
                    {
                        // Insert change txn at random position:
                        nChangePosRet = GetRandInt(txNew.vout.size()+1);
                        vector<CTxOut>::iterator position = txNew.vout.begin()+nChangePosRet;
                        txNew.vout.insert(position, newTxOut);
                    }
                }
                else
                    reservekey.ReturnKey();

                // Fill vin
                //
                // Note how the sequence number is set to max()-1 so that the
                // nLockTime set above actually works.
                for (const std::pair<const CWalletTx*, unsigned int>& coin : setCoins)
                    txNew.vin.push_back(CTxIn(coin.first->GetHash(),coin.second,CScript(),
                                              std::numeric_limits<unsigned int>::max()-1));

                // Grab the current consensus branch ID
                auto consensusBranchId = CurrentEpochBranchId(chainActive.Height() + 1, Params().GetConsensus());

                // Sign. A post-quantum (TX_PQPKH) input verifies only under the vault flags of the next
                // block (quantum spec §5.2), and prices the transaction by size (quantum plan §4.5).
                const unsigned int signFlags = STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(chainActive.Height() + 1, Params().GetConsensus());
                bool fPQInput = false;
                int nIn = 0;
                CTransaction txNewConst(txNew);
                std::vector<CTxOut> allPrevOutputs;
                for (const std::pair<const CWalletTx*, unsigned int>& coin : setCoins) {
                    allPrevOutputs.push_back(coin.first->vout[coin.second]);
                }
                // Beta7 (shared-signatures.md SS-4): when usable at the next block, the coins of each post-quantum
                // address with two or more inputs share one signature, made first; the fee below is priced on the
                // signed size. The dummy form (fundrawtransaction, the only caller with sign false) prices every
                // input in full: its caller signs with signrawtransaction, whose default type signs one by one.
                std::vector<bool> done(txNew.vin.size(), false);
                if (sign && PQShareSigs(chainActive.Height() + 1)) {
                    std::string shareError;
                    if (!SignPQSharedGroups(*this, txNew, allPrevOutputs, consensusBranchId, signFlags, done, shareError)) {
                        LogPrintf("CreateTransaction: shared signature: %s\n", shareError);
                        strFailReason = shareError.empty() ? _("Signing transaction failed") : shareError;
                        return false;
                    }
                    txNewConst = CTransaction(txNew);
                }
                const PrecomputedTransactionData txdata(txNewConst, allPrevOutputs);
                for (const std::pair<const CWalletTx*, unsigned int>& coin : setCoins)
                {
                    bool signSuccess;
                    const CScript& scriptPubKey = coin.first->vout[coin.second].scriptPubKey;
                    if (IsPQInputScript(scriptPubKey))
                        fPQInput = true;
                    if (done[nIn]) {
                        nIn++;
                        continue;
                    }
                    SignatureData sigdata;
                    std::string signError;
                    if (sign) {
                        TransactionSignatureCreator creator(this, &txNewConst, txdata, nIn, coin.first->vout[coin.second].nValue, SIGHASH_ALL);
                        signSuccess = ProduceSignature(creator, scriptPubKey, sigdata, consensusBranchId, signFlags);
                        signError = creator.SignError();
                    } else
                        signSuccess = ProduceSignature(DummySignatureCreator(this), scriptPubKey, sigdata, consensusBranchId, signFlags);

                    if (!signSuccess)
                    {
                        // The key's own reason when it gave one (a Bonsai key at its limit: "pqbonsai-signature-limit").
                        strFailReason = signError.empty() ? _("Signing transaction failed") : signError;
                        return false;
                    } else {
                        UpdateTransaction(txNew, nIn, sigdata);
                    }

                    nIn++;
                }

                unsigned int nBytes = ::GetSerializeSize(txNew, SER_NETWORK, PROTOCOL_VERSION);

                // Limit size
                if (nBytes >= max_tx_size)
                {
                    strFailReason = _("Transaction too large");
                    return false;
                }

                CAmount nFeeNeeded = GetMinimumFee(txNew, nBytes);
                // quantum plan §4.5, D-Q-23 (b): a transaction with a PQ input pays max(this policy's fee, the flat
                // LEGACY_DEFAULT_FEE, the plain PQ $/KB rate at the attested price x size) (-pqfeerate without a price;
                // policy.h AttestedFeePolicy), capped at PQMaxTxFee() = min(max(-maxtxfee, $2 at the price),
                // -yellowbackmaxtxfee) (owner D-Q-26: the Yellowback cap) (on 6.20.0 the policy fee is the per-output
                // floor or, under -feepolicy=zip317, the ZIP-317 conventional fee). Never below the ZIP-317 conventional
                // fee whatever -feepolicy says (q/fees review): a PQ input is ~53 (SLH-DSA) or ~11 (Falcon) logical
                // actions, so the per-output floor would leave unpaid actions a -txunpaidactionlimit=0 node refuses.
                if (fPQInput)
                    nFeeNeeded = std::max(std::min(std::max(nFeeNeeded, PQSizeFee(LEGACY_DEFAULT_FEE, nBytes)), PQMaxTxFee()),
                                          CTransaction(txNew).GetConventionalFee());

                // Remove scriptSigs if we used dummy signatures for fee calculation
                if (!sign) {
                    for (CTxIn& vin : txNew.vin)
                        vin.scriptSig = CScript();
                }

                // Embed the constructed transaction data in wtxNew.
                *static_cast<CTransaction*>(&wtxNew) = CTransaction(txNew);

                // If we made it here and we aren't even able to meet the relay fee on the next pass, give up
                // because we must be at the maximum allowed fee.
                if (nFeeNeeded < ::minRelayTxFee.GetFeeForRelay(nBytes))
                {
                    strFailReason = _("Transaction too large for fee policy");
                    return false;
                }

                if (nFeeRet >= nFeeNeeded)
                    break; // Done, enough fee included.

                // Include more fee and try again.
                nFeeRet = nFeeNeeded;
                continue;
            }
        }
    }

    return true;
}

/**
 * Call after CreateTransaction unless you want to abort
 */
bool CWallet::CommitTransaction(CWalletTx& wtxNew, std::optional<std::reference_wrapper<CReserveKey>> reservekey, CValidationState& state)
{
    {
        LOCK2(cs_main, cs_wallet);
        LogPrintf("CommitTransaction:\n%s", wtxNew.ToString()); /* Continued */
        {
            // This is only to keep the database open to defeat the auto-flush for the
            // duration of this scope.  This is the only place where this optimization
            // maybe makes sense; please don't do it anywhere else.
            CWalletDB* pwalletdb = fFileBacked ? new CWalletDB(strWalletFile,"r+") : NULL;

            if (reservekey) {
                // Take key pair from key pool so it won't be used again
                reservekey.value().get().KeepKey();
            }

            // Add tx to wallet, because if it has change it's also ours,
            // otherwise just for transaction history.
            AddToWallet(wtxNew, pwalletdb);

            // Notify that old coins are spent
            set<CWalletTx*> setCoins;
            for (const CTxIn& txin : wtxNew.vin)
            {
                CWalletTx &coin = mapWallet[txin.prevout.hash];
                coin.BindWallet(this);
                NotifyTransactionChanged(this, coin.GetHash(), CT_UPDATED);
            }

            if (fFileBacked)
                delete pwalletdb;
        }

        if (fBroadcastTransactions)
        {
            // Broadcast
            // D-Q-26: a PQ-input transaction within PQMaxTxFee() may pay more than -maxtxfee; its own wallet submits it
            // without the absurd-fee check (sendrawtransaction from outside keeps it)
            if (!wtxNew.AcceptToMemoryPool(state, false, !PQFeeWithinCap(wtxNew)))
            {
                // This must not fail. The transaction has already been signed and recorded.
                LogPrintf("CommitTransaction(): Error: Transaction not valid, %s\n", state.GetRejectReason());
                return false;
            }
            wtxNew.RelayWalletTransaction();
        }
    }
    return true;
}

CAmount CWallet::ConstrainFee(CAmount requestedFee, unsigned int nTxBytes)
{
    return std::min(std::max(::minRelayTxFee.GetFeeForRelay(nTxBytes), requestedFee), maxTxFee);
}

CAmount CWallet::GetMinimumFee(const CTransaction& tx, unsigned int nTxBytes)
{
    // payTxFee is user-set "I want to pay this much"
    CAmount nFeeNeeded = payTxFee.GetFee(std::max((unsigned int)1000, nTxBytes));
    if (nFeeNeeded == 0) {
        if (nFeePolicy == FeePolicy::ZIP317) {
            // -feepolicy=zip317: ZIP 317 conventional fee.
            nFeeNeeded = tx.GetConventionalFee();
        } else {
            // -feepolicy=peroutput (default): the Ycash v4.5.0 unset-fee
            // fallback for legacy/transparent funding -- GetRequiredFee():
            // max(minTxFee, minRelayTxFee). v4.5.0's smart-fee estimateFee()
            // step is intentionally not reproduced; v4.5.0 itself falls
            // through it to this floor whenever mempool data is thin (the
            // common case), and this is the value it actually charges. The
            // 1000 yoshi/kB rate is v4.5.0 DEFAULT_TRANSACTION_MINFEE
            // inlined (its configurable -mintxfee is deliberately out of
            // scope here). No ZIP 317 mixed in.
            nFeeNeeded = std::max(
                CFeeRate(1000).GetFee(nTxBytes),
                ::minRelayTxFee.GetFeeForRelay(nTxBytes));
        }
    }
    return ConstrainFee(nFeeNeeded, nTxBytes);
}


DBErrors CWallet::LoadWallet(bool& fFirstRunRet)
{
    if (!fFileBacked)
        return DB_LOAD_OK;

    LOCK2(cs_main, cs_wallet);

    fFirstRunRet = false;
    DBErrors nLoadWalletRet = CWalletDB(strWalletFile,"cr+").LoadWallet(this);
    if (nLoadWalletRet == DB_NEED_REWRITE)
    {
        if (CDB::Rewrite(strWalletFile, "\x04pool"))
        {
            setKeyPool.clear();
            mapKeyPoolKeyId.clear();
            mapKeyPoolIndex.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nLoadWalletRet != DB_LOAD_OK)
        return nLoadWalletRet;
    fFirstRunRet = !vchDefaultKey.IsValid();
    FilePaidPQKeys();   // beta2 (review m7): PQ keys paid before NotePQKeysUsed filed them
    if (fObsoleteLegacyTAccountPub) {
        // Review 3 H-1: an intermediate build of this release stored the legacy transparent account's extended public
        // key in clear ("legacytaccountpub"); its chain code gives anyone with a copy of the file and one leaked key every
        // legacy transparent key, and the file alone the legacy shielding OVKs. Erase the record and log it. The file is
        // NOT rewritten here (review 4): CDB::Rewrite removes wallet.dat and renames the copy, and a crash between the two
        // loses the wallet file, while no released build ever wrote the record (only local test wallets carry it). The
        // erased bytes may stay in free pages of wallet.dat and in the database log until the file is next rewritten or
        // compacted, and in any copy or backup made before.
        if (!CWalletDB(strWalletFile).EraseObsoleteLegacyTAccountPub()) {
            LogPrintf("LoadWallet: error: erasing the transparent account's extended public key (legacytaccountpub) failed\n");
        } else {
            LogPrintf("LoadWallet: erased the transparent account's extended public key an earlier build stored in clear "
                      "(legacytaccountpub)\n");
        }
        fObsoleteLegacyTAccountPub = false;
    }

    // Detect spending keys that predate the mnemonic seed. A pre-mnemonic
    // wallet stores transparent and Sapling spending keys with no ZIP-32
    // metadata (empty hdKeypath, null seedFp). Those keys cannot be
    // recovered from any mnemonic phrase this wallet generates later,
    // so they belong in the same backup-incomplete category as keys added
    // by importprivkey / z_importkey.
    //
    // Only act on first detection: once fHasExternalImports has been
    // persisted, subsequent loads are no-ops.
    if (!fHasExternalImports) {
        bool foundLegacyKey = false;
        for (const auto& [keyid, meta] : mapKeyMetadata) {
            if (meta.hdKeypath.empty() && meta.seedFp.IsNull()) {
                CKey key;
                if (GetKey(keyid, key)) {
                    foundLegacyKey = true;
                    break;
                }
            }
        }
        if (!foundLegacyKey) {
            for (const auto& [ivk, meta] : mapSaplingZKeyMetadata) {
                if (meta.hdKeypath.empty() && meta.seedFp.IsNull()) {
                    foundLegacyKey = true;
                    break;
                }
            }
        }
        if (foundLegacyKey) {
            LogPrintf("Wallet contains spending keys that predate the mnemonic "
                      "seed; flagging as having external imports for backup "
                      "tracking purposes.\n");
            // Use the same persistence path as runtime imports.
            SetHasExternalImports();
        }
    }

    uiInterface.LoadWallet(this);

    return DB_LOAD_OK;
}


DBErrors CWallet::ZapWalletTx(std::vector<CWalletTx>& vWtx)
{
    if (!fFileBacked)
        return DB_LOAD_OK;
    DBErrors nZapWalletTxRet = CWalletDB(strWalletFile,"cr+").ZapWalletTx(this, vWtx);
    if (nZapWalletTxRet == DB_NEED_REWRITE)
    {
        if (CDB::Rewrite(strWalletFile, "\x04pool"))
        {
            LOCK(cs_wallet);
            setKeyPool.clear();
            mapKeyPoolKeyId.clear();
            mapKeyPoolIndex.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapWalletTxRet != DB_LOAD_OK)
        return nZapWalletTxRet;

    return DB_LOAD_OK;
}


bool CWallet::SetAddressBook(const CTxDestination& address, const string& strName, const string& strPurpose)
{
    bool fUpdated = false;
    {
        LOCK(cs_wallet); // mapAddressBook
        std::map<CTxDestination, CAddressBookData>::iterator mi = mapAddressBook.find(address);
        fUpdated = mi != mapAddressBook.end();
        mapAddressBook[address].name = strName;
        if (!strPurpose.empty()) /* update purpose only if requested */
            mapAddressBook[address].purpose = strPurpose;
    }
    NotifyAddressBookChanged(this, address, strName, ::IsMine(*this, address) != ISMINE_NO,
                             strPurpose, (fUpdated ? CT_UPDATED : CT_NEW) );
    KeyIO keyIO(Params());
    if (!fFileBacked)
        return false;
    if (!strPurpose.empty() && !CWalletDB(strWalletFile).WritePurpose(keyIO.EncodeDestination(address), strPurpose))
        return false;
    return CWalletDB(strWalletFile).WriteName(keyIO.EncodeDestination(address), strName);
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    KeyIO keyIO(Params());
    {
        LOCK(cs_wallet); // mapAddressBook

        if(fFileBacked)
        {
            // Delete destdata tuples associated with address
            std::string strAddress = keyIO.EncodeDestination(address);
            for (const std::pair<string, string> &item : mapAddressBook[address].destdata)
            {
                CWalletDB(strWalletFile).EraseDestData(strAddress, item.first);
            }
        }
        mapAddressBook.erase(address);
    }

    NotifyAddressBookChanged(this, address, "", ::IsMine(*this, address) != ISMINE_NO, "", CT_DELETED);

    if (!fFileBacked)
        return false;
    CWalletDB(strWalletFile).ErasePurpose(keyIO.EncodeDestination(address));
    return CWalletDB(strWalletFile).EraseName(keyIO.EncodeDestination(address));
}

bool CWallet::SetDefaultKey(const CPubKey &vchPubKey)
{
    if (fFileBacked)
    {
        if (!CWalletDB(strWalletFile).WriteDefaultKey(vchPubKey))
            return false;
    }
    vchDefaultKey = vchPubKey;
    return true;
}

/**
 * Mark old keypool keys as used, and derive new internal keys.
 *
 * This is only used when first migrating to HD-derived transparent keys.
 */
bool CWallet::NewKeyPool()
{
    {
        LOCK(cs_wallet);
        CWalletDB walletdb(strWalletFile);
        for (int64_t nIndex : setKeyPool)
            walletdb.ErasePool(nIndex);
        setKeyPool.clear();
        mapKeyPoolKeyId.clear();
        mapKeyPoolIndex.clear();

        if (IsLocked())
            return false;

        int64_t nKeys = max(GetArg("-keypool", DEFAULT_KEYPOOL_SIZE), (int64_t)0);
        for (int i = 0; i < nKeys; i++)
        {
            int64_t nIndex = i+1;
            const CPubKey key = GenerateNewKey(false);
            walletdb.WritePool(nIndex, CKeyPool(key));
            setKeyPool.insert(nIndex);
            NoteKeyPoolEntry(nIndex, key.GetID());
        }
        LogPrintf("CWallet::NewKeyPool wrote %d new keys\n", nKeys);
    }
    return true;
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    {
        LOCK(cs_wallet);

        if (IsLocked())
            return false;

        CWalletDB walletdb(strWalletFile);

        // Top up key pool
        unsigned int nTargetSize;
        if (kpSize > 0)
            nTargetSize = kpSize;
        else
            nTargetSize = max(GetArg("-keypool", DEFAULT_KEYPOOL_SIZE), (int64_t) 0);

        while (setKeyPool.size() < (nTargetSize + 1))
        {
            int64_t nEnd = 1;
            if (!setKeyPool.empty())
                nEnd = *(--setKeyPool.end()) + 1;
            const CPubKey key = GenerateNewKey(false);
            if (!walletdb.WritePool(nEnd, CKeyPool(key)))
                throw runtime_error("TopUpKeyPool(): writing generated key failed");
            setKeyPool.insert(nEnd);
            NoteKeyPoolEntry(nEnd, key.GetID());
            LogPrintf("keypool added key %d, size=%u\n", nEnd, setKeyPool.size());
        }
    }
    return true;
}

void CWallet::ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool)
{
    nIndex = -1;
    keypool.vchPubKey = CPubKey();
    {
        LOCK(cs_wallet);

        if (!IsLocked()) {
            try {
                TopUpKeyPool();
            } catch (const std::runtime_error&) {
                if (!IsLocked()) throw;   // locked during the top-up: use the keys that are there, as a locked wallet does
            }
        }

        // Get the oldest key
        if(setKeyPool.empty())
            return;

        CWalletDB walletdb(strWalletFile);

        nIndex = *(setKeyPool.begin());
        setKeyPool.erase(setKeyPool.begin());
        if (!walletdb.ReadPool(nIndex, keypool))
            throw runtime_error("ReserveKeyFromKeyPool(): read failed");
        if (!HaveKey(keypool.vchPubKey.GetID()))
            throw runtime_error("ReserveKeyFromKeyPool(): unknown key in key pool");
        assert(keypool.vchPubKey.IsValid());
        LogPrintf("keypool reserve %d\n", nIndex);
    }
}

void CWallet::KeepKey(int64_t nIndex)
{
    // Remove from key pool
    if (fFileBacked)
    {
        CWalletDB walletdb(strWalletFile);
        walletdb.ErasePool(nIndex);
    }
    {
        LOCK(cs_wallet);
        ForgetKeyPoolEntry(nIndex);
    }
    LogPrintf("keypool keep %d\n", nIndex);
}

void CWallet::ReturnKey(int64_t nIndex)
{
    // Return to key pool
    {
        LOCK(cs_wallet);
        setKeyPool.insert(nIndex);
    }
    LogPrintf("keypool return %d\n", nIndex);
}

int64_t CWallet::GetOldestKeyPoolTime()
{
    int64_t nIndex = 0;
    CKeyPool keypool;
    ReserveKeyFromKeyPool(nIndex, keypool);
    if (nIndex == -1)
        return GetTime();
    ReturnKey(nIndex);
    return keypool.nTime;
}

std::map<CTxDestination, CAmount> CWallet::GetAddressBalances(const std::optional<int>& asOfHeight)
{
    map<CTxDestination, CAmount> balances;

    {
        LOCK(cs_wallet);
        for (std::pair<uint256, CWalletTx> walletEntry : mapWallet)
        {
            CWalletTx *pcoin = &walletEntry.second;

            if (!CheckFinalTx(*pcoin) || !pcoin->IsTrusted(asOfHeight))
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity(asOfHeight) > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain(asOfHeight);
            if (nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? 0 : 1))
                continue;

            for (unsigned int i = 0; i < pcoin->vout.size(); i++)
            {
                CTxDestination addr;
                if (!IsMine(pcoin->vout[i]))
                    continue;
                if(!ExtractDestination(pcoin->vout[i].scriptPubKey, addr))
                    continue;

                CAmount n = IsSpent(walletEntry.first, i, asOfHeight) ? 0 : pcoin->vout[i].nValue;

                if (!balances.count(addr))
                    balances[addr] = 0;
                balances[addr] += n;
            }
        }
    }

    return balances;
}

set< set<CTxDestination> > CWallet::GetAddressGroupings()
{
    AssertLockHeld(cs_wallet); // mapWallet
    set< set<CTxDestination> > groupings;
    set<CTxDestination> grouping;

    for (std::pair<uint256, CWalletTx> walletEntry : mapWallet)
    {
        CWalletTx *pcoin = &walletEntry.second;

        if (pcoin->vin.size() > 0)
        {
            bool any_mine = false;
            // group all input addresses with each other
            for (CTxIn txin : pcoin->vin)
            {
                CTxDestination address;
                if(!IsMine(txin)) /* If this input isn't mine, ignore it */
                    continue;
                if(!ExtractDestination(mapWallet[txin.prevout.hash].vout[txin.prevout.n].scriptPubKey, address))
                    continue;
                grouping.insert(address);
                any_mine = true;
            }

            // group change with input addresses
            if (any_mine)
            {
               for (CTxOut txout : pcoin->vout)
                   if (IsChange(txout))
                   {
                       CTxDestination txoutAddr;
                       if(!ExtractDestination(txout.scriptPubKey, txoutAddr))
                           continue;
                       grouping.insert(txoutAddr);
                   }
            }
            if (grouping.size() > 0)
            {
                groupings.insert(grouping);
                grouping.clear();
            }
        }

        // group lone addrs by themselves
        for (unsigned int i = 0; i < pcoin->vout.size(); i++)
            if (IsMine(pcoin->vout[i]))
            {
                CTxDestination address;
                if(!ExtractDestination(pcoin->vout[i].scriptPubKey, address))
                    continue;
                grouping.insert(address);
                groupings.insert(grouping);
                grouping.clear();
            }
    }

    set< set<CTxDestination>* > uniqueGroupings; // a set of pointers to groups of addresses
    map< CTxDestination, set<CTxDestination>* > setmap;  // map addresses to the unique group containing it
    for (set<CTxDestination> _grouping : groupings)
    {
        // make a set of all the groups hit by this new group
        set< set<CTxDestination>* > hits;
        map< CTxDestination, set<CTxDestination>* >::iterator it;
        for (CTxDestination address : _grouping)
            if ((it = setmap.find(address)) != setmap.end())
                hits.insert((*it).second);

        // merge all hit groups into a new single group and delete old groups
        set<CTxDestination>* merged = new set<CTxDestination>(_grouping);
        for (set<CTxDestination>* hit : hits)
        {
            merged->insert(hit->begin(), hit->end());
            uniqueGroupings.erase(hit);
            delete hit;
        }
        uniqueGroupings.insert(merged);

        // update setmap
        for (CTxDestination element : *merged)
            setmap[element] = merged;
    }

    set< set<CTxDestination> > ret;
    for (set<CTxDestination>* uniqueGrouping : uniqueGroupings)
    {
        ret.insert(*uniqueGrouping);
        delete uniqueGrouping;
    }

    return ret;
}

bool CReserveKey::GetReservedKey(CPubKey& pubkey)
{
    if (nIndex == -1)
    {
        CKeyPool keypool;
        pwallet->ReserveKeyFromKeyPool(nIndex, keypool);
        if (nIndex != -1)
            vchPubKey = keypool.vchPubKey;
        else {
            return false;
        }
    }
    assert(vchPubKey.IsValid());
    pubkey = vchPubKey;
    return true;
}

void CReserveKey::KeepKey()
{
    if (nIndex != -1)
        pwallet->KeepKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CReserveKey::ReturnKey()
{
    if (nIndex != -1)
        pwallet->ReturnKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CWallet::GetAllReserveKeys(set<CKeyID>& setAddress) const
{
    setAddress.clear();

    CWalletDB walletdb(strWalletFile);

    LOCK2(cs_main, cs_wallet);
    for (const int64_t& id : setKeyPool)
    {
        CKeyPool keypool;
        if (!walletdb.ReadPool(id, keypool))
            throw runtime_error("GetAllReserveKeyHashes(): read failed");
        assert(keypool.vchPubKey.IsValid());
        CKeyID keyID = keypool.vchPubKey.GetID();
        if (!HaveKey(keyID))
            throw runtime_error("GetAllReserveKeyHashes(): unknown key in key pool");
        setAddress.insert(keyID);
    }
}

void CWallet::UpdatedTransaction(const uint256 &hashTx)
{
    {
        LOCK(cs_wallet);
        // Only notify UI if this transaction is in this wallet
        map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(hashTx);
        if (mi != mapWallet.end())
            NotifyTransactionChanged(this, hashTx, CT_UPDATED);
    }
}

void CWallet::GetAddressForMining(std::optional<MinerAddress> &minerAddress)
{
    if (!GetArg("-mineraddress", "").empty()) {
        return;
    }

    // The PQREADY coinbase rule, step 2 (doc/pqready.md): where the next block's coinbase may pay post-quantum
    // addresses only, the wallet mines to a post-quantum address of its own. One key per scheme, made once and
    // kept in the address book under the purpose "mining" (as FreshPQHolder files a holder), so it is the same
    // address after a restart: FN-DSA-512 where Falcon is active at that height, else SLH-DSA-SHA2-128s. Below
    // step 2 nothing changes. A wallet that cannot make the key (locked, no seed, a failed write) falls through to its P2PKH
    // address, and CreateNewBlock refuses the template by name (PQCoinbaseMinerAddressRefusal).
    {
        LOCK2(cs_main, cs_wallet);
        const Consensus::Params& consensus = Params().GetConsensus();
        const int next = chainActive.Height() + 1;
        if (IsPQCoinbaseStep2Active(consensus, next)) {
            const uint8_t scheme = IsPQFalconActive(consensus, next) ? pq::SCHEME_FN_DSA_512 : pq::SCHEME_SLH_DSA_SHA2_128S;
            std::optional<CPQKeyID> mining;
            for (const auto& entry : mapAddressBook) {
                const CPQKeyID* id = std::get_if<CPQKeyID>(&entry.first);
                if (id && id->scheme == scheme && entry.second.purpose == "mining" && HavePQKey(*id)) {
                    mining = *id;
                    break;
                }
            }
            if (!mining.has_value()) {
                CPQKeyID fresh;
                bool made = false;
                try {
                    made = GetNewPQKey(scheme, fresh);
                } catch (const std::runtime_error& e) {   // the miner's thread asks without a handler
                    LogPrintf("Mining: %s\n", e.what());
                }
                if (made && (SetAddressBook(fresh, "", "mining") || !fFileBacked)) {
                    mining = fresh;
                    LogPrintf("Mining: from height %d a coinbase pays post-quantum addresses only and no -mineraddress is set; "
                              "this wallet now mines to its new post-quantum address %s\n",
                              consensus.nPQCoinbaseOnlyHeight, KeyIO(Params()).EncodeDestination(fresh));
                }
            }
            if (mining.has_value()) {
                boost::shared_ptr<CReserveScript> script(new CReserveScript());
                script->reserveScript = GetScriptForDestination(CTxDestination(mining.value()));
                minerAddress = script;
                return;
            }
        }
    }

    boost::shared_ptr<CReserveKey> rKey(new CReserveKey(this));
    CPubKey pubkey;
    bool reserved = false;
    try {
        reserved = rKey->GetReservedKey(pubkey);
    } catch (const std::runtime_error& e) {   // the pool's top-up; as above, no throw to the miner's thread
        LogPrintf("Mining: %s\n", e.what());
    }
    if (!reserved) {
        // Explicitly return nullptr to indicate that the keypool is empty.
        rKey = nullptr;
        minerAddress = rKey;
        return;
    }

    rKey->reserveScript = CScript() << OP_DUP << OP_HASH160 << ToByteVector(pubkey.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
    minerAddress = rKey;
}

void CWallet::LockCoin(COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.insert(output);
}

void CWallet::UnlockCoin(COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.erase(output);
}

void CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.clear();
}

bool CWallet::IsLockedCoin(uint256 hash, unsigned int n) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    COutPoint outpt(hash, n);

    return (setLockedCoins.count(outpt) > 0);
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}


// Note Locking Operations

void CWallet::LockNote(const JSOutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes
    setLockedSproutNotes.insert(output);
}

void CWallet::UnlockNote(const JSOutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes
    setLockedSproutNotes.erase(output);
}

void CWallet::UnlockAllSproutNotes()
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes
    setLockedSproutNotes.clear();
}

bool CWallet::IsLockedNote(const JSOutPoint& outpt) const
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes

    return (setLockedSproutNotes.count(outpt) > 0);
}

std::vector<JSOutPoint> CWallet::ListLockedSproutNotes()
{
    AssertLockHeld(cs_wallet); // setLockedSproutNotes
    std::vector<JSOutPoint> vOutpts(setLockedSproutNotes.begin(), setLockedSproutNotes.end());
    return vOutpts;
}

void CWallet::LockNote(const SaplingOutPoint& output)
{
    AssertLockHeld(cs_wallet);
    setLockedSaplingNotes.insert(output);
}

void CWallet::UnlockNote(const SaplingOutPoint& output)
{
    AssertLockHeld(cs_wallet);
    setLockedSaplingNotes.erase(output);
}

void CWallet::UnlockAllSaplingNotes()
{
    AssertLockHeld(cs_wallet);
    setLockedSaplingNotes.clear();
}

bool CWallet::IsLockedNote(const SaplingOutPoint& output) const
{
    AssertLockHeld(cs_wallet);
    return (setLockedSaplingNotes.count(output) > 0);
}

std::vector<SaplingOutPoint> CWallet::ListLockedSaplingNotes()
{
    AssertLockHeld(cs_wallet);
    std::vector<SaplingOutPoint> vOutputs(setLockedSaplingNotes.begin(), setLockedSaplingNotes.end());
    return vOutputs;
}

/** @} */ // end of Actions

class CAffectedKeysVisitor {
private:
    const CKeyStore &keystore;
    std::vector<CKeyID> &vKeys;

public:
    CAffectedKeysVisitor(const CKeyStore &keystoreIn, std::vector<CKeyID> &vKeysIn) : keystore(keystoreIn), vKeys(vKeysIn) {}

    void Process(const CScript &script) {
        txnouttype type;
        std::vector<CTxDestination> vDest;
        int nRequired;
        if (ExtractDestinations(script, type, vDest, nRequired)) {
            for (const CTxDestination &dest : vDest)
                std::visit(*this, dest);
        }
    }

    void operator()(const CKeyID &keyId) {
        if (keystore.HaveKey(keyId))
            vKeys.push_back(keyId);
    }

    void operator()(const CScriptID &scriptId) {
        CScript script;
        if (keystore.GetCScript(scriptId, script))
            Process(script);
    }

    void operator()(const CPQKeyID &id) {} // PQ keys carry no key birth time (quantum plan Q5)

    void operator()(const CPQMultisigID &id) {}

    void operator()(const CNoDestination &none) {}
};

void CWallet::GetKeyBirthTimes(std::map<CKeyID, int64_t> &mapKeyBirth) const {
    AssertLockHeld(cs_main); // chainActive
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    mapKeyBirth.clear();

    // get birth times for keys with metadata
    for (std::map<CKeyID, CKeyMetadata>::const_iterator it = mapKeyMetadata.begin(); it != mapKeyMetadata.end(); it++)
        if (it->second.nCreateTime && !mapLegacyTKeyHeld.count(it->first))   // beta2: held keys are not issued yet
            mapKeyBirth[it->first] = it->second.nCreateTime;

    // map in which we'll infer heights of other keys
    CBlockIndex *pindexMax = chainActive[std::max(0, chainActive.Height() - 144)]; // the tip can be reorganised; use a 144-block safety margin
    std::map<CKeyID, CBlockIndex*> mapKeyFirstBlock;
    for (const CKeyID &keyid : GetKeys()) {
        if (mapKeyBirth.count(keyid) == 0 && !mapLegacyTKeyHeld.count(keyid))
            mapKeyFirstBlock[keyid] = pindexMax;
    }

    // if there are no such keys, we're done
    if (mapKeyFirstBlock.empty())
        return;

    // find first block that affects those keys, if there are any left
    std::vector<CKeyID> vAffected;
    for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); it++) {
        // iterate over all wallet transactions...
        const CWalletTx &wtx = (*it).second;
        BlockMap::const_iterator blit = mapBlockIndex.find(wtx.hashBlock);
        if (blit != mapBlockIndex.end() && chainActive.Contains(blit->second)) {
            // ... which are already in a block
            int nHeight = blit->second->nHeight;
            for (const CTxOut &txout : wtx.vout) {
                // iterate over all their outputs
                CAffectedKeysVisitor(*this, vAffected).Process(txout.scriptPubKey);
                for (const CKeyID &keyid : vAffected) {
                    // ... and all their affected keys
                    std::map<CKeyID, CBlockIndex*>::iterator rit = mapKeyFirstBlock.find(keyid);
                    if (rit != mapKeyFirstBlock.end() && nHeight < rit->second->nHeight)
                        rit->second = blit->second;
                }
                vAffected.clear();
            }
        }
    }

    // Extract block timestamps for those keys
    for (const auto& entry : mapKeyFirstBlock) {
        mapKeyBirth[entry.first] = entry.second->GetBlockTime() - TIMESTAMP_WINDOW; // block times can be 2h off
    }
}

bool CWallet::EraseDestData(const CTxDestination &dest, const std::string &key)
{
    if (!mapAddressBook[dest].destdata.erase(key))
        return false;
    if (!fFileBacked)
        return true;
    KeyIO keyIO(Params());
    return CWalletDB(strWalletFile).EraseDestData(keyIO.EncodeDestination(dest), key);
}

bool CWallet::LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    mapAddressBook[dest].destdata.insert(std::make_pair(key, value));
    return true;
}

bool CWallet::GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const
{
    std::map<CTxDestination, CAddressBookData>::const_iterator i = mapAddressBook.find(dest);
    if(i != mapAddressBook.end())
    {
        CAddressBookData::StringMap::const_iterator j = i->second.destdata.find(key);
        if(j != i->second.destdata.end())
        {
            if(value)
                *value = j->second;
            return true;
        }
    }
    return false;
}

std::string CWallet::GetWalletHelpString(bool showDebug)
{
    std::string strUsage = HelpMessageGroup(_("Wallet options:"));
    strUsage += HelpMessageOpt("-disablewallet", _("Do not load the wallet and disable wallet RPC calls"));
    strUsage += HelpMessageOpt("-keypool=<n>", strprintf(_("Set key pool size to <n> (default: %u)"), DEFAULT_KEYPOOL_SIZE));
    strUsage += HelpMessageOpt("-consolidation", _("Enable Sapling note consolidation: periodically sweep many small Sapling notes of an address back into fewer notes of the same address (default: false)"));
    strUsage += HelpMessageOpt("-consolidatesaplingaddress=<zaddr>", _("Only consolidate the given Sapling address. Can be specified multiple times to allow-list several addresses. If unset, all Sapling addresses in the wallet are consolidated"));
    strUsage += HelpMessageOpt("-consolidationtxfee=<amt>", strprintf(_("Fee in %s to use for each consolidation transaction. If unset, the per-Sapling-output anti-spam floor (%d) is used so the transaction is not rejected by this node's own mempool"), MINOR_CURRENCY_UNIT, DEFAULT_PER_SAPLING_OUTPUT_FEE));
    strUsage += HelpMessageOpt("-migration", _("Enable the Sprout to Sapling migration"));
    strUsage += HelpMessageOpt("-migrationdestaddress=<zaddr>", _("Set the Sapling migration address"));
    strUsage += HelpMessageOpt("-orchardactionlimit=<n>", strprintf(_("Set the maximum number of Orchard actions permitted in a transaction (default %u)"), DEFAULT_ORCHARD_ACTION_LIMIT));
    strUsage += HelpMessageOpt("-paytxfee=<amt>", strprintf(_("The preferred fee rate (in %s per 1000 bytes) used for transactions created by legacy APIs (sendtoaddress, sendmany, and fundrawtransaction). "
                                                              "If the transaction is less than 1000 bytes then the fee rate is applied as though it were 1000 bytes. When this option is not set, "
                                                              "the ZIP 317 fee calculation is used."),
                                                            CURRENCY_UNIT));
    strUsage += HelpMessageOpt("-rescan", _("Rescan the block chain for missing wallet transactions on startup"));
    strUsage += HelpMessageOpt("-salvagewallet", _("Attempt to recover private keys from a corrupt wallet on startup (implies -rescan)"));
    strUsage += HelpMessageOpt("-skipscanprefork", strprintf(_("Skip blocks mined before the Ycash fork height when scanning for wallet transactions (default: %u)"), DEFAULT_SKIP_SCAN_PRE_FORK));
    strUsage += HelpMessageOpt("-forcebirthday=<n>", strprintf(_("Override the wallet birthday with the given Unix timestamp when scanning for wallet transactions; clamped to the genesis block time (default: %u, meaning use the wallet's own birthday)"), 0));
    strUsage += HelpMessageOpt("-ignorespam", strprintf(_("Blunt anti-spam shield: drop any transaction with at least -spamoutputslimit shielded outputs before the wallet trial-decrypts it. Unconditional (a large shielded send/receive will be missed until this is disabled and the wallet rescanned). Complementary to the per-Sapling-output mempool fee floor (default: %u)"), DEFAULT_IGNORE_SPAM));
    strUsage += HelpMessageOpt("-spamoutputslimit=<n>", strprintf(_("Shielded-output count (Sapling outputs + Orchard actions) at or above which a transaction is treated as spam when -ignorespam is set; minimum 3 (default: %u)"), DEFAULT_SPAM_OUTPUTS_LIMIT));
    strUsage += HelpMessageOpt("-sendchangeback", strprintf(_("Return transparent change to the address of the largest-value input being spent, instead of a newly generated address, when no coin-control change address is set; a post-quantum (sq…) input's change goes back to its sq… address, its dust priced at the PQ spend size (default: %u)"), DEFAULT_SEND_CHANGE_BACK));
    strUsage += HelpMessageOpt("-spendzeroconfchange", strprintf(_("Spend unconfirmed change when sending transactions (default: %u)"), DEFAULT_SPEND_ZEROCONF_CHANGE));
    strUsage += HelpMessageOpt("-txexpirydelta", strprintf(_("Set the number of blocks after which a transaction that has not been mined will become invalid (min: %u, default: %u (pre-Blossom) or %u (post-Blossom))"), TX_EXPIRING_SOON_THRESHOLD + 1, DEFAULT_PRE_BLOSSOM_TX_EXPIRY_DELTA, DEFAULT_POST_BLOSSOM_TX_EXPIRY_DELTA));
    strUsage += HelpMessageOpt("-upgradewallet", _("Upgrade wallet to latest format on startup"));
    strUsage += HelpMessageOpt("-wallet=<file>", _("Specify wallet file absolute path or a path relative to the data directory") + " " + strprintf(_("(default: %s)"), DEFAULT_WALLET_DAT));
    strUsage += HelpMessageOpt("-walletbroadcast", _("Make the wallet broadcast transactions") + " " + strprintf(_("(default: %u)"), DEFAULT_WALLETBROADCAST));
    strUsage += HelpMessageOpt("-mnemonicfile=<file>", strprintf(_("When creating a new wallet, take its seed from the recovery phrase in <file> (the phrase on one line, or a z_exportwallet file's recovery_phrase= and language= lines) instead of a random one, and rescan from genesis. Restores the transparent addresses of the seed (getnewaddress, change and mining keys) as long as no more than -keypool (default: %u; the restoring node's: use the original wallet's or larger) unused ones in a row were handed out, the first legacy Sapling address, and the post-quantum keys up to a gap of %u unused keys per scheme; re-derive further transparent addresses with getnewaddress, Sapling addresses with z_getnewaddress, and PQ keys past the gap with getnewaddress \"\" \"pq\", then restart with -rescan. An encrypted wallet holds the transparent addresses past those it issued only while unlocked, and its -rescan runs locked: restore into a new wallet file instead. Keys imported into the backed-up wallet are not restored. Ignored for an existing wallet with this seed, refused for one with another"), DEFAULT_KEYPOOL_SIZE, (unsigned)PQ_KEY_LOOKAHEAD));
    strUsage += HelpMessageOpt("-walletnotify=<cmd>", _("Execute command when a wallet transaction changes (%s in cmd is replaced by TxID)"));
    strUsage += HelpMessageOpt("-zapwallettxes=<mode>", _("Delete all wallet transactions and only recover those parts of the blockchain through -rescan on startup") +
                               " " + _("(1 = keep tx meta data e.g. account owner and payment request information, 2 = drop tx meta data)"));
    strUsage += HelpMessageOpt("-walletrequirebackup=<bool>", _("By default, the wallet will not allow generation of new spending keys & addresses from the mnemonic seed until the backup of that seed has been confirmed with the `ycashd-wallet-tool` utility. A user may start ycashd with `-walletrequirebackup=false` to allow generation of spending keys even if the backup has not yet been confirmed."));

    if (showDebug)
    {
        strUsage += HelpMessageGroup(_("Wallet debugging/testing options:"));

        strUsage += HelpMessageOpt("-dblogsize=<n>", strprintf("Flush wallet database activity from memory to disk log every <n> megabytes (default: %u)", DEFAULT_WALLET_DBLOGSIZE));
        strUsage += HelpMessageOpt("-flushwallet", strprintf("Run a thread to flush wallet periodically (default: %u)", DEFAULT_FLUSHWALLET));
        strUsage += HelpMessageOpt("-privdb", strprintf("Sets the DB_PRIVATE flag in the wallet db environment (default: %u)", DEFAULT_WALLET_PRIVDB));
        strUsage += HelpMessageOpt("-stoprescanat=<pass>:<height>", "Regtest only: request a shutdown when pass <pass> of a wallet scan (1 the main pass, 2 and on the re-passes of the transparent key lookahead) reaches block <height>");
        strUsage += HelpMessageOpt("-bdbcache=<n>", strprintf("Set BerkeleyDB cache size in megabytes for the wallet environment (allowed range 1..1024, default: %u). Larger values reduce page eviction on big wallets and shorten the pause introduced by online deletetx compaction.", DEFAULT_BDB_CACHE_SIZE));
    }

    return strUsage;
}

// -mnemonicfile (6.20.0): the wallet seed is a BIP39 mnemonic, so the file holds its recovery phrase (bare, or as
// z_exportwallet's "# - recovery_phrase=\"…\"" line with its "# - language=…" line; English when none is given).
static bool ReadRecoveryPhraseFile(const std::string& path, std::optional<MnemonicSeed>& seedOut, std::string& err)
{
    std::ifstream file(path.c_str());
    if (!file.is_open()) {
        err = "cannot open " + path;
        return false;
    }
    SecureString phrase;
    Language language = English;
    bool haveLanguage = false;
    std::string line;
    static const std::string PHRASE_KEY = "recovery_phrase=\"", LANGUAGE_KEY = "# - language=";
    while (std::getline(file, line)) {
        boost::algorithm::trim(line);
        const size_t at = line.find(PHRASE_KEY);
        if (at != std::string::npos) {
            const size_t begin = at + PHRASE_KEY.size(), end = line.find('"', begin);
            if (end != std::string::npos) phrase.assign(line.begin() + begin, line.begin() + end);
        } else if (line.compare(0, LANGUAGE_KEY.size(), LANGUAGE_KEY) == 0) {
            const std::string name = line.substr(LANGUAGE_KEY.size());
            for (uint32_t l = English; l <= Spanish; l++) {
                if (MnemonicSeed::LanguageName((Language)l) == name) { language = (Language)l; haveLanguage = true; }
            }
            if (!haveLanguage) {
                err = strprintf("%s names an unknown phrase language '%s'", path, name);
                return false;
            }
        } else if (phrase.empty() && !line.empty() && line[0] != '#') {
            phrase.assign(line.begin(), line.end());
        }
        memory_cleanse(&line[0], line.size());
    }
    std::optional<MnemonicSeed> seed = phrase.empty() ? std::nullopt : MnemonicSeed::ForPhrase(language, phrase);
    if (!seed.has_value()) {
        err = strprintf("%s does not hold a valid %s recovery phrase", path, MnemonicSeed::LanguageName(language));
        return false;
    }
    seedOut = seed;
    return true;
}

bool CWallet::CompleteRestoreScan(int nFromHeight, const std::string& why)
{
    AssertLockHeld(cs_wallet);
    pindexRestoreScanned = nullptr;
    nRestoreAtHeaderTipSince = 0;
    if (!CWalletDB(strWalletFile).EraseRestoreScan()) {
        LogPrintf("Error: the restore's scan is complete, but erasing the restore marker failed: the next start scans again\n");
        fWalletRestoreWarned = true;
        SetWalletRestorePending(true);
        return false;
    }
    LoadRestoreScan(-1);
    LogPrintf("The restore's scan from height %d is complete%s\n", nFromHeight, why);
    return true;
}

void CWallet::MaybeCompleteRestore()
{
    size_t peers = 0;
    {
        LOCK(cs_vNodes);
        peers = vNodes.size();
    }
    LOCK2(cs_main, cs_wallet);
    if (!RestoreInProgress() || pindexRestoreScanned == nullptr) return;
    if (chainActive.Tip() != pindexRestoreScanned) {
        // a block was connected after the scan, one at a time without the restore's re-pass: the next start scans again
        LogPrintf("The restore's scan reached height %d, but the chain has moved on: the next start scans again\n",
                  pindexRestoreScanned->nHeight);
        pindexRestoreScanned = nullptr;
        nRestoreAtHeaderTipSince = 0;
        return;
    }
    const bool atHeaderTip = pindexBestHeader && pindexBestHeader->nHeight <= chainActive.Height();
    if (Params().NetworkIDString() != "regtest") {
        if (!atHeaderTip || peers == 0) {
            nRestoreAtHeaderTipSince = 0;
            return;
        }
        const int64_t now = GetTime();
        if (nRestoreAtHeaderTipSince == 0) nRestoreAtHeaderTipSince = now;
        if (now - nRestoreAtHeaderTipSince < RESTORE_SETTLE) return;
    } else if (!atHeaderTip) {
        return;
    }
    const int from = std::max(nRestoreScanFrom, 0);
    CompleteRestoreScan(from, " (the node is at its header tip, which no new block has extended)");
}

bool CWallet::InitLoadWallet(const CChainParams& params, bool clearWitnessCaches)
{
    std::string walletFile = GetArg("-wallet", DEFAULT_WALLET_DAT);

    // needed to restore wallet transaction meta data after -zapwallettxes
    std::vector<CWalletTx> vWtx;

    if (GetBoolArg("-zapwallettxes", false)) {
        uiInterface.InitMessage(_("Zapping all transactions from wallet..."));

        CWallet *tempWallet = new CWallet(params, walletFile);
        DBErrors nZapWalletRet = tempWallet->ZapWalletTx(vWtx);
        if (nZapWalletRet != DB_LOAD_OK) {
            return UIError(strprintf(_("Error loading %s: Wallet corrupted"), walletFile));
        }

        delete tempWallet;
        tempWallet = NULL;
    }

    uiInterface.InitMessage(_("Loading wallet..."));

    int64_t nStart = GetTimeMillis();
    bool fFirstRun = true;
    CWallet *walletInstance = new CWallet(params, walletFile);
    DBErrors nLoadWalletRet = walletInstance->LoadWallet(fFirstRun);
    if (nLoadWalletRet != DB_LOAD_OK)
    {
        if (nLoadWalletRet == DB_CORRUPT)
            return UIError(strprintf(_("Error loading %s: Wallet corrupted"), walletFile));
        else if (nLoadWalletRet == DB_NONCRITICAL_ERROR)
        {
            UIWarning(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                         " or address book entries might be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DB_TOO_NEW)
            return UIError(strprintf(_("Error loading %s: Wallet requires newer version of %s"),
                               walletFile, _(PACKAGE_NAME)));
        else if (nLoadWalletRet == DB_NEED_REWRITE)
        {
            return UIError(strprintf(_("Wallet needed to be rewritten: restart %s to complete"), _(PACKAGE_NAME)));
        }
        else if (nLoadWalletRet == DB_WRONG_NETWORK)
        {
            return UIError(strprintf(_("Wallet %s is not for %s %s network"), walletFile, _(PACKAGE_NAME), params.NetworkIDString()));
        }
        else
            return UIError(strprintf(_("Error loading %s"), walletFile));
    }

    if (g_walletSalvaged) {
        // 07/NEW-1: a salvage can lose the set sign-once records; fail closed until the history is imported or acknowledged.
        if (!CWalletDB(walletFile).WriteVaultSignRestored())
            return UIError(_("Cannot write the vault sign-once restore marker after a wallet salvage"));
        LogPrintf("vault: the wallet was salvaged; set sign-once history may be incomplete: restore marker set\n");
    }

    if (GetBoolArg("-upgradewallet", fFirstRun))
    {
        int nMaxVersion = GetArg("-upgradewallet", 0);
        if (nMaxVersion == 0) // the -upgradewallet without argument case
        {
            LogPrintf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
            nMaxVersion = CLIENT_VERSION;
            walletInstance->SetMinVersion(FEATURE_LATEST); // permanently upgrade the wallet immediately
        }
        else
            LogPrintf("Allowing wallet upgrade up to %i\n", nMaxVersion);
        if (nMaxVersion < walletInstance->GetVersion())
        {
            return UIError(_("Cannot downgrade wallet"));
        }
        walletInstance->SetMaxVersion(nMaxVersion);
    }

    // Seed-only restore (-mnemonicfile): a NEW wallet takes the seed of the given recovery phrase instead of a random
    // one, so its Sapling (ZIP 32) and post-quantum (DerivePQSeed) keys are the backed-up wallet's. Set exactly
    // once, as GenerateNewSeed would set a random seed: no wallet record is replaced. (ycash-dd's -hdseedfile takes
    // the 32-byte HD seed in hex; 6.20.0's seed is the mnemonic phrase, which z_exportwallet prints and no RPC reads
    // back, so the flag has its own name here and a different file never reaches the wrong parser.)
    bool fRestoredSeed = false;
    if (mapArgs.count("-mnemonicfile")) {
        std::optional<MnemonicSeed> restoredOpt;
        std::string err;
        if (!ReadRecoveryPhraseFile(GetArg("-mnemonicfile", ""), restoredOpt, err))
            return UIError(strprintf(_("-mnemonicfile: %s"), err));
        const MnemonicSeed& restored = restoredOpt.value();
        if (!fFirstRun || walletInstance->HaveMnemonicSeed()) {
            // An existing wallet (review B-2): the option is a no-op, checked where it can be. The seed's fingerprint
            // is stored in clear (the mnemonic CHDChain), so a locked wallet is checked too.
            if (!walletInstance->HaveMnemonicSeed())
                return UIError(_("-mnemonicfile applies only when creating a new wallet, and this existing wallet has no mnemonic seed"));
            const std::optional<CHDChain>& chain = walletInstance->GetMnemonicHDChain();
            const uint256 currentFp = chain.has_value() ? chain.value().GetSeedFingerprint() : uint256();
            if (!currentFp.IsNull() && currentFp != restored.Fingerprint())
                return UIError(_("-mnemonicfile applies only when creating a new wallet, and this wallet has another seed"));
            LogPrintf("-mnemonicfile ignored: the wallet exists%s\n", currentFp.IsNull() ? " (its seed fingerprint is unknown)" : " and has this seed");
        } else {
            LOCK(walletInstance->cs_wallet);
            if (!walletInstance->SetMnemonicSeed(restored))
                return UIError(_("-mnemonicfile: cannot set the seed"));
            CHDChain newHdChain(restored.Fingerprint(), 1);   // unknown birthday: the restore rescans from genesis
            walletInstance->SetMnemonicHDChain(newHdChain, false);
            walletInstance->NewKeyPool();                     // as GenerateNewSeed: internal keys of this seed
            // Review B-1: derive the first legacy Sapling key (as z_getnewaddress "sapling" would) before the rescan,
            // so a wallet with one z-address restores without a ritual. Further Sapling keys are re-derived with
            // z_getnewaddress, then a restart with -rescan (6.x has no rescanblockchain); transparent and PQ keys
            // come from the lookaheads (TopUpLegacyTKeys, PQ_KEY_LOOKAHEAD).
            const libzcash::SaplingPaymentAddress first = walletInstance->GenerateNewLegacySaplingZKey();
            LogPrintf("Restored the first Sapling address %s\n", KeyIO(params).EncodePaymentAddress(first));
            // 07/F-5: a seed carries no set sign-once history; mark the wallet so set_signunlock/set_signcancel refuse
            // until the history is imported (set_importsigned, a dump) or the call acknowledges the restore.
            if (!CWalletDB(walletFile).WriteVaultSignRestored())
                return UIError(_("-mnemonicfile: cannot write the vault sign-once restore marker"));
            // Review M-c: the restore's scan from genesis must complete before the wallet is whole; the marker makes
            // every start scan from genesis until one does (below).
            if (!CWalletDB(walletFile).WriteRestoreScan(0))
                return UIError(_("-mnemonicfile: cannot write the restore marker"));
            walletInstance->LoadRestoreScan(0);
            fRestoredSeed = true;
            LogPrintf("Wallet created from the recovery phrase in -mnemonicfile (fingerprint %s)\n", restored.Fingerprint().GetHex());
        }
    }

    if (!walletInstance->HaveMnemonicSeed())
    {
        // We can't set the new HD seed until the wallet is decrypted.
        // https://github.com/zcash/zcash/issues/3607
        if (!walletInstance->IsCrypted()) {
            // generate a new HD seed
            walletInstance->GenerateNewSeed();
            yugenwallet::NoteNewWallet(walletInstance);
        }
    }
    // 6.20.0 (review B I-2): the post-quantum key lookahead (an encrypted wallet derives it at walletpassphrase).
    walletInstance->TopUpPQKeys();
    // Beta2: the legacy transparent lookahead (held in memory; an encrypted wallet derives it at walletpassphrase).
    walletInstance->TopUpLegacyTKeys();

    // Set sapling migration status
    walletInstance->fSaplingMigrationEnabled = GetBoolArg("-migration", false);

    // Set sapling consolidation status
    walletInstance->fSaplingConsolidationEnabled = GetBoolArg("-consolidation", false);
    fConsolidationMapUsed = mapArgs.count("-consolidatesaplingaddress") > 0;
    if (mapArgs.count("-consolidationtxfee")) {
        CAmount nConsolidationFee = 0;
        if (!ParseMoney(mapArgs["-consolidationtxfee"], nConsolidationFee)) {
            return UIError(AmountErrMsg("consolidationtxfee", mapArgs["-consolidationtxfee"]));
        }
        // A consolidation tx has one Sapling output, which is within the
        // anti-spam grace range, so its mempool floor is exactly
        // DEFAULT_PER_SAPLING_OUTPUT_FEE. Clamp an explicit lower value up
        // to the floor (with a warning) rather than silently building txs
        // this node's own mempool would reject.
        if (nConsolidationFee < DEFAULT_PER_SAPLING_OUTPUT_FEE) {
            UIWarning(strprintf(_("-consolidationtxfee=%s is below the per-Sapling-output anti-spam floor; using %s instead"),
                FormatMoney(nConsolidationFee), FormatMoney(DEFAULT_PER_SAPLING_OUTPUT_FEE)));
            nConsolidationFee = DEFAULT_PER_SAPLING_OUTPUT_FEE;
        }
        fConsolidationTxFee = nConsolidationFee;
    }

    if (fFirstRun)
    {
        // Create new keyUser and set as default key
        if (!walletInstance->IsCrypted()) {
            LOCK(walletInstance->cs_wallet);

            CPubKey newDefaultKey = walletInstance->GenerateNewKey(true);
            walletInstance->SetDefaultKey(newDefaultKey);
            if (!walletInstance->SetAddressBook(walletInstance->vchDefaultKey.GetID(), "", "receive"))
                return UIError(_("Cannot write default address") += "\n");
        }

        // A restored wallet has history: leave its best block unset so the rescan below starts at genesis, and
        // drop the key birthday the fresh keys gave it.
        if (fRestoredSeed)
            walletInstance->nTimeFirstKey = 1;
        else
            walletInstance->SetBestChain(chainActive.GetLocator());
    }

    LogPrintf(" wallet      %15dms\n", GetTimeMillis() - nStart);

    // 07/F-5: a restored wallet that holds a vault set member key has no sign-once history until it imports one.
    if (CWalletDB(walletFile).ReadVaultSignRestored() && WalletHoldsVaultMemberKey(*walletInstance))
        LogPrintf("Warning: this wallet was restored from a seed or imported a vault set member key and has no set sign-once "
                  "history: set_signunlock / set_signcancel refuse (set-sign-restored) until set_importsigned or a wallet dump "
                  "imports it (doc/vault-rpc.md, \"Sign once\")\n");

    RegisterValidationInterface(walletInstance);

    // Check for Orchard note commitment tree corruption and trigger a rescan
    // if necessary.
    auto orchardSpendable = walletInstance->orchardWallet.UnspentNotesAreSpendable();
    if (!orchardSpendable) {
        LogPrintf("LoadWallet: inconsistency detected between available Orchard notes & spend information; starting with -rescan.");
        SoftSetBoolArg("-rescan", true);
    }

    // chainActive.Genesis() may return null; in this case, we want rescanning
    // to happen automatically as a consequence of the genesis block (and subsequent
    // blocks) being added to the chain.
    // Review M-c: a wallet restored from its recovery phrase whose scan has not completed (an interrupted restore, or
    // one made before the node had the chain) scans from the restore's start height again, whatever its best block and
    // its keys' birthday (the time of the restore) say, as a -rescan would.
    const bool fRestoreScan = walletInstance->RestoreInProgress();
    if (fRestoreScan) {
        walletInstance->nTimeFirstKey = 1;
        if (!fRestoredSeed)
            LogPrintf("The wallet's restore from its recovery phrase has not completed its scan: scanning again from height %d\n",
                      walletInstance->nRestoreScanFrom);
    }
    {
        // Review M-b: the blocks an earlier run of this wallet processed (lookahead_incomplete's fallback rule).
        CBlockLocator locator;
        if (CWalletDB(walletFile).ReadBestBlock(locator)) {
            const CBlockIndex* pindexBest = FindForkInGlobalIndex(chainActive, locator);
            if (pindexBest)
                walletInstance->nLegacyTKeyProcessedHeight = pindexBest->nHeight;
        }
    }
    CBlockIndex *pindexRescan = chainActive.Genesis();
    if (clearWitnessCaches || GetBoolArg("-rescan", false) || (fRestoreScan && !fRestoredSeed)) {
        walletInstance->ClearNoteWitnessCache();
    } else {
        CWalletDB walletdb(walletFile);
        CBlockLocator locator;
        if (walletdb.ReadBestBlock(locator))
            pindexRescan = FindForkInGlobalIndex(chainActive, locator);
        // An Orchard tree ahead of the tip is taken back by the notifier, together with the witnesses.
        const bool fNotifierRewinds = pindexRescan == chainActive.Tip() && walletInstance->orchardWallet.GetLastCheckpointHeight().has_value();
        if (pindexRescan && !fNotifierRewinds) {
            CBlockIndex* pindexFirst = walletInstance->CheckNoteWitnesses(pindexRescan);
            // A note without a witness gets one from a scan that starts at its block.
            if (pindexFirst) {
                LOCK(cs_main);
                if (walletInstance->CanScanFrom(pindexFirst)) {
                    LogPrintf("Note witnesses: a note has none on the active chain: scanning again from its block, height %d\n", pindexFirst->nHeight);
                    // The scan below starts only below the tip.
                    pindexRescan = pindexFirst == chainActive.Tip() && pindexFirst->pprev ? pindexFirst->pprev : pindexFirst;
                } else {
                    UIWarning(strprintf(_("A shielded note of block %d cannot be spent: its witness is missing, and this start cannot scan from that block. "
                                          "Restart with -rescan and without -forcebirthday and -skipscanprefork (a pruned node needs -reindex)."), pindexFirst->nHeight));
                }
            }
            // A best block ahead of the tip (as after an unclean stop) is set to the tip, where the witnesses now are,
            // so the notifier starts there.
            if (pindexRescan == chainActive.Tip() && !locator.IsNull() && locator.vHave[0] != pindexRescan->GetBlockHash())
                walletInstance->SetBestChain(chainActive.GetLocator());
        }
    }
    // Every cache starts at its note's block or was checked above, so the wallet can follow a reorganisation of any depth
    // that the node accepts.
    walletInstance->nWitnessCacheSize = WITNESS_CACHE_SIZE;
    if (fRestoreScan && chainActive.Tip())
        pindexRescan = chainActive[std::min(walletInstance->nRestoreScanFrom, chainActive.Height())];

    if (chainActive.Tip() && chainActive.Tip() != pindexRescan)
    {
        // We can't rescan beyond non-pruned blocks, stop and throw an error.
        // This might happen if a user uses an old wallet within a pruned node,
        // or if they ran -disablewallet for a longer time, then decided to re-enable.
        if (fPruneMode)
        {
            CBlockIndex *block = chainActive.Tip();
            while (block && block->pprev && (block->pprev->nStatus & BLOCK_HAVE_DATA) && block->pprev->nTx > 0 && pindexRescan != block)
                block = block->pprev;

            if (pindexRescan != block)
                return UIError(_("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of pruned node)"));
        }

        // If a rescan would begin at a point before NU5 activation height, reset
        // the Orchard wallet state to empty.
        if (pindexRescan->nHeight <= Params().GetConsensus().GetActivationHeight(Consensus::UPGRADE_NU5)) {
            walletInstance->orchardWallet.Reset();
        }

        uiInterface.InitMessage(_("Rescanning..."));
        LogPrintf(
                "CWallet::InitLoadWallet(): Rescanning last %i blocks (from block %i)...\n",
                chainActive.Height() - pindexRescan->nHeight,
                pindexRescan->nHeight);
        nStart = GetTimeMillis();
        if (!walletInstance->ScanForWalletTransactions(pindexRescan, true, true).has_value()) {
            return UIError(_("CWallet::InitLoadWallet: rescan interrupted due to shutdown request."));
        }

        LogPrintf(" rescan      %15dms\n", GetTimeMillis() - nStart);
        walletInstance->SetBestChain(chainActive.GetLocator());
        CWalletDB::IncrementUpdateCounter();

        // Review M-c: the restore's scan is complete (every re-pass included) and recorded: the marker goes, unless the
        // node is still in initial block download, whose later blocks the wallet then sees one at a time, without the
        // re-pass a key used out of chain order needs: the next start scans again.
        if (fRestoreScan) {
            if (IsInitialBlockDownload(Params().GetConsensus())) {
                // Beta4 (item 2b): on a chain no block extends the node stays in initial block download; the restore
                // completes once the node stays at its header tip with this tip (MaybeCompleteRestore).
                walletInstance->pindexRestoreScanned = chainActive.Tip();
                LogPrintf("The restore's scan reached height %d, but the node is in initial block download: it completes once "
                          "the node stays at its header tip with peers for %d s, or the next start scans again\n",
                          chainActive.Height(), CWallet::RESTORE_SETTLE);
                if (Params().NetworkIDString() == "regtest" && pindexBestHeader && pindexBestHeader->nHeight <= chainActive.Height()) {
                    LOCK(walletInstance->cs_wallet);
                    walletInstance->CompleteRestoreScan(pindexRescan->nHeight, " (the node is at its header tip, which no new block has extended)");
                }
            } else {
                LOCK(walletInstance->cs_wallet);
                walletInstance->CompleteRestoreScan(pindexRescan->nHeight, "");
            }
        }

        // Restore wallet transaction metadata after -zapwallettxes=1
        if (GetBoolArg("-zapwallettxes", false) && GetArg("-zapwallettxes", "1") != "2")
        {
            CWalletDB walletdb(walletFile);

            for (const CWalletTx& wtxOld : vWtx)
            {
                uint256 hash = wtxOld.GetHash();
                std::map<uint256, CWalletTx>::iterator mi = walletInstance->mapWallet.find(hash);
                if (mi != walletInstance->mapWallet.end())
                {
                    const CWalletTx* copyFrom = &wtxOld;
                    CWalletTx* copyTo = &mi->second;
                    copyTo->mapValue = copyFrom->mapValue;
                    copyTo->vOrderForm = copyFrom->vOrderForm;
                    copyTo->nTimeReceived = copyFrom->nTimeReceived;
                    copyTo->nTimeSmart = copyFrom->nTimeSmart;
                    copyTo->fFromMe = copyFrom->fFromMe;
                    copyTo->nOrderPos = copyFrom->nOrderPos;
                    walletdb.WriteTx(*copyTo);
                }
            }
        }
    }
    walletInstance->SetBroadcastTransactions(GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));

    pwalletMain = walletInstance;
    return true;
}

bool CWallet::ParameterInteraction(const CChainParams& params)
{
    if (mapArgs.count("-mintxfee"))
    {
        UIWarning(_("The argument -mintxfee is no longer supported."));
    }
    if (mapArgs.count("-paytxfee"))
    {
        CAmount nFeePerK = 0;
        if (!ParseMoney(mapArgs["-paytxfee"], nFeePerK))
            return UIError(AmountErrMsg("paytxfee", mapArgs["-paytxfee"]));
        if (nFeePerK > HIGH_TX_FEE_PER_KB)
            UIWarning(_("-paytxfee is set to a very high fee rate! This is the fee rate you will pay if you send a transaction."));
        payTxFee = CFeeRate(nFeePerK, 1000);
        if (payTxFee < ::minRelayTxFee)
        {
            return UIError(strprintf(_("Invalid amount for -paytxfee=<amount>: '%s' (must be at least the minimum relay fee rate %s)"),
                                       mapArgs["-paytxfee"], ::minRelayTxFee.ToString()));
        }
    }
    if (mapArgs.count("-maxtxfee"))
    {
        CAmount nMaxFee = 0;
        CAmount lowMaxTxFee = CalculateConventionalFee(LOW_LOGICAL_ACTIONS);
        if (!ParseMoney(mapArgs["-maxtxfee"], nMaxFee))
            return UIError(AmountErrMsg("maxtxfee", mapArgs["-maxtxfee"]));
        if (nMaxFee > HIGH_MAX_TX_FEE)
            UIWarning(_("-maxtxfee is set to a very high fee rate! Fee rates this large could be paid on a single transaction."));
        maxTxFee = nMaxFee;
        if (CFeeRate(maxTxFee, 1000) < ::minRelayTxFee)
        {
            return UIError(strprintf(_("Invalid amount for -maxtxfee=<amount>: '%s' (must be at least the minimum relay fee of %s for a 1000-byte transaction, to prevent stuck transactions)"),
                                       mapArgs["-maxtxfee"], ::minRelayTxFee.ToString()));
        }
        else if (maxTxFee < lowMaxTxFee)
        {
            UIWarning(strprintf(_("-maxtxfee is set to a very low fee (%s). The recommendation is to allow for at least %d logical actions at the conventional fee, which would be %s."),
                                mapArgs["-maxtxfee"],
                                LOW_LOGICAL_ACTIONS,
                                DisplayMoney(lowMaxTxFee)));
        }
    }
    if (mapArgs.count("-txconfirmtarget")) {
        UIWarning(_("The argument -txconfirmtarget is no longer supported."));
    }
    if (mapArgs.count("-txexpirydelta")) {
        int64_t expiryDelta = atoi64(mapArgs["-txexpirydelta"]);
        uint32_t minExpiryDelta = TX_EXPIRING_SOON_THRESHOLD + 1;
        if (expiryDelta < minExpiryDelta) {
            return UIError(strprintf(_("Invalid value for -txexpirydelta='%u' (must be least %u)"), expiryDelta, minExpiryDelta));
        }
        expiryDeltaArg = expiryDelta;
    }
    bSpendZeroConfChange = GetBoolArg("-spendzeroconfchange", DEFAULT_SPEND_ZEROCONF_CHANGE);

    if (GetBoolArg("-sendfreetransactions", false)) {
        return UIError(_("The argument -sendfreetransactions is no longer supported."));
    }

    KeyIO keyIO(params);
    // Check Sapling migration address if set and is a valid Sapling address
    if (mapArgs.count("-migrationdestaddress")) {
        std::string migrationDestAddress = mapArgs["-migrationdestaddress"];
        std::optional<libzcash::PaymentAddress> address = keyIO.DecodePaymentAddress(migrationDestAddress);
        if (!address.has_value() || std::get_if<libzcash::SaplingPaymentAddress>(&address.value()) == nullptr) {
            return UIError(_("-migrationdestaddress must be a valid Sapling address."));
        }
    }
    if (mapArgs.count("-anchorconfirmations")) {
        int64_t confirmations = atoi64(mapArgs["-anchorconfirmations"]);
        if (confirmations < 1) {
            return UIError(strprintf(_("Invalid value for -anchorconfirmations='%u' (must be least 1)"), confirmations));
        }
        if (confirmations > 100) {
            return UIError(strprintf(_("Invalid value for -anchorconfirmations='%u' (must be at most 100)"), confirmations));
        }
        nAnchorConfirmations = confirmations;
    }
    if (mapArgs.count("-orchardactionlimit")) {
        int64_t limit = atoi64(mapArgs["-orchardactionlimit"]);
        if (limit < 1) {
            return UIError(strprintf(_("Invalid value for -orchardactionlimit='%u' (must be least 1)"), limit));
        }
        nOrchardActionLimit = limit;
    }

    // deletetx: see wallet.cpp DeleteWalletTransactions for what these gate.
    fTxDeleteEnabled = GetBoolArg("-deletetx", false);
    fTxConflictDeleteEnabled = GetBoolArg("-deletetxconflict", true);
    if (mapArgs.count("-deletetxinterval")) {
        int64_t interval = atoi64(mapArgs["-deletetxinterval"]);
        if (interval < 1) {
            return UIError(strprintf(_("Invalid value for -deletetxinterval='%d' (must be at least 1)"), interval));
        }
        nDeleteInterval = (int)interval;
    }
    if (mapArgs.count("-keeptxfornblocks")) {
        int64_t after = atoi64(mapArgs["-keeptxfornblocks"]);
        if (after < 0) {
            return UIError(strprintf(_("Invalid value for -keeptxfornblocks='%d' (must be non-negative)"), after));
        }
        nDeleteTransactionsAfterNBlocks = (unsigned int)after;
    }
    if (mapArgs.count("-keeptxnum")) {
        int64_t keep = atoi64(mapArgs["-keeptxnum"]);
        if (keep < 0) {
            return UIError(strprintf(_("Invalid value for -keeptxnum='%d' (must be non-negative)"), keep));
        }
        nKeepLastNTransactions = (unsigned int)keep;
    }
    if (fTxDeleteEnabled) {
        LogPrintf("deletetx: enabled (interval=%d, keepfornblocks=%u, keepnum=%u, conflictdelete=%s)\n",
                  nDeleteInterval, nDeleteTransactionsAfterNBlocks,
                  nKeepLastNTransactions, fTxConflictDeleteEnabled ? "on" : "off");
    }

    return true;
}

CKeyPool::CKeyPool()
{
    nTime = GetTime();
}

CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
}

CWalletKey::CWalletKey(int64_t nExpires)
{
    nTimeCreated = (nExpires ? GetTime() : 0);
    nTimeExpires = nExpires;
}

void CMerkleTx::SetMerkleBranch(const CBlock& block)
{
    CBlock blockTmp;

    // Update the tx's hashBlock
    hashBlock = block.GetHash();

    // Locate the transaction
    for (nIndex = 0; nIndex < (int)block.vtx.size(); nIndex++)
        if (block.vtx[nIndex] == *(CTransaction*)this)
            break;
    if (nIndex == (int)block.vtx.size())
    {
        nIndex = -1;
        LogPrintf("ERROR: SetMerkleBranch(): couldn't find tx in block\n");
    }
}

int CMerkleTx::GetDepthInMainChainINTERNAL(const CBlockIndex* &pindexRet, const std::optional<int>& asOfHeight) const
{
    if (hashBlock.IsNull() || nIndex == -1)
        return 0;
    AssertLockHeld(cs_main);
    int effectiveChainHeight = min(chainActive.Height(), asOfHeight.value_or(chainActive.Height()));

    // Find the block it claims to be in
    BlockMap::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex ||
        !chainActive.Contains(pindex) ||
        pindex->nHeight > effectiveChainHeight) {
        return 0;
    }

    pindexRet = pindex;
    return effectiveChainHeight - pindex->nHeight + 1;
}

int CMerkleTx::GetDepthInMainChain(const CBlockIndex* &pindexRet, const std::optional<int>& asOfHeight) const
{
    AssertLockHeld(cs_main);
    int nResult = GetDepthInMainChainINTERNAL(pindexRet, asOfHeight);
    if (nResult == 0 && (asOfHeight.has_value() || !mempool.exists(GetHash())))
        return -1; // Not in chain, not in mempool

    return nResult;
}

int CMerkleTx::GetBlocksToMaturity(const std::optional<int>& asOfHeight) const
{
    if (!IsCoinBase())
        return 0;
    return max(0, (COINBASE_MATURITY+1) - GetDepthInMainChain(asOfHeight));
}


bool CMerkleTx::AcceptToMemoryPool(CValidationState& state, bool fLimitFree, bool fRejectAbsurdFee)
{
    return ::AcceptToMemoryPool(Params(), mempool, state, *this, fLimitFree, NULL, fRejectAbsurdFee);
}

NoteFilter NoteFilter::ForPaymentAddresses(const std::vector<libzcash::PaymentAddress>& paymentAddrs) {
    NoteFilter addrs;
    for (const auto& addr: paymentAddrs) {
        examine(addr, match {
            [&](const CKeyID& keyId) { },
            [&](const CScriptID& scriptId) { },
            [&](const libzcash::SproutPaymentAddress& addr) {
                addrs.sproutAddresses.insert(addr);
            },
            [&](const libzcash::SaplingPaymentAddress& addr) {
                addrs.saplingAddresses.insert(addr);
            },
            [&](const libzcash::UnifiedAddress& uaddr) {
                for (auto& receiver : uaddr) {
                    examine(receiver, match {
                        [&](const libzcash::OrchardRawAddress& addr) {
                            addrs.orchardAddresses.insert(addr);
                        },
                        [&](const libzcash::SaplingPaymentAddress& addr) {
                            addrs.saplingAddresses.insert(addr);
                        },
                        [&](const auto& other) { }
                    });
                }
            },
        });
    }
    return addrs;
}

bool CWallet::HasSpendingKeys(const NoteFilter& addrSet) const {
    for (const auto& zaddr : addrSet.GetSproutAddresses()) {
        if (!HaveSproutSpendingKey(zaddr)) {
            return false;
        }
    }

    for (const auto& zaddr : addrSet.GetSaplingAddresses()) {
        if (!HaveSaplingSpendingKeyForAddress(zaddr)) {
            return false;
        }
    }

    for (const auto& addr : addrSet.GetOrchardAddresses()) {
        if (!HaveOrchardSpendingKeyForAddress(addr)) {
            return false;
        }
    }

    return true;
}

bool CWallet::HaveOrchardSpendingKeyForAddress(
        const OrchardRawAddress &addr) const {
    return orchardWallet.GetSpendingKeyForAddress(addr).has_value();
}

/**
 * Find notes in the wallet filtered by payment addresses, min depth, max depth,
 * if the note is spent, if a spending key is required, and if the notes are locked.
 * These notes are decrypted and added to the output parameter vector, outEntries.
 *
 * For the `noteFilter` argument, `std::nullopt` will return every address; if a
 * value is provided, all returned notes will correspond to the addresses in
 * that address set. If the empty address set is provided, this function will
 * return early and the return arguments `sproutEntries` and `saplingEntries`
 * will be unmodified.
 */
void CWallet::GetFilteredNotes(
    std::vector<SproutNoteEntry>& sproutEntriesRet,
    std::vector<SaplingNoteEntry>& saplingEntriesRet,
    std::vector<OrchardNoteMetadata>& orchardNotesRet,
    const std::optional<NoteFilter>& noteFilter,
    const std::optional<int>& asOfHeight,
    int minDepth,
    int maxDepth,
    bool ignoreSpent,
    bool requireSpendingKey,
    bool ignoreLocked) const
{
    // Don't bother to do anything if the note filter would reject all notes
    if (noteFilter.has_value() && noteFilter.value().IsEmpty())
        return;

    LOCK2(cs_main, cs_wallet);

    KeyIO keyIO(Params());
    for (auto & p : mapWallet) {
        CWalletTx wtx = p.second;

        // Filter the transactions before checking for notes
        if (!CheckFinalTx(wtx) ||
            wtx.GetDepthInMainChain(asOfHeight) < minDepth ||
            wtx.GetDepthInMainChain(asOfHeight) > maxDepth) {
            continue;
        }

        // Filter coinbase transactions that don't have Sapling outputs
        if (wtx.IsCoinBase() && wtx.mapSaplingNoteData.empty() && true/* TODO ORCHARD */) {
            continue;
        }

        for (auto & pair : wtx.mapSproutNoteData) {
            JSOutPoint jsop = pair.first;
            SproutNoteData nd = pair.second;
            SproutPaymentAddress pa = nd.address;

            // skip notes which do not conform to the filter, if supplied
            if (noteFilter.has_value() && !noteFilter.value().HasSproutAddress(pa)) {
                continue;
            }

            // skip note which has been spent
            if (ignoreSpent && nd.nullifier && IsSproutSpent(*nd.nullifier, asOfHeight)) {
                continue;
            }

            // skip notes which cannot be spent
            if (requireSpendingKey && !HaveSproutSpendingKey(pa)) {
                continue;
            }

            // skip locked notes
            if (ignoreLocked && IsLockedNote(jsop)) {
                continue;
            }

            int i = jsop.js; // Index into CTransaction.vJoinSplit
            int j = jsop.n; // Index into JSDescription.ciphertexts

            // Get cached decryptor
            ZCNoteDecryption decryptor;
            if (!GetNoteDecryptor(pa, decryptor)) {
                // Note decryptors are created when the wallet is loaded, so it should always exist
                throw std::runtime_error(strprintf("Could not find note decryptor for payment address %s", keyIO.EncodePaymentAddress(pa)));
            }

            // determine amount of funds in the note
            auto hSig = ZCJoinSplit::h_sig(
                wtx.vJoinSplit[i].randomSeed,
                wtx.vJoinSplit[i].nullifiers,
                wtx.joinSplitPubKey);
            try {
                SproutNotePlaintext plaintext = SproutNotePlaintext::decrypt(
                        decryptor,
                        wtx.vJoinSplit[i].ciphertexts[j],
                        wtx.vJoinSplit[i].ephemeralKey,
                        hSig,
                        (unsigned char) j);

                sproutEntriesRet.push_back(SproutNoteEntry {
                    jsop, pa, plaintext.note(pa), plaintext.memo(), wtx.GetDepthInMainChain(asOfHeight) });

            } catch (const note_decryption_failed &err) {
                // Couldn't decrypt with this spending key
                throw std::runtime_error(strprintf("Could not decrypt note for payment address %s", keyIO.EncodePaymentAddress(pa)));
            } catch (const std::exception &exc) {
                // Unexpected failure
                throw std::runtime_error(strprintf("Error while decrypting note for payment address %s: %s", keyIO.EncodePaymentAddress(pa), exc.what()));
            }
        }

        for (auto & pair : wtx.mapSaplingNoteData) {
            SaplingOutPoint op = pair.first;
            SaplingNoteData nd = pair.second;

            auto optDecrypted = wtx.DecryptSaplingNote(Params(), op);

            // The transaction would not have entered the wallet unless
            // its plaintext had been successfully decrypted previously.
            assert(optDecrypted != std::nullopt);
            SaplingNotePlaintext notePt;
            SaplingPaymentAddress pa;
            std::tie(notePt, pa) = optDecrypted.value();

            // skip notes which do not conform to the filter, if supplied
            if (noteFilter.has_value() && !noteFilter.value().HasSaplingAddress(pa)) {
                continue;
            }

            if (ignoreSpent && nd.nullifier.has_value() && IsSaplingSpent(nd.nullifier.value(), asOfHeight)) {
                continue;
            }

            // skip notes which cannot be spent
            if (requireSpendingKey && !HaveSaplingSpendingKeyForAddress(pa)) {
                continue;
            }

            // skip locked notes
            if (ignoreLocked && IsLockedNote(op)) {
                continue;
            }

            auto note = notePt.note(nd.ivk).value();
            saplingEntriesRet.push_back(SaplingNoteEntry {
                op, pa, note, notePt.memo(), wtx.GetDepthInMainChain(asOfHeight) });
        }
    }

    std::vector<OrchardNoteMetadata> orchardNotes;
    if (noteFilter.has_value()) {
        for (const OrchardRawAddress& addr: noteFilter.value().GetOrchardAddresses()) {
            auto ivk = orchardWallet.GetIncomingViewingKeyForAddress(addr);
            if (ivk.has_value()) {
                orchardWallet.GetFilteredNotes(
                        orchardNotes,
                        ivk.value(),
                        ignoreSpent,
                        requireSpendingKey);
            }
        }
    } else {
        // return all Orchard notes
        orchardWallet.GetFilteredNotes(
                orchardNotes,
                std::nullopt,
                ignoreSpent,
                requireSpendingKey);
    }

    for (auto& noteMeta : orchardNotes) {
        if (ignoreSpent && IsOrchardSpent(noteMeta.GetOutPoint(), asOfHeight)) {
            continue;
        }

        auto wtx = GetWalletTx(noteMeta.GetOutPoint().hash);
        if (wtx) {
            auto confirmations = wtx->GetDepthInMainChain(asOfHeight);
            if (confirmations >= minDepth && confirmations <= maxDepth) {
                noteMeta.SetConfirmations(confirmations);
                orchardNotesRet.push_back(noteMeta);
            }
        } else {
            throw std::runtime_error("Wallet inconsistency: We have an Orchard WalletTx without a corresponding CWalletTx");
        }
    }
}

std::optional<libzcash::AccountId> CWallet::GetUnifiedAccountId(const libzcash::UFVKId& ufvkId) const {
    auto addrMetaIt = mapUfvkAddressMetadata.find(ufvkId);
    if (addrMetaIt != mapUfvkAddressMetadata.end()) {
        return addrMetaIt->second.GetAccountId();
    } else {
        return std::nullopt;
    }
}

std::optional<UnifiedAddress> CWallet::FindUnifiedAddressByReceiver(const Receiver& receiver) const {
    return std::visit(UnifiedAddressForReceiver(*this), receiver);
}

std::optional<libzcash::AccountId> CWallet::FindUnifiedAccountByReceiver(const Receiver& receiver) const {
    auto ufvkMeta = GetUFVKMetadataForReceiver(receiver);
    if (ufvkMeta.has_value()) {
        return GetUnifiedAccountId(ufvkMeta.value().GetUFVKId());
    } else {
        return std::nullopt;
    }
}

//
// Payment address operations
//

// PaymentAddressBelongsToWallet

bool PaymentAddressBelongsToWallet::operator()(const CKeyID &addr) const
{
    CScript script = GetScriptForDestination(addr);
    return m_wallet->HaveKey(addr) || m_wallet->HaveWatchOnly(script);
}
bool PaymentAddressBelongsToWallet::operator()(const CScriptID &addr) const
{
    CScript script = GetScriptForDestination(addr);
    return m_wallet->HaveCScript(addr) || m_wallet->HaveWatchOnly(script);
}
bool PaymentAddressBelongsToWallet::operator()(const libzcash::SproutPaymentAddress &zaddr) const
{
    return m_wallet->HaveSproutSpendingKey(zaddr) || m_wallet->HaveSproutViewingKey(zaddr);
}
bool PaymentAddressBelongsToWallet::operator()(const libzcash::SaplingPaymentAddress &zaddr) const
{
    libzcash::SaplingIncomingViewingKey ivk;
    return
        m_wallet->GetSaplingIncomingViewingKey(zaddr, ivk) &&
        m_wallet->HaveSaplingFullViewingKey(ivk);
}
bool PaymentAddressBelongsToWallet::operator()(const libzcash::UnifiedAddress &uaddr) const
{
    return m_wallet->GetUFVKForAddress(uaddr).has_value();
}

// GetSourceForPaymentAddress

PaymentAddressSource GetSourceForPaymentAddress::GetUnifiedSource(const libzcash::Receiver& receiver) const
{
    auto hdChain = m_wallet->GetMnemonicHDChain();
    auto ufvkMeta = m_wallet->GetUFVKMetadataForReceiver(receiver);
    if (ufvkMeta.has_value()) {
        auto ufvkid = ufvkMeta.value().GetUFVKId();
        // Look through the UFVKs that we have generated, and confirm that the
        // seed fingerprint for the key we find for the ufvkid corresponds to
        // the wallet's mnemonic seed.
        for (const auto& [k, v] : m_wallet->mapUnifiedAccountKeys) {
            if (v == ufvkid && hdChain.has_value() && k.first == hdChain.value().GetSeedFingerprint()) {
                return PaymentAddressSource::MnemonicHDSeed;
            }
        }
        return PaymentAddressSource::ImportedWatchOnly;
    } else {
        return PaymentAddressSource::AddressNotFound;
    }
}

PaymentAddressSource GetSourceForPaymentAddress::operator()(const CKeyID &addr) const
{
    auto ufvkSource = this->GetUnifiedSource(addr);
    if (ufvkSource == PaymentAddressSource::AddressNotFound) {
        auto keyMeta = pwalletMain->mapKeyMetadata[addr];
        auto account = libzcash::ParseHDKeypathAccount(44, Params().BIP44CoinType(), keyMeta.hdKeypath);
        if (account.has_value() && account.value() == ZCASH_LEGACY_ACCOUNT) {
            return PaymentAddressSource::MnemonicHDSeed;
        } else if (m_wallet->HaveKey(addr)) {
            return PaymentAddressSource::Random;
        } else if (m_wallet->HaveWatchOnly(GetScriptForDestination(addr))) {
            return PaymentAddressSource::ImportedWatchOnly;
        }
    }

    return ufvkSource;
}
PaymentAddressSource GetSourceForPaymentAddress::operator()(const CScriptID &addr) const
{
    auto ufvkSource = this->GetUnifiedSource(addr);
    if (ufvkSource == PaymentAddressSource::AddressNotFound) {
        if (m_wallet->HaveCScript(addr)) {
            return PaymentAddressSource::Imported;
        } else if (m_wallet->HaveWatchOnly(GetScriptForDestination(addr))) {
            return PaymentAddressSource::ImportedWatchOnly;
        }
    }

    return ufvkSource;
}
PaymentAddressSource GetSourceForPaymentAddress::operator()(const libzcash::SproutPaymentAddress &zaddr) const
{
    if (m_wallet->HaveSproutSpendingKey(zaddr)) {
        return PaymentAddressSource::Random;
    } else if (m_wallet->HaveSproutViewingKey(zaddr)) {
        return PaymentAddressSource::ImportedWatchOnly;
    } else {
        return PaymentAddressSource::AddressNotFound;
    }
}
PaymentAddressSource GetSourceForPaymentAddress::operator()(const libzcash::SaplingPaymentAddress &zaddr) const
{
    auto ufvkSource = this->GetUnifiedSource(zaddr);
    if (ufvkSource == PaymentAddressSource::AddressNotFound) {
        libzcash::SaplingIncomingViewingKey ivk;

        // If we have a SaplingExtendedSpendingKey in the wallet, then we will
        // also have the corresponding SaplingExtendedFullViewingKey.
        if (m_wallet->GetSaplingIncomingViewingKey(zaddr, ivk)) {
            if (m_wallet->HaveSaplingFullViewingKey(ivk)) {
                // If we have the HD keypath, it's related to a seed.
                if (m_wallet->mapSaplingZKeyMetadata.count(ivk) > 0 &&
                        m_wallet->mapSaplingZKeyMetadata[ivk].hdKeypath != "") {
                    // The following keypaths have been used in zcashd:
                    // - Legacy seed:     m/32'/coin_type'/account_counter'
                    // - Mnemonic phrase: m/32'/coin_type'/ZCASH_LEGACY_ACCOUNT'/account_counter'
                    //
                    // Thus if the keypath uses account ZCASH_LEGACY_ACCOUNT and
                    // is longer than "m/32'/coin_type'/ZCASH_LEGACY_ACCOUNT'",
                    // it is derived from the mnemonic.
                    auto account = libzcash::ParseHDKeypathAccount(
                        32, Params().BIP44CoinType(), m_wallet->mapSaplingZKeyMetadata[ivk].hdKeypath);
                    if (account.has_value() &&
                        account.value() == ZCASH_LEGACY_ACCOUNT && (
                            libzcash::Zip32AccountKeyPath(Params().BIP44CoinType(), ZCASH_LEGACY_ACCOUNT).size()
                            < m_wallet->mapSaplingZKeyMetadata[ivk].hdKeypath.size()
                        ))
                    {
                        return PaymentAddressSource::MnemonicHDSeed;
                    } else {
                        return PaymentAddressSource::LegacyHDSeed;
                    }
                } else if (m_wallet->HaveSaplingSpendingKeyForAddress(zaddr)) {
                    return PaymentAddressSource::Imported;
                } else {
                    return PaymentAddressSource::ImportedWatchOnly;
                }
            } else {
                return PaymentAddressSource::ImportedWatchOnly;
            }
        }
    }

    return ufvkSource;
}
PaymentAddressSource GetSourceForPaymentAddress::operator()(const libzcash::UnifiedAddress &uaddr) const
{
    auto hdChain = m_wallet->GetMnemonicHDChain();
    auto ufvkId = m_wallet->GetUFVKIdForAddress(uaddr);
    if (ufvkId.has_value()) {
        // Look through the UFVKs that we have generated, and confirm that the
        // seed fingerprint for the key we find for the ufvkId corresponds to
        // the wallet's mnemonic seed.
        for (const auto& [k, v] : m_wallet->mapUnifiedAccountKeys) {
            if (v == ufvkId.value() && hdChain.has_value() && k.first == hdChain.value().GetSeedFingerprint()) {
                return PaymentAddressSource::MnemonicHDSeed;
            }
        }
        return PaymentAddressSource::ImportedWatchOnly;
    } else {
        return PaymentAddressSource::AddressNotFound;
    }
}

// GetViewingKeyForPaymentAddress

std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const CKeyID &zaddr) const
{
    return std::nullopt;
}
std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const CScriptID &zaddr) const
{
    return std::nullopt;
}

// GetViewingKeyForPaymentAddress visitor

std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const libzcash::SproutPaymentAddress &zaddr) const
{
    libzcash::SproutViewingKey vk;
    if (!m_wallet->GetSproutViewingKey(zaddr, vk)) {
        libzcash::SproutSpendingKey k;
        if (!m_wallet->GetSproutSpendingKey(zaddr, k)) {
            return std::nullopt;
        }
        vk = k.viewing_key();
    }
    return libzcash::ViewingKey(vk);
}
std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const libzcash::SaplingPaymentAddress &zaddr) const
{
    libzcash::SaplingIncomingViewingKey ivk;
    libzcash::SaplingExtendedFullViewingKey extfvk;

    if (m_wallet->GetSaplingIncomingViewingKey(zaddr, ivk) &&
        m_wallet->GetSaplingFullViewingKey(ivk, extfvk))
    {
        return libzcash::ViewingKey(extfvk);
    } else {
        return std::nullopt;
    }
}
std::optional<libzcash::ViewingKey> GetViewingKeyForPaymentAddress::operator()(
    const libzcash::UnifiedAddress &uaddr) const
{
    auto zufvk = m_wallet->GetUFVKForAddress(uaddr);
    if (!zufvk.has_value()) return std::nullopt;
    return zufvk.value().ToFullViewingKey();
}

// AddViewingKeyToWallet

KeyAddResult AddViewingKeyToWallet::operator()(const libzcash::SproutViewingKey &vkey) const {
    auto addr = vkey.address();

    if (m_wallet->HaveSproutSpendingKey(addr)) {
        return SpendingKeyExists;
    } else if (m_wallet->HaveSproutViewingKey(addr)) {
        return KeyAlreadyExists;
    } else if (m_wallet->AddSproutViewingKey(vkey)) {
        return KeyAdded;
    } else {
        return KeyNotAdded;
    }
}
KeyAddResult AddViewingKeyToWallet::operator()(const libzcash::SaplingExtendedFullViewingKey &extfvk) const {
    if (m_wallet->HaveSaplingSpendingKey(extfvk)) {
        return SpendingKeyExists;
    }
    // A key without its address is not there yet (a failed write): it is completed, and is new to the caller's rescan.
    const bool held = m_wallet->HaveSaplingFullViewingKey(extfvk.ToIncomingViewingKey());
    if (held && (!addDefaultAddress || m_wallet->HoldsSaplingAddress(extfvk.ToIncomingViewingKey(), extfvk.DefaultAddress()))) {
        return KeyAlreadyExists;
    }
    if ((held || m_wallet->AddSaplingFullViewingKey(extfvk)) &&
            (!addDefaultAddress || m_wallet->AddSaplingPaymentAddress(extfvk.ToIncomingViewingKey(), extfvk.DefaultAddress()))) {
        return KeyAdded;
    } else {
        return KeyNotAdded;
    }
}
KeyAddResult AddViewingKeyToWallet::operator()(const libzcash::UnifiedFullViewingKey& no) const {
    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unified full viewing key import is not yet supported.");
}

// AddSpendingKeyToWallet

KeyAddResult AddSpendingKeyToWallet::operator()(const libzcash::SproutSpendingKey &sk) const {
    auto addr = sk.address();
    KeyIO keyIO(Params());
    if (log){
        LogPrint("zrpc", "Importing zaddr %s...\n", keyIO.EncodePaymentAddress(addr));
    }
    if (m_wallet->HaveSproutSpendingKey(addr)) {
        return KeyAlreadyExists;
    } else if (m_wallet-> AddSproutZKey(sk)) {
        m_wallet->mapSproutZKeyMetadata[addr].nCreateTime = nTime;
        return KeyAdded;
    } else {
        return KeyNotAdded;
    }
}
KeyAddResult AddSpendingKeyToWallet::operator()(const libzcash::SaplingExtendedSpendingKey &sk) const {
    auto extfvk = sk.ToXFVK();
    auto ivk = extfvk.ToIncomingViewingKey();
    auto addr = extfvk.DefaultAddress();
    KeyIO keyIO(Params());
    if (log){
        LogPrint("zrpc", "Importing zaddr %s...\n", keyIO.EncodePaymentAddress(addr));
    }
    // Don't throw error in case a key is already there
    // A key without its address is not there yet (a failed write): it is completed, and is new to the caller's rescan.
    const bool held = m_wallet->HaveSaplingSpendingKey(extfvk);
    if (held && (!addDefaultAddress || m_wallet->HoldsSaplingAddress(ivk, addr))) {
        return KeyAlreadyExists;
    } else {
        if (!(
            (held || m_wallet->AddSaplingZKey(sk)) &&
            (!addDefaultAddress || m_wallet->AddSaplingPaymentAddress(ivk, addr))
        )) {
            return KeyNotAdded;
        }

        // Sapling addresses can't have been used in transactions prior to activation.
        if (params.vUpgrades[Consensus::UPGRADE_SAPLING].nActivationHeight == Consensus::NetworkUpgrade::ALWAYS_ACTIVE) {
            m_wallet->mapSaplingZKeyMetadata[ivk].nCreateTime = nTime;
        } else {
            // 154051200 seconds from epoch is Friday, 26 October 2018 00:00:00 GMT - definitely before Sapling activates
            m_wallet->mapSaplingZKeyMetadata[ivk].nCreateTime = std::max((int64_t) 154051200, nTime);
        }
        if (hdKeypath.has_value()) {
            m_wallet->mapSaplingZKeyMetadata[ivk].hdKeypath = hdKeypath.value();
        }
        if (seedFpStr.has_value()) {
            uint256 seedFp;
            seedFp.SetHex(seedFpStr.value());
            m_wallet->mapSaplingZKeyMetadata[ivk].seedFp = seedFp;
        }
        return KeyAdded;
    }
}

// UFVKForReceiver :: (CWallet&, Receiver) -> std::optional<ZcashdUnifiedFullViewingKey>

std::optional<libzcash::ZcashdUnifiedFullViewingKey> UFVKForReceiver::operator()(const libzcash::OrchardRawAddress& orchardAddr) const {
    auto ufvkMeta = wallet.GetUFVKMetadataForReceiver(orchardAddr);
    if (ufvkMeta.has_value()) {
        auto ufvkid = ufvkMeta.value().GetUFVKId();
        auto ufvk = wallet.GetUnifiedFullViewingKey(ufvkid);
        // If we have UFVK metadata, `GetUnifiedFullViewingKey` should always
        // return a non-nullopt value, and since we obtained that metadata by
        // lookup from an Orchard address, it should have a Orchard key component.
        assert(ufvk.has_value() && ufvk.value().GetOrchardKey().has_value());
        return ufvk.value();
    } else {
        return std::nullopt;
    }
}
std::optional<libzcash::ZcashdUnifiedFullViewingKey> UFVKForReceiver::operator()(const libzcash::SaplingPaymentAddress& saplingAddr) const {
    auto ufvkMeta = wallet.GetUFVKMetadataForReceiver(saplingAddr);
    if (ufvkMeta.has_value()) {
        auto ufvkid = ufvkMeta.value().GetUFVKId();
        auto ufvk = wallet.GetUnifiedFullViewingKey(ufvkid);
        // If we have UFVK metadata, `GetUnifiedFullViewingKey` should always
        // return a non-nullopt value, and since we obtained that metadata by
        // lookup from as Sapling address, it should have a Sapling key component.
        assert(ufvk.has_value() && ufvk.value().GetSaplingKey().has_value());
        return ufvk.value();
    } else {
        return std::nullopt;
    }
}
std::optional<libzcash::ZcashdUnifiedFullViewingKey> UFVKForReceiver::operator()(const CScriptID& scriptId) const {
    // We do not currently generate unified addresses containing P2SH components,
    // so there's nothing to look up here.
    return std::nullopt;
}
std::optional<libzcash::ZcashdUnifiedFullViewingKey> UFVKForReceiver::operator()(const CKeyID& keyId) const {
    auto ufvkMeta = wallet.GetUFVKMetadataForReceiver(keyId);
    if (ufvkMeta.has_value()) {
        auto ufvkid = ufvkMeta.value().GetUFVKId();
        auto ufvk = wallet.GetUnifiedFullViewingKey(ufvkid);
        assert(ufvk.has_value() && ufvk.value().GetTransparentKey().has_value());
        return ufvk.value();
    } else {
        return std::nullopt;
    }
}
std::optional<libzcash::ZcashdUnifiedFullViewingKey> UFVKForReceiver::operator()(const libzcash::UnknownReceiver& receiver) const {
    return std::nullopt;
}

// UnifiedAddressForReceiver :: (CWallet&, Receiver) -> std::optional<UnifiedAddress>

std::optional<libzcash::UnifiedAddress> UnifiedAddressForReceiver::operator()(
        const libzcash::OrchardRawAddress& orchardAddr) const {
    auto ufvkMeta = wallet.GetUFVKMetadataForReceiver(orchardAddr);
    if (ufvkMeta.has_value()) {
        auto ufvkid = ufvkMeta.value().GetUFVKId();
        auto ufvk = wallet.GetUnifiedFullViewingKey(ufvkid);
        assert(ufvk.has_value());

        // If the wallet is missing metadata at this UFVK id, it is probably
        // corrupt and the node should shut down.
        const auto& metadata = wallet.mapUfvkAddressMetadata.at(ufvkid);
        auto orchardKey = ufvk.value().GetOrchardKey();
        if (orchardKey.has_value()) {
            auto j = orchardKey.value().ToIncomingViewingKey().DecryptDiversifier(orchardAddr);
            if (j.has_value()) {
                auto receivers = metadata.GetReceivers(j.value());
                if (receivers.has_value()) {
                    auto addr = ufvk.value().Address(j.value(), receivers.value());
                    auto addrPtr = std::get_if<std::pair<UnifiedAddress, diversifier_index_t>>(&addr);
                    if (addrPtr != nullptr) {
                        return addrPtr->first;
                    }
                }
            }
        }
    }
    return std::nullopt;
}

std::optional<libzcash::UnifiedAddress> UnifiedAddressForReceiver::operator()(const libzcash::SaplingPaymentAddress& saplingAddr) const {
    auto ufvkMeta = wallet.GetUFVKMetadataForReceiver(saplingAddr);
    if (ufvkMeta.has_value()) {
        auto ufvkid = ufvkMeta.value().GetUFVKId();
        auto ufvk = wallet.GetUnifiedFullViewingKey(ufvkid);
        assert(ufvk.has_value());

        // If the wallet is missing metadata at this UFVK id, it is probably
        // corrupt and the node should shut down.
        const auto& metadata = wallet.mapUfvkAddressMetadata.at(ufvkid);
        auto saplingKey = ufvk.value().GetSaplingKey();
        if (saplingKey.has_value()) {
            auto j = saplingKey.value().DecryptDiversifier(saplingAddr);
            if (j.has_value()) {
                auto receivers = metadata.GetReceivers(j.value().first);
                // Only return a unified address for external addresses
                if (receivers.has_value() && j.value().second) {
                    auto addr = ufvk.value().Address(j.value().first, receivers.value());
                    auto addrPtr = std::get_if<std::pair<UnifiedAddress, diversifier_index_t>>(&addr);
                    if (addrPtr != nullptr) {
                        return addrPtr->first;
                    }
                }
            }
        }
    }
    return std::nullopt;
}
std::optional<libzcash::UnifiedAddress> UnifiedAddressForReceiver::operator()(const CScriptID& scriptId) const {
    // We do not currently generate unified addresses containing P2SH components,
    // so there's nothing to look up here.
    return std::nullopt;
}
std::optional<libzcash::UnifiedAddress> UnifiedAddressForReceiver::operator()(const CKeyID& keyId) const {
    auto ufvkMeta = wallet.GetUFVKMetadataForReceiver(keyId);
    if (ufvkMeta.has_value()) {
        auto ufvkid = ufvkMeta.value().GetUFVKId();
        diversifier_index_t j = ufvkMeta.value().GetDiversifierIndex();
        auto ufvk = wallet.GetUnifiedFullViewingKey(ufvkid);
        if (!(ufvk.has_value() && ufvk.value().GetTransparentKey().has_value())) {
            throw std::runtime_error("CWallet::UnifiedAddressForReceiver(): UFVK has no P2PKH key part.");
        }

        // If the wallet is missing metadata at this UFVK id, it is probably
        // corrupt and the node should shut down.
        const auto& metadata = wallet.mapUfvkAddressMetadata.at(ufvkid);

        // Find the set of receivers at the diversifier index. If we do not
        // know the receiver types for the address produced at this
        // diversifier, we cannot reconstruct the address.
        auto receivers = metadata.GetReceivers(j);
        if (receivers.has_value()) {
            auto addr = ufvk.value().Address(j, receivers.value());
            auto addrPtr = std::get_if<std::pair<UnifiedAddress, diversifier_index_t>>(&addr);
            if (addrPtr != nullptr) {
                return addrPtr->first;
            }
        }
    }

    return std::nullopt;
}
std::optional<libzcash::UnifiedAddress> UnifiedAddressForReceiver::operator()(const libzcash::UnknownReceiver& receiver) const {
    return std::nullopt;
}

PrivacyPolicy PrivacyPolicyMeet(PrivacyPolicy a, PrivacyPolicy b)
{
    switch (a) {
        case PrivacyPolicy::FullPrivacy:
            return b;
        case PrivacyPolicy::AllowRevealedAmounts:
            switch (b) {
                case PrivacyPolicy::FullPrivacy:
                    return a;
                default: return b;
            };
        case PrivacyPolicy::AllowRevealedRecipients:
            switch (b) {
                case PrivacyPolicy::FullPrivacy:
                case PrivacyPolicy::AllowRevealedAmounts:
                    return a;
                case PrivacyPolicy::AllowRevealedSenders:
                    return PrivacyPolicy::AllowFullyTransparent;
                case PrivacyPolicy::AllowLinkingAccountAddresses:
                    return PrivacyPolicy::NoPrivacy;
                default: return b;
            };
        case PrivacyPolicy::AllowRevealedSenders:
            switch (b) {
                case PrivacyPolicy::FullPrivacy:
                case PrivacyPolicy::AllowRevealedAmounts:
                    return a;
                case PrivacyPolicy::AllowRevealedRecipients:
                    return PrivacyPolicy::AllowFullyTransparent;
                default: return b;
            };
        case PrivacyPolicy::AllowFullyTransparent:
            switch (b) {
                case PrivacyPolicy::FullPrivacy:
                case PrivacyPolicy::AllowRevealedAmounts:
                case PrivacyPolicy::AllowRevealedRecipients:
                case PrivacyPolicy::AllowRevealedSenders:
                    return a;
                case PrivacyPolicy::AllowLinkingAccountAddresses:
                    return PrivacyPolicy::NoPrivacy;
                default: return b;
            };
        case PrivacyPolicy::AllowLinkingAccountAddresses:
            switch (b) {
                case PrivacyPolicy::FullPrivacy:
                case PrivacyPolicy::AllowRevealedAmounts:
                case PrivacyPolicy::AllowRevealedSenders:
                    return a;
                case PrivacyPolicy::AllowRevealedRecipients:
                case PrivacyPolicy::AllowFullyTransparent:
                    return PrivacyPolicy::NoPrivacy;
                default: return b;
            };
        case PrivacyPolicy::NoPrivacy:
            return a;
        default: assert(false);
    }
}

std::optional<TransactionStrategy> TransactionStrategy::FromString(std::string privacyPolicy) {
    TransactionStrategy strategy;

    if (privacyPolicy == "FullPrivacy") {
        strategy.requestedLevel = PrivacyPolicy::FullPrivacy;
    } else if (privacyPolicy == "AllowRevealedAmounts") {
        strategy.requestedLevel = PrivacyPolicy::AllowRevealedAmounts;
    } else if (privacyPolicy == "AllowRevealedRecipients") {
        strategy.requestedLevel = PrivacyPolicy::AllowRevealedRecipients;
    } else if (privacyPolicy == "AllowRevealedSenders") {
        strategy.requestedLevel = PrivacyPolicy::AllowRevealedSenders;
    } else if (privacyPolicy == "AllowFullyTransparent") {
        strategy.requestedLevel = PrivacyPolicy::AllowFullyTransparent;
    } else if (privacyPolicy == "AllowLinkingAccountAddresses") {
        strategy.requestedLevel = PrivacyPolicy::AllowLinkingAccountAddresses;
    } else if (privacyPolicy == "NoPrivacy") {
        strategy.requestedLevel = PrivacyPolicy::NoPrivacy;
    } else {
        // Unknown privacy policy.
        return std::nullopt;
    }

    return strategy;
}

std::string TransactionStrategy::ToString(PrivacyPolicy policy) {
    switch (policy) {
        case PrivacyPolicy::FullPrivacy:
            return "FullPrivacy";
        case PrivacyPolicy::AllowRevealedAmounts:
            return "AllowRevealedAmounts";
        case PrivacyPolicy::AllowRevealedRecipients:
            return "AllowRevealedRecipients";
        case PrivacyPolicy::AllowRevealedSenders:
            return "AllowRevealedSenders";
        case PrivacyPolicy::AllowFullyTransparent:
            return "AllowFullyTransparent";
        case PrivacyPolicy::AllowLinkingAccountAddresses:
            return "AllowLinkingAccountAddresses";
        case PrivacyPolicy::NoPrivacy:
            return "NoPrivacy";
        default:
            assert(false);
    }
}

bool TransactionStrategy::AllowRevealedAmounts() const {
    return IsCompatibleWith(PrivacyPolicy::AllowRevealedAmounts);
}

bool TransactionStrategy::AllowRevealedRecipients() const {
    return IsCompatibleWith(PrivacyPolicy::AllowRevealedRecipients);
}

bool TransactionStrategy::AllowRevealedSenders() const {
    return IsCompatibleWith(PrivacyPolicy::AllowRevealedSenders);
}

bool TransactionStrategy::AllowFullyTransparent() const {
    return IsCompatibleWith(PrivacyPolicy::AllowFullyTransparent);
}

bool TransactionStrategy::AllowLinkingAccountAddresses() const {
    return IsCompatibleWith(PrivacyPolicy::AllowLinkingAccountAddresses);
}

bool TransactionStrategy::IsCompatibleWith(PrivacyPolicy policy) const {
    return requestedLevel == PrivacyPolicyMeet(requestedLevel, policy);
}

UnifiedAccountSpendingPolicy
TransactionStrategy::PermittedAccountSpendingPolicy() const {
    if (!AllowRevealedSenders())
        return UnifiedAccountSpendingPolicy::ShieldedOnly;
    if (AllowLinkingAccountAddresses())
        return UnifiedAccountSpendingPolicy::AnyAddresses;
    else
        return UnifiedAccountSpendingPolicy::ShieldedWithSingleTransparentAddress;
}

bool ZTXOSelector::SelectsTransparent() const {
    return examine(this->pattern, match {
        [](const CKeyID& keyId) { return true; },
        [](const CScriptID& scriptId) { return true; },
        [](const libzcash::SproutPaymentAddress& addr) { return false; },
        [](const libzcash::SproutViewingKey& vk) { return false; },
        [](const libzcash::SaplingPaymentAddress& addr) { return false; },
        [](const libzcash::SaplingExtendedFullViewingKey& vk) { return false; },
        [](const libzcash::UnifiedAddress& ua) {
            return ua.GetP2PKHReceiver().has_value() || ua.GetP2SHReceiver().has_value();
        },
        [](const libzcash::UnifiedFullViewingKey& ufvk) { return ufvk.GetTransparentKey().has_value(); },
        [](const AccountZTXOPattern& acct) { return acct.IncludesP2PKH() || acct.IncludesP2SH(); }
    });
}
bool ZTXOSelector::SelectsSprout() const {
    return transparentCoinbasePolicy != TransparentCoinbasePolicy::Require && examine(this->pattern, match {
        [](const libzcash::SproutViewingKey& addr) { return true; },
        [](const libzcash::SproutPaymentAddress& extfvk) { return true; },
        [](const auto& addr) { return false; }
    });
}
bool ZTXOSelector::SelectsSapling() const {
    return transparentCoinbasePolicy != TransparentCoinbasePolicy::Require && examine(this->pattern, match {
        [](const libzcash::SaplingPaymentAddress& addr) { return true; },
        [](const libzcash::SaplingExtendedSpendingKey& extfvk) { return true; },
        [](const libzcash::UnifiedAddress& ua) { return ua.GetSaplingReceiver().has_value(); },
        [](const libzcash::UnifiedFullViewingKey& ufvk) { return ufvk.GetSaplingKey().has_value(); },
        [](const AccountZTXOPattern& acct) { return acct.IncludesSapling(); },
        [](const auto& addr) { return false; }
    });
}
bool ZTXOSelector::SelectsOrchard() const {
    return transparentCoinbasePolicy != TransparentCoinbasePolicy::Require && examine(this->pattern, match {
        [](const libzcash::UnifiedAddress& ua) { return ua.GetOrchardReceiver().has_value(); },
        [](const libzcash::UnifiedFullViewingKey& ufvk) { return ufvk.GetOrchardKey().has_value(); },
        [](const AccountZTXOPattern& acct) { return acct.IncludesOrchard(); },
        [](const auto& addr) { return false; }
    });
}

void SpendableInputs::LimitTransparentUtxos(size_t maxUtxoCount)
{
    while (utxos.size() > maxUtxoCount) {
        utxos.pop_back();
    }
}

bool SpendableInputs::LimitToAmount(
    const CAmount amountRequired,
    const CAmount dustThreshold,
    const std::set<OutputPool>& recipientPools)
{
    // dustThreshold cannot be zero because it is no longer configured via `-minrelaytxfee`.
    assert(amountRequired >= 0 && dustThreshold > 0);
    // Calling this method twice is a programming error.
    assert(!limited);

    CAmount totalSelected{0};
    auto haveSufficientFunds = [&]() {
        // if the total would result in change below the dust threshold,
        // we do not yet have sufficient funds
        return totalSelected == amountRequired || totalSelected - amountRequired > dustThreshold;
    };
    auto wouldSuffice = [&](CAmount extra) {
        auto totalWithExtra = totalSelected + extra;
        return totalWithExtra == amountRequired || totalWithExtra - amountRequired > dustThreshold;
    };

    if (recipientPools.count(OutputPool::Orchard)) {
        // We cannot select Sprout notes with Orchard recipients.
        sproutNoteEntries.clear();
    } else {
        // Select Sprout notes for spending first - if possible, we want users to
        // spend any notes that they still have in the Sprout pool.
        std::sort(sproutNoteEntries.begin(), sproutNoteEntries.end(),
            [](SproutNoteEntry i, SproutNoteEntry j) -> bool {
                return i.note.value() > j.note.value();
            });
        auto sproutIt = sproutNoteEntries.begin();
        while (sproutIt != sproutNoteEntries.end() && !haveSufficientFunds()) {
            totalSelected += sproutIt->note.value();
            ++sproutIt;
        }
        sproutNoteEntries.erase(sproutIt, sproutNoteEntries.end());
    }

    // Check what input pools we have available.
    CAmount availableTransparent = std::accumulate(
        utxos.begin(), utxos.end(), CAmount(0), [](CAmount acc, const COutput& utxo) {
            return acc + utxo.Value();
        });
    CAmount availableSapling = std::accumulate(
        saplingNoteEntries.begin(),
        saplingNoteEntries.end(),
        CAmount(0),
        [](CAmount acc, const SaplingNoteEntry& entry) {
            return acc + entry.note.value();
        });
    CAmount availableOrchard = std::accumulate(
        orchardNoteMetadata.begin(),
        orchardNoteMetadata.end(),
        CAmount(0),
        [](CAmount acc, const OrchardNoteMetadata& entry) {
            return acc + entry.GetNoteValue();
        });
    assert(availableTransparent >= 0);
    assert(availableSapling >= 0);
    assert(availableOrchard >= 0);
    bool haveTransparent = availableTransparent > 0;
    bool haveSapling = availableSapling > 0;
    bool haveOrchard = availableOrchard > 0;
    std::set<OutputPool> available;
    if (haveTransparent) {
        available.insert(OutputPool::Transparent);
    }
    if (haveSapling) {
        available.insert(OutputPool::Sapling);
    }
    if (haveOrchard) {
        available.insert(OutputPool::Orchard);
    }

    // Now determine the order in which to select the remaining notes and coins.
    // We do this in a way that minimizes information leakage while moving funds
    // into the shielded pool where possible. The rules below follow several
    // general principles:
    //
    // - If we have sufficient funds in a single shielded pool, we prefer to
    //   select funds from that pool (especially if the pool matches a recipient
    //   pool).
    // - If we don't have sufficient funds in a single shielded pool, we prefer
    //   to select funds from older shielded pools first, to generally migrate
    //   funds towards newer shielded pools. We do not perform opportunistic
    //   migration however (at this time).
    // - If we have transparent recipients, we prefer to select funds across all
    //   shielded pools before the transparent pool. The address and amount for
    //   these recipients is necessarily revealed, but we can hide the sender.
    // - If we don't have sufficient funds in shielded pools and are required to
    //   select transparent coins, we always select all transparent coins first.
    //   Given that the transaction will necessarily reveal sender information,
    //   we use it to opportunistically shield transparent coins.
    //
    // In the following table:
    // - "Available" denotes the pools in which we have selectable notes.
    // - "Recipients" lists the pools in which we are required to create outputs.
    // - "Order" is a comma-separated list of pool selection orders. The order
    //   used is the first order in the list that can select sufficient funds.
    // - T: transparent pool
    // - S: Sapling pool
    // - O: Orchard pool
    //
    // Available | Recipients | Order  | Rationale
    // ----------|------------|--------|----------
    //    T      |    ***     |  T     | N/A
    //     S     |    ***     |  S     | N/A
    //      O    |    ***     |  O     | N/A
    //    TS     |    T       |  S, TS | Hide sender,    opportunistic shielding
    //    TS     |     S      |  S, TS | Fully shielded, opportunistic shielding
    //    TS     |      O     |  S, TS | Hide sender,    opportunistic shielding
    //    TS     |    TS      |  S, TS | Hide sender,    opportunistic shielding
    //    TS     |    T O     |  S, TS | Hide sender,    opportunistic shielding
    //    TS     |     SO     |  S, TS | Hide sender,    opportunistic shielding
    //    TS     |    TSO     |  S, TS | Hide sender,    opportunistic shielding
    //    T O    |    T       |  O, TO | Hide sender,    opportunistic shielding
    //    T O    |     S      |  O, TO | Hide sender,    opportunistic shielding
    //    T O    |      O     |  O, TO | Fully shielded, opportunistic shielding
    //    T O    |    TS      |  O, TO | Hide sender,    opportunistic shielding
    //    T O    |    T O     |  O, TO | Hide sender,    opportunistic shielding
    //    T O    |     SO     |  O, TO | Hide sender,    opportunistic shielding
    //    T O    |    TSO     |  O, TO | Hide sender,    opportunistic shielding
    //     SO    |    T       |  O, SO | Fewer pools,    opportunistic migration
    //     SO    |     S      |  S, SO | Fully shielded
    //     SO    |      O     |  O, SO | Fully shielded, opportunistic migration
    //     SO    |    TS      |  S, SO | Fewer pools
    //     SO    |    T O     |  O, SO | Fewer pools,    opportunistic migration
    //     SO    |     SO     |  S, SO | Opportunistic migration
    //     SO    |    TSO     |  S, SO | Opportunistic migration
    //    TSO    |    T       |  O, SO, TSO | Fewer pools,             hide sender, opportunistic shielding
    //    TSO    |     S      |  S, SO, TSO | Fully shielded,          hide sender, opportunistic shielding
    //    TSO    |      O     |  O, SO, TSO | Fully shielded,          hide sender, opportunistic shielding
    //    TSO    |    TS      |  S, SO, TSO | Fewer pools,             hide sender, opportunistic shielding
    //    TSO    |    T O     |  O, SO, TSO | Fewer pools,             hide sender, opportunistic shielding
    //    TSO    |     SO     |  S, SO, TSO | Opportunistic migration, hide sender, opportunistic shielding
    //    TSO    |    TSO     |  S, SO, TSO | Opportunistic migration, hide sender, opportunistic shielding
    std::vector<OutputPool> selectionOrder;
    bool opportunisticShielding = false;
    if (available.size() <= 1) {
        // We have at most one input pool, so we don't need selection logic.
        selectionOrder.assign(available.begin(), available.end());
    } else if (
        recipientPools == std::set({OutputPool::Orchard}) &&
        wouldSuffice(availableOrchard))
    {
        // Fully shielded.
        selectionOrder = {
            OutputPool::Orchard,
        };
    } else if (
        recipientPools.count(OutputPool::Transparent) &&
        !recipientPools.count(OutputPool::Sapling) &&
        wouldSuffice(availableOrchard))
    {
        // Fewer pools.
        selectionOrder = {
            OutputPool::Orchard,
        };
    } else if (wouldSuffice(availableSapling + availableOrchard)) {
        // Hide sender.
        // This case also handles two other cases:
        // - Fully shielded (recipientPools == S && wouldSuffice(S))
        // - Fewer pools    (S in recipientPools && O not in recipientPools && wouldSuffice(S))
        selectionOrder = {
            OutputPool::Sapling,
            OutputPool::Orchard,
        };
    } else {
        // Opportunistic shielding.
        selectionOrder = {
            OutputPool::Transparent,
            OutputPool::Sapling,
            OutputPool::Orchard,
        };
        opportunisticShielding = true;
    }

    // Erase all notes and coins from pools that aren’t used in selection.
    for (auto pool : available) {
        bool poolIsPresent = false;
        for (auto entry : selectionOrder) {
            poolIsPresent |= entry == pool;
        }
        if (!poolIsPresent) {
            switch (pool) {
                case OutputPool::Transparent:
                    utxos.clear();
                    break;
                case OutputPool::Sapling:
                    saplingNoteEntries.clear();
                    break;
                case OutputPool::Orchard:
                    orchardNoteMetadata.clear();
                    break;
            }
        }
    }

    // Finally, select the remaining notes and coins based on this order.
    for (auto pool : selectionOrder) {
        switch (pool) {
            case OutputPool::Transparent:
            {
                std::sort(utxos.begin(), utxos.end(),
                    [](COutput i, COutput j) -> bool {
                        return i.Value() > j.Value();
                    });
                if (opportunisticShielding) {
                    // Select all transparent coins.
                    totalSelected += availableTransparent;
                } else {
                    // Only select as many as we need.
                    auto utxoIt = utxos.begin();
                    while (utxoIt != utxos.end() && !haveSufficientFunds()) {
                        totalSelected += utxoIt->Value();
                        ++utxoIt;
                    }
                    utxos.erase(utxoIt, utxos.end());
                }
                break;
            }

            case OutputPool::Sapling:
            {
                std::sort(saplingNoteEntries.begin(), saplingNoteEntries.end(),
                    [](SaplingNoteEntry i, SaplingNoteEntry j) -> bool {
                        return i.note.value() > j.note.value();
                    });
                auto saplingIt = saplingNoteEntries.begin();
                while (saplingIt != saplingNoteEntries.end() && !haveSufficientFunds()) {
                    totalSelected += saplingIt->note.value();
                    ++saplingIt;
                }
                saplingNoteEntries.erase(saplingIt, saplingNoteEntries.end());
                break;
            }

            case OutputPool::Orchard:
            {
                std::sort(orchardNoteMetadata.begin(), orchardNoteMetadata.end(),
                    [](OrchardNoteMetadata i, OrchardNoteMetadata j) -> bool {
                        return i.GetNoteValue() > j.GetNoteValue();
                    });
                auto orchardIt = orchardNoteMetadata.begin();
                while (orchardIt != orchardNoteMetadata.end() && !haveSufficientFunds()) {
                    totalSelected += orchardIt->GetNoteValue();
                    ++orchardIt;
                }
                orchardNoteMetadata.erase(orchardIt, orchardNoteMetadata.end());
                break;
            }
        }
    }

    limited = true;
    return haveSufficientFunds();
}

bool SpendableInputs::HasTransparentCoinbase() const {
    for (const auto& out : utxos) {
        if (out.fIsCoinbase) {
            return true;
        }
    }

    return false;
}

void SpendableInputs::LogInputs(const AsyncRPCOperationId& id) const {
    for (const auto& utxo : utxos) {
        LogPrint("zrpcunsafe", "%s: found unspent transparent UTXO (txid=%s, index=%d, amount=%s, isCoinbase=%s)\n",
            id,
            utxo.tx->GetHash().ToString(),
            utxo.i,
            FormatMoney(utxo.Value()),
            utxo.fIsCoinbase);
    }

    for (const auto& entry : sproutNoteEntries) {
        LogPrint("zrpcunsafe", "%s: found unspent Sprout note (txid=%s, vJoinSplit=%d, jsoutindex=%d, amount=%s, memo=%s)\n",
            id,
            entry.jsop.hash.ToString().substr(0, 10),
            entry.jsop.js,
            int(entry.jsop.n),  // uint8_t
            FormatMoney(entry.note.value()),
            HexStr(Memo::ToBytes(entry.memo)).substr(0, 10));
    }

    for (const auto& entry : saplingNoteEntries) {
        LogPrint("zrpcunsafe", "%s: found unspent Sapling note (txid=%s, vShieldedSpend=%d, amount=%s, memo=%s)\n",
            id,
            entry.op.hash.ToString().substr(0, 10),
            entry.op.n,
            FormatMoney(entry.note.value()),
            HexStr(Memo::ToBytes(entry.memo)).substr(0, 10));
    }

    for (const auto& entry : orchardNoteMetadata) {
        LogPrint("zrpcunsafe", "%s: found unspent Orchard note (txid=%s, vActionsOrchard=%d, amount=%s, memo=%s)\n",
            id,
            entry.GetOutPoint().hash.ToString().substr(0, 10),
            entry.GetOutPoint().n,
            FormatMoney(entry.GetNoteValue()),
            HexStr(Memo::ToBytes(entry.GetMemo())).substr(0, 10));
    }
}

// Does the payload of `tx` give output n YED? yellowback::PayloadYedOutputs, the one list the Yellowback wallet layer's
// stage (ii) pre-lock (YellowbackWallet::PreLock) also reads: for a transaction the index has not judged yet
// (yellowback::IndexJudged: unconfirmed, its block not judged, or any transaction while the index is unhealthy) and
// wherever Yellowback is not live.
static bool AssignedByYellowbackPayload(const CTransaction& tx, uint32_t n)
{
    return yellowback::PayloadYedOutputs(tx).count(n) != 0;
}

std::string YellowbackInputRefusal(const std::vector<COutPoint>& inputs, bool strict, std::vector<COutPoint>* refusedOut)
{
    if (refusedOut) refusedOut->clear();
    yellowback::YellowbackWallet* yw = yellowback::g_yellowbackWallet;
    if (!yw && pwalletMain && !inputs.empty()) {
        // beta2 item 9: where Yellowback is not live (no attestor set configured) there is no index and no YED coin
        // lock; what each input's own payload assigns (no index needed) still keeps it out of every coin-selecting
        // send. This rests on the outputs, not on the wallet's "yedheld" mark, which a seed restore, an imported key
        // or a wallet that never saw Yellowback live does not carry. Burning it takes a second, explicit act: a raw
        // transaction that names the outpoint.
        std::vector<COutPoint> refused;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            for (const COutPoint& o : inputs) {
                std::map<uint256, CWalletTx>::const_iterator it = pwalletMain->mapWallet.find(o.hash);
                if (it != pwalletMain->mapWallet.end() && AssignedByYellowbackPayload(it->second, o.n)) refused.push_back(o);
            }
        }
        if (refused.empty()) return "";
        if (refusedOut) *refusedOut = refused;
        std::string list;
        for (const COutPoint& o : refused) list += (list.empty() ? "" : ", ") + o.hash.GetHex() + ":" + std::to_string(o.n);
        return "refusing to spend an output that may carry YED as plain YEC while Yellowback is not live: " + list +
               " (its transaction's payload may give it YED, which would burn; to spend it deliberately, name the outpoint in"
               " a raw transaction)";
    }
    if (!yw || !yw->Index() || inputs.empty()) return "";
    yellowback::YellowbackIndex& index = *yw->Index();
    CWallet& wallet = *yw->Wallet();
    std::vector<COutPoint> refused, pending;
    {
        LOCK2(cs_main, wallet.cs_wallet);      // lock order (N25; 6.x): cs_main, cs_wallet, then cs_yellowback
        LOCK(index.cs_yellowback);
        const bool healthy = index.IsHealthy();
        if (!healthy && strict) {
            return "refusing to spend as plain YEC while the Yellowback index is unhealthy (" + index.UnhealthyReason() +
                   "): the wallet's YED coin locks cannot be trusted; restart with -reindex-yellowback";
        }
        yellowback::State st(index.View());
        for (const COutPoint& o : inputs) {
            bool yed = false;
            if (healthy) yed = st.GetToken(o).has_value() || st.GetVault(o).has_value();
            if (yed) {
                refused.push_back(o);
                continue;
            }
            // Not judged by the index (unconfirmed, its block not judged yet, or the index unhealthy): what its payload
            // assigns. A transaction the index judged without a TxLog touched no Yellowback state, so none of its outputs
            // is YED, whatever payload it carries (review 3 MEDIUM-1; IndexJudged).
            std::map<uint256, CWalletTx>::const_iterator it = wallet.mapWallet.find(o.hash);
            if (it != wallet.mapWallet.end() && (!healthy || !yellowback::IndexJudged(st, index.GetParams(), it->second)) &&
                AssignedByYellowbackPayload(it->second, o.n)) {
                pending.push_back(o);
            }
        }
    }
    for (const COutPoint& o : inputs) {
        if (std::find(refused.begin(), refused.end(), o) == refused.end() && std::find(pending.begin(), pending.end(), o) == pending.end() &&
            yw->GetCarrier(o).has_value()) {
            refused.push_back(o);
        }
    }
    if (refused.empty() && pending.empty()) return "";
    if (refusedOut) {
        *refusedOut = refused;
        refusedOut->insert(refusedOut->end(), pending.begin(), pending.end());
    }
    auto join = [](const std::vector<COutPoint>& v) {
        std::string list;
        for (const COutPoint& o : v) list += (list.empty() ? "" : ", ") + o.hash.GetHex() + ":" + std::to_string(o.n);
        return list;
    };
    std::string msg;
    if (!refused.empty()) {
        msg = "refusing to spend a Yellowback outpoint as plain YEC: " + join(refused) +
              " (its YED would burn; lock it again with yed_lockcoins)";
    }
    if (!pending.empty()) {
        msg += (msg.empty() ? "" : "; ") + std::string("refusing to spend an output that may carry YED as plain YEC before the Yellowback "
               "index judges its transaction: ") + join(pending) + " (its transaction's payload may give it YED, which would burn;"
               " wait for its block to be judged, or name the outpoint in a raw transaction sent with allowyedburn)";
    }
    return msg;
}
