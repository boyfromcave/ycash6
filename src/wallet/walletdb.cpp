// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/walletdb.h"

#include "consensus/validation.h"
#include "fs.h"
#include "key_io.h"
#include "main.h"
#include "proof_verifier.h"
#include "protocol.h"
#include "serialize.h"
#include "script/standard.h"
#include "sync.h"
#include "util/system.h"
#include "ui_interface.h"
#include "util/time.h"
#include "wallet/wallet.h"
#include "zcash/Proof.hpp"

#include <boost/scoped_ptr.hpp>
#include <boost/thread.hpp>
#include <atomic>
#include <string>

using namespace std;

static uint64_t nAccountingEntryNumber = 0;

static std::atomic<unsigned int> nWalletDBUpdateCounter;

//
// CWalletDB
//

bool CWalletDB::WriteName(const string& strAddress, const string& strName)
{
    nWalletDBUpdateCounter++;
    return Write(make_pair(string("name"), strAddress), strName);
}

bool CWalletDB::EraseName(const string& strAddress)
{
    // This should only be used for sending addresses, never for receiving addresses,
    // receiving addresses must always have an address book entry if they're not change return.
    nWalletDBUpdateCounter++;
    return Erase(make_pair(string("name"), strAddress));
}

bool CWalletDB::WritePurpose(const string& strAddress, const string& strPurpose)
{
    nWalletDBUpdateCounter++;
    return Write(make_pair(string("purpose"), strAddress), strPurpose);
}

bool CWalletDB::ErasePurpose(const string& strPurpose)
{
    nWalletDBUpdateCounter++;
    return Erase(make_pair(string("purpose"), strPurpose));
}

bool CWalletDB::WriteTx(const CWalletTx& wtx)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("tx"), wtx.GetHash()), wtx);
}

bool CWalletDB::EraseTx(uint256 hash)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("tx"), hash));
}

bool CWalletDB::WriteExTx(uint256 hash)
{
    nWalletDBUpdateCounter++;
    // The tombstone payload is empty -- the key itself carries the wtxid.
    return Write(std::make_pair(std::string("extx"), hash), std::string());
}

bool CWalletDB::EraseExTx(uint256 hash)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("extx"), hash));
}

bool CWalletDB::WriteVaultSetSig(const uint256& setId, const COutPoint& prevout, uint8_t role, const uint256& sighash)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("vaultsetsig"), std::make_pair(setId, prevout)), std::make_pair(role, sighash));
}

bool CWalletDB::ReadVaultSetSig(const uint256& setId, const COutPoint& prevout, uint8_t& role, uint256& sighash)
{
    std::pair<uint8_t, uint256> v;
    if (!Read(std::make_pair(std::string("vaultsetsig"), std::make_pair(setId, prevout)), v)) return false;
    role = v.first;
    sighash = v.second;
    return true;
}

bool CWalletDB::ListVaultSetSigs(std::vector<VaultSetSigRecord>& out)
{
    out.clear();
    Dbc* pcursor = GetCursor();
    if (!pcursor)
        return false;
    unsigned int fFlags = DB_SET_RANGE;
    while (true)
    {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        if (fFlags == DB_SET_RANGE)
            ssKey << std::string("vaultsetsig");
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = ReadAtCursor(pcursor, ssKey, ssValue, fFlags);
        fFlags = DB_NEXT;
        if (ret == DB_NOTFOUND)
            break;
        else if (ret != 0)
        {
            pcursor->close();
            return false;
        }
        std::string strType;
        ssKey >> strType;
        if (strType != "vaultsetsig")
            break;
        std::pair<uint256, COutPoint> k;
        std::pair<uint8_t, uint256> v;
        ssKey >> k;
        ssValue >> v;
        VaultSetSigRecord r;
        r.setId = k.first;
        r.prevout = k.second;
        r.role = v.first;
        r.sighash = v.second;
        out.push_back(r);
    }
    pcursor->close();
    return true;
}

bool CWalletDB::WriteVaultSignRestored()
{
    nWalletDBUpdateCounter++;
    return Write(std::string("vaultsignrestored"), (uint8_t)1);
}

bool CWalletDB::ReadVaultSignRestored()
{
    uint8_t v = 0;
    return Read(std::string("vaultsignrestored"), v) && v != 0;
}

bool CWalletDB::EraseVaultSignRestored()
{
    nWalletDBUpdateCounter++;
    return Erase(std::string("vaultsignrestored"));
}

bool CWalletDB::WriteYedHeld()
{
    nWalletDBUpdateCounter++;
    return Write(std::string("yedheld"), (uint8_t)1);
}

bool CWalletDB::WriteVaultBuild(const COutPoint& templ, const CMutableTransaction& mtx)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("vaultbuild"), templ), mtx);
}

bool CWalletDB::EraseVaultBuild(const COutPoint& templ)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("vaultbuild"), templ));
}

bool CWalletDB::WriteVaultPendingKey(const CKeyID& id)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("vaultpendingkey"), id), (uint8_t)1);
}

bool CWalletDB::EraseVaultPendingKey(const CKeyID& id)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("vaultpendingkey"), id));
}

bool CWalletDB::WriteVaultRecipient(const uint256& recipientHash, const CScript& script)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("vaultrecipient"), recipientHash), *(const CScriptBase*)(&script));
}

bool CWalletDB::WriteAtomicSwap(const std::string& swapId, const CAtomicSwapInfo& swapInfo)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("atomicswap"), swapId), swapInfo);
}

bool CWalletDB::ReadAtomicSwap(const std::string& swapId, CAtomicSwapInfo& swapInfo)
{
    return Read(std::make_pair(std::string("atomicswap"), swapId), swapInfo);
}

bool CWalletDB::EraseAtomicSwap(const std::string& swapId)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("atomicswap"), swapId));
}

bool CWalletDB::WriteKey(const CPubKey& vchPubKey, const CPrivKey& vchPrivKey, const CKeyMetadata& keyMeta)
{
    nWalletDBUpdateCounter++;

    if (!Write(std::make_pair(std::string("keymeta"), vchPubKey), keyMeta))   // may be there from a failed attempt
        return false;

    // hash pubkey/privkey to accelerate wallet load
    std::vector<unsigned char> vchKey;
    vchKey.reserve(vchPubKey.size() + vchPrivKey.size());
    vchKey.insert(vchKey.end(), vchPubKey.begin(), vchPubKey.end());
    vchKey.insert(vchKey.end(), vchPrivKey.begin(), vchPrivKey.end());

    return Write(std::make_pair(std::string("key"), vchPubKey), std::make_pair(vchPrivKey, Hash(vchKey.begin(), vchKey.end())), false);
}

bool CWalletDB::WriteCryptedKey(const CPubKey& vchPubKey,
                                const std::vector<unsigned char>& vchCryptedSecret,
                                const CKeyMetadata &keyMeta)
{
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdateCounter++;

    if (!Write(std::make_pair(std::string("keymeta"), vchPubKey),
            keyMeta))
        return false;

    if (!Write(std::make_pair(std::string("ckey"), vchPubKey), vchCryptedSecret, false))
        return false;
    if (fEraseUnencryptedKey)
    {
        Erase(std::make_pair(std::string("key"), vchPubKey));
        Erase(std::make_pair(std::string("wkey"), vchPubKey));
    }
    return true;
}

bool CWalletDB::WritePQKey(const CPQKeyID& id, const CPQKeyRecord& rec)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("pqkey"), id), rec, false);
}

bool CWalletDB::WritePQIssued(uint8_t scheme, uint32_t next)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("pqissued"), scheme), next);
}

bool CWalletDB::WritePQKey2(const CPQKeyID& id, const CPQKey2Record& rec)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("pqkey2"), id), rec, false);
}

bool CWalletDB::WriteCryptedPQKey2(const CPQKeyID& id, const CPQKey2Record& rec)
{
    nWalletDBUpdateCounter++;
    if (!Write(std::make_pair(std::string("cpqkey2"), id), rec, false))
        return false;
    Erase(std::make_pair(std::string("pqkey2"), id));
    return true;
}

bool CWalletDB::WritePQMultisig(const uint256& policyHash, const CPQMultisigRecord& rec)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("pqmultisig"), policyHash), rec);
}

bool CWalletDB::ErasePQMultisig(const uint256& policyHash)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("pqmultisig"), policyHash));
}

bool CWalletDB::WritePQSigCount(const CPQKeyID& id, const CPQSigCountRecord& rec)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("pqsigcount"), id), rec);
}

bool CWalletDB::WriteCryptedPQKey(const CPQKeyID& id, const CPQKeyRecord& rec)
{
    nWalletDBUpdateCounter++;
    if (!Write(std::make_pair(std::string("cpqkey"), id), rec, false))
        return false;
    Erase(std::make_pair(std::string("pqkey"), id));
    return true;
}

bool CWalletDB::WriteCryptedZKey(const libzcash::SproutPaymentAddress & addr,
                                 const libzcash::ReceivingKey &rk,
                                 const std::vector<unsigned char>& vchCryptedSecret,
                                 const CKeyMetadata &keyMeta)
{
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdateCounter++;

    if (!Write(std::make_pair(std::string("zkeymeta"), addr), keyMeta))
        return false;

    if (!Write(std::make_pair(std::string("czkey"), addr), std::make_pair(rk, vchCryptedSecret), false))
        return false;
    if (fEraseUnencryptedKey)
    {
        Erase(std::make_pair(std::string("zkey"), addr));
    }
    return true;
}

bool CWalletDB::WriteCryptedSaplingZKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk,
    const std::vector<unsigned char>& vchCryptedSecret,
    const CKeyMetadata &keyMeta)
{
    const bool fEraseUnencryptedKey = true;
    nWalletDBUpdateCounter++;
    auto ivk = extfvk.ToIncomingViewingKey();

    if (!Write(std::make_pair(std::string("sapzkeymeta"), ivk), keyMeta))
        return false;

    if (!Write(std::make_pair(std::string("csapzkey"), ivk), std::make_pair(extfvk, vchCryptedSecret), false))
        return false;

    if (fEraseUnencryptedKey)
    {
        Erase(std::make_pair(std::string("sapzkey"), ivk));
    }
    return true;
}

bool CWalletDB::WriteMasterKey(unsigned int nID, const CMasterKey& kMasterKey)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("mkey"), nID), kMasterKey, true);
}

bool CWalletDB::WriteZKey(const libzcash::SproutPaymentAddress& addr, const libzcash::SproutSpendingKey& key, const CKeyMetadata &keyMeta)
{
    nWalletDBUpdateCounter++;

    if (!Write(std::make_pair(std::string("zkeymeta"), addr), keyMeta))
        return false;

    // pair is: tuple_key("zkey", paymentaddress) --> secretkey
    return Write(std::make_pair(std::string("zkey"), addr), key, false);
}

bool CWalletDB::WriteSaplingZKey(const libzcash::SaplingIncomingViewingKey &ivk,
                const libzcash::SaplingExtendedSpendingKey &key,
                const CKeyMetadata &keyMeta)
{
    nWalletDBUpdateCounter++;

    if (!Write(std::make_pair(std::string("sapzkeymeta"), ivk), keyMeta))
        return false;

    return Write(std::make_pair(std::string("sapzkey"), ivk), key, false);
}

bool CWalletDB::WriteSaplingPaymentAddress(
    const libzcash::SaplingPaymentAddress &addr,
    const libzcash::SaplingIncomingViewingKey &ivk)
{
    nWalletDBUpdateCounter++;

    return Write(std::make_pair(std::string("sapzaddr"), addr), ivk, false);
}

bool CWalletDB::WriteSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("vkey"), vk), '1');
}

bool CWalletDB::EraseSproutViewingKey(const libzcash::SproutViewingKey &vk)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("vkey"), vk));
}

bool CWalletDB::WriteSaplingExtendedFullViewingKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("sapextfvk"), extfvk), '1');
}

bool CWalletDB::EraseSaplingExtendedFullViewingKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("sapextfvk"), extfvk));
}

//
// Orchard wallet persistence
//

bool CWalletDB::WriteOrchardWitnesses(const OrchardWallet& wallet) {
    nWalletDBUpdateCounter++;
    return Write(
            std::string("orchard_note_commitment_tree"),
            OrchardWalletNoteCommitmentTreeWriter(wallet));
}

//
// Unified address & key storage
//

bool CWalletDB::WriteUnifiedAccountMetadata(const ZcashdUnifiedAccountMetadata& keymeta)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("unifiedaccount"), keymeta), 0x00);
}

bool CWalletDB::WriteUnifiedFullViewingKey(const libzcash::UnifiedFullViewingKey& ufvk)
{
    nWalletDBUpdateCounter++;
    auto ufvkId = ufvk.GetKeyID(Params());
    return Write(std::make_pair(std::string("unifiedfvk"), ufvkId), ufvk.Encode(Params()));
}

bool CWalletDB::WriteUnifiedAddressMetadata(const ZcashdUnifiedAddressMetadata& addrmeta)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("unifiedaddrmeta"), addrmeta), 0x00);
}

//
//
//

bool CWalletDB::WriteCScript(const uint160& hash, const CScript& redeemScript)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("cscript"), hash), *(const CScriptBase*)(&redeemScript), false);
}

bool CWalletDB::WriteWatchOnly(const CScript &dest)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("watchs"), *(const CScriptBase*)(&dest)), '1');
}

bool CWalletDB::EraseWatchOnly(const CScript &dest)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("watchs"), *(const CScriptBase*)(&dest)));
}

bool CWalletDB::WriteBestBlock(const CBlockLocator& locator)
{
    nWalletDBUpdateCounter++;
    Write(std::string("bestblock"), CBlockLocator()); // Write empty block locator so versions that require a merkle branch automatically rescan
    return Write(std::string("bestblock_nomerkle"), locator);
}

bool CWalletDB::ReadBestBlock(CBlockLocator& locator)
{
    if (Read(std::string("bestblock"), locator) && !locator.vHave.empty()) return true;
    return Read(std::string("bestblock_nomerkle"), locator);
}

bool CWalletDB::WriteOrderPosNext(int64_t nOrderPosNext)
{
    nWalletDBUpdateCounter++;
    return Write(std::string("orderposnext"), nOrderPosNext);
}

bool CWalletDB::WriteDefaultKey(const CPubKey& vchPubKey)
{
    nWalletDBUpdateCounter++;
    return Write(std::string("defaultkey"), vchPubKey);
}

bool CWalletDB::WriteWitnessCacheSize(int64_t nWitnessCacheSize)
{
    nWalletDBUpdateCounter++;
    return Write(std::string("witnesscachesize"), nWitnessCacheSize);
}

bool CWalletDB::ReadPool(int64_t nPool, CKeyPool& keypool)
{
    return Read(std::make_pair(std::string("pool"), nPool), keypool);
}

bool CWalletDB::WritePool(int64_t nPool, const CKeyPool& keypool)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("pool"), nPool), keypool);
}

bool CWalletDB::ErasePool(int64_t nPool)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("pool"), nPool));
}

bool CWalletDB::WriteMinVersion(int nVersion)
{
    return Write(std::string("minversion"), nVersion);
}

bool CWalletDB::WriteRecipientMapping(const uint256& txid, const libzcash::RecipientAddress& address, const libzcash::UnifiedAddress& ua)
{
    auto recipientReceiver = libzcash::RecipientAddressToReceiver(address);
    // Check that recipient address exists in given UA.
    if (!ua.ContainsReceiver(recipientReceiver)) {
        return false;
    }

    std::pair<uint256, CSerializeRecipientAddress> key = std::make_pair(txid, CSerializeRecipientAddress(address));
    std::string uaString = KeyIO(Params()).EncodePaymentAddress(ua);
    return Write(std::make_pair(std::string("recipientmapping"), key), uaString);
}

bool CWalletDB::EraseRecipientMapping(const uint256& txid, const libzcash::RecipientAddress& address)
{
    std::pair<uint256, CSerializeRecipientAddress> key = std::make_pair(txid, CSerializeRecipientAddress(address));
    return Erase(std::make_pair(std::string("recipientmapping"), key));
}

class CWalletScanState {
public:
    unsigned int nKeys;
    unsigned int nCKeys;
    unsigned int nKeyMeta;
    unsigned int nZKeys;
    unsigned int nCZKeys;
    unsigned int nZKeyMeta;
    unsigned int nSapZAddrs;
    bool fIsEncrypted;
    bool fAnyUnordered;
    int nFileVersion;
    vector<uint256> vWalletUpgrade;
    // D-9 (quantum spec §4.1): address-book records keyed by a pre-D-9 post-quantum address string, rewritten under
    // the current string once the load is done; and the current-form keys seen, whose value wins over a legacy one.
    std::set<std::string> legacyPQNames, legacyPQPurposes;
    std::set<std::string> currentNames, currentPurposes;

    CWalletScanState() {
        nKeys = nCKeys = nKeyMeta = nZKeys = nCZKeys = nZKeyMeta = nSapZAddrs = 0;
        fIsEncrypted = false;
        fAnyUnordered = false;
        nFileVersion = 0;
    }
};

/** An address-book record's key: its address string. A post-quantum record written before D-9 holds the
 *  2-byte-version form, which DecodeDestination refuses; it still names its key (quantum spec §4.1), and `legacy` is
 *  set so LoadWallet rewrites the record under the current string. */
static CTxDestination DecodeAddressBookKey(KeyIO& keyIO, const std::string& strAddress, bool& legacy)
{
    legacy = false;
    CTxDestination dest = keyIO.DecodeDestination(strAddress);
    CPQKeyID old;
    if (!IsValidDestination(dest) && DecodeLegacyPQAddress(strAddress, Params().NetworkIDString(), false, old)) {
        dest = old;
        legacy = true;
    }
    return dest;
}

bool
ReadKeyValue(CWallet* pwallet, CDataStream& ssKey, CDataStream& ssValue,
             CWalletScanState &wss, string& strType, string& strErr)
{
    try {
        KeyIO keyIO(Params());

        // Unserialize
        // Taking advantage of the fact that pair serialization
        // is just the two items serialized one after the other
        ssKey >> strType;
        if (strType == "name")
        {
            string strAddress, strName;
            ssKey >> strAddress;
            ssValue >> strName;
            bool legacy;
            const CTxDestination dest = DecodeAddressBookKey(keyIO, strAddress, legacy);
            if (legacy) {
                wss.legacyPQNames.insert(strAddress);
                if (!wss.currentNames.count(keyIO.EncodeDestination(dest)))   // a current-form record wins
                    pwallet->mapAddressBook[dest].name = strName;
            } else {
                wss.currentNames.insert(strAddress);
                pwallet->mapAddressBook[dest].name = strName;
            }
        }
        else if (strType == "purpose")
        {
            string strAddress, strPurpose;
            ssKey >> strAddress;
            ssValue >> strPurpose;
            bool legacy;
            const CTxDestination dest = DecodeAddressBookKey(keyIO, strAddress, legacy);
            if (legacy) {
                wss.legacyPQPurposes.insert(strAddress);
                if (!wss.currentPurposes.count(keyIO.EncodeDestination(dest)))
                    pwallet->mapAddressBook[dest].purpose = strPurpose;
            } else {
                wss.currentPurposes.insert(strAddress);
                pwallet->mapAddressBook[dest].purpose = strPurpose;
            }
        }
        else if (strType == "tx")
        {
            uint256 hash;
            ssKey >> hash;
            CWalletTx wtx;
            ssValue >> wtx;
            CValidationState state;
            auto verifier = ProofVerifier::Strict();
            if (!(
                CheckTransaction(wtx, state, verifier) &&
                (wtx.GetHash() == hash) &&
                state.IsValid())
            ) {
                return false;
            }

            // Undo serialize changes in 31600
            if (31404 <= wtx.fTimeReceivedIsTxTime && wtx.fTimeReceivedIsTxTime <= 31703)
            {
                if (!ssValue.empty())
                {
                    char fTmp;
                    char fUnused;
                    std::string unused_string;
                    ssValue >> fTmp >> fUnused >> unused_string;
                    strErr = strprintf("LoadWallet() upgrading tx ver=%d %d %s",
                                       wtx.fTimeReceivedIsTxTime, fTmp, hash.ToString());
                    wtx.fTimeReceivedIsTxTime = fTmp;
                }
                else
                {
                    strErr = strprintf("LoadWallet() repairing tx ver=%d %s", wtx.fTimeReceivedIsTxTime, hash.ToString());
                    wtx.fTimeReceivedIsTxTime = 0;
                }
                wss.vWalletUpgrade.push_back(hash);
            }

            if (wtx.nOrderPos == -1)
                wss.fAnyUnordered = true;

            pwallet->LoadWalletTx(wtx);
        }
        else if (strType == "extx")
        {
            // Tombstone left by DeleteWalletTransactions: the wtx was
            // purged from this wallet on a prior run. Re-populate the
            // in-memory tombstone set so that a rescan does not re-add
            // the same wtxes.
            uint256 hash;
            ssKey >> hash;
            pwallet->AddToEx(hash, /*fFromLoadWallet=*/true);
        }
        else if (strType == "vaultbuild")
        {
            // 01/V-2, 07/N-2: a vault spend this wallet built for set signatures; its fee inputs stay locked.
            COutPoint templ;
            CMutableTransaction mtx;
            ssKey >> templ;
            ssValue >> mtx;
            pwallet->LoadVaultBuild(templ, mtx);
        }
        else if (strType == "vaultpendingkey")
        {
            CKeyID id;
            ssKey >> id;
            pwallet->setVaultPendingKeys.insert(id);
        }
        else if (strType == "yedheld")
        {
            uint8_t v = 0;
            ssValue >> v;
            if (v != 0) pwallet->fYedHeld = true;
        }
        else if (strType == "vaultrecipient")
        {
            uint256 recipientHash;
            CScript script;
            ssKey >> recipientHash;
            ssValue >> *(CScriptBase*)(&script);
            pwallet->mapVaultRecipients[recipientHash] = script;
        }
        else if (strType == "atomicswap")
        {
            std::string swapId;
            ssKey >> swapId;
            CAtomicSwapInfo swapInfo;
            ssValue >> swapInfo;
            if (!pwallet->LoadAtomicSwap(swapInfo)) {
                strErr = "Error reading wallet database: LoadAtomicSwap failed";
                return false;
            }
        }
        else if (strType == "watchs")
        {
            CScript script;
            ssKey >> *(CScriptBase*)(&script);
            char fYes;
            ssValue >> fYes;
            if (fYes == '1')
                pwallet->LoadWatchOnly(script);

            // Watch-only addresses have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "vkey")
        {
            libzcash::SproutViewingKey vk;
            ssKey >> vk;
            char fYes;
            ssValue >> fYes;
            if (fYes == '1')
                pwallet->LoadSproutViewingKey(vk);

            // Viewing keys have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "zkey")
        {
            libzcash::SproutPaymentAddress addr;
            ssKey >> addr;
            libzcash::SproutSpendingKey key;
            ssValue >> key;

            if (!pwallet->LoadZKey(key))
            {
                strErr = "Error reading wallet database: LoadZKey failed";
                return false;
            }

            wss.nZKeys++;
        }
        else if (strType == "sapzkey")
        {
            libzcash::SaplingIncomingViewingKey ivk;
            ssKey >> ivk;
            libzcash::SaplingExtendedSpendingKey key;
            ssValue >> key;

            if (!pwallet->LoadSaplingZKey(key))
            {
                strErr = "Error reading wallet database: LoadSaplingZKey failed";
                return false;
            }

            //add checks for integrity
            wss.nZKeys++;
        }
        else if (strType == "sapextfvk")
        {
            libzcash::SaplingExtendedFullViewingKey extfvk;
            ssKey >> extfvk;
            char fYes;
            ssValue >> fYes;
            if (fYes == '1') {
                pwallet->LoadSaplingFullViewingKey(extfvk);
            }

            // Viewing keys have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }

        else if (strType == "key" || strType == "wkey")
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            if (!vchPubKey.IsValid())
            {
                strErr = "Error reading wallet database: CPubKey corrupt";
                return false;
            }
            CKey key;
            CPrivKey pkey;
            uint256 hash;

            if (strType == "key")
            {
                wss.nKeys++;
                ssValue >> pkey;
            } else {
                CWalletKey wkey;
                ssValue >> wkey;
                pkey = wkey.vchPrivKey;
            }

            // Old wallets store keys as "key" [pubkey] => [privkey]
            // ... which was slow for wallets with lots of keys, because the public key is re-derived from the private key
            // using EC operations as a checksum.
            // Newer wallets store keys as "key"[pubkey] => [privkey][hash(pubkey,privkey)], which is much faster while
            // remaining backwards-compatible.
            try
            {
                ssValue >> hash;
            }
            catch (...) {}

            bool fSkipCheck = false;

            if (!hash.IsNull())
            {
                // hash pubkey/privkey to accelerate wallet load
                std::vector<unsigned char> vchKey;
                vchKey.reserve(vchPubKey.size() + pkey.size());
                vchKey.insert(vchKey.end(), vchPubKey.begin(), vchPubKey.end());
                vchKey.insert(vchKey.end(), pkey.begin(), pkey.end());

                if (Hash(vchKey.begin(), vchKey.end()) != hash)
                {
                    strErr = "Error reading wallet database: CPubKey/CPrivKey corrupt";
                    return false;
                }

                fSkipCheck = true;
            }

            if (!key.Load(pkey, vchPubKey, fSkipCheck))
            {
                strErr = "Error reading wallet database: CPrivKey corrupt";
                return false;
            }
            if (!pwallet->LoadKey(key, vchPubKey))
            {
                strErr = "Error reading wallet database: LoadKey failed";
                return false;
            }
        }
        else if (strType == "mkey")
        {
            unsigned int nID;
            ssKey >> nID;
            CMasterKey kMasterKey;
            ssValue >> kMasterKey;
            if(pwallet->mapMasterKeys.count(nID) != 0)
            {
                strErr = strprintf("Error reading wallet database: duplicate CMasterKey id %u", nID);
                return false;
            }
            pwallet->mapMasterKeys[nID] = kMasterKey;
            if (pwallet->nMasterKeyMaxID < nID)
                pwallet->nMasterKeyMaxID = nID;
        }
        else if (strType == "ckey")
        {
            vector<unsigned char> vchPubKey;
            ssKey >> vchPubKey;
            vector<unsigned char> vchPrivKey;
            ssValue >> vchPrivKey;
            wss.nCKeys++;

            if (!pwallet->LoadCryptedKey(vchPubKey, vchPrivKey))
            {
                strErr = "Error reading wallet database: LoadCryptedKey failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "czkey")
        {
            libzcash::SproutPaymentAddress addr;
            ssKey >> addr;
            // Deserialization of a pair is just one item after another
            uint256 rkValue;
            ssValue >> rkValue;
            libzcash::ReceivingKey rk(rkValue);
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            wss.nCKeys++;

            if (!pwallet->LoadCryptedZKey(addr, rk, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedZKey failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "csapzkey")
        {
            libzcash::SaplingIncomingViewingKey ivk;
            ssKey >> ivk;
            libzcash::SaplingExtendedFullViewingKey extfvk;
            ssValue >> extfvk;
            vector<unsigned char> vchCryptedSecret;
            ssValue >> vchCryptedSecret;
            wss.nCKeys++;

            if (!pwallet->LoadCryptedSaplingZKey(extfvk, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedSaplingZKey failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "keymeta")
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            CKeyMetadata keyMeta;
            ssValue >> keyMeta;
            wss.nKeyMeta++;

            pwallet->LoadKeyMetadata(vchPubKey, keyMeta);

            // find earliest key creation time, as wallet birthday
            if (!pwallet->nTimeFirstKey ||
                (keyMeta.nCreateTime < pwallet->nTimeFirstKey))
                pwallet->nTimeFirstKey = keyMeta.nCreateTime;
        }
        else if (strType == "zkeymeta")
        {
            libzcash::SproutPaymentAddress addr;
            ssKey >> addr;
            CKeyMetadata keyMeta;
            ssValue >> keyMeta;
            wss.nZKeyMeta++;

            pwallet->LoadZKeyMetadata(addr, keyMeta);

            // ignore earliest key creation time as taddr will exist before any zaddr
        }
        else if (strType == "sapzkeymeta")
        {
            libzcash::SaplingIncomingViewingKey ivk;
            ssKey >> ivk;
            CKeyMetadata keyMeta;
            ssValue >> keyMeta;

            wss.nZKeyMeta++;

            pwallet->LoadSaplingZKeyMetadata(ivk, keyMeta);
        }
        else if (strType == "sapzaddr")
        {
            libzcash::SaplingPaymentAddress addr;
            ssKey >> addr;
            libzcash::SaplingIncomingViewingKey ivk;
            ssValue >> ivk;

            wss.nSapZAddrs++;

            if (!pwallet->LoadSaplingPaymentAddress(addr, ivk))
            {
                strErr = "Error reading wallet database: LoadSaplingPaymentAddress failed";
                return false;
            }
        }
        else if (strType == "defaultkey")
        {
            ssValue >> pwallet->vchDefaultKey;
        }
        else if (strType == "unifiedfvk")
        {
            libzcash::UFVKId fp;
            ssKey >> fp;

            std::string ufvkenc;
            ssValue >> ufvkenc;

            auto ufvkopt = libzcash::UnifiedFullViewingKey::Decode(ufvkenc, Params());
            if (ufvkopt.has_value()) {
                auto ufvk = ufvkopt.value();
                if (fp != ufvk.GetKeyID(Params())) {
                    strErr = "Error reading wallet database: key fingerprint did not match decoded key";
                    return false;
                }
                if (!pwallet->LoadUnifiedFullViewingKey(ufvk)) {
                    strErr = "Error reading wallet database: LoadUnifiedFullViewingKey failed.";
                    return false;
                }
            } else {
                strErr = "Error reading wallet database: failed to decode unified full viewing key.";
                return false;
            }
        }
        else if (strType == "unifiedaccount")
        {
            auto acct = ZcashdUnifiedAccountMetadata::Read(ssKey);

            uint8_t value;
            ssValue >> value;
            if (value != 0x00) {
                strErr = "Error reading wallet database: invalid unified account metadata.";
                return false;
            }

            if (!pwallet->LoadUnifiedAccountMetadata(acct)) {
                strErr = "Error reading wallet database: account ID mismatch for unified spending key.";
                return false;
            };
        }
        else if (strType == "unifiedaddrmeta")
        {
            auto keymeta = ZcashdUnifiedAddressMetadata::Read(ssKey);

            uint8_t value;
            ssValue >> value;
            if (value != 0x00) {
                strErr = "Error reading wallet database: invalid unified address metadata.";
                return false;
            }

            if (!pwallet->LoadUnifiedAddressMetadata(keymeta)) {
                strErr = "Error reading wallet database: cannot reproduce previously generated unified address.";
                return false;
            }
        }
        else if (strType == "pool")
        {
            int64_t nIndex;
            ssKey >> nIndex;
            CKeyPool keypool;
            ssValue >> keypool;
            pwallet->setKeyPool.insert(nIndex);
            pwallet->NoteKeyPoolEntry(nIndex, keypool.vchPubKey.GetID());   // beta2: the mark-used path

            // If no metadata exists yet, create a default with the pool key's
            // creation time. Note that this may be overwritten by actually
            // stored metadata for that key later, which is fine.
            CKeyID keyid = keypool.vchPubKey.GetID();
            if (pwallet->mapKeyMetadata.count(keyid) == 0)
                pwallet->mapKeyMetadata[keyid] = CKeyMetadata(keypool.nTime);
        }
        else if (strType == "version")
        {
            ssValue >> wss.nFileVersion;
            if (wss.nFileVersion == 10300)
                wss.nFileVersion = 300;
        }
        else if (strType == "cscript")
        {
            uint160 hash;
            ssKey >> hash;
            CScript script;
            ssValue >> *(CScriptBase*)(&script);
            if (!pwallet->LoadCScript(script))
            {
                strErr = "Error reading wallet database: LoadCScript failed";
                return false;
            }
        }
        else if (strType == "orderposnext")
        {
            ssValue >> pwallet->nOrderPosNext;
        }
        else if (strType == "destdata")
        {
            std::string strAddress, strKey, strValue;
            ssKey >> strAddress;
            ssKey >> strKey;
            ssValue >> strValue;
            if (!pwallet->LoadDestData(keyIO.DecodeDestination(strAddress), strKey, strValue))
            {
                strErr = "Error reading wallet database: LoadDestData failed";
                return false;
            }
        }
        else if (strType == "witnesscachesize")
        {
            ssValue >> pwallet->nWitnessCacheSize;
        }
        else if (strType == "pqissued")
        {
            uint8_t scheme;
            uint32_t next;
            ssKey >> scheme;
            ssValue >> next;
            pwallet->LoadPQIssued(scheme, next);
        }
        else if (strType == "pqkey" || strType == "cpqkey")
        {
            CPQKeyID id;
            ssKey >> id;
            CPQKeyRecord rec;
            ssValue >> rec;
            // PQ keys carry their own creation time (not counted in nKeys/nKeyMeta).
            if (strType == "pqkey") {
                CPQKey key;
                if (!key.Set(id.scheme, rec.secret, rec.index) || key.GetID() != id || key.PubKey() != rec.pk) {
                    strErr = "Error reading wallet database: post-quantum key corrupt";
                    return false;
                }
                if (!pwallet->LoadPQKey(key, rec.nCreateTime)) {
                    strErr = "Error reading wallet database: LoadPQKey failed";
                    return false;
                }
            } else {
                CCryptedPQKey crypted;
                crypted.index = rec.index;
                crypted.pk = rec.pk;
                crypted.cryptedSeed.assign(rec.secret.begin(), rec.secret.end());
                if (!pwallet->LoadCryptedPQKey(id, crypted, rec.nCreateTime)) {
                    strErr = "Error reading wallet database: LoadCryptedPQKey failed";
                    return false;
                }
                wss.fIsEncrypted = true;
            }
        }
        else if (strType == "pqkey2" || strType == "cpqkey2")
        {
            // beta7 (00-integration.md §2.6): Bonsai keys and co-signer keys. Never counted with the ordinary keys.
            CPQKeyID id;
            ssKey >> id;
            CPQKey2Record rec;
            ssValue >> rec;
            const CPQKey2Meta meta = rec.Meta();
            if (rec.nVersion > CPQKey2Record::CURRENT_VERSION || !IsKnownPQKey2(id.scheme, meta)) {
                // a later version's key: kept in the file, not loaded (as 6.25.0-beta6 skips the record type)
                LogPrintf("LoadWallet: keeping a %s record this version does not use (version %d, scheme %d, role %d, mode %d)\n",
                          strType, rec.nVersion, (int)id.scheme, (int)rec.role, (int)rec.mode);
                return true;
            }
            if (strType == "pqkey2") {
                if (!pwallet->LoadPQKey2(id, meta, rec.secret, rec.nCreateTime)) {
                    strErr = "Error reading wallet database: post-quantum key (pqkey2) corrupt";
                    return false;
                }
            } else {
                const std::vector<unsigned char> crypted(rec.secret.begin(), rec.secret.end());
                if (!pwallet->LoadCryptedPQKey2(id, meta, crypted, rec.nCreateTime)) {
                    strErr = "Error reading wallet database: LoadCryptedPQKey2 failed";
                    return false;
                }
                wss.fIsEncrypted = true;
            }
        }
        else if (strType == "pqmultisig")
        {
            uint256 policyHash;
            ssKey >> policyHash;
            CPQMultisigRecord rec;
            ssValue >> rec;
            if (rec.nVersion > CPQMultisigRecord::CURRENT_VERSION) {
                LogPrintf("LoadWallet: keeping a pqmultisig record of version %d, which this version does not use\n", rec.nVersion);
                return true;
            }
            if (!pwallet->LoadPQMultisigPolicy(policyHash, rec)) {
                strErr = "Error reading wallet database: pqmultisig policy does not match its hash";
                return false;
            }
        }
        else if (strType == "pqsigcount")
        {
            CPQKeyID id;
            ssKey >> id;
            CPQSigCountRecord rec;
            ssValue >> rec;
            if (rec.nVersion > CPQSigCountRecord::CURRENT_VERSION) {
                LogPrintf("LoadWallet: keeping a pqsigcount record of version %d, which this version does not use\n", rec.nVersion);
                return true;
            }
            pwallet->LoadPQSigCount(id, rec);
        }
        else if (strType == "mnemonicphrase")
        {
            uint256 seedFp;
            ssKey >> seedFp;
            auto seed = MnemonicSeed::Read(ssValue);

            if (seed.Fingerprint() != seedFp)
            {
                strErr = "Error reading wallet database: mnemonic phrase corrupt";
                return false;
            }

            if (!pwallet->LoadMnemonicSeed(seed))
            {
                strErr = "Error reading wallet database: LoadMnemonicSeed failed";
                return false;
            }
        }
        else if (strType == "yugenseed")
        {
            uint256 seedFp;
            CKeyingMaterial seed;
            ssKey >> seedFp;
            ssValue >> seed;
            if (CCryptoKeyStore::YugenSeedFingerprint(seed) != seedFp || !pwallet->LoadYugenSeed(seed))
            {
                strErr = "Error reading wallet database: Yugen seed corrupt";
                return false;
            }
        }
        else if (strType == "cyugenseed")
        {
            uint256 seedFp;
            vector<unsigned char> vchCryptedSecret;
            ssKey >> seedFp;
            ssValue >> vchCryptedSecret;
            if (!pwallet->LoadCryptedYugenSeed(seedFp, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedYugenSeed failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "cmnemonicphrase")
        {
            uint256 seedFp;
            vector<unsigned char> vchCryptedSecret;
            ssKey >> seedFp;
            ssValue >> vchCryptedSecret;
            if (!pwallet->LoadCryptedMnemonicSeed(seedFp, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedMnemonicSeed failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "hdseed")
        {
            uint256 seedFp;
            RawHDSeed rawSeed;
            ssKey >> seedFp;
            ssValue >> rawSeed;
            HDSeed seed(rawSeed);

            if (seed.Fingerprint() != seedFp)
            {
                strErr = "Error reading wallet database: HDSeed corrupt";
                return false;
            }

            if (!pwallet->LoadLegacyHDSeed(seed))
            {
                strErr = "Error reading wallet database: LoadHDSeed failed";
                return false;
            }
        }
        else if (strType == "chdseed")
        {
            uint256 seedFp;
            vector<unsigned char> vchCryptedSecret;
            ssKey >> seedFp;
            ssValue >> vchCryptedSecret;
            if (!pwallet->LoadCryptedLegacyHDSeed(seedFp, vchCryptedSecret))
            {
                strErr = "Error reading wallet database: LoadCryptedHDSeed failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "mnemonichdchain")
        {
            auto chain = CHDChain::Read(ssValue);
            pwallet->SetMnemonicHDChain(chain, true);
        }
        else if (strType == "hasexternalimports")
        {
            bool value;
            ssValue >> value;
            pwallet->LoadHasExternalImports(value);
        }
        else if (strType == "lookaheadincomplete")
        {
            int nFromHeight;
            ssValue >> nFromHeight;
            pwallet->LoadLegacyTKeyLookaheadIncomplete(nFromHeight);
        }
        else if (strType == "legacytaccountpub")
        {
            // Review 3 H-1: an intermediate build of this release stored the legacy account's extended public key here
            // (its chain code with it): never read into memory; CWallet::LoadWallet erases it from the file.
            pwallet->fObsoleteLegacyTAccountPub = true;
        }
        else if (strType == "legacytlookahead")
        {
            CLegacyTLookahead record;
            ssValue >> record;
            pwallet->LoadLegacyTLookahead(record);
        }
        else if (strType == "restorescan")
        {
            int nFromHeight;
            ssValue >> nFromHeight;
            pwallet->LoadRestoreScan(nFromHeight);
        }
        else if (strType == "networkinfo")
        {
            std::pair<std::string, std::string> networkInfo;
            ssValue >> networkInfo;
            if (!pwallet->CheckNetworkInfo(networkInfo)) {
                strErr = "Error in wallet database: unexpected network";
                return false;
            }
        }
        else if (strType == "recipientmapping")
        {
            uint256 txid;
            std::string rawUa;
            ssKey >> txid;
            auto recipient = CSerializeRecipientAddress::Read(ssKey);
            ssValue >> rawUa;

            auto ua = libzcash::UnifiedAddress::Parse(Params(), rawUa);
            if (!ua.has_value()) {
                strErr = "Error in wallet database: non-UnifiedAddress in recipientmapping";
                return false;
            }

            auto recipientReceiver = libzcash::RecipientAddressToReceiver(recipient);

            if (!ua.value().ContainsReceiver(recipientReceiver)) {
                strErr = "Error in wallet database: recipientmapping UA does not contain recipient";
                return false;
            }

            pwallet->LoadRecipientMapping(txid, RecipientMapping(ua.value(), recipient));
        }
        else if (strType == "orchard_note_commitment_tree")
        {
            auto loader = pwallet->GetOrchardNoteCommitmentTreeLoader();
            ssValue >> loader;
        }
    } catch (...)
    {
        return false;
    }
    return true;
}

static bool IsKeyType(string strType)
{
    return (strType== "key" || strType == "wkey" ||
            strType == "hdseed" || strType == "chdseed" ||
            strType == "mnemonicphrase" || strType == "cmnemonicphrase" ||
            strType == "yugenseed" || strType == "cyugenseed" ||
            strType == "mnemonichdchain" ||
            strType == "zkey" || strType == "czkey" ||
            strType == "sapzkey" || strType == "csapzkey" ||
            strType == "vkey" || strType == "sapextfvk" ||
            strType == "mkey" || strType == "ckey" ||
            strType == "pqkey" || strType == "cpqkey" ||
            strType == "pqkey2" || strType == "cpqkey2");
}

// 07/NEW-1: records whose loss is unsafe are kept by a keys-only salvage, but their read errors stay non-critical on load.
static bool IsSalvagedType(const std::string& strType)
{
    return IsKeyType(strType) ||
           strType == "pqissued" || strType == "vaultsetsig" ||
           strType == "vaultsignrestored" || strType == "vaultbuild" ||
           strType == "vaultpendingkey" || strType == "vaultrecipient" ||
           strType == "restorescan" ||   // review M-c: losing it makes an unfinished restore skip the history
           strType == "pqmultisig" ||    // beta7: without the policy its coins cannot be spent (falcon-multisig.md §4.2)
           strType == "pqsigcount" ||    // beta7: a lost counter could make a Bonsai key sign past its limit
           strType == "yedheld";
}

DBErrors CWalletDB::LoadWallet(CWallet* pwallet)
{
    pwallet->vchDefaultKey = CPubKey();
    CWalletScanState wss;
    bool fNoncriticalErrors = false;
    DBErrors result = DB_LOAD_OK;

    LOCK(pwallet->cs_wallet);
    try {
        int nMinVersion = 0;
        if (Read((string)"minversion", nMinVersion))
        {
            if (nMinVersion > CLIENT_VERSION)
                return DB_TOO_NEW;
            pwallet->LoadMinVersion(nMinVersion);
        }

        // Get cursor
        Dbc* pcursor = GetCursor();
        if (!pcursor)
        {
            LogPrintf("LoadWallet: Error getting wallet database cursor.");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                LogPrintf("LoadWallet: Error reading next record from wallet database.");
                return DB_CORRUPT;
            }

            // Try to be tolerant of single corrupt records:
            string strType, strErr;
            if (!ReadKeyValue(pwallet, ssKey, ssValue, wss, strType, strErr))
            {
                if (strType == "networkinfo") {
                    // example: running mainnet, but this wallet.dat is from testnet
                    result = DB_WRONG_NETWORK;
                } else if (result != DB_WRONG_NETWORK && IsKeyType(strType)) {
                    // losing keys is considered a catastrophic error
                    LogPrintf("LoadWallet: Unable to read key/value for key type %s (%d)", strType, result);
                    result = DB_CORRUPT;
                } else {
                    // Leave other errors alone, if we try to fix them we might make things worse.
                    fNoncriticalErrors = true; // ... but do warn the user there is something wrong.
                    if (strType == "tx") {
                        // Rescan if there is a bad transaction record:
                        LogPrintf("LoadWallet: Malformed transaction data encountered; starting with -rescan.");
                        SoftSetBoolArg("-rescan", true);
                    }
                }
            }
            if (!strErr.empty())
                LogPrintf("LoadWallet: %s", strErr);
        }
        pcursor->close();

        // Load unified address/account/key caches based on what was loaded
        if (!pwallet->LoadCaches()) {
            // We can be more permissive of certain kinds of failures during
            // loading; for now we'll interpret failure to reconstruct the
            // caches to be "as bad" as losing keys.
            LogPrintf("LoadWallet: Failed to restore cached wallet data from chain state.");
            result = DB_CORRUPT;
        }
    }
    catch (const boost::thread_interrupted&) {
        throw;
    }
    catch (const std::exception& e) {
        LogPrintf("LoadWallet: Caught exception: %s", e.what());
        result = DB_CORRUPT;
    }
    catch (...) {
        LogPrintf("LoadWallet: Caught something that wasn't a std::exception.");
        result = DB_CORRUPT;
    }


    if (fNoncriticalErrors && result == DB_LOAD_OK)
        result = DB_NONCRITICAL_ERROR;

    // Any wallet corruption at all: skip any rewriting or
    // upgrading, we don't want to make it worse.
    if (result != DB_LOAD_OK)
        return result;

    LogPrintf("nFileVersion = %d\n", wss.nFileVersion);

    LogPrintf("Keys: %u plaintext, %u encrypted, %u w/ metadata, %u total\n",
           wss.nKeys, wss.nCKeys, wss.nKeyMeta, wss.nKeys + wss.nCKeys);

    LogPrintf("ZKeys: %u plaintext, %u encrypted, %u w/metadata, %u total\n",
           wss.nZKeys, wss.nCZKeys, wss.nZKeyMeta, wss.nZKeys + wss.nCZKeys);

    // nTimeFirstKey is only reliable if all keys have metadata
    if ((wss.nKeys + wss.nCKeys) != wss.nKeyMeta)
        pwallet->nTimeFirstKey = 1; // 0 would be considered 'no value'

    for (uint256 hash : wss.vWalletUpgrade)
        WriteTx(pwallet->mapWallet[hash]);

    // beta7 (00-integration.md IN-8 step 5): 6.25.0-beta6 does not know the pqkey2 records, so a wallet it encrypted
    // holds them in plain text. Warn; CWallet::Unlock encrypts them at the next unlock.
    {
        const std::set<CPQKeyID> plain = pwallet->PlainPQKey2sInCryptedStore();
        if (!plain.empty()) {
            const std::string msg = strprintf(_("This encrypted wallet holds %u post-quantum keys in plain text "
                                                "(it was encrypted by a version that does not know them). They are "
                                                "encrypted at the next walletpassphrase."), (unsigned)plain.size());
            LogPrintf("LoadWallet: %s\n", msg);
            uiInterface.ThreadSafeMessageBox(msg, "", CClientUIInterface::MSG_WARNING);
        }
    }

    // D-9 (quantum spec §4.1): rewrite each pre-D-9 post-quantum address-book record under the current string, in one
    // transaction (all or none), so a later DelAddressBook (which erases the current key) is final. Idempotent: once
    // committed no legacy record is left; a failure leaves the wallet as it was and is retried at the next load.
    if (!wss.legacyPQNames.empty() || !wss.legacyPQPurposes.empty()) {
        KeyIO keyIO(Params());
        bool ok = TxnBegin();
        size_t n = 0;
        for (const auto& [legacyKeys, isName] : {std::make_pair(&wss.legacyPQNames, true), std::make_pair(&wss.legacyPQPurposes, false)}) {
            for (const std::string& oldKey : *legacyKeys) {
                CPQKeyID id;
                if (!ok || !DecodeLegacyPQAddress(oldKey, Params().NetworkIDString(), false, id)) continue;
                const std::string newKey = keyIO.EncodeDestination(id);
                const CAddressBookData& entry = pwallet->mapAddressBook[id];
                ok = !newKey.empty() && (isName ? WriteName(newKey, entry.name) && EraseName(oldKey)
                                                : WritePurpose(newKey, entry.purpose) && ErasePurpose(oldKey));
                n++;
            }
        }
        if (ok && TxnCommit()) {
            LogPrintf("Rewrote %u pre-D-9 post-quantum address-book records under the current address form\n", (unsigned)n);
        } else {
            TxnAbort();
            LogPrintf("Rewriting the pre-D-9 post-quantum address-book records failed; the wallet keeps them and retries at the next load\n");
        }
    }

    // Rewrite encrypted wallets of versions 0.4.0 and 0.5.0rc:
    if (wss.fIsEncrypted && (wss.nFileVersion == 40000 || wss.nFileVersion == 50000))
        return DB_NEED_REWRITE;

    if (wss.nFileVersion < CLIENT_VERSION) // Update
        WriteVersion(CLIENT_VERSION);

    if (wss.fAnyUnordered)
        result = pwallet->ReorderTransactions();

    return result;
}

DBErrors CWalletDB::FindWalletTxToZap(CWallet* pwallet, vector<uint256>& vTxHash, vector<CWalletTx>& vWtx)
{
    pwallet->vchDefaultKey = CPubKey();
    bool fNoncriticalErrors = false;
    DBErrors result = DB_LOAD_OK;

    try {
        LOCK(pwallet->cs_wallet);
        int nMinVersion = 0;
        if (Read((string)"minversion", nMinVersion))
        {
            if (nMinVersion > CLIENT_VERSION)
                return DB_TOO_NEW;
            pwallet->LoadMinVersion(nMinVersion);
        }

        // Get cursor
        Dbc* pcursor = GetCursor();
        if (!pcursor)
        {
            LogPrintf("Error getting wallet database cursor\n");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                LogPrintf("Error reading next record from wallet database\n");
                return DB_CORRUPT;
            }

            string strType;
            ssKey >> strType;
            if (strType == "tx") {
                uint256 hash;
                ssKey >> hash;

                std::vector<unsigned char> txData(ssValue.begin(), ssValue.end());
                try {
                    CWalletTx wtx;
                    ssValue >> wtx;
                    vWtx.push_back(wtx);
                } catch (...) {
                    // Decode failure likely due to Sapling v4 transaction format change
                    // between 2.0.0 and 2.0.1. As user is requesting deletion, log the
                    // transaction entry and then mark it for deletion anyway.
                    LogPrintf("Failed to decode wallet transaction; logging it here before deletion:\n");
                    LogPrintf("txid: %s\n%s\n", hash.GetHex(), HexStr(txData));
                }

                vTxHash.push_back(hash);
            }
        }
        pcursor->close();
    }
    catch (const boost::thread_interrupted&) {
        throw;
    }
    catch (...) {
        result = DB_CORRUPT;
    }

    if (fNoncriticalErrors && result == DB_LOAD_OK)
        result = DB_NONCRITICAL_ERROR;

    return result;
}

DBErrors CWalletDB::ZapWalletTx(CWallet* pwallet, vector<CWalletTx>& vWtx)
{
    // build list of wallet TXs
    vector<uint256> vTxHash;
    DBErrors err = FindWalletTxToZap(pwallet, vTxHash, vWtx);
    if (err != DB_LOAD_OK)
        return err;

    // erase each wallet TX
    for (uint256& hash : vTxHash) {
        if (!EraseTx(hash))
            return DB_CORRUPT;
    }

    return DB_LOAD_OK;
}

void ThreadFlushWalletDB(const string& strFile)
{
    // Make this thread recognisable as the wallet flushing thread
    RenameThread("yc-wallet-flush");

    static bool fOneThread;
    if (fOneThread)
        return;
    fOneThread = true;
    if (!GetBoolArg("-flushwallet", DEFAULT_FLUSHWALLET))
        return;

    unsigned int nLastSeen = CWalletDB::GetUpdateCounter();
    unsigned int nLastFlushed = CWalletDB::GetUpdateCounter();
    int64_t nLastWalletUpdate = GetTime();
    while (true)
    {
        MilliSleep(500);

        if (nLastSeen != CWalletDB::GetUpdateCounter())
        {
            nLastSeen = CWalletDB::GetUpdateCounter();
            nLastWalletUpdate = GetTime();
        }

        if (nLastFlushed != CWalletDB::GetUpdateCounter() && GetTime() - nLastWalletUpdate >= 2)
        {
            TRY_LOCK(bitdb.cs_db,lockDb);
            if (lockDb)
            {
                // Don't do this if any databases are in use
                int nRefCount = 0;
                map<string, int>::iterator mi = bitdb.mapFileUseCount.begin();
                while (mi != bitdb.mapFileUseCount.end())
                {
                    nRefCount += (*mi).second;
                    mi++;
                }

                if (nRefCount == 0)
                {
                    boost::this_thread::interruption_point();
                    map<string, int>::iterator mi = bitdb.mapFileUseCount.find(strFile);
                    if (mi != bitdb.mapFileUseCount.end())
                    {
                        LogPrint("db", "Flushing %s\n", strFile);
                        nLastFlushed = CWalletDB::GetUpdateCounter();
                        int64_t nStart = GetTimeMillis();

                        // Flush wallet file so it's self contained
                        bitdb.CloseDb(strFile);
                        bitdb.CheckpointLSN(strFile);

                        bitdb.mapFileUseCount.erase(mi);
                        LogPrint("db", "Flushed %s %dms\n", strFile, GetTimeMillis() - nStart);
                    }
                }
            }
        }
    }
}

bool BackupWallet(const CWallet& wallet, const string& strDest)
{
    if (!wallet.fFileBacked)
        return false;
    while (true)
    {
        {
            LOCK(bitdb.cs_db);
            if (!bitdb.mapFileUseCount.count(wallet.strWalletFile) || bitdb.mapFileUseCount[wallet.strWalletFile] == 0)
            {
                // Flush log data to the dat file
                bitdb.CloseDb(wallet.strWalletFile);
                bitdb.CheckpointLSN(wallet.strWalletFile);
                bitdb.mapFileUseCount.erase(wallet.strWalletFile);

                // Copy wallet file
                fs::path pathSrc = GetDataDir() / wallet.strWalletFile;
                fs::path pathDest(strDest);
                if (fs::is_directory(pathDest))
                    pathDest /= wallet.strWalletFile;

                try {
                    fs::copy_file(pathSrc, pathDest, fs::copy_options::overwrite_existing);
                    LogPrintf("copied %s to %s\n", wallet.strWalletFile, pathDest.string());
                    return true;
                } catch (const fs::filesystem_error& e) {
                    LogPrintf("error copying %s to %s - %s\n", wallet.strWalletFile, pathDest.string(), e.what());
                    return false;
                }
            }
        }
        MilliSleep(100);
    }
    return false;
}

//
// Try to (very carefully!) recover wallet file if there is a problem.
//
bool CWalletDB::Recover(CDBEnv& dbenv, const std::string& filename, bool fOnlyKeys)
{
    // Recovery procedure:
    // move wallet file to wallet.timestamp.bak
    // Call Salvage with fAggressive=true to
    // get as much data as possible.
    // Rewrite salvaged data to fresh wallet file
    // Set -rescan so any missing transactions will be
    // found.
    int64_t now = GetTime();
    std::string newFilename = strprintf("wallet.%d.bak", now);

    int result = dbenv.dbenv->dbrename(NULL, filename.c_str(), NULL,
                                       newFilename.c_str(), DB_AUTO_COMMIT);
    if (result == 0)
        LogPrintf("Renamed %s to %s\n", filename, newFilename);
    else
    {
        LogPrintf("Failed to rename %s to %s\n", filename, newFilename);
        return false;
    }

    // A plain salvage reads only the live records. The aggressive one also emits deleted and
    // overwritten copies from free pages, which can come before the live one (DB_NOOVERWRITE below
    // keeps the first) or return DB_VERIFY_BAD on a sound file; use it only when the plain one fails.
    std::vector<CDBEnv::KeyValPair> salvagedData;
    bool fSuccess = dbenv.Salvage(newFilename, false, salvagedData);
    if (!fSuccess) {
        salvagedData.clear();
        fSuccess = dbenv.Salvage(newFilename, true, salvagedData);
    }
    if (salvagedData.empty())
    {
        LogPrintf("Salvage(aggressive) found no records in %s.\n", newFilename);
        return false;
    }
    LogPrintf("Salvage(aggressive) found %u records\n", salvagedData.size());

    boost::scoped_ptr<Db> pdbCopy(new Db(dbenv.dbenv, 0));
    int ret = pdbCopy->open(NULL,               // Txn pointer
                            filename.c_str(),   // Filename
                            "main",             // Logical db name
                            DB_BTREE,           // Database type
                            DB_CREATE,          // Flags
                            0);
    if (ret > 0)
    {
        LogPrintf("Cannot create database file %s\n", filename);
        return false;
    }
    CWallet dummyWallet(Params());
    CWalletScanState wss;

    DbTxn* ptxn = dbenv.TxnBegin();
    for (CDBEnv::KeyValPair& row : salvagedData)
    {
        if (fOnlyKeys)
        {
            CDataStream ssKey(row.first, SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(row.second, SER_DISK, CLIENT_VERSION);
            string strType, strErr;
            bool fReadOK;
            {
                // Required in LoadKeyMetadata():
                LOCK(dummyWallet.cs_wallet);
                fReadOK = ReadKeyValue(&dummyWallet, ssKey, ssValue,
                                        wss, strType, strErr);
            }
            if (!IsSalvagedType(strType))
                continue;
            if (!fReadOK)
            {
                LogPrintf("WARNING: CWalletDB::Recover skipping %s: %s\n", strType, strErr);
                continue;
            }
        }
        Dbt datKey(&row.first[0], row.first.size());
        Dbt datValue(&row.second[0], row.second.size());
        int ret2 = pdbCopy->put(ptxn, &datKey, &datValue, DB_NOOVERWRITE);
        if (ret2 > 0)
            fSuccess = false;
    }
    ptxn->commit(0);
    pdbCopy->close(0);

    // Try to load the wallet's caches, uncovering inconsistencies in wallet
    // records like missing viewing key records despite existing account
    // records. LoadCaches asserts cs_wallet (the per-record lock above has
    // already been released). Hold it again so -salvagewallet can finish and
    // InitLoadWallet can write the sign-once restore marker (07/NEW-1).
    {
        LOCK(dummyWallet.cs_wallet);
        if (!dummyWallet.LoadCaches()) {
            LogPrintf("WARNING: wallet caches could not be reconstructed; salvaged wallet file may have omissions");
        }
    }

    return fSuccess;
}

bool CWalletDB::Recover(CDBEnv& dbenv, const std::string& filename)
{
    return CWalletDB::Recover(dbenv, filename, false);
}

bool CWalletDB::WriteDestData(const std::string &address, const std::string &key, const std::string &value)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("destdata"), std::make_pair(address, key)), value);
}

bool CWalletDB::EraseDestData(const std::string &address, const std::string &key)
{
    nWalletDBUpdateCounter++;
    return Erase(std::make_pair(std::string("destdata"), std::make_pair(address, key)));
}

bool CWalletDB::WriteNetworkInfo(const std::string& networkId)
{
    nWalletDBUpdateCounter++;
    std::pair<std::string, std::string> networkInfo(PACKAGE_NAME, networkId);
    return Write(std::string("networkinfo"), networkInfo);
}

bool CWalletDB::WriteMnemonicSeed(const MnemonicSeed& seed)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("mnemonicphrase"), seed.Fingerprint()), seed);
}

bool CWalletDB::WriteYugenSeed(const uint256& seedFp, const CKeyingMaterial& seed)
{
    nWalletDBUpdateCounter++;
    return Write(std::make_pair(std::string("yugenseed"), seedFp), seed);
}

bool CWalletDB::ReadYugenSeed(const uint256& seedFp, CKeyingMaterial& plain, std::vector<unsigned char>& crypted)
{
    const bool p = Read(std::make_pair(std::string("yugenseed"), seedFp), plain);
    const bool c = Read(std::make_pair(std::string("cyugenseed"), seedFp), crypted);
    return p || c;
}

bool CWalletDB::EraseYugenSeed(const uint256& seedFp)
{
    nWalletDBUpdateCounter++;
    const bool p = Erase(std::make_pair(std::string("yugenseed"), seedFp));
    const bool c = Erase(std::make_pair(std::string("cyugenseed"), seedFp));
    return p && c;   // true for a record that is not there
}

bool CWalletDB::WriteCryptedYugenSeed(const uint256& seedFp, const std::vector<unsigned char>& vchCryptedSecret)
{
    nWalletDBUpdateCounter++;
    if (!Write(std::make_pair(std::string("cyugenseed"), seedFp), vchCryptedSecret)) return false;
    Erase(std::make_pair(std::string("yugenseed"), seedFp));
    return true;
}

bool CWalletDB::WriteCryptedMnemonicSeed(const uint256& seedFp, const std::vector<unsigned char>& vchCryptedSecret)
{
    nWalletDBUpdateCounter++;
    if (!Write(std::make_pair(std::string("cmnemonicphrase"), seedFp), vchCryptedSecret)) return false;
    // the plain record written before encryptwallet must not survive it (CDB::Rewrite then drops its slack)
    Erase(std::make_pair(std::string("mnemonicphrase"), seedFp));
    return true;
}

bool CWalletDB::WriteMnemonicHDChain(const CHDChain& chain)
{
    nWalletDBUpdateCounter++;
    return Write(std::string("mnemonichdchain"), chain);
}

bool CWalletDB::WriteHasExternalImports(bool value)
{
    nWalletDBUpdateCounter++;
    return Write(std::string("hasexternalimports"), value);
}

bool CWalletDB::WriteLegacyTKeyLookaheadIncomplete(int nFromHeight)
{
    nWalletDBUpdateCounter++;
    return Write(std::string("lookaheadincomplete"), nFromHeight);
}

bool CWalletDB::EraseLegacyTKeyLookaheadIncomplete()
{
    nWalletDBUpdateCounter++;
    return Erase(std::string("lookaheadincomplete"));
}

bool CWalletDB::WriteLegacyTLookahead(const CLegacyTLookahead& record)
{
    nWalletDBUpdateCounter++;
    return Write(std::string("legacytlookahead"), record);
}

bool CWalletDB::EraseObsoleteLegacyTAccountPub()
{
    nWalletDBUpdateCounter++;
    return Erase(std::string("legacytaccountpub"));
}

bool CWalletDB::WriteRestoreScan(int nFromHeight)
{
    nWalletDBUpdateCounter++;
    return Write(std::string("restorescan"), nFromHeight);
}

bool CWalletDB::EraseRestoreScan()
{
    nWalletDBUpdateCounter++;
    return Erase(std::string("restorescan"));
}

void CWalletDB::IncrementUpdateCounter()
{
    nWalletDBUpdateCounter++;
}

unsigned int CWalletDB::GetUpdateCounter()
{
    return nWalletDBUpdateCounter;
}
