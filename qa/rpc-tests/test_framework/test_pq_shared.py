#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Unit tests for pqshared.py and src/test/data/pq_shared_vectors.json; no node is needed.

    cd qa/rpc-tests && python3 -m unittest test_framework.test_pq_shared -v

They replay the file as it is on disk. That the file is what its generator writes is a separate, slower
check: ``gen_pq_shared_vectors.py --check``.
"""

import hashlib
import json
import os
import struct
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), '..'))

from test_framework import gen_pq_shared_vectors as gen     # noqa: E402
from test_framework import pq                               # noqa: E402
from test_framework import pqshared as sh                   # noqa: E402
from test_framework import script as sc                     # noqa: E402
from test_framework import vault as v                       # noqa: E402
from test_framework.mininode import CTransaction            # noqa: E402

A = pq.pqpkh_script(1, b'\xaa' * 32)
B = pq.pqpkh_script(2, b'\xbb' * 32)
C = pq.pqpkh_script(3, b'\xcc' * 32)
SIG = b'\x51'

# §2.11's table of invalid cases: the end of the row's name, for both schemes unless a list says otherwise.
REQUIRED_INVALID = [
    '2 coins, P2SH of the same script', 'group and a coin of another address signed over the shared message',
    'changed value of the leader\'s coin', 'changed value of the member\'s coin', 'changed value of a coin outside the group',
    'changed script of a coin outside the group', 'changed order of the spent coins', 'changed output value',
    'changed output script', 'changed sequence of the leader', 'changed sequence of the member',
    'changed outpoint of the leader', 'changed outpoint of the member', 'changed lock time', 'changed expiry height',
    'changed value balance', 'changed member added after signing', 'changed member removed after signing',
    'changed input of another address added after signing', 'changed input of another address removed after signing',
    'wrong branch ID', 'ordinary signature with byte 0x01 on the leader', 'ordinary signature with byte 0x11 on the leader',
    'shared signature with its last byte changed to 0x01', 'shared signature with its last byte changed to 0x91',
    'shared signature with its last byte changed to 0x31',
    'shared signature with its last byte changed to 0x04', 'shared signature with its last byte changed to 0x04, under STRICTENC',
    'leader scriptSig with OP_RESERVED, which counts as a push', 'shared signature alone, members removed',
    'shared signature reused as an ordinary signature on both inputs', 'member with another key',
    'member with another scheme', 'signed coin, then an empty one of the same key hash and the other scheme',
    'empty coin of the same key hash and the other scheme, then a signed one',
    'shared message, then an empty coin of the same key hash and the other scheme',
    'two groups of the same key hash, one of each scheme',
    'signed coin, then an empty one whose key hash differs in its last byte',
    'coin of the same key with OP_PUSHDATA1 before the key hash, empty scriptSig',
    'coin of the same key with OP_NOP after the script, empty scriptSig', 'first input empty, second signed the ordinary way', 'all inputs empty',
    'leader, member, then a signed input of the same address', 'second scriptSig is OP_0, not empty',
    'leader scriptSig with an opcode that is not a push', 'P2SH coin that wraps the same script, empty scriptSig',
    'vault coin of the same owner, empty scriptSig', 'channel coin of the same key, empty scriptSig', 'flags without PQ',
    'coin of the same key with the scheme as a data push, empty scriptSig', 'coin of scheme 4, empty scriptSig',
    'first scriptSig is OP_0, second empty', 'v3 transaction, shared signature and an empty input']
REQUIRED_VALID = [
    'group and the same script but OP_NOP in place of OP_CHECKPQSIG, empty scriptSig',
    'group and a script of 35 bytes with the last two of a post-quantum coin, empty scriptSig',
    '2 coins, the same script but OP_NOP in place of OP_CHECKPQSIG',
    'group and a coin of another address signed the ordinary way with byte 0x11',
    'group and a signed coin of another address with an opcode that is not a push',
    '2 coins', '2 outputs of one transaction', '3 coins of equal value', '10 coins of different values', 'different sequences', 'two groups, interleaved',
    'group with P2PKH before', 'group with P2PKH between', 'group with P2PKH after',
    'group and a coin of another address signed alone', '2 coins signed one by one',
    '1 coin signed the ordinary way with byte 0x11', 'group and a coin with a script of 253 bytes',
    'group beside Sapling outputs only, no transparent outputs', 'group beside a Sapling spend only']


def _load():
    with open(gen.OUT) as f:
        return json.load(f)


def _spent(row):
    return [(c['value'], bytes.fromhex(c['script'])) for c in row['spent']]


class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = _load()
        cls.by_name = {c['name']: c for c in cls.doc['cases']}

    def test_format(self):
        self.assertEqual(self.doc['format'], 'ycash-pq-shared-vectors-1')
        self.assertEqual(len(self.by_name), len(self.doc['cases']))
        for row in self.doc['digests'] + self.doc['cases']:
            self.assertEqual(sh.Tx.parse(row['tx']).serialize().hex(), row['tx'], row['name'])
            self.assertEqual(len(sh.Tx.parse(row['tx']).vin), len(row['spent']))

    def test_digests(self):
        for d in self.doc['digests']:
            tx, spent, script = sh.Tx.parse(d['tx']), _spent(d), bytes.fromhex(d['groupScript'])
            self.assertIn(script, sh.groups(tx, spent))
            self.assertEqual(sh.hash_spent_coins(spent).hex(), d['hashSpentCoins'], d['name'])
            self.assertEqual(sh.shared_preimage(tx, spent, script).hex(), d['preimage'], d['name'])
            self.assertEqual(sh.shared_digest(tx, spent, script, int(d['branchId'], 16)).hex(), d['digest'], d['name'])
            # the digest again from the preimage alone
            person = b'YcashPQShare' + bytes.fromhex(d['branchId'])[::-1]
            self.assertEqual(hashlib.blake2b(bytes.fromhex(d['preimage']), digest_size=32, person=person).hexdigest(),
                             d['digest'])
        self.assertEqual(len({d['digest'] for d in self.doc['digests']}), len(self.doc['digests']))

    def test_cases(self):
        for c in self.doc['cases']:
            with self.subTest(c['name']):
                tx, spent = sh.Tx.parse(c['tx']), _spent(c)
                self.assertEqual(sh.roles(tx, spent), c['roles'])
                self.assertEqual(sh.check_inputs(tx, spent, int(c['branchId'], 16), c['flags']), c['inputs'])
                self.assertEqual(c['valid'], not any(c['inputs']))
                self.assertEqual(sh.inputs_standard(tx, spent), c['standardInputs'])
                self.assertEqual(sh.pq_sig_ops(tx, spent), c['pqSigOps'])

    def test_required_rows(self):
        for prefix in gen.SCHEME_NAME.values():
            for names, valid in ((REQUIRED_VALID, True), (REQUIRED_INVALID, False)):
                for name in names:
                    self.assertIn('%s: %s' % (prefix, name), self.by_name)
                    self.assertIs(self.by_name['%s: %s' % (prefix, name)]['valid'], valid, name)
        for name in ('fn-dsa: group without PQ_FALCON', 'scheme 3 group without PQ_BONSAI'):
            self.assertEqual(self.by_name[name]['inputs'], [sh.PQ_SCHEME, sh.OK])


class Mutants(unittest.TestCase):
    """The file must refuse a checker with a rule that is wrong in one place. Each entry is a change of
    pqshared.py's source; at least one row must then disagree."""

    MUTANTS = [
        ('the marker without bit 0x80', "return (sig[-1] == SIGHASH_PQ_SHARED", "return (sig[-1] & 0x7F == 0x11"),
        ('the marker without the high bits', "return (sig[-1] == SIGHASH_PQ_SHARED", "return (sig[-1] & 0x1F == 0x11"),
        ('the marker masked, the byte itself in the message', None, None),
        ('one byte for the length of a script', "struct.pack('<q', value) + ser_string(bytes(script))",
         "struct.pack('<q', value) + bytes([len(script) & 0xFF]) + bytes(script)"),
        ('STRICTENC judges a leader whose byte is not 0x11', "role != LEADER and sig", "not (role == LEADER and sig[-1] == 0x11) and sig"),
        ('OP_RESERVED is not a push', "all(op <= 0x60 for", "all(op <= 0x60 and op != 0x50 for"),
        ('a scheme pushed as data', "if len(s) == 35 and", "if len(s) == 36 and s[33] == 1 and s[34] < 4:\n        return s[34]\n    if len(s) == 35 and"),
        ('scheme 4 is a PQ coin', "3: (40, 7812)}", "3: (40, 7812), 4: (1, 1)}"),
        ('one group for a key hash, whatever the scheme', "by_script.setdefault(bytes(script), [])",
         "by_script.setdefault(next((s for s in by_script if s[1:33] == bytes(script)[1:33]), bytes(script)), [])"),
        ('any first byte', "len(s) == 35 and s[0] == 0x20 and", "len(s) == 35 and"),
        ('any last byte of the script', "s[34] == 0xC2 and ", ""),
        ('any script can be a group', "if pq_coin_scheme(script) is None or not any(", "if not any("),
        ('beside a group 0x11 always means the shared message', "        if role == LEADER:\n            return",
         "        if role == LEADER or (sig[-1] == SIGHASH_PQ_SHARED and groups(tx, spent)):\n            return"),
        ('push-only for every input', "if role == LEADER and not is_push_only(script_sig)", "if not is_push_only(script_sig)"),
        ('20 bytes of the key hash compared', "by_script.setdefault(bytes(script), [])",
         "by_script.setdefault(next((s for s in by_script if s[1:21] == bytes(script)[1:21] and s[33:] == bytes(script)[33:]), bytes(script)), [])"),
        ('one coin of each funding transaction', "        by_script.setdefault(bytes(script), [])",
         "        if tx.vin[i].prevout.hash in [t.prevout.hash for t in tx.vin[:i]]:\n            continue\n        by_script.setdefault(bytes(script), [])"),
        ('the key hash pushed with OP_PUSHDATA1', "by_script.setdefault(bytes(script), [])",
         "by_script.setdefault(bytes(script)[script[:1] == b'\\x4c':], [])"),
        ('bytes after the script', "by_script.setdefault(bytes(script), [])", "by_script.setdefault(bytes(script)[:35], [])"),
        ('groups in a v3 transaction', "if header != 0x80000004 or tx.nVersionGroupId not in (", "if tx.nVersionGroupId not in (OVERWINTER_VERSION_GROUP_ID, "),
        ('OP_0 counts as empty', "empty = [len(txin.scriptSig) == 0", "empty = [txin.scriptSig in (b'', b'\\x00')"),
        ('zeros when there is no transparent output', "_hash(b'ZcashOutputsHash',", "_hash_or_zero(b'ZcashOutputsHash',"),
        ('no push-only rule for a leader', "if role == LEADER and not is_push_only(script_sig)", "if False"),
    ]

    @staticmethod
    def load(changes):
        with open(sh.__file__) as f:
            source = f.read()
        for old, new in changes:
            assert source.count(old) == 1, old
            source = source.replace(old, new)
        module = types.ModuleType('test_framework.pqshared_mutant')
        module.__package__ = 'test_framework'
        exec(compile(source, 'pqshared_mutant', 'exec'), module.__dict__)
        return module

    @staticmethod
    def disagreements(module, doc):
        """The names of the rows on which ``module`` gives another answer than the file."""
        out = []
        for d in doc['digests']:
            tx = module.Tx.parse(d['tx'])
            if module.shared_digest(tx, _spent(d), bytes.fromhex(d['groupScript']), int(d['branchId'], 16)).hex() != d['digest']:
                out.append(d['name'])
        for c in doc['cases']:
            tx, spent = module.Tx.parse(c['tx']), _spent(c)
            if (module.roles(tx, spent) != c['roles']
                    or module.check_inputs(tx, spent, int(c['branchId'], 16), c['flags']) != c['inputs']):
                out.append(c['name'])
        return out

    def test_mutants(self):
        doc = _load()
        self.assertEqual(self.disagreements(self.load([]), doc), [])
        for name, old, new in self.MUTANTS:
            changes = [(old, new)] if old else [
                ("return (sig[-1] == SIGHASH_PQ_SHARED", "return (sig[-1] & 0x7F == 0x11"),
                ("shared_digest(tx, spent, spk, branch_id)))", "_hash(b'YcashPQShare' + struct.pack('<I', branch_id), "
                 "shared_preimage(tx, spent, spk)[:-40] + struct.pack('<I', sig[-1]) + b'\\x23' + spk)))")]
            with self.subTest(name):
                rows = self.disagreements(self.load(changes), doc)
                self.assertTrue(rows, 'no row refuses this checker')
                if os.environ.get('SHOW_MUTANTS'):
                    print('%s: %d rows, e.g. %s' % (name, len(rows), rows[0]))


class Parse(unittest.TestCase):
    """Tx.parse is strict: a transaction with a byte missing or left over is none."""
    @staticmethod
    def wrong(module):
        """What ``module`` does not refuse with ValueError."""
        out = []

        def refuse(name, raw):
            try:
                module.Tx.parse(raw)
            except ValueError:
                return
            except Exception as e:
                name += ' (%s)' % type(e).__name__
            out.append(name)
        for part in ('spends', 'outputs', 'joinsplits', 'yugen', 'all'):
            tx, _spent = gen.make_tx([(A, 1), (B, 2)], sh.YUGEN_VERSION_GROUP_ID if part in ('yugen', 'all') else sh.SAPLING_VERSION_GROUP_ID)
            if part in ('spends', 'outputs', 'all'):
                gen.add_sapling(tx, part != 'outputs', 0 if part == 'spends' else 2)
            if part in ('joinsplits', 'all'):
                gen.add_joinsplit(tx)
            if part in ('yugen', 'all'):
                gen.add_yugen(tx)
            raw = tx.serialize()
            assert module.Tx.parse(raw).serialize() == raw
            for size in range(len(raw)):
                refuse('%s: %d of %d bytes' % (part, size, len(raw)), raw[:size])
            refuse(part + ': a byte more', raw + b'\0')
        # the number of inputs in three bytes
        refuse('a length that is not minimal', raw[:8] + b'\xfd\x02\x00' + raw[9:])
        for at in (-1, -2, -3):                             # no spends, outputs or joinsplits, but a count of one
            plain = bytearray(gen.make_tx([(A, 1)])[0].serialize())
            plain[at] = 1
            refuse('a count without its description, %d' % at, bytes(plain))
        return out

    def test_strict(self):
        self.assertEqual(self.wrong(sh), [])

    def test_mutants(self):
        for old in ("if len(data) != size:", "if tx.serialize() != raw:"):
            self.assertTrue(self.wrong(Mutants.load([(old, 'if False:')])), old)


class Groups(unittest.TestCase):
    def roles(self, coins, sigs, **attrs):
        tx, spent = gen.make_tx([(s, 1000) for s in coins])
        for txin, sig in zip(tx.vin, sigs):
            txin.scriptSig = sig
        for k, value in attrs.items():
            setattr(tx, k, value)
        return ''.join(r[0] for r in sh.roles(tx, spent))

    def test_rules(self):
        for coins, sigs, want in (
                ([A, A], [SIG, b''], 'LM'),
                ([A, A, A], [SIG, b'', b''], 'LMM'),
                ([A, A], [SIG, SIG], 'NN'),
                ([A, A], [b'', SIG], 'NN'),
                ([A, A], [b'', b''], 'NN'),
                ([A, A, A], [SIG, b'', SIG], 'NNN'),
                ([A, A, A], [SIG, SIG, b''], 'NNN'),
                ([A], [SIG], 'N'),
                ([A], [b''], 'N'),
                ([A, B], [SIG, b''], 'NN'),
                ([A, B, A, B], [SIG, SIG, b'', b''], 'LLMM'),
                ([A, B, A, B], [SIG, b'', b'', SIG], 'LNMN'),
                ([C, C], [SIG, b''], 'LM'),
                ([A, A], [SIG, b'\x00'], 'NN'),
                ([v.p2sh_script(A)] * 2, [SIG, b''], 'NN'),
                ([gen.P2PKH] * 2, [SIG, b''], 'NN')):
            self.assertEqual(self.roles(coins, sigs), want, (coins, sigs))

    def test_what_is_a_pq_coin(self):
        self.assertEqual([sh.pq_coin_scheme(s) for s in (A, B, C)], [1, 2, 3])
        for s in (A[:33] + b'\x50\xc2', A[:33] + b'\x54\xc2', A[:33] + b'\x51\xc3', A + b'\x61', A[1:], b'',
                  b'\x21' + A[1:], A[:33] + b'\x01\x01\xc2'):
            self.assertIsNone(sh.pq_coin_scheme(s))

    def test_no_group(self):
        self.assertEqual(self.roles([A, A], [SIG, b''], nVersionGroupId=sh.YUGEN_VERSION_GROUP_ID), 'LM')
        self.assertEqual(self.roles([A, A], [SIG, b''], nVersionGroupId=0x26A7270A), 'NN')     # ZIP-225
        self.assertEqual(self.roles([A, A], [SIG, b''], header=0x80000003,
                                    nVersionGroupId=sh.OVERWINTER_VERSION_GROUP_ID), 'NN')
        tx, spent = gen.make_tx([(A, 1), (A, 2)])
        tx.vin[0].scriptSig = SIG
        self.assertEqual(sh.groups(tx, spent), {A: [0, 1]})
        for unknown in (None, spent[:1], [spent[0], None]):
            self.assertEqual(sh.groups(tx, unknown), {})
            self.assertEqual(sh.roles(tx, unknown), [sh.NONE] * 2)
        tx, spent = gen.make_tx([(A, 1)])
        tx.vin[0].prevout.hash, tx.vin[0].prevout.n = 0, 0xFFFFFFFF
        self.assertTrue(sh.is_coinbase(tx))
        self.assertEqual(sh.groups(tx, spent), {})


class Message(unittest.TestCase):
    ORDER = ['header', 'nVersionGroupId', 'hashPrevouts', 'hashSpentCoins', 'hashSequence', 'hashOutputs',
             'hashJoinSplits', 'hashShieldedSpends', 'hashShieldedOutputs', 'nLockTime', 'nExpiryHeight',
             'valueBalance', 'hashYugen', 'hashType', 'groupScript']

    @staticmethod
    def full():
        """A transaction in which no field of the message is empty."""
        tx, spent = gen.make_tx([(A, 100000), (B, 5), (A, 250000), (B, 6)], sh.YUGEN_VERSION_GROUP_ID)
        gen.add_sapling(tx)
        gen.add_joinsplit(tx)
        gen.add_yugen(tx)
        return tx, spent

    def test_layout(self):
        tx, spent = self.full()
        fields = sh.shared_fields(tx, spent, A)
        self.assertEqual([n for n, _b in fields], self.ORDER)
        self.assertEqual([len(b) for _n, b in fields], [4, 4] + [32] * 7 + [4, 4, 8, 32, 4, 36])
        self.assertTrue(all(any(b) for _n, b in fields))
        tx.nVersionGroupId = sh.SAPLING_VERSION_GROUP_ID
        plain = sh.shared_fields(tx, spent, A)
        self.assertEqual([n for n, _b in plain], [n for n in self.ORDER if n != 'hashYugen'])
        self.assertEqual(sum(len(b) for _n, b in plain), 288)
        tx, spent = gen.make_tx([(A, 1), (A, 2)])
        for name, data in sh.shared_fields(tx, spent, A):
            if name in ('hashJoinSplits', 'hashShieldedSpends', 'hashShieldedOutputs'):
                self.assertEqual(data, bytes(32))

    def test_each_field_changes_the_digest(self):
        """One change per field: that field alone differs in the preimage, and the digest is a new one."""
        def coin(i, value=None, script=None):
            def change(_tx, spent):
                spent[i] = (spent[i][0] if value is None else value, script or spent[i][1])
            return change
        changes = [
            ('header', lambda t, s: setattr(t, 'header', 0x80000005)),
            ('nVersionGroupId', lambda t, s: setattr(t, 'nVersionGroupId', sh.SAPLING_VERSION_GROUP_ID)),
            ('hashPrevouts', lambda t, s: setattr(t.vin[3].prevout, 'n', 77)),
            ('hashPrevouts', lambda t, s: setattr(t.vin[0].prevout, 'hash', 77)),
            ('hashSpentCoins', coin(0, value=100001)),
            ('hashSpentCoins', coin(1, value=6)),
            ('hashSpentCoins', coin(3, script=A)),
            ('hashSequence', lambda t, s: setattr(t.vin[1], 'nSequence', 1)),
            ('hashOutputs', lambda t, s: setattr(t.vout[1], 'nValue', 1)),
            ('hashJoinSplits', lambda t, s: gen_flip(t.joinsplits, 0, 1697)),
            ('hashJoinSplits', lambda t, s: setattr(t, 'js_pubkey', bytes(32))),
            ('hashShieldedSpends', lambda t, s: gen_flip(t.spends, 0, 319)),
            ('hashShieldedOutputs', lambda t, s: gen_flip(t.outputs, 1, 947)),
            ('nLockTime', lambda t, s: setattr(t, 'nLockTime', 1)),
            ('nExpiryHeight', lambda t, s: setattr(t, 'nExpiryHeight', 1)),
            ('valueBalance', lambda t, s: setattr(t, 'valueBalance', 12345)),
            ('hashYugen', lambda t, s: gen_flip(t.yugen, 0, 299))]
        tx, spent = self.full()
        before = dict(sh.shared_fields(tx, spent, A))
        digests = {sh.shared_digest(tx, spent, A, sh.PQREADY_BRANCH_ID)}
        for name, change in changes:
            tx, spent = self.full()
            change(tx, spent)
            after = dict(sh.shared_fields(tx, spent, A))
            differs = [n for n in before if before[n] != after.get(n)]
            self.assertEqual(differs, ['nVersionGroupId', 'hashYugen'] if name == 'nVersionGroupId' else [name])
            digests.add(sh.shared_digest(tx, spent, A, sh.PQREADY_BRANCH_ID))
        self.assertEqual({n for n, _c in changes} | {'hashType', 'groupScript'}, set(self.ORDER))
        # the group script, the branch ID, and the hash type byte (which has one value only)
        tx, spent = self.full()
        digests.add(sh.shared_digest(tx, spent, B, sh.PQREADY_BRANCH_ID))
        digests.add(sh.shared_digest(tx, spent, A, sh.VAULT_BRANCH_ID))
        real = sh.SIGHASH_PQ_SHARED
        try:
            sh.SIGHASH_PQ_SHARED = 1
            digests.add(sh.shared_digest(tx, spent, A, sh.PQREADY_BRANCH_ID))
        finally:
            sh.SIGHASH_PQ_SHARED = real
        self.assertEqual(len(digests), 1 + len(changes) + 3)

    def test_not_covered(self):
        """scriptSigs, shielded signatures and Yugen proofs may change after signing (§2.8 rule 5)."""
        tx, spent = self.full()
        want = sh.shared_digest(tx, spent, A, sh.PQREADY_BRANCH_ID)
        tx.vin[1].scriptSig = b'\x51\x52'
        gen_flip(tx.spends, 0, 330)
        tx.binding_sig = tx.js_sig = b'\x01' * 64
        tx.yugen[1] = tx.yugen[2] = b''
        self.assertEqual(sh.shared_digest(tx, spent, A, sh.PQREADY_BRANCH_ID), want)

    def test_spent_coins_encoding(self):
        """A script of 253 bytes takes the 3-byte CompactSize; the value is 8 bytes."""
        long = b'\x6a' * 253
        data = struct.pack('<q', 5) + b'\xfd\xfd\x00' + long + struct.pack('<q', 2 ** 40) + b'\x23' + A
        self.assertEqual(sh.hash_spent_coins([(5, long), (2 ** 40, A)]),
                         hashlib.blake2b(data, digest_size=32, person=b'YcashPQSpentCoin').digest())

    def test_refuses(self):
        tx, spent = gen.make_tx([(A, 1), (gen.P2PKH, 2)])
        with self.assertRaises(ValueError):
            sh.shared_digest(tx, spent[:1], A, sh.PQREADY_BRANCH_ID)
        with self.assertRaises(ValueError):
            sh.shared_digest(tx, spent, gen.P2PKH, sh.PQREADY_BRANCH_ID)

    def test_ordinary_digest_is_the_framework_one(self):
        """Every ZIP-243 field but the shielded ones, against script.py's SignatureHash."""
        tx, spent = gen.make_tx([(A, 100000), (gen.P2PKH, 250000, 7)])
        other = v.tx_from_hex(tx.serialize().hex())
        self.assertIsInstance(other, CTransaction)
        for i, (value, script) in enumerate(spent):
            for hashtype in (0x01, 0x11):
                want, err = sc.SignatureHash(sc.CScript(script), other, i, hashtype, value, sh.VAULT_BRANCH_ID)
                self.assertIsNone(err)
                self.assertEqual(sh.ordinary_digest(tx, i, script, value, sh.VAULT_BRANCH_ID, hashtype), want)


def gen_flip(items, i, at):
    items[i] = items[i][:at] + bytes([items[i][at] ^ 1]) + items[i][at + 1:]


class Signing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = gen.Key(pq.SCHEME_SLH_DSA_SHA2_128S, 'signing test')

    def test_sign_group(self):
        """On the framework's CTransaction, the form in which functional tests use it."""
        k = self.key
        tx, spent = gen.make_tx([(gen.P2PKH, 5000), (k.script, 1000), (k.script, 2000), (k.script, 3000)])
        tx = v.tx_from_hex(tx.serialize().hex())
        tx.vin[2].scriptSig = b'\x51'           # left over from an earlier attempt
        self.assertEqual(sh.sign_group(tx, spent, k.script, k.scheme, k.pk, k.sk, sh.PQREADY_BRANCH_ID), [1, 2, 3])
        gen.sign_p2pkh(tx, spent, 0)            # the order of signing is free
        self.assertEqual(sh.roles(tx, spent), [sh.NONE, sh.LEADER, sh.MEMBER, sh.MEMBER])
        self.assertEqual(sh.check_inputs(tx, spent, sh.PQREADY_BRANCH_ID, gen.BASE), [sh.OK] * 4)
        self.assertEqual(len(tx.vin[2].serialize()), 41)

    def test_refuses(self):
        k = self.key
        tx, spent = gen.make_tx([(k.script, 1000), (A, 2000)])
        with self.assertRaises(ValueError):     # one coin
            sh.sign_group(tx, spent, k.script, k.scheme, k.pk, k.sk, sh.PQREADY_BRANCH_ID)
        with self.assertRaises(ValueError):     # not this key's address
            sh.sign_group(tx, spent, A, k.scheme, k.pk, k.sk, sh.PQREADY_BRANCH_ID)


if __name__ == '__main__':
    unittest.main()
