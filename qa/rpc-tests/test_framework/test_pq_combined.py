#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Unit tests for pqcombined.py and src/test/data/pq_combined_vectors.json; no node is needed.

    cd qa/rpc-tests && python3 -m unittest test_framework.test_pq_combined -v

They replay the file as it is on disk. That it is what its generator writes is another check:
``gen_pq_combined_vectors.py --check``. FLIPS=n tries n flipped bytes for each valid case (default 24);
SHOW_MUTANTS=1 prints the first row that refuses each wrong rule.
"""

import functools
import json
import os
import random
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), '..'))

from test_framework import gen_pq_combined_vectors as gen   # noqa: E402
from test_framework import pq                               # noqa: E402
from test_framework import pqcombined as pc                 # noqa: E402
from test_framework import pqshared as sh                   # noqa: E402

# 00-integration.md §3, rows that this file proves, and the lead cases of test-and-release.md TR-5a. A name may be a prefix.
REQUIRED = {
    True: ['Falcon group, 2-of-3 multisig and P2PKH', 'a Falcon group and a Bonsai group', 'a Bonsai group', 'a Falcon group beside a vault input'],
    False: ['a group and an empty multisig coin', 'byte 0x11 on every kind of input', 'a multisig signature over a shared message',
            'a Falcon leader and an empty Bonsai coin', 'the same without PQ_BONSAI', 'the multisig signature on the leader',
            'one coin as leader and as member', 'a second leader in one group', '0xc2 and then 0xc3', '0xc3 and then 0xc2',
            'a Bonsai group and a multisig coin of scheme 3', 'empty Bonsai coins beside a good group']}
# Valid rows with bytes in a scriptSig that nothing signs and that may change
LOOSE = ['0xc2 runs in the scriptSig and 0xc3 in the output', 'a multisig input with an extra push below, beside a group']


def load():
    with open(gen.OUT, encoding='utf-8') as f:
        return json.load(f)


def spent_of(row):
    return [(c['value'], bytes.fromhex(c['script'])) for c in row['spent']]


def judged(judge, c):
    """What a judge says about a row, in the row's own fields."""
    tx, spent, branch = sh.Tx.parse(c['tx']), spent_of(c), int(c['branchId'], 16)
    inputs = judge.check_inputs(tx, spent, branch, c['flags'])
    out = {'roles': judge.roles(tx, spent), 'inputs': inputs, 'standardInputs': judge.inputs_standard(tx, spent),
           'pqSigOps': judge.pq_sig_ops(tx, spent), 'sigOps': judge.sig_ops(tx, spent)}
    kind, reason = 'script', ''
    if not any(inputs):
        kind, reason = 'transaction', judge.transaction_refusal(tx)
        if not reason:
            kind, reason = 'policy', judge.relay_refusal(tx, spent)
        kind = kind if reason else ''
    out.update(reasonClass=kind, reason=reason, valid=kind in ('', 'policy'))
    if 'noBonsai' in c:
        out['noBonsai'] = {'inputs': judge.check_inputs(tx, spent, branch, [f for f in c['flags'] if f != 'PQ_BONSAI']),
                           'standardInputs': False}
    if tx.spends or tx.outputs:
        out['saplingNoDeposit'] = judge.no_deposit_refusal(tx)
    return out


class Fast(unittest.TestCase):
    """The same signatures are checked again and again: remember the verdicts of pq.verify, by all of its arguments."""
    @classmethod
    def setUpClass(cls):
        patch = mock.patch.object(pq, 'verify', functools.lru_cache(maxsize=None)(pq.verify))
        patch.start()
        cls.addClassCleanup(patch.stop)
        cls.doc = load()
        cls.cases = cls.doc['cases']


class Vectors(Fast):
    def test_format(self):
        self.assertEqual(self.doc['format'], 'ycash-pq-combined-vectors-1')
        self.assertEqual(len({c['name'] for c in self.cases}), len(self.cases))
        for c in self.cases:
            tx = sh.Tx.parse(c['tx'])
            self.assertEqual(tx.serialize().hex(), c['tx'])
            self.assertTrue(len(tx.vin) == len(c['spent']) == len(c['roles']) == len(c['inputs']) and c['rule'] and c['features'])
            self.assertEqual('noBonsai' in c, any(s['script'].endswith('53c2') for s in c['spent']), c['name'])
            self.assertEqual('saplingNoDeposit' in c, 'SAPLING' in c['features'])
            if 'noBonsai' in c:
                self.assertTrue(any(c['noBonsai']['inputs']), c['name'])

    def test_required_rows(self):
        for valid, names in REQUIRED.items():
            for name in names:
                rows = [c['valid'] for c in self.cases if c['name'].startswith(name)]
                self.assertIn(valid, rows, name)
        for features in (['SHARED', 'MULTISIG'], ['SHARED', 'BONSAI'], ['SHARED', 'MULTISIG', 'BONSAI'], ['SHARED', 'VAULT'],
                         ['SHARED', 'MULTISIG', 'YUGEN'], ['SHARED', 'MULTISIG', 'SAPLING']):
            self.assertTrue(any(set(features) <= set(c['features']) and c['valid'] for c in self.cases), features)

    def test_cases(self):
        judge = pc.Judge()
        for c in self.cases:
            with self.subTest(c['name']):
                got = judged(judge, c)
                self.assertEqual(got, {k: c.get(k) for k in got})

    def test_the_untouched_models_agree(self):
        """Where a model covers an input by itself, with its own message code, it gives the recorded verdict too."""
        judge, text = pc.Judge(), pc.Judge().text
        n = {'shared': 0, 'multisig': 0}
        for c in self.cases:
            tx, spent, branch = sh.Tx.parse(c['tx']), spent_of(c), int(c['branchId'], 16)
            self.assertEqual(sh.roles(tx, spent), c['roles'])
            transparent = tx.nVersionGroupId == sh.SAPLING_VERSION_GROUP_ID and not tx.spends and not tx.outputs
            for i, (txin, role) in enumerate(zip(tx.vin, c['roles'])):
                script = spent[i][1]
                if 0xC3 in pc._ops(script) and transparent:
                    self.assertEqual(text[judge.ms.evaluate(tx.serialize(), i, spent, c['flags'], branch)], c['inputs'][i], (c['name'], i))
                    n['multisig'] += 1
                elif sh.pq_coin_scheme(script) in (1, 2):
                    try:
                        sh._check_input(tx, i, spent, role, branch, frozenset(c['flags']))
                        got = ''
                    except sh.ScriptFail as e:
                        got = str(e)
                    except NotImplementedError:             # ANYONECANPAY
                        continue
                    self.assertEqual(got, c['inputs'][i], (c['name'], i))
                    n['shared'] += 1
        self.assertGreater(min(n.values()), 60)

    def test_ordinary_message(self):
        """The one message of the judge against those of the models, for the hash types and transactions they have."""
        judge = pc.Judge()
        for c in self.cases[::5]:
            tx, spent = sh.Tx.parse(c['tx']), spent_of(c)
            for hashtype in (0x01, 0x11):
                self.assertEqual(judge.ordinary_digest(tx, 0, spent[0][1], 5, 7, hashtype), sh.ordinary_digest(tx, 0, spent[0][1], 5, 7, hashtype))
            if not {'YUGEN', 'SAPLING'} & set(c['features']):
                plain = judge.ms.Tx.parse(tx.serialize())
                for hashtype in (0x01, 0x11, 0x81, 0x91, 0xFF - 0x1F):
                    self.assertEqual(judge.ordinary_digest(tx, 0, spent[0][1], 5, 7, hashtype),
                                     judge.ms.sighash(plain, 0, spent[0][1], 5, 7, hashtype))

    def test_flipped_byte(self):
        """One changed byte in a valid case, in the transaction or in a spent coin: not valid any more. Left out: the bytes that no script
        check reads (Sapling and binding signatures, Yugen proofs), and the two rows with loose pushes."""
        judge, tried = pc.Judge(), 0
        self.outside = []
        for c in self.cases:
            if not c['valid'] or c['name'] in LOOSE:
                continue
            raw, spent, branch = bytes.fromhex(c['tx']), spent_of(c), int(c['branchId'], 16)
            tx = sh.Tx.parse(raw)
            other = tx.copy()                               # the unread parts, and only they, changed in every byte
            other.spends = [x[:320] + bytes(b ^ 255 for b in x[320:]) for x in tx.spends]
            other.binding_sig = bytes(b ^ 255 for b in tx.binding_sig)
            other.yugen[1:] = [bytes(b ^ 255 for b in x) for x in tx.yugen[1:]]
            skip = {at for at, (x, y) in enumerate(zip(raw, other.serialize())) if x != y}
            rng = random.Random(c['name'])
            # half of them outside the scriptSigs, or the long signatures take them all
            body = set(range(len(raw))) - skip
            for txin in tx.vin:
                if txin.scriptSig:
                    at = raw.index(txin.prevout.serialize()) + 36 + len(sh.ser_compact_size(len(txin.scriptSig)))
                    body -= set(range(at, at + len(txin.scriptSig)))
            n = int(os.environ.get('FLIPS', 24))
            body, everywhere = sorted(body), sorted(set(range(len(raw))) - skip)
            places = rng.sample(body, min(n // 2, len(body))) + rng.sample(everywhere, min(n // 2, len(everywhere)))
            for at in places:
                bent = raw[:at] + bytes([raw[at] ^ 1 << rng.randrange(8)]) + raw[at + 1:]
                self.assertFalse(self.accepts(judge, bent, spent, branch, c['flags']), (c['name'], at))
            for i, (value, script) in enumerate(spent[:12]):
                at = rng.randrange(len(script))
                for coin in ((value ^ 1 << rng.randrange(40), script), (value, script[:at] + bytes([script[at] ^ 1]) + script[at + 1:])):
                    self.assertFalse(self.accepts(judge, raw, spent[:i] + [coin] + spent[i + 1:], branch, c['flags']), (c['name'], i, coin))
            tried += len(places) + 2 * min(12, len(spent))
        self.assertGreater(tried, 500)
        # nearly all of them get a verdict or are no transaction; a few leave what the models know
        self.assertLess(len(self.outside), tried // 10, self.outside[:3])
        if os.environ.get('SHOW_MUTANTS'):
            print('%d changed bytes, none accepted; %d gave a script that no model knows' % (tried, len(self.outside)))

    def accepts(self, judge, raw, spent, branch, flags):
        try:
            tx = sh.Tx.parse(raw)
            whole = tx.serialize() == raw                   # Tx.parse reads past the end: a count of absent Sapling parts
        except Exception:                                   # not a transaction, or a kind that has no such inputs
            return False
        if not whole or len(tx.vin) != len(spent):
            return False
        try:
            return not any(judge.check_inputs(tx, spent, branch, flags)) and not judge.transaction_refusal(tx)
        except (NotImplementedError, judge.ms.Unsupported, IndexError, AssertionError, TypeError) as e:
            self.outside.append(repr(e))
            return False


class Sources(unittest.TestCase):
    def test_copied_model(self):
        for name in ('pq_multisig.py', 'pq_addr_prefix.py'):
            pc.read_multisig_file(name)
        with mock.patch.object(pc, 'MULTISIG_DIR', pc.MULTISIG_DIR), mock.patch.object(pc.hashlib, 'sha256') as sha:
            sha.return_value.hexdigest.return_value = '00' * 32
            with self.assertRaises(SystemExit):
                pc.read_multisig_file('pq_multisig.py')

    def test_bonsai_signer(self):
        """The signer of the generator against the signatures that the library made (pq_bonsai_vectors.json)."""
        with open(os.path.join(pc.ROOT, 'src', 'test', 'data', 'pq_bonsai_vectors.json')) as f:
            doc = json.load(f)
        keys = {k['name']: gen.BonsaiKey(bytes.fromhex(k['seed'])) for k in doc['keys'] if k['mode'] == 0}
        for k in doc['keys']:
            if k['name'] in keys:
                self.assertEqual((keys[k['name']].pk.hex(), keys[k['name']].script.hex()), (k['pk'], k['script']))
        n = 0
        for s in doc['spends']:
            if s['signer'] in keys:
                wanted, _pk = pc.Judge().bz.signature_of(bytes.fromhex(s['scriptSig']))
                self.assertEqual(keys[s['signer']].sign(bytes.fromhex(s['digest'])), wanted[:-1], s['name'])
                n += 1
        self.assertGreater(n, 5)


class Mutants(Fast):
    """The file must refuse a line whose rules are wrong where two features meet. Each entry changes one place in a model
    ('shared', 'multisig', 'bonsai') or in what joins them ('judge')."""
    CACHED = 'global _SEEN\n    _SEEN = globals().get("_SEEN", {})\n    return _SEEN.setdefault(%s, _hash(b\'YcashPQShare\' + struct.pack(\'<I\', branch_id), shared_preimage(tx, spent, script)))'
    DIGEST = "return _hash(b'YcashPQShare' + struct.pack('<I', branch_id), shared_preimage(tx, spent, script))"
    MUTANTS = [
        ('a multisig coin is a member', 'shared', "s[34] == 0xC2 and", "s[34] in (0xC2, 0xC3) and"),
        ('a group is a key hash', 'shared', "by_script.setdefault(bytes(script), [])",
         "by_script.setdefault(next((s for s in by_script if s[1:33] == bytes(script)[1:33]), bytes(script)), [])"),
        ('a group is a key hash and a scheme, whatever the opcode', 'shared', "by_script.setdefault(bytes(script), [])",
         "by_script.setdefault(next((s for s in by_script if s[:34] == bytes(script)[:34]), bytes(script)), [])"),
        ('scheme 3 has no groups', 'shared', "and s[33] - 0x50 in PLAIN_SIZES:", "and s[33] - 0x50 in (1, 2):"),
        ('one group in a transaction', 'shared', "            out[script] = members\n    return out", "            out[script] = members\n            return out\n    return out"),
        ('the first input of the transaction leads', 'shared', "if not empty[members[0]] and all(", "if not empty[0] and members[0] == 0 and all("),
        ('a signed input anywhere leads', 'shared', "if not empty[members[0]] and all(empty[i] for i in members[1:])", "if not empty[members[0]] and any(empty[i] for i in members[1:])"),
        ('the spent coins without the multisig coins', 'shared', "for value, script in spent)\n    return _hash(b'YcashPQSpentCoin'",
         "for value, script in spent if bytes(script)[-1:] != b'\\xc3')\n    return _hash(b'YcashPQSpentCoin'"),
        ('the spent coins without the coins outside post-quantum forms', 'shared', "for value, script in spent)\n    return _hash(b'YcashPQSpentCoin'",
         "for value, script in spent if bytes(script)[-1:] in (b'\\xc2', b'\\xc3'))\n    return _hash(b'YcashPQSpentCoin'"),
        ('the spent coins without scripts', 'shared', "struct.pack('<q', value) + ser_string(bytes(script))", "struct.pack('<q', value)"),
        ('the shared message without its script', 'shared', "b'\\x23' + script)])", "bytes(36))])"),
        ('the shared message without hashYugen', 'shared', "return (_zip243_head(tx) + [('hashSpentCoins', hash_spent_coins(spent))] + _zip243_body(tx)",
         "return (_zip243_head(tx) + [('hashSpentCoins', hash_spent_coins(spent))] + [f for f in _zip243_body(tx) if f[0] != 'hashYugen']"),
        ('a digest cache with the group script as key', 'shared', DIGEST, CACHED % 'bytes(script)'),
        ('a digest cache with script and outpoints as key', 'shared', DIGEST, CACHED % '(bytes(script), _zip243_head(tx)[2])'),
        ('a digest cache without the branch ID', 'shared', DIGEST, CACHED % 'shared_preimage(tx, spent, script)'),
        ('a digest cache with one entry for a transaction', 'shared', DIGEST, CACHED % '(tx.serialize(), hash_spent_coins(spent), branch_id)'),
        ('0x91 marks a leader', 'shared', "return (sig[-1] == SIGHASH_PQ_SHARED", "return (sig[-1] & 0x7F in (0x01, 0x11)"),
        ('a multisig takes any hash type', 'multisig', 'raise ScriptError("SIG_HASHTYPE")\n    position', 'pass\n    position'),
        ('a multisig takes 0x11', 'multisig', "if any(s[1][-1] != SIGHASH_ALL for s in signers):", "if any(s[1][-1] not in (SIGHASH_ALL, 0x11) for s in signers):"),
        ('a multisig takes 0x81', 'multisig', "if any(s[1][-1] != SIGHASH_ALL for s in signers):", "if any(s[1][-1] not in (SIGHASH_ALL, 0x81) for s in signers):"),
        ('a multisig takes scheme 3', 'multisig', "if stack[-1] != bytes([SCHEME_FALCON]) or not flags", "if stack[-1] not in (b'\\2', b'\\3') or not flags"),
        ('a multisig does not need PQ_FALCON', 'multisig', 'if stack[-1] != bytes([SCHEME_FALCON]) or not flags & FLAGS["PQ_FALCON"]:', 'if stack[-1] != bytes([SCHEME_FALCON]):'),
        ('each opcode has its own count', 'multisig', "            pq_checks += 1 ", "            pq_checks += op == OP_CHECKPQMULTISIG "),
        ('one count for scriptSig and output', 'multisig', "            pq_checks += 1 ", "            pq_checks = checker.n = getattr(checker, 'n', 0) + 1 "),
        ('a signature cache without the message', 'multisig', "return falcon().verify(scheme, pk, sig, message)",
         "seen = vars(pq_verify).setdefault('seen', set())\n    return (pk, sig) in seen or falcon().verify(scheme, pk, sig, message) and not seen.add((pk, sig))"),
        ('a multisig counts 320', 'multisig', "SIGOP_COST * policy[0] if policy else", "SIGOP_COST * MAX_KEYS if policy else"),
        ('a multisig counts 20', 'multisig', "SIGOP_COST * policy[0] if policy else", "SIGOP_COST if policy else"),
        ('a multisig counts 20n', 'multisig', "SIGOP_COST * policy[0] if policy else", "SIGOP_COST * policy[1] if policy else"),
        ('an unspendable multisig input counts 0', 'multisig', "if policy else flat_sigops(script_pubkey)", "if policy else 0"),
        ('a redeem script counts 0', 'multisig', "(flat_sigops(last) if is_p2sh(script_pubkey) else 0)", "0"),
        ('Bonsai without its flag', 'bonsai', "FLAG = {2: 'PQ_FALCON', 3: 'PQ_BONSAI'}", "FLAG = {2: 'PQ_FALCON'}"),
        ('Bonsai under the flag of Falcon', 'bonsai', "3: 'PQ_BONSAI'}", "3: 'PQ_FALCON'}"),
        ('Bonsai with the empty context', 'bonsai', "CONTEXT = b'YcashT'", "CONTEXT = b''"),
        ('a Bonsai leader with any last byte', 'judge', "            if hashtype != self.sh.SIGHASH_PQ_SHARED:\n                raise _NotTheSharedByte\n", ""),
        ('a Bonsai leader signs the ordinary message', 'judge', "leader = role == self.sh.LEADER", "leader = False"),
        ('STRICTENC judges a Bonsai leader', 'judge', "flags - {'STRICTENC'} if leader else flags", "flags"),
        ('no push-only rule for a Bonsai leader', 'judge', "if leader and 'PQ' in flags and not", "if False and not"),
        ('a member counts 20', 'judge', " if role != self.sh.MEMBER)", ")"),
        ('a leader counts 0', 'judge', " if role != self.sh.MEMBER)", " if role == self.sh.NONE)"),
        ('one executed check in a transaction', 'judge', "out.append(self._check_input(", "out.append(self.sh.PQ_COUNT if any(t.scriptSig for t in tx.vin[:i]) and tx.vin[i].scriptSig else self._check_input("),
        ('the limit is 3,999', 'judge', "self.sig_ops(tx, spent) > MAX", "self.sig_ops(tx, spent) >= MAX"),
        ('the limit is 4,001', 'judge', "MAX_STANDARD_TX_SIGOPS = 4000", "MAX_STANDARD_TX_SIGOPS = 4001"),
        ('the limit is for post-quantum operations only', 'judge', "return self.ordinary_sig_ops(tx, spent) + self.pq_sig_ops", "return self.pq_sig_ops"),
        ('ANYONECANPAY like ALL', 'judge', "        if hashtype & 0x80:\n", "        if False:\n"),
        ('the ordinary message without hashYugen', 'judge', "        if hashtype & 0x80:\n", "        fields.pop('hashYugen', 0)\n        if hashtype & 0x80:\n"),
        ('an outpoint may be there twice', 'judge', "< len(tx.vin) else ''", "< 0 else ''"),
        ('the no-deposit rule refuses every Sapling part', 'judge', "if tx.valueBalance < 0", "if tx.valueBalance"),
        ('a vault input signs only its owner slot', 'judge', "sig[:-1], self.ordinary_digest(tx, i, spk, value, branch_id, sig[-1]))\n        stack",
         "sig[:-1], self.ordinary_digest(tx, i, pq.pqpkh_script(scheme, vault.owner[1:]), value, branch_id, sig[-1]))\n        stack"),
    ]

    @staticmethod
    def judge(kind, old, new):
        if kind != 'judge':
            return pc.Judge({kind: [(old, new)]})
        with open(pc.__file__) as f:
            source = f.read()
        assert source.count(old) == 1 and old != new, '%r is there %d times' % (old, source.count(old))
        module = types.ModuleType('test_framework.pqcombined_mutant')
        module.__package__, module.__file__ = 'test_framework', pc.__file__
        exec(compile(source.replace(old, new), 'mutant', 'exec'), module.__dict__)
        return module.Judge()

    def refusing(self, judge):
        """The rows on which this judge gives another answer than the file. An exception is an answer too, and shown as such."""
        out = []
        for c in self.cases:
            try:
                got = judged(judge, c)
                if got != {k: c.get(k) for k in got}:
                    out.append(c['name'])
            except Exception as e:
                out.append('%s (%s: %s)' % (c['name'], type(e).__name__, e))
        return out

    def test_mutants(self):
        self.assertEqual(self.refusing(pc.Judge()), [])
        for name, kind, old, new in self.MUTANTS:
            with self.subTest(name):
                rows = self.refusing(self.judge(kind, old, new))
                self.assertTrue(rows, 'no row refuses this rule')
                self.assertTrue([r for r in rows if not r.endswith(')')], 'only a crash: %s' % rows[0])
                if os.environ.get('SHOW_MUTANTS'):
                    print('%s: %d rows, e.g. %s' % (name, len(rows), rows[0]))


if __name__ == '__main__':
    unittest.main()
