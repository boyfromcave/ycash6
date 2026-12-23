#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The judge of transactions that mix shared signatures, Falcon multisig and Bonsai. It holds no copy of a feature's
rules: each input goes to the reference model of its feature, and this file adds only what joins them.

    shared signatures   pqshared.py                              which inputs form a group; schemes 1 and 2
    Falcon multisig     contrib/pq-multisig-model/pq_multisig.py  OP_CHECKPQMULTISIG and every P2SH-wrapped check
    Bonsai              contrib/bonsai-vectors/check.py           OP_CHECKPQSIG with scheme 3

What is written here, because no model has it: the scheme-3 leader, one ordinary message for all three models
(shielded parts, Yugen, ANYONECANPAY), the owner path and the set-signed path of a vault, P2PKH and P2SH(P2PK) signatures, and
the sigops and the amounts of a whole transaction. Judge(changes) loads the models from their source, so that a test can change one rule at a time.
An input that no model covers raises an exception. The judge never guesses a verdict.
"""

import functools
import hashlib
import os
import struct
import sys
import types

from . import pq
from . import pqshared
from . import vault as v

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', '..', '..'))
MULTISIG_DIR = os.path.join(ROOT, 'contrib', 'pq-multisig-model')
SOURCES = {
    'shared': os.path.join(ROOT, 'qa', 'rpc-tests', 'test_framework', 'pqshared.py'),
    'multisig': os.path.join(MULTISIG_DIR, 'pq_multisig.py'),
    'bonsai': os.path.join(ROOT, 'contrib', 'bonsai-vectors', 'check.py'),
}
FLAGS = {'P2SH', 'CHECKLOCKTIMEVERIFY', 'CHECKSEQUENCEVERIFY', 'VAULT', 'PQ', 'PQ_FALCON', 'PQ_BONSAI', 'STRICTENC'}
MAX_STANDARD_TX_SIGOPS = 4000

# ScriptErrorString of the errors that pqshared.py has no name for. Multisig specification 3.3, 00-integration.md §2.4.
MULTISIG_POLICY = 'OP_CHECKPQMULTISIG policy malformed'
MULTISIG_HASH = 'OP_CHECKPQMULTISIG policy does not match the output'
MULTISIG_KEY = 'OP_CHECKPQMULTISIG key not in the policy or out of order'
MULTISIG_SIG = 'OP_CHECKPQMULTISIG signature invalid'
UNSATISFIED_LOCKTIME = 'Locktime requirement not satisfied'
SETSIG = 'OP_CHECKSETSIG or OP_CHECKSETDORMANT failed'


def read_multisig_file(name):
    """A file of the copied model, only if it is the one that SHA256SUMS records."""
    with open(os.path.join(MULTISIG_DIR, 'SHA256SUMS')) as f:
        sums = dict(reversed(line.split()) for line in f)
    with open(os.path.join(MULTISIG_DIR, name), 'rb') as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != sums[name]:
        raise SystemExit('contrib/pq-multisig-model/%s is not the recorded copy: see the README there' % name)
    return data.decode()


def _module(name, path, source, package=None):
    module = types.ModuleType(name)
    module.__file__ = path
    if package:
        module.__package__ = package
    exec(compile(source, path, 'exec'), module.__dict__)
    return module


def _load(kind, changes):
    path = SOURCES[kind]
    if kind == 'multisig':
        source = read_multisig_file('pq_multisig.py')
        source = source[:source.index('\ndef swapped(')]     # without its own mutants, which repeat its text
        if 'pq_addr_prefix' not in sys.modules:
            sys.modules['pq_addr_prefix'] = _module('pq_addr_prefix', os.path.join(MULTISIG_DIR, 'pq_addr_prefix.py'),
                                                    read_multisig_file('pq_addr_prefix.py'))
    else:
        with open(path) as f:
            source = f.read()
    for old, new in changes:
        assert source.count(old) == 1 and old != new, '%s: %r is there %d times' % (kind, old, source.count(old))
        source = source.replace(old, new)
    return _module('ycash_%s_model' % kind, path, source, 'test_framework' if kind == 'shared' else None)


def _ops(script):
    return {op for op, _data in v.get_ops(bytes(script)) or []}


def last_push(script):
    ops = v.get_ops(bytes(script))
    return ops[-1][1] if ops and ops[-1][1] is not None else b''


def is_p2sh(script):
    return len(script) == 23 and script[:2] == b'\xa9\x14' and script[-1] == 0x87


def is_p2pk(script):
    return len(script) == 35 and script[0] == 0x21 and script[34] == 0xAC


def vault_shape(script):
    """The fields of a script with the bytes of a vault, whatever scheme its owner slot has. v.parse_vault gives them only for the
    template: owner scheme 1 or 2 (quantum specification §2.1a, R3)."""
    ops = v.get_ops(bytes(script)) or []
    if len(ops) != 45 or not v._matches_skeleton(script, v._V_SKELETON):
        return None
    numbers = [v._num_field(*ops[i]) for i in (2, 19, 40, 23)]
    try:
        params = v.VaultParams(ops[0][1], ops[10][1], ops[1][1], *numbers[:3], bytes([numbers[3]]) + ops[22][1])
        return params if v.vault_script_unchecked(params) == bytes(script) else None
    except (v.VaultError, TypeError, ValueError):       # a field of another size or kind
        return None


def runs_scheme3(script):
    """A coin whose spend can run OP_CHECKPQSIG with scheme 3: an address, or a script with the bytes of a vault."""
    vault = vault_shape(script)
    return bytes(script)[-2:] == b'\x53\xc2' or bool(vault) and vault.owner[0] == 3


class _NotTheSharedByte(Exception):
    pass


class Judge(object):
    def __init__(self, changes=None):
        changes = changes or {}
        assert set(changes) <= set(SOURCES)
        self.sh, self.ms, self.bz = (_load(kind, changes.get(kind, ())) for kind in ('shared', 'multisig', 'bonsai'))
        self.ms._ycash6_dir = ROOT
        self.ms.hash160 = v.hash160
        self.sh.Tx = pqshared.Tx                             # one transaction class, whichever copy judges
        self.sh.ordinary_digest = self.ordinary_digest      # the model's own covers fewer hash types
        self.bz.verify = functools.lru_cache(maxsize=None)(self.bz.verify)
        self.text = {
            'BAD_OPCODE': self.sh.BAD_OPCODE, 'INVALID_STACK_OPERATION': self.sh.INVALID_STACK, 'EVAL_FALSE': self.sh.EVAL_FALSE,
            'SIG_HASHTYPE': self.sh.SIG_HASHTYPE, 'SIG_PUSHONLY': self.sh.SIG_PUSHONLY, 'PQ_SCHEME': self.sh.PQ_SCHEME,
            'PQ_CHUNK': self.sh.PQ_CHUNK, 'PQ_SIZE': self.sh.PQ_SIZE, 'PQ_COUNT': self.sh.PQ_COUNT, 'OK': '',
            'PQ_MULTISIG_POLICY': MULTISIG_POLICY, 'PQ_MULTISIG_HASH': MULTISIG_HASH, 'PQ_MULTISIG_KEY': MULTISIG_KEY,
            'PQ_MULTISIG_SIG': MULTISIG_SIG, 'EQUALVERIFY': self.sh.EQUALVERIFY, 'UNBALANCED_CONDITIONAL': self.sh.UNBALANCED,
            'VERIFY': 'Script failed an OP_VERIFY operation', 'SCRIPT_SIZE': 'Script is too big',
            'PUSH_SIZE': 'Push value size limit exceeded', 'OP_COUNT': 'Operation limit exceeded',
            'STACK_SIZE': 'Stack size limit exceeded', 'DISABLED_OPCODE': 'Attempted to use a disabled opcode'}

    # --- messages

    def ordinary_digest(self, tx, n_in, script_code, value, branch_id, hashtype=pq.SIGHASH_ALL):
        """ZIP-243 with hashYugen under the Yugen version group, for ALL, ALL|ANYONECANPAY and the undefined types that hash like
        them: ANYONECANPAY puts zeros for hashPrevouts and hashSequence, and the type is hashed as it stands."""
        if hashtype & 0x1F in (2, 3) or tx.header != 0x80000004:
            raise NotImplementedError('hash type %#x of a transaction %#x' % (hashtype, tx.header))
        fields = dict(self.sh._zip243_head(tx) + self.sh._zip243_body(tx))
        if hashtype & 0x80:
            fields['hashPrevouts'] = fields['hashSequence'] = bytes(32)
        txin, code = tx.vin[n_in], bytes(script_code)
        data = b''.join(fields.values()) + struct.pack('<I', hashtype)
        data += txin.prevout.serialize() + self.ms.compact_size(len(code)) + code + struct.pack('<qI', value, txin.nSequence)
        return self.sh._hash(b'ZcashSigHash' + struct.pack('<I', branch_id), data)

    # --- one input

    def _multisig(self, tx, i, spent, branch_id, flags):
        """pq_multisig.py, with the message of the whole transaction instead of the transparent-only one."""
        judge, value = self, spent[i][0]

        class Checker(self.ms.Checker):
            def check(self, scheme, sig, pk, script_code):
                return judge.ms.pq_verify(scheme, pk, sig[:-1],
                                          judge.ordinary_digest(tx, i, script_code, value, branch_id, sig[-1]))
        plain = self.ms.Tx([(t.prevout.serialize(), bytes(t.scriptSig), t.nSequence) for t in tx.vin], [])
        return self.text[self.ms.evaluate(plain, i, spent, sorted(flags), branch_id, Checker(plain, i, value, branch_id))]

    def _bonsai(self, tx, i, spent, role, branch_id, flags):
        """Scheme 3 with a scriptSig: check.py runs the opcode, and a LEADER has the rules of shared signatures §2.4."""
        value, spk = spent[i]
        script_sig = bytes(tx.vin[i].scriptSig)
        leader = role == self.sh.LEADER
        if leader and 'PQ' in flags and not self.sh.is_push_only(script_sig):
            return self.sh.SIG_PUSHONLY

        def digest(hashtype):
            if not leader:
                return self.ordinary_digest(tx, i, spk, value, branch_id, hashtype)
            if hashtype != self.sh.SIGHASH_PQ_SHARED:
                raise _NotTheSharedByte
            return self.sh.shared_digest(tx, spent, spk, branch_id)
        try:
            return self.bz.evaluate(script_sig, spk, flags - {'STRICTENC'} if leader else flags, digest)
        except _NotTheSharedByte:
            return self.sh.EVAL_FALSE

    def _legacy(self, tx, i, spent, redeem, branch_id, flags):
        """P2PKH and P2SH(P2PK), with pqshared.py's interpreter."""
        value, spk = spent[i]
        script_sig = bytes(tx.vin[i].scriptSig)
        if redeem and not self.sh.is_push_only(script_sig):
            return self.sh.SIG_PUSHONLY

        def run(script, stack):
            def check_ec(pk, sig):
                if 'STRICTENC' in flags and sig and sig[-1] & 0x7F not in (1, 2, 3):
                    raise self.sh.ScriptFail(self.sh.SIG_HASHTYPE)
                return bool(sig) and v.ecdsa_verify_der(
                    pk, self.ordinary_digest(tx, i, script, value, branch_id, sig[-1]), sig[:-1])
            self.sh._run(script, stack, flags, self.sh.NONE, None, check_ec)
            return bool(stack) and self.sh._truthy(stack[-1])
        stack = []
        run(script_sig, stack)
        below_redeem = stack[:-1]
        good = run(spk, stack) and (not redeem or run(redeem, below_redeem))
        return '' if good else self.sh.EVAL_FALSE

    def _vault_owner(self, tx, i, spent, vault, pushes, branch_id, flags):
        """Selector 2 of the V template: OP_CHECKLOCKTIMEVERIFY on ownerHeight, then the owner's OP_CHECKPQSIG. The other
        OP_CHECKPQSIG of the script is in a branch that does not run. scriptCode is the whole script."""
        value, spk = spent[i]
        if tx.nLockTime >= v.LOCKTIME_THRESHOLD or tx.nLockTime < vault.owner_height or tx.vin[i].nSequence == 0xFFFFFFFF:
            raise self.sh.ScriptFail(UNSATISFIED_LOCKTIME)
        if vault.owner[0] == 3:
            error = self.bz.evaluate(bytes(tx.vin[i].scriptSig)[:-1], pq.pqpkh_script(3, vault.owner[1:]), flags,
                                     lambda hashtype: self.ordinary_digest(tx, i, spk, value, branch_id, hashtype))
            if error:
                raise self.sh.ScriptFail(error)
            return

        def check(scheme, pk, sig):
            return pq.verify(scheme, pk, sig[:-1], self.ordinary_digest(tx, i, spk, value, branch_id, sig[-1]))
        stack = list(pushes) + [vault.owner[1:], vault.owner[:1]]
        self.sh._check_pq(stack, flags, self.sh.NONE, check)
        if not self.sh._truthy(stack[-1]):
            raise self.sh.ScriptFail(self.sh.EVAL_FALSE)

    def _vault_set(self, tx, i, spent, vault, pushes, branch_id, flags, sets):
        """Selector 1: OP_CHECKSETSIG (upgrade plan §15.2). The set signs this input and every output, not the other inputs."""
        if 'VAULT' not in flags:
            raise self.sh.ScriptFail(self.sh.BAD_OPCODE)
        value, spk = spent[i]
        known = {s['setId']: s for s in sets}.get(vault.set_id.hex())
        k = known['unlockThreshold'] if known else 0
        digest = self.ordinary_digest(tx, i, spk, value, branch_id, v.SET_SIGHASH)
        message = v.set_sig_msg_raw(vault.set_id, v.ROLE_UNLOCK, tx.vin[i].prevout.serialize(), digest)
        signers = {v.recover_compact(sig, message) for sig in pushes[-k:]} if 0 < k <= len(pushes) else set()
        if not k or len(signers) != k or not signers <= {bytes.fromhex(m) for m in known['members']}:
            raise self.sh.ScriptFail(SETSIG)

    def _check_input(self, tx, i, spent, role, branch_id, flags, sets):
        spk, script_sig = bytes(spent[i][1]), bytes(tx.vin[i].scriptSig)
        redeem = last_push(script_sig) if is_p2sh(spk) else b''
        if script_sig and self.sh.pq_coin_scheme(spk) == 3:
            return self._bonsai(tx, i, spent, role, branch_id, flags)
        if is_p2pk(redeem) or v.is_p2pkh(spk):
            return self._legacy(tx, i, spent, redeem, branch_id, flags)
        if redeem or 0xC3 in _ops(spk) | _ops(script_sig):
            return self._multisig(tx, i, spent, branch_id, flags)
        vault, selector = vault_shape(spk), v.parse_selector(script_sig)
        if vault and selector and selector[0] == v.SEL_OWNER:
            self._vault_owner(tx, i, spent, vault, selector[1], branch_id, flags)
            return ''
        if vault and selector and selector[0] == v.SEL_UNLOCK:
            self._vault_set(tx, i, spent, vault, selector[1], branch_id, flags, sets)
            return ''
        self.sh._check_input(tx, i, spent, role, branch_id, flags)
        return ''

    # --- the transaction

    def roles(self, tx, spent):
        return self.sh.roles(tx, spent)

    def check_inputs(self, tx, spent, branch_id, flags, sets=()):
        """The ScriptErrorString of each input, '' for success. ``sets``: the signer sets that the chain has, as in the file."""
        assert set(flags) <= FLAGS, flags
        out, flags = [], frozenset(flags)
        for i, role in enumerate(self.roles(tx, spent)):
            try:
                out.append(self._check_input(tx, i, spent, role, branch_id, flags, sets))
            except self.sh.ScriptFail as e:
                out.append(str(e))
        return out

    def inputs_standard(self, tx, spent, sets=()):
        """AreInputsStandard on a line that has scheme 3. The coins that pqshared.py does not judge are judged here, and stand as
        ordinary P2PKH inputs when it judges the rest."""
        tx, spent = tx.copy(), list(spent)
        for i, (_value, spk) in enumerate(spent):
            script_sig = bytes(tx.vin[i].scriptSig)
            if not script_sig and not self.ms.is_multisig(spk):
                continue
            pushes, vault = v.push_values(script_sig), v.parse_vault(spk)
            if self.ms.is_multisig(spk):
                good = self.ms.standard_input(script_sig)
            elif is_p2sh(spk):                          # P2SH(P2PK) only: a post-quantum redeem script never is standard
                good = pushes is not None and len(pushes) == 2 and is_p2pk(pushes[-1])
            elif vault:
                selector, pushes = v.parse_selector(script_sig) or (None, [])
                if selector == v.SEL_UNLOCK:
                    k = {s['setId']: s['unlockThreshold'] for s in sets}.get(vault.set_id.hex(), len(pushes))
                    good = 0 < len(pushes) <= k and all(len(p) == v.SET_SIG_SIZE for p in pushes)
                else:
                    size = {1: 16 + 1 + 1 + 1, 2: 2 + 1 + 2 + 1, 3: 16 + 1 + 1 + 1}[vault.owner[0]]
                    good = len(script_sig) <= 9000 and selector == v.SEL_OWNER and len(pushes) <= size
            elif self.sh.pq_coin_scheme(spk) is None and not v.is_p2pkh(spk):
                good = False                            # a bare script
            else:
                continue
            if not good:
                return False
            spent[i] = (0, b'\x76\xa9\x14' + bytes(20) + b'\x88\xac')
            tx.vin[i].scriptSig = b'\x51\x51'
        return self.sh.inputs_standard(tx, spent)

    def pq_sig_ops(self, tx, spent):
        """GetPQSigOpCount(tx, view): shared signatures §2.6 (a MEMBER counts 0), multisig 3.6 (20k for a well-formed spend)."""
        return sum(self.ms.sigops(bytes(txin.scriptSig), bytes(spk))
                   for txin, role, (_value, spk) in zip(tx.vin, self.roles(tx, spent), spent) if role != self.sh.MEMBER)

    def ordinary_sig_ops(self, tx, spent):
        """GetLegacySigOpCount + GetP2SHSigOpCount. Only redeem scripts without OP_CHECKMULTISIG are counted here."""
        def count(script):
            return sum({0xAC: 1, 0xAD: 1, 0xAE: 20, 0xAF: 20}.get(op, 0) for op, _data in v.get_ops(bytes(script)))
        n = sum(count(t.scriptSig) for t in tx.vin) + sum(count(o.scriptPubKey) for o in tx.vout)
        for txin, (_value, spk) in zip(tx.vin, spent):
            if is_p2sh(spk) and self.sh.is_push_only(txin.scriptSig):
                redeem = last_push(txin.scriptSig)
                assert not {0xAE, 0xAF} & _ops(redeem)
                n += count(redeem)
        return n

    def sig_ops(self, tx, spent):
        """What the mempool compares with MAX_STANDARD_TX_SIGOPS."""
        return self.ordinary_sig_ops(tx, spent) + self.pq_sig_ops(tx, spent)

    def relay_refusal(self, tx, spent, sets=()):
        """AreInputsStandard, then the sigop limit, and nothing else: the reject text of the first that refuses, or ''."""
        if not self.inputs_standard(tx, spent, sets):
            return 'bad-txns-nonstandard-inputs'
        return 'bad-txns-too-many-sigops' if self.sig_ops(tx, spent) > MAX_STANDARD_TX_SIGOPS else ''

    @staticmethod
    def is_standard_tx(tx):
        """IsStandardTx, which relay asks before it knows the coins: its reason, or ''. For the output scripts of the vectors."""
        for txin in tx.vin:
            if len(txin.scriptSig) > 9000:
                return 'scriptsig-size'
            if not pqshared.is_push_only(txin.scriptSig):
                return 'scriptsig-not-pushonly'
        for out in tx.vout:
            script = bytes(out.scriptPubKey)
            scheme = pqshared.pq_coin_scheme(script)
            bare = len(script) == 37 and script[:2] == b'\x51\x21' and script[-2:] == b'\x51\xae'    # 1-of-1 OP_CHECKMULTISIG
            if not (scheme or bare or v.is_p2pkh(script) or v.template_shape(script) in ('V', 'I')):
                raise NotImplementedError('an output %s' % script.hex())
            spend = 43 + {1: 7938, 2: 1577, 3: 7902}[scheme] if scheme else 148
            if out.nValue < 3 * (100 * (len(out.serialize()) + spend) // 1000):
                return 'dust'
        return ''

    @staticmethod
    def fee(tx, spent):
        """What the transparent and Sapling parts leave. The value that a Yugen transfer moves is not read."""
        assert not tx.joinsplits
        return sum(value for value, _spk in spent) + tx.valueBalance - sum(out.nValue for out in tx.vout)

    @classmethod
    def transaction_refusal(cls, tx, spent):
        """Two rules on the whole transaction: an outpoint may be there once (CheckTransaction), and the outputs may not be more than
        the inputs (CheckTxInputs)."""
        double = 'bad-txns-inputs-duplicate' if len({t.prevout.serialize() for t in tx.vin}) < len(tx.vin) else ''
        return double or ('bad-txns-in-belowout' if cls.fee(tx, spent) < 0 else '')

    @staticmethod
    def no_deposit_refusal(tx):
        """The Sapling no-deposit rule, from its height on: it reads the Sapling value balance and nothing else (X-16)."""
        return 'bad-txns-sapling-no-deposit' if tx.valueBalance < 0 else ''
