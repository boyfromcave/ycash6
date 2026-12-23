#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Shared post-quantum signatures: one signature for all coins of one address in a transaction. An
implementation of the contract (docs/plans/beta7/sections/shared-signatures.md §2), written from
its text and not from a node's code, so that it can judge the nodes.

    groups(tx, spent)                       {scriptPubKey: [input index, ...]}, valid groups only
    roles(tx, spent)                        "LEADER" / "MEMBER" / "NONE" per input
    shared_preimage / shared_digest         the message of §2.3
    sign_group(tx, spent, script, ...)      signs one address and fills its scriptSigs
    check_inputs(tx, spent, branch, flags)  the script error text per input, '' for success (§2.4)
    inputs_standard / pq_sig_ops            the relay policy's view (§2.6)

``tx`` is a ``Tx`` of this module or a ``mininode.CTransaction``; ``spent`` is the list of
``(value in zatoshi, scriptPubKey bytes)``, one per input and in input order. ``Tx`` exists because
the framework's CTransaction does not know the Yugen version group; it keeps the shielded parts as
raw bytes, which is all a signature message reads.

The checker runs only the opcodes that the vectors need, and raises NotImplementedError for any
other. It never guesses a verdict.
"""

import struct
from hashlib import blake2b
from io import BytesIO

from . import pq
from . import vault as v
from .mininode import CTxIn, CTxOut, deser_string, deser_vector, ser_compact_size, ser_string, ser_vector

SIGHASH_PQ_SHARED = 0x11

OVERWINTER_VERSION_GROUP_ID = 0x03C48270
SAPLING_VERSION_GROUP_ID = 0x892F2085
YUGEN_VERSION_GROUP_ID = 0x59474E47

PQREADY_BRANCH_ID = 0x50515231
VAULT_BRANCH_ID = 0x6D5B7A31
YUGEN_BRANCH_ID = 0x59474E30

LEADER, MEMBER, NONE = 'LEADER', 'MEMBER', 'NONE'

# pq::IsPlainScheme with the key and signature sizes (00-integration.md §2.1). Scheme 3 has no signer here.
PLAIN_SIZES = {1: (32, 7856), 2: (897, 666), 3: (40, 7812)}
MAX_STANDARD_PQ_SCRIPTSIG = 9000

# ScriptErrorString
OK = ''
EVAL_FALSE = 'Script evaluated without error but finished with a false/empty top stack element'
EQUALVERIFY = 'Script failed an OP_EQUALVERIFY operation'
BAD_OPCODE = 'Opcode missing or not understood'
INVALID_STACK = 'Operation not valid with the current stack size'
UNBALANCED = 'Invalid OP_IF construction'
SIG_HASHTYPE = 'Signature hash type missing or not understood'
SIG_PUSHONLY = 'Only non-push operators allowed in signatures'
PQ_SCHEME = 'OP_CHECKPQSIG scheme unknown or not active'
PQ_CHUNK = 'OP_CHECKPQSIG key or signature chunking not canonical'
PQ_SIZE = 'OP_CHECKPQSIG key, key hash or signature of the wrong size'
PQ_COUNT = 'More than one OP_CHECKPQSIG in a script evaluation'
PQ_SHARED = 'OP_CHECKPQSIG shared signature group not valid'


# ---------------------------------------------------------------------------
# The v4 transaction, with or without the Yugen field; and v3, which never has a group

SPEND_SIZE = 384            # cv, anchor, nullifier, rk, proof (320 bytes), then spendAuthSig (64)
OUTPUT_SIZE = 948
JOINSPLIT_SIZE = 1698       # with a Groth16 proof


class _Exact(BytesIO):
    """A reader that never gives fewer bytes than asked for."""
    def read(self, size):
        data = super().read(size)
        if len(data) != size:
            raise ValueError('the transaction ends too early')
        return data


class Tx(object):
    """A v4 or a transparent v3 transaction. ``spends``, ``outputs`` and ``joinsplits`` are lists of raw descriptions;
    ``yugen`` is ``[transfer, proof_a, proof_b]``, read and written only under the Yugen version group."""

    def __init__(self, vin=(), vout=(), version_group=SAPLING_VERSION_GROUP_ID):
        self.header = 0x80000003 if version_group == OVERWINTER_VERSION_GROUP_ID else 0x80000004
        self.nVersionGroupId = version_group
        self.vin, self.vout = list(vin), list(vout)
        self.nLockTime = self.nExpiryHeight = self.valueBalance = 0
        self.spends, self.outputs, self.joinsplits = [], [], []
        self.js_pubkey, self.js_sig, self.binding_sig = bytes(32), bytes(64), bytes(64)
        self.yugen = [b'', b'', b'']

    @classmethod
    def parse(cls, raw):
        """Strict: ValueError if bytes are missing or left over, or if a length is not in its shortest form."""
        raw = bytes.fromhex(raw) if isinstance(raw, str) else bytes(raw)
        f = _Exact(raw)

        def u32():
            return struct.unpack('<I', f.read(4))[0]

        def raws(size):
            n = f.read(1)[0]
            if n >= 253:
                raise ValueError('a longer list of shielded parts is not needed here')
            return [f.read(size) for _ in range(n)]
        tx = cls()
        tx.header, tx.nVersionGroupId = u32(), u32()
        if (tx.header, tx.nVersionGroupId) not in ((0x80000003, OVERWINTER_VERSION_GROUP_ID),
                                                   (0x80000004, SAPLING_VERSION_GROUP_ID),
                                                   (0x80000004, YUGEN_VERSION_GROUP_ID)):
            raise ValueError('neither v3 nor v4')
        tx.vin, tx.vout = deser_vector(f, CTxIn), deser_vector(f, CTxOut)
        tx.nLockTime, tx.nExpiryHeight = u32(), u32()
        if tx.header != 0x80000003:
            tx.valueBalance = struct.unpack('<q', f.read(8))[0]
            tx.spends, tx.outputs = raws(SPEND_SIZE), raws(OUTPUT_SIZE)
        tx.joinsplits = raws(JOINSPLIT_SIZE)
        if tx.joinsplits and tx.header == 0x80000003:
            raise NotImplementedError('a JoinSplit in a v3 transaction')
        if tx.joinsplits:
            tx.js_pubkey, tx.js_sig = f.read(32), f.read(64)
        if tx.spends or tx.outputs:
            tx.binding_sig = f.read(64)
        if tx.nVersionGroupId == YUGEN_VERSION_GROUP_ID:
            tx.yugen = [bytes(deser_string(f)) for _ in range(3)]
        if tx.serialize() != raw:
            raise ValueError('bytes after the transaction, or a length that is not minimal')
        return tx

    def serialize(self):
        def raws(items, size):
            assert all(len(x) == size for x in items)
            return ser_compact_size(len(items)) + b''.join(items)
        r = struct.pack('<II', self.header, self.nVersionGroupId)
        r += ser_vector(self.vin) + ser_vector(self.vout)
        r += struct.pack('<II', self.nLockTime, self.nExpiryHeight)
        if self.nVersionGroupId != OVERWINTER_VERSION_GROUP_ID:
            r += struct.pack('<q', self.valueBalance) + raws(self.spends, SPEND_SIZE) + raws(self.outputs, OUTPUT_SIZE)
        r += raws(self.joinsplits, JOINSPLIT_SIZE)
        if self.joinsplits:
            r += self.js_pubkey + self.js_sig
        if self.spends or self.outputs:
            r += self.binding_sig
        if self.nVersionGroupId == YUGEN_VERSION_GROUP_ID:
            r += b''.join(ser_string(x) for x in self.yugen)
        return r

    def copy(self):
        return Tx.parse(self.serialize())


def as_tx(tx):
    return tx if isinstance(tx, Tx) else Tx.parse(tx.serialize())


def is_coinbase(tx):
    return len(tx.vin) == 1 and tx.vin[0].prevout.hash == 0 and tx.vin[0].prevout.n == 0xFFFFFFFF


# ---------------------------------------------------------------------------
# §2.1, §2.2: which inputs form a group

def pq_coin_scheme(script):
    """The scheme of a PQ coin (exactly ``20 <keyHash:32> OP_1|OP_2|OP_3 c2``), else None."""
    s = bytes(script)
    if len(s) == 35 and s[0] == 0x20 and s[34] == 0xC2 and s[33] - 0x50 in PLAIN_SIZES:
        return s[33] - 0x50
    return None


def groups(tx, spent):
    """The valid groups: ``{scriptPubKey: input indices}``. The first index is the leader's."""
    # rule 1
    if spent is None or len(spent) != len(tx.vin) or any(c is None for c in spent) or is_coinbase(tx):
        return {}
    header = tx.header if isinstance(tx, Tx) else (int(tx.fOverwintered) << 31) | tx.nVersion
    if header != 0x80000004 or tx.nVersionGroupId not in (SAPLING_VERSION_GROUP_ID, YUGEN_VERSION_GROUP_ID):
        return {}
    # rule 2: E, and rule 3: M(S) for each S of E
    by_script = {}
    for i, (_value, script) in enumerate(spent):
        by_script.setdefault(bytes(script), []).append(i)
    empty = [len(txin.scriptSig) == 0 for txin in tx.vin]
    out = {}
    for script, members in by_script.items():
        if pq_coin_scheme(script) is None or not any(empty[i] for i in members):
            continue
        # rule 4; everything else is rule 5, malformed
        if not empty[members[0]] and all(empty[i] for i in members[1:]):
            out[script] = members
    return out


def roles(tx, spent):
    out = [NONE] * len(tx.vin)
    for members in groups(tx, spent).values():
        for i in members:
            out[i] = MEMBER
        out[members[0]] = LEADER
    return out


# ---------------------------------------------------------------------------
# §2.3: the message

def _hash(person, data):
    assert len(person) == 16
    return blake2b(data, digest_size=32, person=person).digest()


def _hash_or_zero(person, data):
    return _hash(person, data) if data else bytes(32)


def _zip243_head(tx):
    return [('header', struct.pack('<I', tx.header)),
            ('nVersionGroupId', struct.pack('<I', tx.nVersionGroupId)),
            ('hashPrevouts', _hash(b'ZcashPrevoutHash', b''.join(i.prevout.serialize() for i in tx.vin)))]


def _zip243_body(tx):
    js = b''.join(tx.joinsplits)
    fields = [
        ('hashSequence', _hash(b'ZcashSequencHash', b''.join(struct.pack('<I', i.nSequence) for i in tx.vin))),
        ('hashOutputs', _hash(b'ZcashOutputsHash', b''.join(o.serialize() for o in tx.vout))),
        ('hashJoinSplits', _hash_or_zero(b'ZcashJSplitsHash', js + tx.js_pubkey if js else b'')),
        # a spend is hashed without its spendAuthSig
        ('hashShieldedSpends', _hash_or_zero(b'ZcashSSpendsHash', b''.join(s[:320] for s in tx.spends))),
        ('hashShieldedOutputs', _hash_or_zero(b'ZcashSOutputHash', b''.join(tx.outputs))),
        ('nLockTime', struct.pack('<I', tx.nLockTime)),
        ('nExpiryHeight', struct.pack('<I', tx.nExpiryHeight)),
        ('valueBalance', struct.pack('<q', tx.valueBalance))]
    if tx.nVersionGroupId == YUGEN_VERSION_GROUP_ID:
        fields.append(('hashYugen', _hash(b'ZcashYugenTxHash', tx.yugen[0])))       # the proofs are not covered
    return fields


def hash_spent_coins(spent):
    data = b''.join(struct.pack('<q', value) + ser_string(bytes(script)) for value, script in spent)
    return _hash(b'YcashPQSpentCoin', data)


def shared_fields(tx, spent, script):
    """The rows of the §2.3 table: ``[(name, bytes)]``."""
    tx, script = as_tx(tx), bytes(script)
    if len(spent) != len(tx.vin):
        raise ValueError('every spent coin must be known')
    if pq_coin_scheme(script) is None:
        raise ValueError('the group script is not a post-quantum address')
    return (_zip243_head(tx) + [('hashSpentCoins', hash_spent_coins(spent))] + _zip243_body(tx)
            + [('hashType', struct.pack('<I', SIGHASH_PQ_SHARED)), ('groupScript', b'\x23' + script)])


def shared_preimage(tx, spent, script):
    return b''.join(data for _name, data in shared_fields(tx, spent, script))


def shared_digest(tx, spent, script, branch_id):
    return _hash(b'YcashPQShare' + struct.pack('<I', branch_id), shared_preimage(tx, spent, script))


def ordinary_digest(tx, n_in, script_code, value, branch_id, hashtype=pq.SIGHASH_ALL):
    """ZIP-243 (ZIP-143 for a v3 transaction), with ``hashYugen`` under the Yugen version group. Only the hash types whose message is
    that of ALL (the byte 0x11 too: it is hashed as it stands)."""
    if hashtype & 0x80 or hashtype & 0x1F in (2, 3):
        raise NotImplementedError('hash type %#x' % hashtype)
    tx = as_tx(tx)
    txin = tx.vin[n_in]
    fields = _zip243_head(tx) + _zip243_body(tx)
    if tx.nVersionGroupId == OVERWINTER_VERSION_GROUP_ID:       # ZIP-143 has no Sapling fields
        fields = [f for f in fields if f[0] not in ('hashShieldedSpends', 'hashShieldedOutputs', 'valueBalance')]
    data = b''.join(b for _name, b in fields) + struct.pack('<I', hashtype)
    data += txin.prevout.serialize() + ser_string(bytes(script_code)) + struct.pack('<qI', value, txin.nSequence)
    return _hash(b'ZcashSigHash' + struct.pack('<I', branch_id), data)


# ---------------------------------------------------------------------------
# §2.8: signing

def sign_group(tx, spent, script, scheme, pk, sk, branch_id, entropy=None, processes=1):
    """Sign every coin of ``script`` once: the scriptSig goes into the lowest-index input, the others
    become empty. Returns the indices of the group. Sign last: every other part of ``tx`` must be final
    (scriptSigs of other inputs may still change). ``entropy`` is Falcon's, as in ``pq.sign``."""
    script = bytes(script)
    if script != pq.pqpkh_script_of(scheme, pk):
        raise ValueError('the key is not the key of this address')
    members = [i for i, (_value, s) in enumerate(spent) if bytes(s) == script]
    if len(members) < 2:
        raise ValueError('a shared signature needs two coins of the address (§2.8 rule 8)')
    sig = pq.sign(scheme, sk, shared_digest(tx, spent, script, branch_id), processes, entropy)
    for i in members:
        tx.vin[i].scriptSig = b''
    tx.vin[members[0]].scriptSig = pq.pq_scriptsig(pk, sig + bytes([SIGHASH_PQ_SHARED]))
    return members


# ---------------------------------------------------------------------------
# §2.4: the verdict of each input

class ScriptFail(Exception):
    pass


def _truthy(item):
    """CastToBool: false for zero and negative zero."""
    return any(item[:-1]) or (len(item) > 0 and item[-1] not in (0x00, 0x80))


def _check_pq(stack, flags, role, check):
    """OP_CHECKPQSIG as it is without groups, but for the hash type of a leader; ``check(scheme, pk, sig with
    its last byte)`` judges the signature."""
    if 'PQ' not in flags:
        raise ScriptFail(BAD_OPCODE)
    if len(stack) < 2:
        raise ScriptFail(INVALID_STACK)
    # Schemes 1 and 2 only: the checks of an active Bonsai scheme are not modelled.
    if len(stack[-1]) != 1 or stack[-1][0] not in (1, 2) or (stack[-1][0] == 2 and 'PQ_FALCON' not in flags):
        if stack[-1] == b'\x03' and 'PQ_BONSAI' in flags:
            raise NotImplementedError('scheme 3')
        raise ScriptFail(PQ_SCHEME)
    scheme, key_hash = stack[-1][0], stack[-2]
    if len(key_hash) != 32:
        raise ScriptFail(PQ_SIZE)
    pk_size, sig_size = PLAIN_SIZES[scheme]
    parts, rest = [], stack[:-2]
    for size in (pk_size, sig_size + 1):
        if not rest:
            raise ScriptFail(INVALID_STACK)
        count = rest.pop()
        if len(count) != 1 or not 1 <= count[0] <= -(-size // pq.MAX_CHUNK):
            raise ScriptFail(PQ_CHUNK)
        if len(rest) < count[0]:
            raise ScriptFail(INVALID_STACK)
        parts.append(rest[-count[0]:])
        del rest[-count[0]:]
    if any(len(c) != pq.MAX_CHUNK for chunks in parts for c in chunks[:-1]):
        raise ScriptFail(PQ_CHUNK)
    pk, sig = b''.join(parts[0]), b''.join(parts[1])
    if (len(pk), len(sig)) != (pk_size, sig_size + 1):
        raise ScriptFail(PQ_SIZE)
    # STRICTENC comes before the key and the signature. It does not judge a LEADER: there every byte but 0x11
    # fails as a wrong signature, with and without the flag.
    if 'STRICTENC' in flags and role != LEADER and sig[-1] & 0x7F not in (1, 2, 3):
        raise ScriptFail(SIG_HASHTYPE)
    good = pq.key_hash(scheme, pk) == key_hash and check(scheme, pk, sig)
    stack[:] = rest + [b'\x01' if good else b'']


def is_push_only(script):
    """CScript::IsPushOnly: every opcode up to OP_16. OP_RESERVED (0x50) counts as a push here, and fails when it runs."""
    ops = v.get_ops(script)
    return ops is not None and all(op <= 0x60 for op, _data in ops)


def _run(script, stack, flags, role, check_pq, check_ec):
    ops = v.get_ops(script)
    if ops is None:
        raise ScriptFail(BAD_OPCODE)
    n_pq = 0

    def need(n):
        if len(stack) < n:
            raise ScriptFail(INVALID_STACK)
    for op, data in ops:
        value = v._op_value(op, data)
        if value is not None:
            stack.append(value)
        elif op == 0x50:                                    # OP_RESERVED
            raise ScriptFail(BAD_OPCODE)
        elif op == 0x61:                                    # OP_NOP
            pass
        elif op == 0x63 and not stack:                      # OP_IF without a condition
            raise ScriptFail(UNBALANCED)
        elif op == 0x6D:                                    # OP_2DROP
            need(2)
            del stack[-2:]
        elif op == 0x75:                                    # OP_DROP
            need(1)
            stack.pop()
        elif op == 0x76:                                    # OP_DUP
            need(1)
            stack.append(stack[-1])
        elif op == 0xA9:                                    # OP_HASH160
            need(1)
            stack.append(v.hash160(stack.pop()))
        elif op in (0x87, 0x88):                            # OP_EQUAL, OP_EQUALVERIFY
            need(2)
            same = stack.pop() == stack.pop()
            if op == 0x87:
                stack.append(b'\x01' if same else b'')
            elif not same:
                raise ScriptFail(EQUALVERIFY)
        elif op == 0xAC:                                    # OP_CHECKSIG
            need(2)
            pk, sig = stack.pop(), stack.pop()
            stack.append(b'\x01' if check_ec(pk, sig) else b'')
        elif op == 0xC2:                                    # OP_CHECKPQSIG
            if 'PQ' in flags:
                n_pq += 1
                if n_pq > 1:
                    raise ScriptFail(PQ_COUNT)
            _check_pq(stack, flags, role, check_pq)
        else:
            raise NotImplementedError('opcode %#x' % op)


def _check_input(tx, n_in, spent, role, branch_id, flags):
    value, spk = spent[n_in][0], bytes(spent[n_in][1])
    script_sig = bytes(tx.vin[n_in].scriptSig)
    if 'PQ' in flags:
        if not script_sig and pq_coin_scheme(spk) is not None:
            if role != MEMBER:
                raise ScriptFail(PQ_SHARED)
            return
        if role == LEADER and not is_push_only(script_sig):
            raise ScriptFail(SIG_PUSHONLY)

    def check_pq(scheme, pk, sig):
        if role == LEADER:
            return (sig[-1] == SIGHASH_PQ_SHARED
                    and pq.verify(scheme, pk, sig[:-1], shared_digest(tx, spent, spk, branch_id)))
        return pq.verify(scheme, pk, sig[:-1], ordinary_digest(tx, n_in, spk, value, branch_id, sig[-1]))

    def check_ec(pk, sig):
        return bool(sig) and v.ecdsa_verify_der(pk, ordinary_digest(tx, n_in, spk, value, branch_id, sig[-1]), sig[:-1])

    stack = []
    _run(script_sig, stack, flags, role, check_pq, check_ec)
    _run(spk, stack, flags, role, check_pq, check_ec)
    if not stack or not _truthy(stack[-1]):
        raise ScriptFail(EVAL_FALSE)
    if 'P2SH' in flags and len(spk) == 23 and spk[:2] == b'\xa9\x14' and spk[-1] == 0x87:
        raise NotImplementedError('a P2SH spend that passes the hash')


def check_inputs(tx, spent, branch_id, flags):
    """The script error text of each input, '' for a valid one. The transaction is valid only if every
    text is empty: the verdict of a MEMBER means nothing alone."""
    tx, out = as_tx(tx), []
    for i, role in enumerate(roles(tx, spent)):
        try:
            _check_input(tx, i, spent, role, branch_id, frozenset(flags))
            out.append(OK)
        except ScriptFail as e:
            out.append(str(e))
    return out


# ---------------------------------------------------------------------------
# §2.6: policy

def inputs_standard(tx, spent):
    """AreInputsStandard. A P2SH, vault or channel coin is judged only when its scriptSig is empty."""
    for txin, role, (_value, spk) in zip(tx.vin, roles(tx, spent), spent):
        spk, script_sig = bytes(spk), bytes(txin.scriptSig)
        if role == MEMBER:
            continue
        pushes, scheme = v.push_values(script_sig), pq_coin_scheme(spk)
        if scheme is not None:
            pk_size, sig_size = PLAIN_SIZES[scheme]
            want = -(-pk_size // pq.MAX_CHUNK) + -(-(sig_size + 1) // pq.MAX_CHUNK) + 2
            if pushes is None or len(pushes) != want or len(script_sig) > MAX_STANDARD_PQ_SCRIPTSIG:
                return False
        elif v.is_p2pkh(spk):
            if pushes is None or len(pushes) != 2:
                return False
        elif not script_sig:
            return False        # P2SH, vault, channel: all need a push; a bare OP_n is not a standard script
        else:
            raise NotImplementedError('standardness of %s' % spk.hex())
    return True


def pq_sig_ops(tx, spent):
    """GetPQSigOpCount(tx, view): 20 for each OP_CHECKPQSIG in the scriptSig and in the spent script of an
    input that is not a MEMBER. (A P2SH redeem script counts too; no vector has one.)"""
    n = 0
    for txin, role, (_value, spk) in zip(tx.vin, roles(tx, spent), spent):
        if role != MEMBER:
            for script in (txin.scriptSig, spk):
                n += pq.SIGOP_COST * sum(op == 0xC2 for op, _data in v.get_ops(script))
    return n
