#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""Checks pq_bonsai_kat.json and pq_bonsai_vectors.json (src/test/data) without the code that wrote them.

Signatures: test_framework/bonsai_verify.py, the library's separate Python verifier. Seeds, key hashes,
scripts and addresses: hashlib and the framework's Base58Check. Digests: the framework's ZIP-243
SignatureHash. Results: evaluate() below, the order of checks of OP_CHECKPQSIG (quantum spec 2.1a) in Python.

    .venv/bin/python contrib/bonsai-vectors/check.py
"""

import hashlib
import json
import os
import struct
import sys
from io import BytesIO

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'qa', 'rpc-tests'))

from test_framework import bonsai_verify as bv                                       # noqa: E402
from test_framework.bonsai_verify import verify                                      # noqa: E402
from test_framework.gen_pq_wallet_vectors import hkdf_sha256                         # noqa: E402
from test_framework.mininode import CTransaction                                     # noqa: E402
from test_framework.pq import pq_sighash                                             # noqa: E402
from test_framework.pq_address import decode_pq_address                              # noqa: E402
from test_framework.yellowback_model import base58check_decode, base58check_encode   # noqa: E402

KAT_SHA256 = 'fa06fb28292d49c3011a534a690dcce866311c1bcc60281a1870cebc550a0dbb'
CONTEXT = b'YcashT'
VERSIONS = {'main': '4ddc8c', 'test': '4f64a1', 'regtest': '4c5477'}
PREFIXES = {'main': 'sqb', 'test': 'tqb', 'regtest': 'rqb'}
SIZES = {1: (32, 7856), 2: (897, 666), 3: (40, 7812)}
FLAG = {2: 'PQ_FALCON', 3: 'PQ_BONSAI'}

FALSE = 'Script evaluated without error but finished with a false/empty top stack element'
BAD_OPCODE = 'Opcode missing or not understood'
MINIMALDATA = 'Data push larger than necessary'
HASHTYPE = 'Signature hash type missing or not understood'
PQ_SCHEME = 'OP_CHECKPQSIG scheme unknown or not active'
PQ_CHUNK = 'OP_CHECKPQSIG key or signature chunking not canonical'
PQ_SIZE = 'OP_CHECKPQSIG key, key hash or signature of the wrong size'
PQ_COUNT = 'More than one OP_CHECKPQSIG in a script evaluation'

OP_NOP, OP_IF, OP_ENDIF, OP_DROP, OP_CHECKPQSIG = 0x61, 0x63, 0x68, 0x75, 0xc2

# Rows made for one check each (most by bent.py): the bytes in which the root a signature gives is not the key's, then
# for each layer, bottom first, the digit sum and how many smaller counters qualify (None: not looked at).
MADE_FOR = {
    'all-regular': ([], [(232, 0), (232, 0), (232, 0)]),
    'second-counter': ([], [(232, 1), (232, 0), (232, 0)]),
    'root-first-byte': ([0], [(232, 0), (232, 0), (232, 0)]),
    'root-last-byte': ([19], [(232, 0), (232, 0), (232, 0)]),
    'second-counter-layer-1': ([], [(232, 0), (232, 1), (232, 0)]),
    'second-counter-layer-2': ([], [(232, 0), (232, 0), (232, 1)]),
    'digit-sum-233-layer-2': ([], [(232, 0), (232, 0), (233, None)]),
}


class ScriptError(Exception):
    pass


def read_ops(script):
    """(opcode, pushed bytes or None) of each operation."""
    at = 0
    while at < len(script):
        op = script[at]
        at += 1
        if op <= 0x4e:
            size = op
            if op >= 0x4c:
                width = {0x4c: 1, 0x4d: 2, 0x4e: 4}[op]
                size = int.from_bytes(script[at:at + width], 'little')
                at += width
            assert at + size <= len(script)
            yield op, script[at:at + size]
            at += size
        else:
            yield op, None


def is_minimal(op, data):
    if len(data) == 0:
        return op == 0
    if len(data) == 1 and (1 <= data[0] <= 16 or data[0] == 0x81):
        return False
    return op == (len(data) if len(data) <= 75 else 0x4c if len(data) <= 255 else 0x4d)


def check_pq_sig(stack, flags, digest):
    """One executed OP_CHECKPQSIG. digest(hash type) -> 32 bytes. Pops its arguments, returns a bool."""
    scheme, key_hash = stack.pop(), stack.pop()
    if len(scheme) != 1 or scheme[0] not in SIZES or FLAG.get(scheme[0], 'PQ') not in flags:
        raise ScriptError(PQ_SCHEME)
    assert len(key_hash) == 32
    parts = []
    for size in (SIZES[scheme[0]][0], SIZES[scheme[0]][1] + 1):
        count = stack.pop()
        if len(count) != 1 or not 1 <= count[0] <= -(-size // 520):
            raise ScriptError(PQ_CHUNK)
        parts.append((size, [stack.pop() for _ in range(count[0])][::-1]))
    if any(len(c) != 520 for _, chunks in parts for c in chunks[:-1]):
        raise ScriptError(PQ_CHUNK)
    if any(len(b''.join(chunks)) != size for size, chunks in parts):
        raise ScriptError(PQ_SIZE)
    key, signature = (b''.join(chunks) for _, chunks in parts)
    if 'STRICTENC' in flags and signature[-1] & ~0x80 not in (1, 2, 3):
        raise ScriptError(HASHTYPE)
    if hashlib.sha256(scheme + key).digest() != key_hash:
        return False
    assert scheme[0] == 3
    return verify(key, digest(signature[-1]), signature[:-1], CONTEXT)


def evaluate(script_sig, script, flags, digest):
    """'' or the ScriptErrorString text, for the operations these vectors use."""
    stack, checks, skip = [], 0, False
    try:
        for part in (script_sig, script):
            for op, data in read_ops(part):
                if op == OP_ENDIF:
                    skip = False
                elif skip:
                    continue
                elif data is not None:
                    if 'MINIMALDATA' in flags and not is_minimal(op, data):
                        raise ScriptError(MINIMALDATA)
                    stack.append(data)
                elif 0x51 <= op <= 0x60:
                    stack.append(bytes([op - 0x50]))
                elif op == OP_NOP:
                    pass
                elif op == OP_IF:
                    skip = not any(stack.pop())
                elif op == OP_DROP:
                    stack.pop()
                elif op == OP_CHECKPQSIG:
                    if 'PQ' not in flags:
                        raise ScriptError(BAD_OPCODE)
                    checks += 1
                    if checks > 1:
                        raise ScriptError(PQ_COUNT)
                    stack.append(b'\x01' if check_pq_sig(stack, flags, digest) else b'')
                else:
                    raise AssertionError('operation %#x' % op)
    except ScriptError as e:
        return str(e)
    return '' if stack and any(stack[-1]) else FALSE


def signature_of(script_sig):
    """The signature and hash type, and the key, of a canonical scriptSig."""
    items = [d for _, d in read_ops(script_sig) if d is not None]
    return b''.join(items[:-1]), items[-1]


def walk(key, message, signature):
    """The root a signature gives and, for each layer, the digit sum and the number of smaller qualifying counters:
    the steps of the library's verify and is_canonical (its docs/spec.md) without their answer."""
    seed, at = key[:20], 20
    f, t = bv.tree_hashes(seed)
    digest = bv.message_digest(signature[:20], key, message, CONTEXT)
    index = digest & 0xFFFFFFFF

    def take(size):
        nonlocal at
        at += size
        return signature[at - size:at]

    def path(node, position, height, address):
        for h in range(1, height + 1):
            pair = take(20) + node if position & 1 else node + take(20)
            position >>= 1
            node = f(address(h, position), pair)
        return node

    tree, leaf = divmod(index, 256)
    roots = []
    for number in range(18):
        position = (number << 10) + (digest >> 32 + 10 * (17 - number) & 1023)
        node = f(bv.address(0, tree, 3, leaf, 0, position), take(20))
        roots.append(path(node, position, 10, lambda h, i: bv.address(0, tree, 3, leaf, h, i)))
    node, layers = t(bv.address(0, tree, 4, leaf), b''.join(roots)), []
    for layer, height in enumerate((8, 8, 16)):
        tree, leaf = divmod(index, 1 << height)
        sums = [sum(bv.wots_digits(seed, layer, tree, leaf, node, struct.pack('>I', c)) or [0])
                for c in range(int.from_bytes(signature[at:at + 4], 'big'))]
        digits = bv.wots_digits(seed, layer, tree, leaf, node, take(4))
        layers.append((sum(digits), sums.count(232)))
        ends = [bv.chain(f, layer, tree, leaf, c, take(20), d, 7) for c, d in enumerate(digits)]
        node = path(t(bv.address(layer, tree, 1, leaf), b''.join(ends)), leaf, height,
                    lambda h, i: bv.address(layer, tree, 2, 0, h, i))
        index = tree
    assert at == len(signature) == 7812
    return node, layers


def data(name):
    with open(os.path.join(ROOT, 'src', 'test', 'data', name), 'rb') as f:
        return f.read()


def check_kat():
    raw = data('pq_bonsai_kat.json')
    assert hashlib.sha256(raw).hexdigest() == KAT_SHA256, 'not the file of the release'
    cases = json.loads(raw)['cases']
    for c in cases:
        args = [bytes.fromhex(c[k]) for k in ('public_key', 'message', 'signature', 'context')]
        assert verify(*args) == c['valid'], c['name']
    return len(cases)


def check_keys(doc):
    wallet = json.loads(data('pq_wallet_vectors.json'))
    seeds = {wallet['hdSeed']['ikm'], wallet['mnemonic']['ikm']}
    for k in doc['keys']:
        assert k['walletSeed'] in seeds
        info = b'Ycash PQ key' + b'\x03' + k['index'].to_bytes(4, 'big')
        seed = hkdf_sha256(bytes.fromhex(k['walletSeed']), info, 60)
        pk = bytes.fromhex(k['pk'])
        key_hash = hashlib.sha256(b'\x03' + pk).digest()
        assert seed.hex() == k['seed'] and len(pk) == 40 and pk[:20] == seed[40:]
        assert k['export'] == '3:%d:%d:%s' % (k['mode'], k['index'], k['seed'])
        assert k['keyhash'] == key_hash.hex() and k['script'] == '20%s53c2' % k['keyhash']
        for network, version in VERSIONS.items():
            address = k['addresses'][network]
            assert address == base58check_encode(bytes.fromhex(version) + key_hash)
            assert len(address) == 53 and address.startswith(PREFIXES[network])
    assert len({k['pk'] for k in doc['keys']}) == len(doc['keys']), 'one seed gives another key in each mode'


def check_spends(doc):
    keys = {k['name']: k for k in doc['keys']}
    for s in doc['spends']:
        tx = CTransaction()
        raw = bytes.fromhex(s['tx'])
        tx.deserialize(BytesIO(raw))
        assert tx.serialize() == raw and len(s['spent']) == len(tx.vin) and not any(i.scriptSig for i in tx.vin)
        spent = s['spent'][s['nIn']]
        script, script_sig = bytes.fromhex(spent['script']), bytes.fromhex(s['scriptSig'])

        def digest(hash_type):
            return pq_sighash(tx, s['nIn'], script, spent['value'], int(s['branchId'], 16), hash_type)

        got = evaluate(script_sig, script, s['flags'], digest)
        assert got == s['result'], (s['name'], got)
        hash_types = [t for t in range(256) if digest(t).hex() == s['digest']]
        assert len(hash_types) == 1, s['name']
        if s['signer'] is not None:
            assert s['result'] == '' and len(script_sig) == 7902 and len(list(read_ops(script_sig))) == 19
            signature, key = signature_of(script_sig)
            assert key.hex() == keys[s['signer']]['pk'] and hash_types == [signature[-1]]
        if s['name'].startswith('context-'):     # good signatures, of another protocol
            signature, key = signature_of(script_sig)
            other = {'context-empty': b'', 'context-zcash': b'ZcashT'}[s['name']]
            assert verify(key, digest(1), signature[:-1], other)
        if s['name'] in MADE_FOR:      # the row gets to the one check it is made for, and only that check refuses it
            signature, key = signature_of(script_sig)
            root, layers = walk(key, digest(1), signature[:-1])
            bytes_off, wanted = MADE_FOR[s['name']]
            assert [i for i in range(20) if root[i] != key[20 + i]] == bytes_off, s['name']
            assert all(got == (w if w[1] is not None else (w[0], got[1])) for got, w in zip(layers, wanted)), (s['name'], layers)
            assert (s['result'] == '') == (not bytes_off and all(w[0] == 232 for w in wanted))
        if s['result'] == '' and 'PQ_BONSAI' in s['flags']:   # what a node without the scheme says
            assert evaluate(script_sig, script, [f for f in s['flags'] if f != 'PQ_BONSAI'], digest) == PQ_SCHEME
    names = [s['name'] for s in doc['spends']]
    assert len(set(names)) == len(names) and set(MADE_FOR) <= set(names)
    return sum(s['result'] == '' for s in doc['spends']), len(names)


def decode(address, network, has_height):
    """The key hash of a Bonsai address on a network, or None. Without a Bonsai height there is none."""
    raw = base58check_decode(address)
    if not has_height or raw is None or len(raw) != 35 or raw[:3].hex() != VERSIONS[network]:
        return None
    return raw[3:].hex()


def check_addresses(doc):
    for k in doc['keys']:
        assert k['addressesNeedBonsaiHeight'] is True
        for network, address in k['addresses'].items():
            assert decode(address, network, True) == k['keyhash'] and decode(address, network, False) is None
    for a in doc['invalid_addresses']:
        raw = base58check_decode(a['address'])
        good = decode(a['address'], a['network'], True) is not None
        assert good == (a['bonsaiHeight'] == 'none') == (a['reason'] == 'no-bonsai-height'), a
        assert decode(a['address'], a['network'], False) is None and decode_pq_address(a['address']) is None, a
        assert a['reason'] != 'reserved-yed' or a['address'][:3] in ('ybb', 'ytb', 'yrb')
        if a['reason'].startswith('network-'):      # a good address, of another network
            other = a['reason'].split('-')[1]
            assert other != a['network'] and raw[:3].hex() == VERSIONS[other] and a['address'][:3] == PREFIXES[other]
    return len(doc['invalid_addresses'])


def main():
    doc = json.loads(data('pq_bonsai_vectors.json'))
    assert doc['format'] == 'ycash-pq-bonsai-vectors-1' and bytes.fromhex(doc['context']) == CONTEXT
    print('pq_bonsai_kat.json: %d cases have their recorded result' % check_kat())
    check_keys(doc)
    print('pq_bonsai_vectors.json: %d keys; %d of %d spends accepted, the rest refused with the recorded text; '
          '%d addresses refused' % (len(doc['keys']), *check_spends(doc), check_addresses(doc)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
