#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""The rows of pq_bonsai_vectors.json that the library cannot sign, each made for one check of the verifier or of
`is_canonical`. The signer is the Python one of test_framework/gen_pq_combined_vectors.py (BonsaiKey), not the crate.
Every row is the spend `all-regular` by the key `hd-0`. Test material only: a real key never signs like this.

    .venv/bin/python contrib/bonsai-vectors/bent.py            # compare with the file
    .venv/bin/python contrib/bonsai-vectors/bent.py --write    # put the rows at the end of "spends"
"""

import json
import os
import struct
import sys
from io import BytesIO

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'qa', 'rpc-tests'))

from test_framework import bonsai_verify as bv                    # noqa: E402
from test_framework import pq                                     # noqa: E402
from test_framework.gen_pq_combined_vectors import BonsaiKey      # noqa: E402
from test_framework.mininode import CTransaction                  # noqa: E402

FILE = os.path.join(ROOT, 'src', 'test', 'data', 'pq_bonsai_vectors.json')
CONTEXT = b'YcashT'
FALSE = 'Script evaluated without error but finished with a false/empty top stack element'
HEIGHTS = (8, 8, 16)            # bottom layer first
WOTS = 4 + 53 * 20
NAMES = ['root-first-byte', 'root-last-byte', 'second-counter-layer-1', 'second-counter-layer-2', 'digit-sum-233-layer-2']


def other_counter(key, message, signature, layer, digit_sum, skip):
    """`signature` with the one-time signature of `layer` made again: the counter after `skip` counters whose digits add
    up to `digit_sum`."""
    index = bv.message_digest(signature[:20], key.pk, message, CONTEXT) & 0xFFFFFFFF
    index >>= sum(HEIGHTS[:layer])
    tree, leaf = index >> HEIGHTS[layer], index & (1 << HEIGHTS[layer]) - 1
    assert layer > 0
    node = key._trees(layer - 1, index)[-1][0]      # the tree below has the number of this position
    counter = -1
    while skip >= 0:
        counter += 1
        digits = bv.wots_digits(key.pk_seed, layer, tree, leaf, node, struct.pack('>I', counter))
        skip -= bool(digits) and sum(digits) == digit_sum
    part = struct.pack('>I', counter) + b''.join(key._secret_chain(layer, tree, leaf, c, d) for c, d in enumerate(digits))
    at = 20 + 18 * 220 + sum(WOTS + 20 * h for h in HEIGHTS[:layer])
    assert len(part) == WOTS and signature[at:at + WOTS] != part
    return signature[:at] + part + signature[at + WOTS:]


def rows(doc):
    base = next(s for s in doc['spends'] if s['name'] == 'all-regular')
    seed = next(k for k in doc['keys'] if k['name'] == base['signer'])['seed']
    key = BonsaiKey(bytes.fromhex(seed))
    own, digest = key.pk, bytes.fromhex(base['digest'])
    honest = key.sign(digest)
    assert pq.pq_scriptsig(own, honest + b'\x01').hex() == base['scriptSig'], 'not the signature of the library'

    def row(name, comment, signature, result, shown=own, **more):
        return dict(base, name=name, comment=comment, signer=None, result=result,
                    scriptSig=pq.pq_scriptsig(shown, signature + b'\x01').hex(), **more)

    out = []
    for name, at, word in (('root-first-byte', 20, 'first'), ('root-last-byte', 39, 'last')):
        # A key with another root, in the output too. The digest is of that key, the tree is hd-0's.
        shown = own[:at] + bytes([own[at] ^ 1]) + own[at + 1:]
        script = pq.pqpkh_script_of(3, shown)
        tx = CTransaction()
        tx.deserialize(BytesIO(bytes.fromhex(base['tx'])))
        spent = [dict(base['spent'][0], script=script.hex())]
        other = pq.pq_sighash(tx, 0, script, spent[0]['value'], int(base['branchId'], 16), 1)
        key.pk = shown
        signature = key.sign(other)
        key.pk = own
        assert not bv.verify(shown, other, signature, CONTEXT)
        out.append(row(name, 'a signature that gives the root of the key in every byte but the %s' % word, signature, FALSE,
                       shown, spent=spent, digest=other.hex()))
    for layer in (1, 2):
        signature = other_counter(key, digest, honest, layer, 232, 1)
        assert bv.verify(own, digest, signature, CONTEXT)
        out.append(row('second-counter-layer-%d' % layer, 'the second qualifying counter in layer %d (the bottom layer is 0): '
                       'consensus accepts it, our signer never makes it' % layer, signature, ''))
    signature = other_counter(key, digest, honest, 2, 233, 0)
    assert not bv.verify(own, digest, signature, CONTEXT)
    out.append(row('digit-sum-233-layer-2', 'the top one-time signature made for digits that add up to 233, not 232',
                   signature, FALSE))
    assert [r['name'] for r in out] == NAMES
    return out


def text(doc):
    return (json.dumps(doc, indent=1, ensure_ascii=False) + '\n').encode()


def main():
    with open(FILE, 'rb') as f:
        raw = f.read()
    doc = json.loads(raw)
    mine = rows(doc)
    if '--write' not in sys.argv:
        assert doc['spends'][-len(mine):] == mine, 'the rows of bent.py are not the last rows of pq_bonsai_vectors.json'
        print('pq_bonsai_vectors.json: the %d rows of bent.py are up to date' % len(mine))
        return 0
    assert text(doc) == raw, 'this program does not write the file as the generator does'
    doc['spends'] = [s for s in doc['spends'] if s['name'] not in NAMES] + mine
    with open(FILE, 'wb') as f:
        f.write(text(doc))
    print('wrote', FILE)
    return 0


if __name__ == '__main__':
    sys.exit(main())
