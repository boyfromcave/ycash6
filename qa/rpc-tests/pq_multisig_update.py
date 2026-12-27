#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Update in place across a Falcon multisig output (beta7 MS-10 step 3a; docs/plans/beta7/sections/falcon-multisig.md).

The steps of pq_bonsai_update.py with an output 20 <32> 52 c3 of a 2-of-3: a 6.25.0-beta6 ycashd mines it in a
hand-made block, this build starts on the same directory without -reindex and indexes it, two of the three keys spend
it, the node restarts, and a node synced from genesis has the same tip, UTXO hash, pools and address balance.

    YCASHD_BETA6=<beta6 ycashd> ZCASHD=<ycashd> python qa/rpc-tests/pq_multisig_update.py --tmpdir=<dir>
"""

from test_framework import pq
from pq_bonsai_update import UpdateInPlaceTest
from pq_multisig_policy import Policy


class MultisigUpdateTest(UpdateInPlaceTest):
    feature = 'multisig'
    form_hex = '52c3'

    def feature_args(self):
        return []           # the multisig rule is on from the Falcon height, the forms by default

    def form_script(self):
        pq.falcon_set_build_dir(self.options.tmpdir)
        assert pq.falcon_signer_available(), 'the Falcon signer does not build: this test needs a C compiler'
        keys = []
        for i in range(3):
            pk, sk = pq.falcon_keygen(bytes([0x40 + i]) * 48)
            keys.append((pk, sk, pq.key_hash(pq.SCHEME_FN_DSA_512, pk)))
        self.policy = Policy(2, keys)
        return self.policy.spk

    def spend_form(self, coin, outs, branch):
        from test_framework import vault as v
        tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], outs)
        tx.vin[0].scriptSig = self.policy.script_sig(tx, 0, coin[2], branch, signers=[0, 2])
        tx.rehash()
        return tx


if __name__ == '__main__':
    MultisigUpdateTest().main()
