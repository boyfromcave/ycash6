# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""Where the Yugen tests find the helper processes (doc/yugen-node.md, Helper build)."""

import os
import time

from .authproxy import JSONRPCException

# The build (src/Makefile.yugen.include) copies yugen-leafverify, yugen-sendbuild and yewd-yugen next to ycashd.
SRC = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', 'src'))


def yugen_helper(env, name):
    """The helper `name`: $env if set, else the built copy in src/."""
    return os.environ.get(env) or os.path.join(SRC, name)


def known_balance(node, addr):
    """z_getbalance of the wallet's Yugen address; -1 while its first scan (or a -rescan) is not finished."""
    try:
        return node.z_getbalance(addr)
    except JSONRPCException as e:
        if e.error['code'] != -4 or 'not known yet' not in e.error['message']:
            raise
        return -1


# For a stub of the wallet engine: saves the scan of a chain without Yugen outputs up to the node's tip, as the real engine
# does before each method (doc/yugen-node.md N-A6: ycashd compares the file with its note tree).
STUB_SCAN = r'''
def scan():
    import base64, json, os, sys, urllib.request
    opts = dict(a[1:].split('=', 1) for a in sys.argv[1:] if a.startswith('-') and '=' in a)
    cred = open(opts['rpccookiefile']).read().strip()
    req = urllib.request.Request('http://' + opts['node'], data=b'{"id":1,"method":"yugen_getinfo","params":[]}',
                                 headers={'Authorization': 'Basic ' + base64.b64encode(cred.encode()).decode()})
    info = json.loads(urllib.request.urlopen(req, timeout=120).read())['result']
    tip, act = info['tip_height'], info['activation_height']
    if tip < act:
        return
    wf = os.path.join(opts['datadir'], 'wallet.json')
    st = json.load(open(wf))
    st.update(scanned=tip, leaves=['00' * 48], sizes={h: 1 for h in range(act, tip + 1)}, notes=st.get('notes') or [])
    with open(wf + '.stub', 'w') as f:
        json.dump(st, f)
    os.rename(wf + '.stub', wf)
'''


def wait_scanned(node, timeout=60):
    """Until the wallet's Yugen account is scanned to the tip (no -yugenhosts)."""
    t0 = time.time()
    while node.z_gettotalbalance().get('yugen_status') != 'incomplete':
        assert time.time() - t0 < timeout, node.z_gettotalbalance()
        time.sleep(0.2)
