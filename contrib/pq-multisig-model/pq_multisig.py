#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""Reference model of Falcon multisig (docs/plans/yellowback-pq-multisig-spec.md).

Written from the specification, not from a node: every node line and every wallet is checked against it.
It holds the policy, output and address encodings, a script evaluator for OP_CHECKPQMULTISIG (0xc3) with the
ZIP-243 message, and the partial-transaction container.

  scripts/pq_multisig.py prove           # the three address versions: proof, and no overlap with any family
  scripts/pq_multisig.py sizes           # scriptSig, input, transaction and dust sizes, from built scripts
  scripts/pq_multisig.py vectors         # print scripts/data/pq_multisig_static.json (--write writes it)
  scripts/pq_multisig.py check           # regenerate the file and compare it byte for byte; replay every row
  scripts/pq_multisig.py selftest        # sign and evaluate the accepted and rejected spends of spec 3.9
  scripts/pq_multisig.py mutants         # change one rule at a time: the vectors and spends must notice each change
  scripts/pq_multisig.py evaluate FILE   # replay pq_multisig_spends.json: every verdict must be the model's

Exit status 0 only if every check passes. Standard library only. Falcon itself (vectors, check, selftest,
mutants, evaluate) comes from ycash6's qa/rpc-tests/test_framework/pq.py: the verifier is pure Python, the signer is
the node's vendored C, built once with $CC. `--ycash6 DIR` or $YCASH6_DIR names that tree; the default is
ycash6/ beside scripts/, or the one of the workspace that a wt/ worktree belongs to.

The signing randomness below is fixed so that the vectors can be regenerated. A wallet never does that (spec 6).
"""
import argparse
import base64
import binascii
import functools
import hashlib
import hmac
import importlib.util
import json
import os
import struct
import sys
import types

import pq_addr_prefix as prefix

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC_FILE = os.path.join(HERE, "data", "pq_multisig_static.json")

# --- Constants (spec 3.1) -------------------------------------------------------------------------------------

OP_CHECKPQSIG, OP_CHECKPQMULTISIG = 0xC2, 0xC3
POLICY_TAG = b"YcashPQMultisig1"
SCHEME_SLH, SCHEME_FALCON, SCHEME_BONSAI = 1, 2, 3
MAX_KEYS = 16
MAX_STANDARD_K = 5
SIGHASH_ALL = 1
PK_BYTES, SIG_BYTES = 897, 667                     # a signature with its hash type
CHUNKS = (520, SIG_BYTES - 520, 520, PK_BYTES - 520)     # 520, 147, 520, 377
MAX_STANDARD_SCRIPTSIG = 9000
MAX_SCRIPT, MAX_ELEMENT, MAX_OPS, MAX_STACK = 10000, 520, 201, 1000
MAX_MONEY = 21_000_000 * 100_000_000
EXPIRY_THRESHOLD = 500_000_000                     # src/consensus/consensus.h: no expiry height from here up
FINAL_SEQUENCE = 0xFFFFFFFF
SIGOP_COST = 20                                    # pq::SIGOP_COST, policy only
WALLET_KEY_INFO = b"Ycash PQ key"                  # today's DerivePQSeed (quantum spec A-12)
COSIGNER_KEY_INFO = b"Ycash PQ multisig key"       # co-signer keys, spec 4.1

BRANCH_PQREADY, BRANCH_VAULT, BRANCH_YUGEN = 0x50515231, 0x6D5B7A31, 0x59474E30
BRANCHES = (BRANCH_PQREADY, BRANCH_VAULT, BRANCH_YUGEN)
SAPLING_GROUP, YUGEN_GROUP = 0x892F2085, 0x59474E47

FLAGS = {name: 1 << bit for name, bit in {
    "P2SH": 0, "STRICTENC": 1, "LOW_S": 3, "NULLDUMMY": 4, "SIGPUSHONLY": 5, "MINIMALDATA": 6,
    "DISCOURAGE_UPGRADABLE_NOPS": 7, "CLEANSTACK": 8, "CHECKLOCKTIMEVERIFY": 9, "CHECKSEQUENCEVERIFY": 10,
    "VAULT": 11, "PQ_FALCON": 12, "PQ": 13, "PQ_BONSAI": 14}.items()}
BLOCK_FLAGS = ("P2SH", "CHECKLOCKTIMEVERIFY", "PQ", "PQ_FALCON")
RELAY_FLAGS = BLOCK_FLAGS + ("STRICTENC", "MINIMALDATA", "LOW_S", "NULLDUMMY", "CLEANSTACK",
                             "DISCOURAGE_UPGRADABLE_NOPS")

NETWORKS = ("main", "test", "regtest")             # the container's network byte is the index
PREFIXES = {"main": ("sqk", 0x4DDD99), "test": ("tqk", 0x4F65AE), "regtest": ("rqk", 0x4C5584)}
BONSAI = {"main": ("sqb", 0x4DDC8C), "test": ("tqb", 0x4F64A1), "regtest": ("rqb", 0x4C5477)}
YED_FORMS = {"main": "ybk", "test": "ytk", "regtest": "yrk"}         # no such address exists
BONSAI_YED_FORMS = {"main": "ybb", "test": "ytb", "regtest": "yrb"}  # nor this


class Unsupported(Exception):
    """The model does not cover this script or transaction. Never a verdict."""


class RpcError(Exception):
    """An RPC refuses; str() is the error text of spec 4.3. `signer` is the key index that the text names, if any."""

    def __init__(self, text, signer=None):
        super().__init__(text)
        self.signer = signer


# --- Falcon, from ycash6 --------------------------------------------------------------------------------------

_ycash6_dir = None


@functools.lru_cache(maxsize=None)
def falcon():
    """ycash6's pq.py, loaded as a file: it needs no other module for what is used here."""
    root = os.path.dirname(HERE)
    tried = [_ycash6_dir] if _ycash6_dir else [os.path.join(root, "ycash6"),
                                                os.path.join(root, "..", "..", "ycash6")]
    for tree in tried:
        path = os.path.join(tree, "qa", "rpc-tests", "test_framework", "pq.py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("ycash_pq", os.path.abspath(path))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise SystemExit("ycash6 tree not found (tried: %s); use --ycash6 DIR" % ", ".join(tried))


@functools.lru_cache(maxsize=None)
def pq_verify(scheme, pk, sig, message):
    return falcon().verify(scheme, pk, sig, message)


def sha256(data):
    return hashlib.sha256(data).digest()


# --- Policy, output, address (spec 3.2, 3.7) ------------------------------------------------------------------

def key_hash(pk, scheme=SCHEME_FALCON):
    return sha256(bytes([scheme]) + pk)


def raw_policy(k, n, hashes):
    """The bytes as given, valid or not."""
    return bytes([k, n]) + b"".join(hashes)


def parse_policy(data):
    """(k, n, hashes), or None: step 5 of spec 3.3."""
    if len(data) < 34:
        return None
    k, n = data[0], data[1]
    if not 1 <= n <= MAX_KEYS or not 1 <= k <= n or len(data) != 2 + 32 * n:
        return None
    hashes = [data[2 + 32 * i:34 + 32 * i] for i in range(n)]
    if any(a >= b for a, b in zip(hashes, hashes[1:])):
        return None
    return k, n, hashes


def make_policy(k, hashes):
    """The policy of a key set, in whatever order the hashes come."""
    policy = raw_policy(k, len(hashes), sorted(hashes))
    if parse_policy(policy) is None:
        raise ValueError("not a policy")
    return policy


def policy_hash(policy):
    return sha256(POLICY_TAG + bytes([SCHEME_FALCON]) + policy)


def output_script(phash):
    return b"\x20" + phash + bytes([0x50 + SCHEME_FALCON, OP_CHECKPQMULTISIG])


def single_script(khash, scheme=SCHEME_FALCON):
    return b"\x20" + khash + bytes([0x50 + scheme, OP_CHECKPQSIG])


def address(network, phash):
    return prefix.b58check(PREFIXES[network][1].to_bytes(3, "big") + phash)


def key_address(network, khash):
    return prefix.b58check(prefix.D9[(network, "yec", SCHEME_FALCON)][1].to_bytes(3, "big") + khash)


def b58decode_check(text):
    """The bytes under a Base58Check string, or None."""
    n = 0
    for c in text:
        if c not in prefix.B58:
            return None
        n = n * 58 + prefix.B58.index(c)
    data = b"\0" * (len(text) - len(text.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(data) < 4 or sha256(sha256(data[:-4]))[:4] != data[-4:]:
        return None
    return data[:-4]


def decode_address(network, text):
    """The policy hash of a multisig address of this network, or None."""
    data = b58decode_check(text)
    if data is None or len(data) != 35 or data[:3] != PREFIXES[network][1].to_bytes(3, "big"):
        return None
    return data[3:]


def decode_key_address(network, text):
    data = b58decode_check(text)
    want = prefix.D9[(network, "yec", SCHEME_FALCON)][1].to_bytes(3, "big")
    return data[3:] if data is not None and len(data) == 35 and data[:3] == want else None


def make_record(network, policy):
    """The policy record of spec 4.2."""
    k, n, hashes = parse_policy(policy)
    return {"type": "ycash-pqmultisig", "version": 1, "network": network, "scheme": SCHEME_FALCON, "k": k, "n": n,
            "keys": [key_address(network, h) for h in hashes], "address": address(network, policy_hash(policy))}


def derive_seed(ikm, scheme, index, info=COSIGNER_KEY_INFO):
    """HKDF-SHA256 (RFC 5869) as DerivePQSeed: empty salt, info = label, scheme, index big-endian; 48 bytes."""
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    info += bytes([scheme]) + struct.pack(">I", index)
    first = hmac.new(prk, info + b"\1", hashlib.sha256).digest()
    return first + hmac.new(prk, first + info + b"\2", hashlib.sha256).digest()[:16]


def create_error(k, n):
    """What pqmultisig_create answers for k and n (spec 4.3): "" where a wallet may create the policy."""
    if not 2 <= n <= MAX_KEYS:
        return "pqmultisig-n-out-of-range"
    if not 1 <= k <= n:
        return "pqmultisig-k-out-of-range"
    return "pqmultisig-k-not-relayable" if k > MAX_STANDARD_K else ""


def key_entry(network, text):
    """The key hash of one entry of pqmultisig_create: an address or a public key in hex."""
    if len(text) == 2 * PK_BYTES and all(c in "0123456789abcdefABCDEF" for c in text):
        pk = bytes.fromhex(text)
        if pk[0] != 0x09:                          # the header of a Falcon-512 public key
            raise RpcError("pqmultisig-key-invalid")
        return key_hash(pk)
    data = b58decode_check(text)
    if data is not None and len(data) == 35:
        version = int.from_bytes(data[:3], "big")
        if version == prefix.D9[(network, "yec", SCHEME_FALCON)][1]:
            return data[3:]
        if version in (prefix.D9[(network, "yec", SCHEME_SLH)][1], BONSAI[network][1]):
            raise RpcError("pqmultisig-key-scheme")
    raise RpcError("pqmultisig-key-invalid")


def create(network, k, entries):
    """The policy that pqmultisig_create makes, with every refusal in the order of spec 4.3."""
    error = create_error(k, len(entries))
    if error:
        raise RpcError(error)
    hashes = [key_entry(network, text) for text in entries]
    if len(set(hashes)) != len(hashes):
        raise RpcError("pqmultisig-duplicate-key")
    return make_policy(k, hashes)


def read_record(network, record):
    """The policy of a record (spec 4.2), as pqmultisig_import reads it."""
    want = {"type": str, "version": int, "network": str, "scheme": int, "k": int, "n": int, "keys": list,
            "address": str}
    if (type(record) is not dict or set(record) != set(want) or any(type(record[f]) is not t for f, t in want.items())
            or any(type(text) is not str for text in record["keys"]) or record["type"] != "ycash-pqmultisig"
            or record["version"] != 1 or record["network"] != network or record["scheme"] != SCHEME_FALCON
            or record["n"] != len(record["keys"])):
        raise RpcError("pqmultisig-record-mismatch")
    policy = create(network, record["k"], record["keys"])
    if make_record(network, policy) != record:                 # key order, address, a key given in hex
        raise RpcError("pqmultisig-record-mismatch")
    return policy


# --- Serialization --------------------------------------------------------------------------------------------

def compact_size(n):
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


class Reader:
    """Bounded reader: every length is compared with what is left before anything is taken."""

    def __init__(self, data):
        self.data, self.pos = data, 0

    def left(self):
        return len(self.data) - self.pos

    def take(self, n):
        if n > self.left():
            raise ValueError("truncated")
        self.pos += n
        return self.data[self.pos - n:self.pos]

    def uint(self, size):
        return int.from_bytes(self.take(size), "little")

    def int64(self):
        return struct.unpack("<q", self.take(8))[0]

    def size(self):
        first = self.uint(1)
        if first < 253:
            return first
        width, least = {253: (2, 253), 254: (4, 0x10000), 255: (8, 0x100000000)}[first]
        n = self.uint(width)
        if n < least:
            raise ValueError("compactSize is not minimal")
        return n

    def var(self):
        return self.take(self.size())


class Tx:
    """A v4 Sapling-format transaction with transparent parts only."""

    def __init__(self, vin, vout, lock_time=0, expiry=0):
        self.vin = [list(i) for i in vin]           # [txid + index (36 bytes), scriptSig, sequence]
        self.vout = [tuple(o) for o in vout]        # (value, script)
        self.lock_time, self.expiry = lock_time, expiry

    def copy(self):
        return Tx(self.vin, self.vout, self.lock_time, self.expiry)

    def serialize(self):
        out = [struct.pack("<II", 0x80000004, SAPLING_GROUP), compact_size(len(self.vin))]
        for prevout, script, sequence in self.vin:
            out += [prevout, compact_size(len(script)), script, struct.pack("<I", sequence)]
        out.append(compact_size(len(self.vout)))
        for value, script in self.vout:
            out += [struct.pack("<q", value), compact_size(len(script)), script]
        return b"".join(out) + struct.pack("<IIq", self.lock_time, self.expiry, 0) + b"\0\0\0"

    def txid(self):
        return sha256(sha256(self.serialize()))[::-1].hex()

    @classmethod
    def parse(cls, data):
        r = Reader(data)
        if r.uint(4) != 0x80000004 or r.uint(4) != SAPLING_GROUP:
            raise ValueError("not a v4 Sapling-format transaction")
        vin, vout = [], []
        for _ in range(r.size()):
            vin.append((r.take(36), r.var(), r.uint(4)))
        for _ in range(r.size()):
            vout.append((r.int64(), r.var()))
        tx = cls(vin, vout, r.uint(4), r.uint(4))
        if r.take(8) != bytes(8) or r.size() or r.size() or r.size():
            raise ValueError("a Sapling part or a JoinSplit")
        if r.left():
            raise ValueError("bytes after the transaction")
        return tx


def blake(person, data):
    return hashlib.blake2b(data, digest_size=32, person=person).digest()


def sighash(tx, n_in, script_code, amount, branch_id, hash_type=SIGHASH_ALL):
    """The ZIP-243 per-input hash, in memory order, for a transaction without shielded parts."""
    base, anyone = hash_type & 0x1F, bool(hash_type & 0x80)
    zero = bytes(32)
    outputs = [struct.pack("<q", v) + compact_size(len(s)) + s for v, s in tx.vout]
    prevouts = zero if anyone else blake(b"ZcashPrevoutHash", b"".join(i[0] for i in tx.vin))
    sequences = zero if anyone or base in (2, 3) else \
        blake(b"ZcashSequencHash", b"".join(struct.pack("<I", i[2]) for i in tx.vin))
    if base not in (2, 3):
        outs = blake(b"ZcashOutputsHash", b"".join(outputs))
    else:
        outs = blake(b"ZcashOutputsHash", outputs[n_in]) if base == 3 and n_in < len(outputs) else zero
    prevout, _, sequence = tx.vin[n_in]
    return blake(b"ZcashSigHash" + struct.pack("<I", branch_id),
                 struct.pack("<II", 0x80000004, SAPLING_GROUP) + prevouts + sequences + outs + zero * 3
                 + struct.pack("<IIqI", tx.lock_time, tx.expiry, 0, hash_type)
                 + prevout + compact_size(len(script_code)) + script_code
                 + struct.pack("<qI", amount, sequence))


# --- Script evaluation (spec 3.3) -----------------------------------------------------------------------------

def push(data):
    if not data:
        return b"\0"
    if len(data) == 1 and 1 <= data[0] <= 16:
        return bytes([0x50 + data[0]])
    if data == b"\x81":
        return b"\x4f"
    return push_long(data)


def push_long(data):
    """A length-prefixed push, never OP_n."""
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) <= 255:
        return bytes([0x4C, len(data)]) + data
    return b"\x4d" + struct.pack("<H", len(data)) + data


def operations(script):
    """(opcode, data or None); ends with (None, None) where the script is cut off inside a push."""
    pos = 0
    while pos < len(script):
        op = script[pos]
        pos += 1
        if op > 0x4E:
            yield op, None
            continue
        size = op
        if op >= 0x4C:
            width = 1 << (op - 0x4C)
            if pos + width > len(script):
                yield None, None
                return
            size = int.from_bytes(script[pos:pos + width], "little")
            pos += width
        if pos + size > len(script):
            yield None, None
            return
        yield op, script[pos:pos + size]
        pos += size


def push_only(script):
    return all(op is not None and op <= 0x60 for op, _ in operations(script))


class ScriptError(Exception):
    pass


def truthy(item):
    return any(item[:-1]) or bool(item) and item[-1] not in (0, 0x80)


class Checker:
    """What a script needs from its transaction. `verifications` counts signature checks."""

    def __init__(self, tx, n_in, amount, branch_id):
        self.tx, self.n_in, self.amount, self.branch_id = tx, n_in, amount, branch_id
        self.verifications = 0

    def check(self, scheme, sig, pk, script_code):
        self.verifications += 1
        message = sighash(self.tx, self.n_in, script_code, self.amount, self.branch_id, sig[-1])
        return pq_verify(scheme, pk, sig[:-1], message)


def op_checkpqmultisig(stack, script, flags, checker):
    """Steps 2 to 11 of spec 3.3."""
    if len(stack) < 3:                                                       # 2
        raise ScriptError("INVALID_STACK_OPERATION")
    if stack[-1] != bytes([SCHEME_FALCON]) or not flags & FLAGS["PQ_FALCON"]:   # 3
        raise ScriptError("PQ_SCHEME")
    if len(stack[-2]) != 32:                                                 # 4
        raise ScriptError("PQ_SIZE")
    policy = parse_policy(stack[-3])                                         # 5
    if policy is None:
        raise ScriptError("PQ_MULTISIG_POLICY")
    if policy_hash(stack[-3]) != stack[-2]:                                  # 6
        raise ScriptError("PQ_MULTISIG_HASH")
    k, _, hashes = policy
    if len(stack) < 3 + 4 * k:                                               # 7
        raise ScriptError("INVALID_STACK_OPERATION")
    base = len(stack) - 3 - 4 * k
    signers = [stack[base + 4 * j:base + 4 * j + 4] for j in range(k)]
    if any(len(chunk) != size for s in signers for chunk, size in zip(s, CHUNKS)):   # 8
        raise ScriptError("PQ_CHUNK")
    if any(s[1][-1] != SIGHASH_ALL for s in signers):                        # 9
        raise ScriptError("SIG_HASHTYPE")
    position = -1
    for sig_a, sig_b, pk_a, pk_b in signers:                                 # 10
        khash = key_hash(pk_a + pk_b)
        if khash not in hashes[position + 1:]:
            raise ScriptError("PQ_MULTISIG_KEY")
        position = hashes.index(khash)
        if not checker.check(SCHEME_FALCON, sig_a + sig_b, pk_a + pk_b, script):
            raise ScriptError("PQ_MULTISIG_SIG")
    del stack[base:]                                                         # 11
    stack.append(b"\1")


def op_checkpqsig(stack, script, flags, checker):
    """OP_CHECKPQSIG as it is today (quantum spec), so that the two opcodes can be tested together."""
    if len(stack) < 2:
        raise ScriptError("INVALID_STACK_OPERATION")
    if stack[-1] == bytes([SCHEME_BONSAI]) and flags & FLAGS["PQ_BONSAI"]:
        raise Unsupported("scheme 3 is not in this model")
    if stack[-1] not in (b"\1", b"\2") or stack[-1] == b"\2" and not flags & FLAGS["PQ_FALCON"]:
        raise ScriptError("PQ_SCHEME")
    scheme = stack[-1][0]
    if len(stack[-2]) != 32:
        raise ScriptError("PQ_SIZE")
    lengths = (falcon().PUBKEY_SIZE[scheme], falcon().SIG_SIZE[scheme] + 1)
    below, parts = 2, []
    for length in lengths:
        if len(stack) < below + 1:
            raise ScriptError("INVALID_STACK_OPERATION")
        count = stack[-below - 1]
        if len(count) != 1 or not 1 <= count[0] <= -(-length // MAX_ELEMENT):
            raise ScriptError("PQ_CHUNK")
        end = len(stack) - below - 1
        if end < count[0]:
            raise ScriptError("INVALID_STACK_OPERATION")
        parts.append(stack[end - count[0]:end])
        below += 1 + count[0]
    if any(len(c) != MAX_ELEMENT for part in parts for c in part[:-1]):
        raise ScriptError("PQ_CHUNK")
    pk, sig = (b"".join(part) for part in parts)
    if (len(pk), len(sig)) != lengths:
        raise ScriptError("PQ_SIZE")
    if sig[-1] == 0x11:
        raise Unsupported("shared signatures are not in this model")
    if flags & FLAGS["STRICTENC"] and sig[-1] & 0x7F not in (1, 2, 3):
        raise ScriptError("SIG_HASHTYPE")
    ok = key_hash(pk, scheme) == stack[-2] and checker.check(scheme, sig, pk, script)
    del stack[len(stack) - below:]
    stack.append(b"\1" if ok else b"")


def eval_script(stack, script, flags, checker):
    """The part of EvalScript that these spends use. An opcode outside it raises Unsupported when executed."""
    if len(script) > MAX_SCRIPT:
        raise ScriptError("SCRIPT_SIZE")
    ops = pq_checks = 0
    branches = []

    def need(n):
        if len(stack) < n:
            raise ScriptError("INVALID_STACK_OPERATION")

    for op, data in operations(script):
        if op is None:
            raise ScriptError("BAD_OPCODE")
        if data is not None and len(data) > MAX_ELEMENT:
            raise ScriptError("PUSH_SIZE")
        if op > 0x60:
            ops += 1
            if ops > MAX_OPS:
                raise ScriptError("OP_COUNT")
        if op in range(0x7E, 0x82) or op in range(0x83, 0x87) or op in (0x8D, 0x8E, 0xAB) or op in range(0x95, 0x9A):
            raise ScriptError("DISABLED_OPCODE")
        run = all(branches)
        if op <= 0x4E:
            if run:
                if flags & FLAGS["MINIMALDATA"] and push(data)[0] != op:
                    raise ScriptError("MINIMALDATA")
                stack.append(data)
        elif op in (0x63, 0x64):                                             # IF, NOTIF
            value = False
            if run:
                if not stack:
                    raise ScriptError("UNBALANCED_CONDITIONAL")
                value = truthy(stack.pop()) == (op == 0x63)
            branches.append(value)
        elif op in (0x67, 0x68):                                             # ELSE, ENDIF
            if not branches:
                raise ScriptError("UNBALANCED_CONDITIONAL")
            if op == 0x67:
                branches[-1] = not branches[-1]
            else:
                branches.pop()
        elif not run:
            if op in (0x65, 0x66):                                           # VERIF, VERNOTIF
                raise ScriptError("BAD_OPCODE")
        elif op == 0x4F or 0x51 <= op <= 0x60:
            stack.append(b"\x81" if op == 0x4F else bytes([op - 0x50]))
        elif op == 0x61:                                                     # NOP
            pass
        elif op == 0x69:                                                     # VERIFY
            need(1)
            if not truthy(stack[-1]):
                raise ScriptError("VERIFY")
            stack.pop()
        elif op == 0x75:                                                     # DROP
            need(1)
            stack.pop()
        elif op == 0x76:                                                     # DUP
            need(1)
            stack.append(stack[-1])
        elif op == 0xA9:                                                     # HASH160
            need(1)
            stack.append(hash160(stack.pop()))
        elif op in (0x87, 0x88):                                             # EQUAL, EQUALVERIFY
            need(2)
            same = stack.pop() == stack.pop()
            if op == 0x87:
                stack.append(b"\1" if same else b"")
            elif not same:
                raise ScriptError("EQUALVERIFY")
        elif op in (OP_CHECKPQSIG, OP_CHECKPQMULTISIG):
            if not flags & FLAGS["PQ"]:                                      # step 0
                raise ScriptError("BAD_OPCODE")
            pq_checks += 1                                                   # step 1: one counter for both
            if pq_checks > 1:
                raise ScriptError("PQ_COUNT")
            (op_checkpqsig if op == OP_CHECKPQSIG else op_checkpqmultisig)(stack, script, flags, checker)
        elif 0xBA <= op <= 0xBF or op > OP_CHECKPQMULTISIG:
            raise ScriptError("BAD_OPCODE")
        else:
            raise Unsupported("opcode 0x%02x is not in this model" % op)
        if len(stack) > MAX_STACK:
            raise ScriptError("STACK_SIZE")
    if branches:
        raise ScriptError("UNBALANCED_CONDITIONAL")


def hash160(data):
    try:
        return hashlib.new("ripemd160", sha256(data)).digest()
    except ValueError as e:
        raise Unsupported("this Python has no RIPEMD-160") from e


def flag_bits(flags):
    """Flags as names, a comma-separated string or the number."""
    if isinstance(flags, int):
        return flags
    names = [f for f in flags.split(",") if f] if isinstance(flags, str) else flags
    return sum(FLAGS[name] for name in set(names))


def evaluate(tx, n_in, spent, flags, branch_id=BRANCH_PQREADY, checker=None):
    """Evaluate input n_in of tx (a Tx or its bytes). `spent` has one (value, scriptPubKey) for each input.
    Returns "OK" or the node's error name without SCRIPT_ERR_."""
    tx = tx if isinstance(tx, Tx) else Tx.parse(tx)
    if len(spent) != len(tx.vin):
        raise ValueError("one spent output for each input")
    flags = flag_bits(flags)
    amount, script_pubkey = spent[n_in]
    script_sig = tx.vin[n_in][1]
    checker = checker or Checker(tx, n_in, amount, branch_id)
    if not script_sig and len(script_pubkey) == 35 and script_pubkey[-1] == OP_CHECKPQSIG and flags & FLAGS["PQ"]:
        raise Unsupported("shared signatures are not in this model")
    try:
        if flags & FLAGS["SIGPUSHONLY"] and not push_only(script_sig):
            raise ScriptError("SIG_PUSHONLY")
        stack = []
        eval_script(stack, script_sig, flags, checker)
        saved = list(stack)
        eval_script(stack, script_pubkey, flags, checker)
        if not stack or not truthy(stack[-1]):
            raise ScriptError("EVAL_FALSE")
        if flags & FLAGS["P2SH"] and is_p2sh(script_pubkey):
            if not push_only(script_sig):
                raise ScriptError("SIG_PUSHONLY")
            stack = saved
            eval_script(stack, stack.pop(), flags, checker)
            if not stack or not truthy(stack[-1]):
                raise ScriptError("EVAL_FALSE")
        if flags & FLAGS["CLEANSTACK"] and len(stack) != 1:
            raise ScriptError("CLEANSTACK")
    except ScriptError as e:
        return str(e)
    return "OK"


def is_multisig(script):
    return len(script) == 35 and script[0] == 0x20 and script[33] == 0x52 and script[34] == OP_CHECKPQMULTISIG


def is_p2sh(script):
    return len(script) == 23 and script[:2] == b"\xa9\x14" and script[-1] == 0x87


def standard_input(script_sig):
    """The input rule of spec 3.6 for a coin at a multisig address, apart from the first-use height."""
    if len(script_sig) > MAX_STANDARD_SCRIPTSIG or not push_only(script_sig):
        return False
    pushes = [data for _, data in operations(script_sig)]
    policy = parse_policy(pushes[-1]) if pushes and pushes[-1] is not None else None
    return policy is not None and len(pushes) == 4 * policy[0] + 1


def flat_sigops(script):
    """GetPQSigOpCount(script): 20 for each OP_CHECKPQSIG, 320 for each OP_CHECKPQMULTISIG, executed or not."""
    n = 0
    for op, _ in operations(script):
        n += {OP_CHECKPQSIG: SIGOP_COST, OP_CHECKPQMULTISIG: SIGOP_COST * MAX_KEYS}.get(op, 0)
    return n


def sigops(script_sig, script_pubkey):
    """The policy sigops of one input: GetPQSigOpCount(tx, view) with the multisig rule of spec 3.6."""
    pushes = [data for _, data in operations(script_sig)] if push_only(script_sig) else []
    last = pushes[-1] if pushes and pushes[-1] is not None else b""
    if is_multisig(script_pubkey):
        policy = parse_policy(last)
        spent = SIGOP_COST * policy[0] if policy else flat_sigops(script_pubkey)
    else:
        spent = flat_sigops(script_pubkey) + (flat_sigops(last) if is_p2sh(script_pubkey) else 0)
    return flat_sigops(script_sig) + spent


def dust(rate):
    """The dust limit of every multisig output, at `rate` zatoshi per 1,000 bytes."""
    largest = 1575 * MAX_STANDARD_K + 2 + 32 * MAX_KEYS + 3
    return 3 * ((8 + 1 + 35 + largest + 43) * rate // 1000)


# --- Signing --------------------------------------------------------------------------------------------------

def script_sig(signers, policy):
    """signers: (signature with hash type, public key), in ascending key order."""
    out = b""
    for sig, pk in signers:
        out += push(sig[:520]) + push(sig[520:]) + push(pk[:520]) + push(pk[520:])
    return out + push(policy)


def entropy_for(*parts):
    """88 fixed bytes: vectors only."""
    return hashlib.shake_256(b"ycash-pq-multisig-static-1 entropy " + repr(parts).encode()).digest(88)


def sign_message(key, message, label, hash_type=SIGHASH_ALL):
    sig = falcon().falcon_sign(key["sk"], message, entropy_for(label, key["pk"].hex(), message.hex()))
    if not pq_verify(SCHEME_FALCON, key["pk"], sig, message):
        raise ValueError("the signer made a signature that does not verify")
    return sig + bytes([hash_type])


def sign(tx, n_in, spent, keys, policy, branch_id=BRANCH_PQREADY):
    """The scriptSig that `keys` (dicts with pk and sk) make for input n_in. Any key set may be given: this also
    builds the spends that must be rejected, as long as the caller gives exactly those keys."""
    amount, script_pubkey = spent[n_in]
    message = sighash(tx, n_in, script_pubkey, amount, branch_id)
    ordered = sorted(keys, key=lambda key: key_hash(key["pk"]))
    return script_sig([(sign_message(key, message, "spend"), key["pk"]) for key in ordered], policy)


# --- Container (spec 4.4) -------------------------------------------------------------------------------------

MAGIC = b"YPMT"
MALFORMED = "pqmultisig-container-malformed"
SHAPE = "pqmultisig-container-shape"
MAX_CONTAINER = 2_097_152                          # bytes, decoded
MAX_CONTAINER_TEXT = 2_796_204                     # characters: 4 * ceil(MAX_CONTAINER / 3)
MIN_CONTAINER = 45                                 # 4 + 1 + 1 + 4, two one-byte lengths, m, 32


def output_known(script):
    """P2PKH, P2SH, TX_PQPKH or TX_PQMULTISIG."""
    return (len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[-2:] == b"\x88\xac" or is_p2sh(script)
            or is_multisig(script) or len(script) == 35 and script[0] == 0x20 and script[33] - 0x50 in (1, 2, 3)
            and script[34] == OP_CHECKPQSIG)


def money(value):
    return 0 <= value <= MAX_MONEY


def money_sum(values):
    """The sum. Each value and the total after each addition must be in range, so that no 64-bit sum can wrap."""
    total = 0
    for value in values:
        if not money(value):
            raise ValueError("value out of range")
        total += value
        if not money(total):
            raise ValueError("sum out of range")
    return total


def check_shape(tx):
    """The rules of row 7 of spec 4.4 for a transaction that parsed."""
    if not tx.vin or any(i[1] for i in tx.vin):
        raise ValueError("no input, or a scriptSig")
    if len({i[0] for i in tx.vin}) != len(tx.vin):
        raise ValueError("an outpoint twice")
    if any(i[2] != FINAL_SEQUENCE for i in tx.vin):
        raise ValueError("a sequence")
    if tx.lock_time != 0:
        raise ValueError("a lock time")
    if tx.expiry >= EXPIRY_THRESHOLD:
        raise ValueError("an expiry height that no block accepts")
    if not tx.vout:
        raise ValueError("no output")
    if not all(output_known(s) for _, s in tx.vout):
        raise ValueError("an output of another kind")
    money_sum(v for v, _ in tx.vout)


class Container:
    def __init__(self, network, branch_id, tx, policy, amounts, signers=()):
        self.network, self.branch_id, self.tx, self.policy = network, branch_id, tx, policy
        self.amounts, self.signers = list(amounts), dict(signers)    # signers: key index -> (pk, [signature])

    def head(self):
        """All bytes from magic to amounts: two containers combine only if these are equal."""
        raw = self.tx.serialize()
        return (MAGIC + b"\1" + bytes([NETWORKS.index(self.network)]) + struct.pack("<I", self.branch_id)
                + compact_size(len(raw)) + raw + compact_size(len(self.policy)) + self.policy
                + b"".join(struct.pack("<q", a) for a in self.amounts))

    def body(self):
        out = self.head() + bytes([len(self.signers)])
        for index, (pk, sigs) in sorted(self.signers.items()):
            out += bytes([index]) + pk + b"".join(sigs)
        return out

    def encode(self):
        return seal(self.body())

    @classmethod
    def decode(cls, text, network):
        """Every refusal of spec 4.4, in the order of its table."""
        if len(text) > MAX_CONTAINER_TEXT:
            raise RpcError(MALFORMED)
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError) as e:
            raise RpcError(MALFORMED) from e
        if len(raw) > MAX_CONTAINER:               # that many characters can also hold one byte more
            raise RpcError(MALFORMED)
        if base64.b64encode(raw).decode() != text or len(raw) < 5 or raw[:4] != MAGIC:                         # 1
            raise RpcError(MALFORMED)
        if raw[4] != 1:                                                                                        # 2
            raise RpcError("pqmultisig-container-version")
        if len(raw) < MIN_CONTAINER or sha256(raw[:-32]) != raw[-32:]:                                         # 3
            raise RpcError(MALFORMED)
        if raw[5] >= len(NETWORKS) or NETWORKS[raw[5]] != network:                                             # 4
            raise RpcError("pqmultisig-container-network")
        r = Reader(raw[:-32])
        r.take(6)
        branch_id = r.uint(4)
        if branch_id not in BRANCHES:                                                                          # 5
            raise RpcError(MALFORMED)
        try:                                                                                                   # 6
            raw_tx = r.var()
        except ValueError as e:
            raise RpcError(MALFORMED) from e
        try:                                                                                                   # 7
            tx = Tx.parse(raw_tx)
            check_shape(tx)
        except ValueError as e:
            raise RpcError(SHAPE) from e
        try:                                                                                                   # 8
            policy = r.var()
            parsed = parse_policy(policy)
            if parsed is None:
                raise ValueError("policy")
            amounts = [r.int64() for _ in tx.vin]
            if money_sum(amounts) < sum(v for v, _ in tx.vout):
                raise ValueError("the outputs are above the amounts")
            count, signers, last = r.uint(1), {}, -1
            if count > MAX_KEYS or r.left() != count * (1 + PK_BYTES + SIG_BYTES * len(tx.vin)):
                raise ValueError("signer records")
            for _ in range(count):
                index = r.uint(1)
                if not last < index < parsed[1]:
                    raise ValueError("signer index")
                pk = r.take(PK_BYTES)
                if key_hash(pk) != parsed[2][index]:
                    raise ValueError("signer key")
                signers[index], last = (pk, [r.take(SIG_BYTES) for _ in tx.vin]), index
        except ValueError as e:
            raise RpcError(MALFORMED) from e
        return cls(network, branch_id, tx, policy, amounts, signers)

    def spent(self):
        script = output_script(policy_hash(self.policy))
        return [(amount, script) for amount in self.amounts]

    def valid(self, index):
        """A record is valid if every one of its signatures is."""
        pk, sigs = self.signers[index]
        return all(sig[-1] == SIGHASH_ALL
                   and pq_verify(SCHEME_FALCON, pk, sig[:-1], sighash(self.tx, i, script, amount, self.branch_id))
                   for i, (sig, (amount, script)) in enumerate(zip(sigs, self.spent())))

    def add(self, key):
        """With a new record of this key, whatever was there."""
        _, _, hashes = parse_policy(self.policy)
        sigs = [sign_message(key, sighash(self.tx, i, script, amount, self.branch_id), "container")
                for i, (amount, script) in enumerate(self.spent())]
        return Container(self.network, self.branch_id, self.tx, self.policy, self.amounts,
                         {**self.signers, hashes.index(key_hash(key["pk"])): (key["pk"], sigs)})

    def sign(self, keys):
        """pqmultisig_sign for a wallet with these keys: (container, records added). A valid record stays as it is."""
        _, _, hashes = parse_policy(self.policy)
        held = [key for key in keys if key_hash(key["pk"]) in hashes]
        if not held:
            raise RpcError("pqmultisig-no-key")
        result, added = self, 0
        for key in held:
            index = hashes.index(key_hash(key["pk"]))
            if index not in self.signers or not self.valid(index):
                result, added = result.add(key), added + 1
        return result, added

    def good(self):
        return [i for i in sorted(self.signers) if self.valid(i)]

    def finalize(self):
        """The signed transaction, with the k valid signers of the lowest positions."""
        k = parse_policy(self.policy)[0]
        good = self.good()
        if len(good) < k:
            raise RpcError("pqmultisig-incomplete")
        tx = self.tx.copy()
        for i, vin in enumerate(tx.vin):
            vin[1] = script_sig([(self.signers[j][1][i], self.signers[j][0]) for j in good[:k]], self.policy)
        return tx

    def summary(self):
        """What a reader must find in it, in the terms of pqmultisig_decode."""
        k, n, hashes = parse_policy(self.policy)
        have = len(self.good())
        return {"branchid": "%08x" % self.branch_id, "address": address(self.network, policy_hash(self.policy)),
                "k": k, "n": n,
                "inputs": [{"txid": i[0][:32][::-1].hex(), "vout": int.from_bytes(i[0][32:], "little"), "amount": a}
                           for i, a in zip(self.tx.vin, self.amounts)],
                "outputs": [{"script": s.hex(), "amount": v} for v, s in self.tx.vout],
                "fee": sum(self.amounts) - sum(v for v, _ in self.tx.vout), "expiryheight": self.tx.expiry,
                "signers": [{"address": key_address(self.network, hashes[i]), "valid": self.valid(i)}
                            for i in sorted(self.signers)],
                "have": have, "need": k, "complete": have >= k}


def combine(containers):
    """The union of the signer records. Of several valid records for one key, the one with the smallest bytes is
    kept, so the order of the containers never changes the result."""
    if not containers:
        raise RpcError(MALFORMED)
    if len({c.head() for c in containers}) != 1:
        raise RpcError("pqmultisig-container-mismatch")
    for c in containers:                                       # names the first in this order
        for index in sorted(c.signers):
            if not c.valid(index):
                raise RpcError("pqmultisig-signature-invalid", index)
    union = {}
    for c in containers:
        for index, record in c.signers.items():
            # Index and key are the same in both records, so this compares the whole records.
            if index not in union or b"".join(record[1]) < b"".join(union[index][1]):
                union[index] = record
    first = containers[0]
    result = Container(first.network, first.branch_id, first.tx, first.policy, first.amounts, union)
    if len(result.body()) + 32 > MAX_CONTAINER:
        raise RpcError(MALFORMED)
    return result


def seal(body):
    return base64.b64encode(body + sha256(body)).decode()


# --- Keys and shared fixtures ---------------------------------------------------------------------------------

def ycash6_data():
    return os.path.join(os.path.dirname(falcon().__file__), "..", "..", "..", "src", "test", "data")


# The seeds of the three Falcon keys of ycash6 src/test/data/pq_vectors.json (labels "... scheme 2 key 0..2");
# spec 3.8 uses them. The other keys follow the same rule with this file's label.
@functools.lru_cache(maxsize=None)
def test_key(i):
    if i < 3:
        with open(os.path.join(ycash6_data(), "pq_vectors.json"), encoding="utf-8") as f:
            seed = bytes.fromhex([k for k in json.load(f)["keys"] if k["scheme"] == SCHEME_FALCON][i]["seed"])
    else:
        seed = hashlib.shake_256(b"ycash-pq-multisig-static-1 key %d" % i).digest(48)
    pk, sk = falcon().falcon_keygen(seed)
    return {"seed": seed, "pk": pk, "sk": sk, "hash": key_hash(pk)}


def test_keys(n):
    return [test_key(i) for i in range(n)]


def prevout(label, index=0):
    return sha256(b"ycash-pq-multisig-static-1 coin " + label.encode()) + struct.pack("<I", index)


P2PKH = b"\x76\xa9\x14" + bytes(range(20)) + b"\x88\xac"
P2SH = b"\xa9\x14" + bytes(range(20, 40)) + b"\x87"

# --- Static vectors (spec 3.9) --------------------------------------------------------------------------------

POLICY_SETS = [(1, 1), (1, 2), (2, 2), (1, 3), (2, 3), (3, 3), (3, 5), (5, 5), (4, 7), (3, 8), (5, 9), (5, 16),
               (6, 16)]


def policy_rows():
    rows = []
    for k, n in POLICY_SETS:
        hashes = [key["hash"] for key in test_keys(n)]           # as supplied: creation order, not sorted
        policy = make_policy(k, hashes)
        phash = policy_hash(policy)
        blank = script_sig([(bytes(SIG_BYTES), bytes(PK_BYTES))] * k, policy)
        error = create_error(k, n)
        row = {"name": "%d-of-%d" % (k, n), "k": k, "n": n, "keyhashes": [h.hex() for h in hashes],
               "policy": policy.hex(), "policyhash": phash.hex(), "script": output_script(phash).hex(),
               "addresses": {net: address(net, phash) for net in NETWORKS},
               "scriptsig_size": len(blank), "sigops": sigops(blank, output_script(phash)), "standard": standard_input(blank), "create_error": error}
        if not error:
            row["record"] = make_record("main", policy)
        rows.append(row)
    return rows


def invalid_policy_rows():
    h = sorted(key["hash"] for key in test_keys(3))
    many = sorted(sha256(b"ycash-pq-multisig-static-1 hash %d" % i) for i in range(17))
    good = raw_policy(2, 3, h)
    cases = [("empty", b""), ("k and n only", raw_policy(1, 1, [])), ("33 bytes", raw_policy(1, 1, h[:1])[:-1]),
             ("k is 0", raw_policy(0, 3, h)), ("n is 0", raw_policy(0, 0, h[:1])), ("k is above n", raw_policy(4, 3, h)),
             ("n is 17, 16 hashes", raw_policy(2, 17, many[:16])), ("n is 17, 17 hashes", raw_policy(2, 17, many)),
             ("n is 255", raw_policy(2, 255, h)), ("hashes not ascending", raw_policy(2, 3, [h[1], h[0], h[2]])),
             ("hashes descending", raw_policy(2, 3, h[::-1])), ("one hash twice", raw_policy(2, 3, [h[0], h[1], h[1]])),
             ("one byte too short", good[:-1]), ("one byte too long", good + b"\0"),
             ("n is one less than the hashes", raw_policy(2, 2, h)),
             ("n is one more than the hashes", raw_policy(2, 4, h))]
    return [{"reason": reason, "policy": policy.hex(), "error": "PQ_MULTISIG_POLICY"} for reason, policy in cases]


def invalid_address_rows():
    phash = policy_hash(make_policy(2, [key["hash"] for key in test_keys(3)]))
    rows = []
    for net in NETWORKS:
        version = PREFIXES[net][1]
        good = address(net, phash)
        yed = prefix.search(YED_FORMS[net], 3, 32, 53)[0]
        other = NETWORKS[(NETWORKS.index(net) + 1) % 3]
        cases = [("yed-form", prefix.b58check(yed.to_bytes(3, "big") + phash)),
                 ("truncated", prefix.b58check(version.to_bytes(3, "big") + phash[:31])),
                 ("extended", prefix.b58check(version.to_bytes(3, "big") + phash + b"\0")),
                 ("bad-checksum", good[:-1] + prefix.B58[(prefix.B58.index(good[-1]) + 1) % 58]),
                 ("unknown-version", prefix.b58check((version + 1).to_bytes(3, "big") + phash)),
                 ("other-network", address(other, phash))]
        rows += [{"network": net, "reason": reason, "address": text} for reason, text in cases]
    return rows


def derivation_rows():
    """Co-signer keys (spec 4.1) from the two wallet seeds of ycash6's pq_wallet_vectors.json."""
    path = os.path.join(ycash6_data(), "pq_wallet_vectors.json")
    with open(path, encoding="utf-8") as f:
        wallets = json.load(f)
    rows = []
    for name in ("hdSeed", "mnemonic"):
        ikm = bytes.fromhex(wallets[name]["ikm"])
        # The same function with today's label must give today's keys.
        for old in wallets[name]["derive"]:
            if derive_seed(ikm, old["scheme"], old["index"], WALLET_KEY_INFO).hex() != old["seed"]:
                raise ValueError("this is not DerivePQSeed")
        for index in (0, 1, 0x80000000):
            seed = derive_seed(ikm, SCHEME_FALCON, index)
            khash = key_hash(falcon().falcon_keygen(seed)[0])
            rows.append({"ikm": ikm.hex(), "scheme": SCHEME_FALCON, "index": index, "seed": seed.hex(),
                         "addresses": {net: key_address(net, khash) for net in NETWORKS}})
    return rows


def create_rows():
    """Refusals of pqmultisig_create, with two faults for each neighbouring pair of its order."""
    sqf = [key_address("main", key["hash"]) for key in test_keys(16)]
    slh = prefix.b58check(prefix.D9[("main", "yec", SCHEME_SLH)][1].to_bytes(3, "big") + test_key(0)["hash"])
    bonsai = prefix.b58check(BONSAI["main"][1].to_bytes(3, "big") + test_key(0)["hash"])
    elsewhere = key_address("test", test_key(1)["hash"])
    multisig = address("main", policy_hash(make_policy(2, [key["hash"] for key in test_keys(3)])))
    broken = sqf[1][:-1] + prefix.B58[(prefix.B58.index(sqf[1][-1]) + 1) % 58]
    pk = test_key(1)["pk"].hex()
    cases = [("addresses", 2, sqf[:3]), ("addresses in another order", 2, sqf[2::-1]),
             ("an address and a public key in hex", 2, [sqf[0], pk]), ("5-of-16", 5, sqf),
             ("no key", 1, []), ("one key", 1, sqf[:1]), ("17 keys", 2, sqf + sqf[:1]), ("k is 0", 0, sqf[:3]),
             ("k is above n", 4, sqf[:3]), ("k is 6", 6, sqf), ("a key twice", 2, [sqf[0], sqf[1], sqf[0]]),
             ("a key twice, once in hex", 2, [sqf[1], pk]), ("an SLH-DSA address", 2, [sqf[0], slh]),
             ("a Bonsai address", 2, [sqf[0], bonsai]), ("an address of another network", 2, [sqf[0], elsewhere]),
             ("a multisig address", 2, [sqf[0], multisig]), ("a changed letter", 2, [sqf[0], broken]),
             ("an empty key", 2, [sqf[0], ""]), ("hex one byte short", 2, [sqf[0], pk[:-2]]),
             ("hex with another first byte", 2, [sqf[0], "0a" + pk[2:]]),
             ("two faults: n and k", 0, sqf[:1]), ("two faults: k above n, and above 5", 7, sqf[:6]),
             ("two faults: k above 5, and an SLH-DSA address", 6, sqf[:6] + [slh]),
             ("two faults: scheme, then a changed letter", 2, [slh, broken]),
             ("two faults: a changed letter, then scheme", 2, [broken, slh]),
             ("two faults: a key twice, then scheme", 2, [sqf[0], sqf[0], slh])]
    rows = []
    for name, k, entries in cases:
        row = {"name": name, "network": "main", "k": k, "entries": entries}
        try:
            row["error"], row["address"] = "", address("main", policy_hash(create("main", k, entries)))
        except RpcError as e:
            row["error"] = str(e)
        rows.append(row)
    return rows


def record_rows():
    """Records as pqmultisig_import reads them. The good ones are the `record` fields of `policies`."""
    policy = make_policy(2, [key["hash"] for key in test_keys(3)])
    good = make_record("main", policy)
    sqf = good["keys"]
    slh = prefix.b58check(prefix.D9[("main", "yec", SCHEME_SLH)][1].to_bytes(3, "big") + test_key(0)["hash"])
    missing = {f: v for f, v in good.items() if f != "scheme"}
    cases = [("the record itself", good), ("the address of another k", {**good, "k": 1}),
             ("keys in another order", {**good, "keys": sqf[::-1]}),
             ("the address of another network", {**good, "address": address("test", policy_hash(policy))}),
             ("n is not the number of keys", {**good, "n": 4}), ("another type", {**good, "type": "ycash-multisig"}),
             ("version 2", {**good, "version": 2}), ("another network", {**good, "network": "test"}),
             ("scheme 1", {**good, "scheme": 1}), ("a field missing", missing), ("a field too many", {**good, "label": "x"}),
             ("k as text", {**good, "k": "2"}), ("k above n", {**good, "k": 6}),
             ("a key twice", {**good, "keys": [sqf[0], sqf[0], sqf[1]]}),
             ("an SLH-DSA key", {**good, "keys": sqf[:2] + [slh]}),
             ("two faults: version, and k is 0", {**good, "version": 2, "k": 0}),
             ("two faults: a field too many, and k is 0", {**good, "label": "x", "k": 0}),
             ("two faults: a key twice, and the address of another k",
              {**good, "k": 1, "keys": [sqf[0], sqf[0], sqf[1]]})]
    rows = []
    for name, record in cases:
        try:
            read_record("main", record)
            error = ""
        except RpcError as e:
            error = str(e)
        rows.append({"name": name, "network": "main", "record": record, "error": error})
    return rows


def sigops_rows():
    policy = make_policy(2, [key["hash"] for key in test_keys(3)])
    script = output_script(policy_hash(policy))
    blank = script_sig([(bytes(SIG_BYTES), bytes(PK_BYTES))] * 2, policy)
    bad = raw_policy(0, 3, sorted(key["hash"] for key in test_keys(3)))
    redeem = b"\x51\xc3"
    cases = [("2-of-3", blank, script), ("the policy alone", push(policy), script),
             ("k of the policy, not of the output", push(b"\1" + policy[1:]), script),
             ("a bad policy", push(bad), script), ("an empty scriptSig", b"", script),
             ("a scriptSig that is not only pushes", b"\x61" + push(policy), script),
             ("0xc3 in the scriptSig too", b"\xc3" + push(policy), script),
             ("another script with 0xc3", push(policy), script + b"\x69\x51"),
             ("0xc3 twice", push(policy), script + b"\x69" + script),
             ("0xc3 and 0xc2", push(policy), script + b"\x69" + single_script(bytes(32))),
             ("0xc3 not executed", b"", b"\x00\x63\xc3\x68\x51"), ("0xc3 as pushed data", b"", b"\x01\xc3"),
             ("0xc3 in a P2SH redeem script", push(redeem), P2SH), ("a single-key output", b"", single_script(bytes(32)))]
    return [{"name": name, "scriptSig": sig.hex(), "scriptPubKey": spk.hex(), "sigops": sigops(sig, spk)}
            for name, sig, spk in cases]


def container_fixture(k=2, n=3, inputs=1, network="regtest", branch_id=BRANCH_PQREADY, label="a"):
    keys = sorted(test_keys(n), key=lambda key: key["hash"])                 # in policy order
    policy = make_policy(k, [key["hash"] for key in keys])
    change = output_script(policy_hash(policy))
    amounts = [100_000_000 + i for i in range(inputs)]
    tx = Tx([(prevout(label, i), b"", FINAL_SEQUENCE) for i in range(inputs)],
            [(30_000_000, single_script(keys[0]["hash"])), (sum(amounts) - 30_000_000 - 50_000, change)],
            0, 500)
    return Container(network, branch_id, tx, policy, amounts), keys


def container_rows():
    """(containers, combines, signs). Names link the lists."""
    base, keys = container_fixture()
    one, two, three = base.add(keys[0]), base.add(keys[1]), base.add(keys[2])
    pair, everyone = combine([one, two]), combine([one, two, three])
    pair13, pair23 = combine([one, three]), combine([two, three])
    two_in, two_keys = container_fixture(inputs=2, label="b")
    two_full = two_in.add(two_keys[0]).add(two_keys[2])
    testnet, test_net_keys = container_fixture(network="test", branch_id=BRANCH_VAULT, label="c")
    testnet = testnet.add(test_net_keys[1])
    mainnet, _ = container_fixture(network="main", label="d")
    largest, large_keys = container_fixture(5, 16, label="e")
    for key in large_keys[11:]:
        largest = largest.add(key)
    every_output, _ = container_fixture(label="f")
    every_output.tx.vout = [(1000, P2PKH), (1000, P2SH), (1000, single_script(keys[1]["hash"], SCHEME_SLH)),
                            (1000, single_script(keys[1]["hash"])),
                            (100_000_000 - 4000 - 50_000, output_script(policy_hash(base.policy)))]

    def with_signature(container, index, n_in, change):
        pk, sigs = container.signers[index]
        sigs = list(sigs)
        sigs[n_in] = change(sigs[n_in])
        return Container(container.network, container.branch_id, container.tx, container.policy, container.amounts,
                         {**container.signers, index: (pk, sigs)})

    flip = lambda sig: sig[:100] + bytes([sig[100] ^ 1]) + sig[101:]
    bad_sig = with_signature(pair, 1, 0, flip)
    bad_second = with_signature(two_full, 2, 1, flip)
    bad_type = with_signature(one, 0, 0, lambda sig: sig[:-1] + b"\2")
    # Key 0 signs again with other randomness: valid, and not the same bytes.
    pk0 = keys[0]
    message = sighash(base.tx, 0, base.spent()[0][1], base.amounts[0], base.branch_id)
    again, third_time = (Container(base.network, base.branch_id, base.tx, base.policy, base.amounts,
                                   {0: (pk0["pk"], [sign_message(pk0, message, label)])})
                         for label in ("signed again", "signed a third time"))

    rows = []

    def ok(name, container):
        row = {"name": name, "network": container.network, "container": container.encode(), "error": ""}
        row["decode"] = container.summary()
        row["combine_error"] = ""
        try:
            if combine([container]).encode() != row["container"]:
                raise ValueError("combining one container changed it: " + name)
        except RpcError as e:
            row["combine_error"] = str(e)
        try:
            final = container.finalize()
            row["finalize_error"], row["hex"], row["txid"] = "", final.serialize().hex(), final.txid()
        except RpcError as e:
            row["finalize_error"] = str(e)
        rows.append(row)

    ok("2-of-3, no signer", base)
    ok("2-of-3, signer 1", one)
    ok("2-of-3, signer 2", two)
    ok("2-of-3, signer 3", three)
    ok("2-of-3, signer 1 signed again", again)
    ok("2-of-3, signers 1 and 2", pair)
    ok("2-of-3, signers 1 and 3", pair13)
    ok("2-of-3, signers 2 and 3", pair23)
    ok("2-of-3, all three signers", everyone)
    ok("2-of-3, two inputs, signers 1 and 3", two_full)
    ok("2-of-3, testnet, Vault branch, signer 2", testnet)
    ok("2-of-3, main", mainnet)
    ok("2-of-3, every kind of output", every_output)
    ok("5-of-16, the last five signers", largest)
    ok("2-of-3, signature of signer 2 changed", bad_sig)
    ok("2-of-3, two inputs, one signature of signer 3 changed", bad_second)
    ok("2-of-3, signer 1 with hash type 2", bad_type)
    ok("2-of-3, all three signers, signature of signer 1 changed", with_signature(everyone, 0, 0, flip))
    ok("2-of-3, all three signers, signature of signer 2 changed", with_signature(everyone, 1, 0, flip))
    ok("2-of-3, all three signers, two signatures changed",
       with_signature(with_signature(everyone, 0, 0, flip), 2, 0, flip))
    ok("1-of-1, signed", container_fixture(1, 1, label="g")[0].add(test_key(0)))
    ok("2-of-3, Yugen branch", container_fixture(branch_id=BRANCH_YUGEN, label="h")[0])

    ok("6-of-16: every reader takes a policy that no wallet makes", container_fixture(6, 16, label="i")[0])

    def variant(change):
        c = container_fixture(inputs=2, label="b")[0]
        change(c.tx, c.amounts)
        return c

    ok("a Bonsai output, whether Bonsai is active or not", variant(
        lambda t, a: t.vout.__setitem__(0, (1000, single_script(keys[1]["hash"], SCHEME_BONSAI)))))
    ok("never expires", variant(lambda t, a: setattr(t, "expiry", 0)))
    ok("the highest expiry height", variant(lambda t, a: setattr(t, "expiry", EXPIRY_THRESHOLD - 1)))
    ok("two inputs, no fee",
       variant(lambda t, a: t.vout.__setitem__(1, (sum(a) - t.vout[0][0], t.vout[1][1]))))
    ok("amounts add up to the limit", variant(lambda t, a: a.__setitem__(slice(None), [MAX_MONEY - 1, 1])))
    ok("outputs add up to the limit", variant(lambda t, a: (
        a.__setitem__(slice(None), [MAX_MONEY - 1, 1]),
        t.vout.__setitem__(slice(None), [(MAX_MONEY - 1, P2PKH), (1, P2PKH)]))))

    def refused(name, text, error, network="regtest"):
        rows.append({"name": name, "network": network, "container": text, "error": error})

    body, policy, k3 = one.body(), base.policy, sorted(key["hash"] for key in test_keys(3))
    good = one.encode()
    tx_at, raw_tx = 10, base.tx.serialize()

    def with_tx(raw, signers=b"\0"):
        head = body[:tx_at] + compact_size(len(raw)) + raw
        return seal(head + compact_size(len(policy)) + policy + struct.pack("<q", base.amounts[0]) + signers)

    def with_parts(pol=policy, amounts=(base.amounts[0],), tail=b"\0"):
        head = body[:tx_at] + compact_size(len(raw_tx)) + raw_tx + compact_size(len(pol)) + pol
        return seal(head + b"".join(struct.pack("<q", a) for a in amounts) + tail)

    def changed_tx(change):
        tx = base.tx.copy()
        change(tx)
        return tx.serialize()

    record = lambda c, i: bytes([i]) + c.signers[i][0] + b"".join(c.signers[i][1])
    unsealed = lambda data: base64.b64encode(data).decode()

    padded = next(c.encode() for c in (base, one, two_in, two_full) if c.encode().endswith("="))

    def loose(text):
        """Other text for the same bytes: a bit set that the padding leaves unused."""
        at = len(text.rstrip("=")) - 1
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        other = text[:at] + letters[letters.index(text[at]) ^ 1] + text[at + 1:]
        if other == text or base64.b64decode(other) != base64.b64decode(text):
            raise ValueError("not the same bytes")
        return other

    refused("empty text", "", MALFORMED)
    refused("not base64", "*" + good[1:], MALFORMED)
    refused("base64 with a line break", good[:76] + "\n" + good[76:], MALFORMED)
    refused("base64 without its padding", base.encode().rstrip("=") if base.encode().endswith("=") else good[:-1],
            MALFORMED)
    refused("base64 with unused bits set", loose(padded), MALFORMED)
    refused("wrong magic", seal(b"YPMU" + body[4:]), MALFORMED)
    refused("version 0", seal(body[:4] + b"\0" + body[5:]), "pqmultisig-container-version")
    refused("version 2", seal(body[:4] + b"\2" + body[5:]), "pqmultisig-container-version")
    refused("wrong checksum", unsealed(body + sha256(body)[:-1] + bytes([sha256(body)[-1] ^ 1])), MALFORMED)
    refused("cut off", unsealed((body + sha256(body))[:-1]), MALFORMED)
    refused("a byte after the checksum", unsealed(body + sha256(body) + b"\0"), MALFORMED)
    refused("a byte after the signers", seal(body + b"\0"), MALFORMED)
    refused("network 3", seal(body[:5] + b"\3" + body[6:]), "pqmultisig-container-network")
    refused("a regtest container on main", good, "pqmultisig-container-network", "main")
    refused("a main container on testnet", mainnet.encode(), "pqmultisig-container-network", "test")
    refused("transaction length not minimal",
            seal(body[:tx_at] + b"\xfe" + struct.pack("<I", len(raw_tx)) + body[tx_at + 1:]), MALFORMED)
    refused("transaction length beyond the end", seal(body[:tx_at] + b"\xff" + b"\xff" * 7 + b"\x7f"), MALFORMED)
    refused("nothing after the branch ID", seal(body[:tx_at]), MALFORMED)
    refused("Overwinter transaction", with_tx(struct.pack("<II", 0x80000003, 0x03C48270) + raw_tx[8:-11]), SHAPE)
    refused("Yugen version group", with_tx(raw_tx[:4] + struct.pack("<I", YUGEN_GROUP) + raw_tx[8:]), SHAPE)
    refused("Sapling output", with_tx(raw_tx[:-2] + b"\1" + bytes(948) + b"\0" + bytes(64)), SHAPE)
    refused("Sapling spend", with_tx(raw_tx[:-3] + b"\1" + bytes(384) + b"\0\0" + bytes(64)), SHAPE)
    refused("Sapling value balance", with_tx(raw_tx[:-11] + struct.pack("<q", 1) + raw_tx[-3:]), SHAPE)
    refused("JoinSplit", with_tx(raw_tx[:-1] + b"\1" + bytes(1698 + 96)), SHAPE)
    refused("scriptSig not empty", with_tx(changed_tx(lambda t: t.vin[0].__setitem__(1, b"\0"))), SHAPE)
    refused("no input", seal(body[:tx_at] + compact_size(len(changed_tx(lambda t: t.vin.clear())))
                             + changed_tx(lambda t: t.vin.clear()) + compact_size(len(policy)) + policy + b"\0"), SHAPE)
    refused("transaction cut off", with_tx(raw_tx[:-1]), SHAPE)
    refused("byte after the transaction", with_tx(raw_tx + b"\0"), SHAPE)
    refused("OP_RETURN output", with_tx(changed_tx(lambda t: t.vout.__setitem__(0, (0, b"\x6a\x01\x00")))), SHAPE)
    refused("multisig output with scheme 1",
            with_tx(changed_tx(lambda t: t.vout.__setitem__(0, (1000, b"\x20" + k3[0] + b"\x51\xc3")))), SHAPE)
    refused("single-key output with scheme 4", with_tx(changed_tx(
        lambda t: t.vout.__setitem__(0, (1000, single_script(k3[0], 4))))), SHAPE)
    refused("output value below 0", with_tx(changed_tx(lambda t: t.vout.__setitem__(0, (-1, P2PKH)))), SHAPE)
    refused("output value above the limit",
            with_tx(changed_tx(lambda t: t.vout.__setitem__(0, (MAX_MONEY + 1, P2PKH)))), SHAPE)
    def reshaped(change):
        return variant(lambda t, a: change(t)).encode()

    def set_input(t, place, value):
        t.vin[1][place] = value

    refused("the same outpoint twice", reshaped(lambda t: set_input(t, 0, t.vin[0][0])), SHAPE)
    refused("no output", reshaped(lambda t: t.vout.clear()), SHAPE)
    refused("expiry height 500000000", reshaped(lambda t: setattr(t, "expiry", EXPIRY_THRESHOLD)), SHAPE)
    refused("expiry height 4294967295", reshaped(lambda t: setattr(t, "expiry", 0xFFFFFFFF)), SHAPE)
    refused("lock time 1", reshaped(lambda t: setattr(t, "lock_time", 1)), SHAPE)
    refused("lock time as a date", reshaped(lambda t: setattr(t, "lock_time", 1_800_000_000)), SHAPE)
    refused("sequence 4294967294", reshaped(lambda t: set_input(t, 2, 0xFFFFFFFE)), SHAPE)
    refused("sequence 0", reshaped(lambda t: set_input(t, 2, 0)), SHAPE)
    refused("outputs add up to more than the limit",
            reshaped(lambda t: t.vout.__setitem__(slice(None), [(MAX_MONEY, P2PKH), (1, P2PKH)])), SHAPE)
    refused("amounts add up to more than the limit",
            variant(lambda t, a: a.__setitem__(slice(None), [MAX_MONEY, 1])).encode(), MALFORMED)
    for name, branch in (("0", 0), ("of Sapling", 0x76B809BB), ("of PQREADY in the other byte order", 0x31525150)):
        refused("branch ID " + name, seal(body[:6] + struct.pack("<I", branch) + body[10:]), MALFORMED)
    refused("the shortest container: an empty transaction", seal(body[:tx_at] + bytes(3)), SHAPE)
    refused("policy with k 0", with_parts(raw_policy(0, 3, k3)), MALFORMED)
    refused("policy with k above n", with_parts(raw_policy(4, 3, k3)), MALFORMED)
    refused("policy not ascending", with_parts(raw_policy(2, 3, k3[::-1])), MALFORMED)
    refused("policy one byte too long", with_parts(policy + b"\0"), MALFORMED)
    refused("amount below 0", with_parts(amounts=(-1,)), MALFORMED)
    refused("amount above the limit", with_parts(amounts=(MAX_MONEY + 1,)), MALFORMED)
    refused("outputs above the amounts", with_parts(amounts=(sum(v for v, _ in base.tx.vout) - 1,)), MALFORMED)
    refused("signer missing", with_parts(tail=b"\2" + record(one, 0)), MALFORMED)
    refused("17 signers", with_parts(tail=b"\x11" + record(one, 0) * 17), MALFORMED)
    refused("signer twice", with_parts(tail=b"\2" + record(one, 0) * 2), MALFORMED)
    refused("signers in descending order", with_parts(tail=b"\2" + record(two, 1) + record(one, 0)), MALFORMED)
    refused("signer index equal to n", with_parts(tail=b"\1\3" + record(three, 2)[1:]), MALFORMED)
    refused("signer key of another place", with_parts(tail=b"\1\1" + record(one, 0)[1:]), MALFORMED)
    refused("signer key not in the policy",
            with_parts(tail=b"\1\0" + test_key(5)["pk"] + one.signers[0][1][0]), MALFORMED)
    refused("signature one byte short", with_parts(tail=b"\1" + record(one, 0)[:-1]), MALFORMED)

    # Two faults: the earlier row of spec 4.4 names the error. Pairs with one error text for both have no row.
    main = b"\0"
    broken = lambda data: unsealed(data + bytes(32))
    bad_shape = compact_size(len(raw_tx) + 1) + raw_tx + b"\0"
    rest = body[tx_at + 1 + len(raw_tx):]
    if len(raw_tx) >= 253:
        raise ValueError("the length of the transaction must be one byte")
    old = base64.b64decode(padded)[:-32]
    refused("two faults: base64 and version", loose(seal(old[:4] + b"\2" + old[5:])), MALFORMED)
    refused("two faults: magic and version", seal(b"YPMU\2" + body[5:]), MALFORMED)
    refused("two faults: version and checksum", broken(body[:4] + b"\2" + body[5:]), "pqmultisig-container-version")
    refused("two faults: version and size", seal(body[:4] + b"\2" + body[5:tx_at]), "pqmultisig-container-version")
    refused("two faults: checksum and network", broken(body[:5] + main + body[6:]), MALFORMED)
    refused("two faults: 44 bytes, and network", seal(body[:5] + main + body[6:tx_at] + bytes(2)), MALFORMED)
    refused("two faults: 45 bytes, network and transaction", seal(body[:5] + main + body[6:tx_at] + bytes(3)),
            "pqmultisig-container-network")
    refused("two faults: network and branch ID", seal(body[:5] + main + bytes(4) + body[10:]),
            "pqmultisig-container-network")
    refused("two faults: branch ID and shape", seal(body[:6] + bytes(4) + bad_shape + rest), MALFORMED)
    refused("two faults: transaction length and shape", seal(
        body[:tx_at] + b"\xfd" + struct.pack("<H", len(raw_tx) + 1) + raw_tx + b"\0" + rest), MALFORMED)
    refused("two faults: shape and policy", seal(
        body[:tx_at] + bad_shape + compact_size(len(policy)) + b"\0" + policy[1:] + struct.pack("<q", base.amounts[0])
        + b"\0"), SHAPE)
    refused("two faults: outputs and amounts add up to more than the limit", variant(lambda t, a: (
        a.__setitem__(slice(None), [MAX_MONEY, 1]),
        t.vout.__setitem__(slice(None), [(MAX_MONEY, P2PKH), (1, P2PKH)]))).encode(), SHAPE)

    names = {row["name"]: row["container"] for row in rows}
    other_tx = container_fixture(label="z")[0].add(keys[1])
    other_amount = Container("regtest", BRANCH_PQREADY, base.tx, policy, [base.amounts[0] + 1]).add(keys[1])
    other_branch = Container("regtest", BRANCH_VAULT, base.tx, policy, base.amounts).add(keys[1])
    s1, s2, s3 = ("2-of-3, signer %d" % i for i in (1, 2, 3))
    names.update({"signer 1, third signature": third_time.encode(),
                  "signer 1, changed": with_signature(one, 0, 0, flip).encode(), "other coin": other_tx.encode(), "other amount": other_amount.encode(),
                  "other branch": other_branch.encode(),
                  "other coin, changed": with_signature(other_tx, 1, 0, flip).encode(),
                  "signers 2 and 3, both changed":
                      with_signature(with_signature(pair23, 1, 0, flip), 2, 0, flip).encode()})
    again1, third1 = "2-of-3, signer 1 signed again", "signer 1, third signature"
    combines = []
    for title, parts in [("two signers", [s1, s2]), ("two signers, other order", [s2, s1]),
                         ("three signers", [s3, s1, s2]), ("overlap", ["2-of-3, signers 1 and 2",
                                                                       "2-of-3, signers 2 and 3"]),
                         ("nobody and one", ["2-of-3, no signer", s2]), ("the same file twice", [s1, s1]),
                         ("one key, two valid signatures: the smaller is kept", [s1, again1]),
                         ("one key, two valid signatures, other order", [again1, s1]),
                         ("one key, three valid signatures", [s1, again1, third1]),
                         ("one key, three valid signatures, order 2", [again1, third1, s1]),
                         ("one key, three valid signatures, order 3", [third1, s1, again1]),
                         ("one key, three valid signatures, and signer 2", [third1, s2, again1, s1]),
                         ("one key, a valid and a changed signature", [s1, "signer 1, changed"]),
                         ("one key, a changed and a valid signature", ["signer 1, changed", s1]),
                         ("a coin differs", [s1, "other coin"]), ("an amount differs", [s1, "other amount"]),
                         ("the branch ID differs", [s1, "other branch"]),
                         ("a changed signature", [s1, "2-of-3, signature of signer 2 changed"]),
                         ("no container", []), ("one container", [s2]),
                         ("two changed signatures in one container", [s1, "signers 2 and 3, both changed"]),
                         ("two containers with a changed signature: the first is named",
                          ["signers 2 and 3, both changed", "signer 1, changed"]),
                         ("two faults: another coin, and a changed signature", ["signer 1, changed", "other coin"]),
                         ("two faults: another coin with a changed signature", [s1, "other coin, changed"])]:
        row = {"name": title, "network": "regtest", "containers": [names[p] for p in parts]}
        try:
            row["result"], row["error"] = combine([Container.decode(names[p], "regtest") for p in parts]).encode(), ""
        except RpcError as e:
            row["error"] = str(e)
            if e.signer is not None:
                row["signer"] = key_address("regtest", k3[e.signer])
        combines.append(row)

    signs = []
    for title, start, mine in [("nobody has signed", "2-of-3, no signer", [0]), ("the second signer", s1, [1]),
                               ("more than k may sign", "2-of-3, signers 1 and 2", [2]),
                               ("signed already", s1, [0]), ("a wallet with two keys", "2-of-3, no signer", [0, 2]),
                               ("a wallet with two keys, one has signed", s1, [0, 2]),
                               ("this signer's record is invalid", "2-of-3, signature of signer 2 changed", [1]),
                               ("another signer's record is invalid", "2-of-3, signature of signer 2 changed", [2]),
                               ("no key of the policy", "2-of-3, no signer", [])]:
        container = Container.decode(names[start], "regtest")
        wallet = [keys[i] for i in mine] + [test_key(5)]
        row = {"name": title, "network": "regtest", "container": names[start],
               "wallet": [key_address("regtest", key["hash"]) for key in wallet]}
        try:
            result, row["added"] = container.sign(wallet)
            row["error"], row["have"], row["signers"] = "", len(result.good()), result.summary()["signers"]
        except RpcError as e:
            row["error"] = str(e)
        signs.append(row)
    return rows, combines, signs


LARGE = 8785                                       # LARGE * MAX_MONEY is 2^64 + 1,755,926,290,448,384: a value in range


def large_rows():
    """Containers by recipe: they are too long to be in the file."""
    policy = make_policy(2, [key["hash"] for key in test_keys(3)])

    def row(name, inputs, outputs, error, script=P2PKH):
        out = {"name": name, "network": "regtest", "branchid": "%08x" % BRANCH_PQREADY, "policy": policy.hex(),
               "expiryheight": 0,
               "inputs": {"count": inputs[0], "hash": prevout("large").hex()[:64], "amount": inputs[1]},
               "outputs": {"count": outputs[0], "amount": outputs[1], "script": script.hex()}}
        body = large_container(out).body()
        return {**out, "size": len(body) + 32, "sha256": sha256(body + sha256(body)).hex(), "error": error}

    def sized(size):
        for inputs in range(1, 40):
            room = size - row("", (inputs, 0), (60_000, 0), "")["size"]
            if room % 34 == 0:                                               # a P2PKH output has 34 bytes
                return (inputs, 0), (60_000 + room // 34, 0)
        raise ValueError("no container of this size")

    return [row("the sum of the amounts wraps in 64 bits", (LARGE, MAX_MONEY), (1, 1000), MALFORMED),
            row("the sum of the outputs wraps in 64 bits", (1, MAX_MONEY), (LARGE, MAX_MONEY), SHAPE),
            row("exactly the size bound", *sized(MAX_CONTAINER), ""),
            row("one byte above the size bound", *sized(MAX_CONTAINER + 1), MALFORMED)]


def large_container(row):
    """A container of `large_containers`: input i spends output i of the transaction `hash`; nobody has signed."""
    i, o = row["inputs"], row["outputs"]
    tx = Tx([(bytes.fromhex(i["hash"]) + struct.pack("<I", n), b"", FINAL_SEQUENCE) for n in range(i["count"])],
            [(o["amount"], bytes.fromhex(o["script"]))] * o["count"], 0, row["expiryheight"])
    return Container(row["network"], int(row["branchid"], 16), tx, bytes.fromhex(row["policy"]),
                     [i["amount"]] * i["count"])


def static_vectors():
    containers, combines, signs = container_rows()
    return {
        "format": "ycash-pq-multisig-static-1",
        "comment": "Falcon multisig vectors (docs/plans/yellowback-pq-multisig-spec.md 3.9). Generated by "
                   "scripts/pq_multisig.py vectors in the workspace repository; do not edit by hand. Hashes are in "
                   "memory order. Amounts are zatoshi. Keys and signatures use fixed randomness: for tests only.",
        "constants": {"opcode": OP_CHECKPQMULTISIG, "policytag": POLICY_TAG.decode(), "scheme": SCHEME_FALCON,
                      "maxkeys": MAX_KEYS, "maxstandardk": MAX_STANDARD_K, "hashtype": SIGHASH_ALL,
                      "maxstandardscriptsig": MAX_STANDARD_SCRIPTSIG, "mincontainer": MIN_CONTAINER, "maxcontainer": MAX_CONTAINER,
                      "maxcontainertext": MAX_CONTAINER_TEXT, "branchids": ["%08x" % b for b in BRANCHES],
                      "cosignerlabel": COSIGNER_KEY_INFO.decode(),
                      "versions": {net: "%06x" % PREFIXES[net][1] for net in NETWORKS}},
        "keys": [{"seed": key["seed"].hex(), "pk": key["pk"].hex(), "hash": key["hash"].hex(),
                  "addresses": {net: key_address(net, key["hash"]) for net in NETWORKS}} for key in test_keys(16)],
        "derivations": derivation_rows(),
        "policies": policy_rows(),
        "invalid_policies": invalid_policy_rows(),
        "invalid_addresses": invalid_address_rows(),
        "creates": create_rows(),
        "records": record_rows(),
        "sigops": sigops_rows(),
        "dust": [{"rate": rate, "zatoshi": dust(rate)} for rate in (100, 1000, 5000)],
        "containers": containers,
        "large_containers": large_rows(),
        "combines": combines,
        "signs": signs,
    }


def dump(data):
    return json.dumps(data, indent=1, ensure_ascii=True) + "\n"


# --- Commands -------------------------------------------------------------------------------------------------

class Checks:
    def __init__(self):
        self.count, self.errors = 0, []

    def that(self, ok, what):
        self.count += 1
        if not ok:
            self.errors.append(what)
            print("FAIL:", what)

    def done(self, what):
        print("%s: %s" % (what, "%d checks pass" % self.count if not self.errors
                          else "%d of %d checks FAIL" % (len(self.errors), self.count)))
        return 1 if self.errors else 0


def cmd_prove():
    c = Checks()
    mine = {net: prefix.interval(v.to_bytes(3, "big"), 32) for net, (_, v) in PREFIXES.items()}
    families = []                                                            # (name, (low, high, total bytes))
    for (net, coin, scheme), (text, version) in prefix.D9.items():
        families.append(("%s %s" % (net, text), prefix.interval(version.to_bytes(3, "big"), 32)))
    for net, (text, version) in BONSAI.items():
        families.append(("%s %s (planned)" % (net, text), prefix.interval(version.to_bytes(3, "big"), 32)))
    for net, rows in prefix.OTHER.items():
        # pq_addr_prefix.py may list this family itself, under its own name: that is no overlap.
        families += [("%s %s" % (net, name), prefix.interval(version, rest)) for name, version, rest in rows
                     if "multisig" not in name]
    for forms in (YED_FORMS, BONSAI_YED_FORMS):
        for net, text in forms.items():
            for version in prefix.search(text, 3, 32, 53):
                families.append(("%s %s %06X" % (net, text, version), prefix.interval(version.to_bytes(3, "big"), 32)))
    for net, (text, version) in PREFIXES.items():
        raw = version.to_bytes(3, "big")
        hits = prefix.search(text, 3, 32, 53)
        proved = prefix.proves(raw, 32, text, 53)
        ends = [prefix.b58check(raw + h) for h in (bytes(32), b"\xff" * 32)]
        print("%-7s %s  %s  proved for every hash: %s, hits: %d, lowest: %s" % (
            net, text, prefix.hexv(version), proved, len(hits), hits[0] == version))
        c.that(proved, "%s is not fixed by its version" % text)
        c.that(hits[0] == version, "%s is not the lowest version" % text)
        c.that(all(len(a) == 53 and a.startswith(text) for a in ends), "%s at the ends of its interval" % text)
        low, high, size = mine[net]
        others = families + [("%s %s" % (n, PREFIXES[n][0]), i) for n, i in mine.items() if n != net]
        for name, (olow, ohigh, osize) in others:
            c.that(size != osize or high <= olow or ohigh <= low, "%s overlaps %s" % (text, name))
    print("compared with %d families and versions, the planned sqb and every ybb and ybk form included" % len(families))
    return c.done("prove")


def scriptsig_size(k, n):
    """Length of the scriptSig as built, not as computed by a formula."""
    policy = raw_policy(k, n, [bytes(32)] * n)
    return len(script_sig([(bytes(SIG_BYTES), bytes(PK_BYTES))] * k, policy))


def cmd_sizes():
    c = Checks()
    print("scriptSig bytes; * is above the relay limit of %d, - is impossible" % MAX_STANDARD_SCRIPTSIG)
    print("  n" + "".join("%9s" % ("k=%d" % k) for k in range(1, 8)))
    for n in range(1, MAX_KEYS + 1):
        line = "%3d" % n
        for k in range(1, 8):
            size = scriptsig_size(k, n) if k <= n else 0
            line += "%9s" % ("" if k > n else "-" if size > MAX_SCRIPT
                             else "%d%s" % (size, "*" if size > MAX_STANDARD_SCRIPTSIG else ""))
            prefix_bytes = 1 if n <= 2 else 2 if n <= 7 else 3
            c.that(k > n or size == 1575 * k + 2 + 32 * n + prefix_bytes, "the formula of spec 3.4 at %d-of-%d" % (k, n))
        print(line)
    c.that(scriptsig_size(5, 16) == 8392 and scriptsig_size(6, 16) == 9967, "8,392 and 9,967")
    c.that(scriptsig_size(7, 7) == 11253, "k = 7 needs at least 11,253")
    print("\nset      input  transaction (1 input, 2 PQ outputs)  fee at 5,000 zat/kB  most inputs")
    for k, n, want in ((2, 3, (3293, 3410, 17050, 100)), (3, 5, (4932, 5049, 25245, 66)),
                       (5, 9, (8211, 8328, 41640, 40)), (5, 16, (8435, 8552, 42760, 40))):
        sig = script_sig([(bytes(SIG_BYTES), bytes(PK_BYTES))] * k, raw_policy(k, n, [bytes(32)] * n))
        whole = len(Tx([(bytes(36), sig, 0)], [(0, bytes(35))] * 2).serialize())
        row = (len(sig) + 43, whole, whole * 5000 // 1000, min(4000 // (20 * k), 100))
        print("%-7s %6d %37d %20d %12d" % ("%d-of-%d" % (k, n), *row))
        c.that(row == want, "the table of spec 3.4 at %d-of-%d" % (k, n))
    print("\ncontainer bytes, 2 outputs      k signers   all n signers   (bound: %d)" % MAX_CONTAINER)

    def container_size(k, n, inputs, signers):
        tx = Tx([(bytes(36), b"", 0)] * inputs, [(0, bytes(35))] * 2)
        return len(Container("regtest", 0, tx, raw_policy(k, n, [bytes(32)] * n), [0] * inputs,
                             {i: (bytes(PK_BYTES), [bytes(SIG_BYTES)] * inputs) for i in range(signers)}).body()) + 32

    everyone = []
    for k, n, inputs in [(2, 3, 1)] + [(k, 16, min(4000 // (20 * k), 100)) for k in range(1, 7)]:
        row = container_size(k, n, inputs, k), container_size(k, n, inputs, n)
        everyone.append(row)
        print("%-7s %3d inputs %23d %15d" % ("%d-of-%d" % (k, n), inputs, *row))
    c.that(everyone[0][0] == 3439 and max(r[0] for r in everyone) == 140776, "container sizes with k signers")
    c.that(max(r[1] for r in everyone) == 1087148 < MAX_CONTAINER, "the largest container fits the bound")
    limit = 3 * ((44 + scriptsig_size(5, 16) + 43) * 100 // 1000)
    print("dust at 100 zat/kB: %d zat" % limit)
    c.that(limit == dust(100) == 2541, "dust")
    return c.done("sizes")


def replay_bounds(m, c, data):
    """The size bounds and the order of the work, which no error text shows."""
    large = {row["name"]: row for row in data["large_containers"]}
    for name, row in large.items():
        container = large_container(row)
        raw = container.body()
        c.that((len(raw) + 32, sha256(raw + sha256(raw)).hex()) == (row["size"], row["sha256"]), "recipe " + name)
        got, _ = attempt(m, lambda: m.Container.decode(container.encode(), row["network"]))
        c.that(got == row["error"], "container %s: %s" % (name, got or "read"))
    c.that(4 * -(-MAX_CONTAINER // 3) == MAX_CONTAINER_TEXT, "the bound in characters")
    above = large_container(large["one byte above the size bound"])
    c.that(len(above.encode()) == MAX_CONTAINER_TEXT, "the text of one byte more has the same length")
    body = above.body()
    got, _ = attempt(m, lambda: m.Container.decode(seal(body[:4] + b"\2" + body[5:]), "regtest"))
    c.that(got == MALFORMED, "two faults: size bound and version: " + got)

    # A text above the bound is refused before it is decoded.
    calls, real = [], m.base64
    m.base64 = types.SimpleNamespace(b64encode=real.b64encode,
                                     b64decode=lambda *a, **k: calls.append(1) or real.b64decode(*a, **k))
    try:
        got, _ = attempt(m, lambda: m.Container.decode("A" * (MAX_CONTAINER_TEXT + 4), "regtest"))
    finally:
        m.base64 = real
    c.that(got == MALFORMED and not calls, "a text above the bound was decoded")

    # 17 records are refused before a key is hashed.
    keys = sorted(test_keys(16), key=lambda key: key["hash"])
    blank, _ = container_fixture(5, 16, label="e")
    tail = b"".join(bytes([i]) + keys[min(i, 15)]["pk"] + bytes(SIG_BYTES) for i in range(17))
    calls, real = [], m.key_hash
    m.key_hash = lambda *a: calls.append(1) or real(*a)
    try:
        got, _ = attempt(m, lambda: m.Container.decode(seal(blank.head() + b"\x11" + tail), "regtest"))
    finally:
        m.key_hash = real
    c.that(got == MALFORMED and not calls, "17 signer records: %d keys were hashed" % len(calls))

    # The union of two containers that are each within the bound: exactly at it, and one byte above.
    record = 1 + PK_BYTES + SIG_BYTES
    keys = sorted(test_keys(3), key=lambda key: key["hash"])
    for name in ("exactly the size bound", "one byte above the size bound"):
        base = large_container(large[name])
        cost = 2 * (record + SIG_BYTES * (len(base.tx.vin) - 1))             # in place of outputs of 34 and 32 bytes
        small = next(n for n in range(17) if (cost + 32 * n) % 34 == 0)
        base.tx.vout[-((cost + 32 * small) // 34):] = [(0, P2SH)] * small
        parts = [m.Container.decode(base.add(key).encode(), "regtest") for key in keys[:2]]
        got, result = attempt(m, lambda: m.combine(parts))
        c.that(len(base.body()) + cost + 32 == large[name]["size"], "the size of the union")
        c.that(got == large[name]["error"] and (got or len(result.body()) + 32 == MAX_CONTAINER),
               "a union, %s: %s" % (name, got or "made"))


def attempt(m, call):
    """(error text, result) of a call into the module m."""
    try:
        return "", call()
    except m.RpcError as e:
        return str(e), e


WORKED = {  # spec 3.8
    1: ("500a9f39ab50ad5677b514c302bfbeda3e0243efcd0f5bf2a579a1cf2ff4abfb",
        "rqk2j3U1KEg5HGXCUtpjrWH9yvw9ztGbVdfisJ395ecTE4dcWRiW6"),
    2: ("d123af0380a8583003619588ebfcfb19201a8ad2b611df3bfaae29ccb8e7ecaa",
        "rqk3hu6h6ZYezJauVy2Qg9GE218oU3hnt7RCjaU8G4toYWbis8r8A"),
    3: ("fec4c25d311bc79c0cdf5ed9d80b3656e685b1e812eb1d96b32dfa72c924c931",
        "rqk43zdpbUGj5B8UGQ2HDQrGMDfKUsC7sTVsePWgdrMTcNEkMomsr")}
WORKED_2_OF_3 = {"main": "sqk3hf4p9rhj63GKpZmJnCX3Xpgx7NPsYK7pKBf5pNLzh2ikthyy1",
                 "test": "tqk3hR2wD9roBmwk9AWCtFms3eF6kh5xCWpRtnr3NfoBqYqgpiZJE"}


def replay(m, c, data):
    """Every row of the static file, against the module m: this one, or one with a changed rule."""
    three = {row["k"]: row for row in data["policies"] if row["n"] == 3}
    for k, (phash, text_address) in WORKED.items():
        c.that((three[k]["policyhash"], three[k]["addresses"]["regtest"]) == (phash, text_address),
               "worked example of spec 3.8, %d-of-3" % k)
    for net, text_address in WORKED_2_OF_3.items():
        c.that(three[2]["addresses"][net] == text_address, "worked example of spec 3.8 on %s" % net)
    for row in data["derivations"]:
        ikm, seed = bytes.fromhex(row["ikm"]), bytes.fromhex(row["seed"])
        c.that(m.derive_seed(ikm, row["scheme"], row["index"]) == seed, "derivation %(index)d" % row)
        c.that(m.derive_seed(ikm, row["scheme"], row["index"], WALLET_KEY_INFO) != seed, "a key of today's space")
    for row in data["policies"]:
        policy, phash = bytes.fromhex(row["policy"]), bytes.fromhex(row["policyhash"])
        hashes = [bytes.fromhex(h) for h in row["keyhashes"]]
        c.that(m.parse_policy(policy) == (row["k"], row["n"], sorted(hashes)), "policy " + row["name"])
        c.that(m.make_policy(row["k"], hashes[::-1]) == policy, "another key order gives another policy: " + row["name"])
        c.that(m.policy_hash(policy) == phash and m.output_script(phash).hex() == row["script"], "output " + row["name"])
        c.that(m.create_error(row["k"], row["n"]) == row["create_error"], "create " + row["name"])
        blank = script_sig([(bytes(SIG_BYTES), bytes(PK_BYTES))] * row["k"], policy)
        c.that((len(blank), m.standard_input(blank), m.sigops(blank, m.output_script(phash)))
               == (row["scriptsig_size"], row["standard"], row["sigops"]), "relay rules of " + row["name"])
        for net in NETWORKS:
            c.that(m.decode_address(net, row["addresses"][net]) == phash, "address %s %s" % (net, row["name"]))
        if "record" in row:
            got, back = attempt(m, lambda: m.read_record("main", row["record"]))
            c.that(got == "" and back == policy, "record " + row["name"])
    for row in data["invalid_policies"]:
        policy = bytes.fromhex(row["policy"])
        c.that(m.parse_policy(policy) is None, "a policy with this fault is read: " + row["reason"])
        if len(policy) <= MAX_ELEMENT:                                       # longer ones cannot be pushed
            spent = [(1000, output_script(policy_hash(policy)))]
            verdict = m.evaluate(m.Tx([(bytes(36), push_long(policy), 0)], [(0, P2PKH)]), 0, spent, BLOCK_FLAGS)
            c.that(verdict == row["error"], "%s: %s" % (row["reason"], verdict))
    for row in data["invalid_addresses"]:
        c.that(m.decode_address(row["network"], row["address"]) is None, "address %(network)s %(reason)s is read" % row)
    c.that(any(row["address"].startswith("ybk") for row in data["invalid_addresses"]), "no ybk string in the file")
    for row in data["creates"]:
        got, policy = attempt(m, lambda: m.create(row["network"], row["k"], row["entries"]))
        c.that(got == row["error"] and (got or address(row["network"], policy_hash(policy)) == row["address"]),
               "create: %s: %s" % (row["name"], got))
    for row in data["records"]:
        got, _ = attempt(m, lambda: m.read_record(row["network"], row["record"]))
        c.that(got == row["error"], "record: %s: %s" % (row["name"], got))
    for row in data["sigops"]:
        got = m.sigops(bytes.fromhex(row["scriptSig"]), bytes.fromhex(row["scriptPubKey"]))
        c.that(got == row["sigops"], "sigops: %s: %d" % (row["name"], got))
    for row in data["dust"]:
        c.that(m.dust(row["rate"]) == row["zatoshi"], "dust at %(rate)d" % row)
    for row in data["containers"]:
        error, container = attempt(m, lambda: m.Container.decode(row["container"], row["network"]))
        c.that(error == row["error"], "container %s: %s" % (row["name"], error))
        if error:
            continue
        c.that(container.encode() == row["container"] and container.summary() == row["decode"],
               "container " + row["name"])
        error, _ = attempt(m, lambda: m.combine([container]))
        c.that(error == row["combine_error"], "combining %s alone: %s" % (row["name"], error))
        error, tx = attempt(m, container.finalize)
        c.that(error == row["finalize_error"], "finalizing %s: %s" % (row["name"], error))
        if not error:
            c.that((tx.serialize().hex(), tx.txid()) == (row["hex"], row["txid"]), "final transaction of " + row["name"])
            for i in range(len(tx.vin)):
                c.that(evaluate(tx.serialize(), i, container.spent(), RELAY_FLAGS, container.branch_id) == "OK"
                       and standard_input(tx.vin[i][1]), "finalized transaction of %s, input %d" % (row["name"], i))
    for row in data["combines"]:
        parts = [m.Container.decode(x, row["network"]) for x in row["containers"]]
        for order in (parts, parts[::-1]):
            error, result = attempt(m, lambda: m.combine(order))
            c.that((error, None if error else result.encode()) == (row["error"], row.get("result")),
                   "combine: %s: %s" % (row["name"], error))
            if order is parts and "signer" in row:
                _, _, hashes = parse_policy(parts[0].policy)
                c.that(result.signer is not None and key_address(row["network"], hashes[result.signer]) == row["signer"],
                       "combine: %s: another signer is named" % row["name"])
    by_address = {key["addresses"]["regtest"]: i for i, key in enumerate(data["keys"])}
    for row in data["signs"]:
        container = m.Container.decode(row["container"], row["network"])
        wallet = [test_key(by_address[text]) for text in row["wallet"]]
        before = {i: record for i, record in container.signers.items() if container.valid(i)}
        error, result = attempt(m, lambda: container.sign(wallet))
        c.that(error == row["error"], "sign: %s: %s" % (row["name"], error))
        if not error:
            after, added = result
            c.that((added, len(after.good()), after.summary()["signers"]) == (row["added"], row["have"], row["signers"]),
                   "sign: " + row["name"])
            c.that(all(after.signers[i] == before[i] for i in before), "sign changed a valid record: " + row["name"])


def cmd_check(path):
    c = Checks()
    fresh = dump(static_vectors())
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    c.that(text == fresh, "%s is not what `vectors` prints" % path)
    print("%s: SHA-256 %s" % (os.path.basename(path), sha256(text.encode()).hex()))
    data = json.loads(text)
    replay(sys.modules[__name__], c, data)
    replay_bounds(sys.modules[__name__], c, data)
    return c.done("check")


def spend_cases():
    """(name, tx, input, spent, flags, branch ID, expected): every row that spec 3.9 requires."""
    out = (90_000_000, P2PKH)
    value = 100_000_000

    def fixture(policy, inputs=1):
        spent = [(value + i, output_script(policy_hash(policy))) for i in range(inputs)]
        return Tx([(prevout("spend", i), b"", 0xFFFFFFFE) for i in range(inputs)], [out], 0, 500), spent

    def case(name, tx, spent, sig, expected, flags=BLOCK_FLAGS, n_in=0, branch=BRANCH_PQREADY):
        tx = tx.copy()
        tx.vin[n_in][1] = sig
        return name, tx, n_in, spent, flags, branch, expected

    def ordered(n):
        return sorted(test_keys(n), key=lambda key: key["hash"])

    for k, n, picks in ((1, 1, [(0,)]), (1, 2, [(0,), (1,)]), (2, 2, [(0, 1)]), (2, 3, [(0, 1), (0, 2), (1, 2)]),
                        (3, 5, [(0, 2, 4)]), (5, 16, [(0, 3, 7, 11, 15)]), (6, 16, [(0, 1, 2, 3, 4, 15)])):
        keys = ordered(n)
        policy = make_policy(k, [key["hash"] for key in keys])
        tx, spent = fixture(policy)
        for pick in picks:
            sig = sign(tx, 0, spent, [keys[i] for i in pick], policy)
            yield case("%d-of-%d, signers %s" % (k, n, " ".join(str(i + 1) for i in pick)), tx, spent, sig, "OK",
                       RELAY_FLAGS)

    keys = ordered(3)
    hashes = [key["hash"] for key in keys]
    policy = make_policy(2, hashes)
    tx, spent = fixture(policy)
    message = sighash(tx, 0, spent[0][1], value, BRANCH_PQREADY)
    part = [(sign_message(key, message, "spend"), key["pk"]) for key in keys]
    good = script_sig(part[:2], policy)

    yield case("one signer too few", tx, spent, script_sig(part[:1], policy), "INVALID_STACK_OPERATION")
    yield case("empty scriptSig", tx, spent, b"", "INVALID_STACK_OPERATION")
    yield case("policy only", tx, spent, push(policy), "INVALID_STACK_OPERATION")
    yield case("one signer twice", tx, spent, script_sig([part[0]] * 2, policy), "PQ_MULTISIG_KEY")
    yield case("signers in the wrong order", tx, spent, script_sig(part[1::-1], policy), "PQ_MULTISIG_KEY")
    stranger = test_key(5)
    other = (sign_message(stranger, message, "spend"), stranger["pk"])
    yield case("a key outside the policy", tx, spent, script_sig([part[0], other], policy), "PQ_MULTISIG_KEY")
    yield case("a key outside the policy, first", tx, spent, script_sig([other, part[2]], policy), "PQ_MULTISIG_KEY")
    changed = policy[:-1] + bytes([policy[-1] ^ 1])
    yield case("a changed byte in a policy hash", tx, spent, script_sig(part[:2], changed), "PQ_MULTISIG_HASH")
    yield case("k changed from 2 to 1", tx, spent, script_sig(part[:1], raw_policy(1, 3, hashes)), "PQ_MULTISIG_HASH")

    many = sorted(sha256(b"ycash-pq-multisig-static-1 hash %d" % i) for i in range(17))
    for name, bad, expected in (
            ("k is 0", raw_policy(0, 3, hashes), "PQ_MULTISIG_POLICY"),
            ("k is above n", raw_policy(4, 3, hashes), "PQ_MULTISIG_POLICY"),
            ("n is 17, 16 hashes", raw_policy(2, 17, many[:16]), "PQ_MULTISIG_POLICY"),
            ("n is 17, 17 hashes", raw_policy(2, 17, many), "PUSH_SIZE"),
            ("unsorted hashes", raw_policy(2, 3, [hashes[1], hashes[0], hashes[2]]), "PQ_MULTISIG_POLICY"),
            ("duplicate hashes", raw_policy(2, 3, [hashes[0], hashes[1], hashes[1]]), "PQ_MULTISIG_POLICY"),
            ("policy one byte too long", policy + b"\0", "PQ_MULTISIG_POLICY"),
            ("policy one byte too short", policy[:-1], "PQ_MULTISIG_POLICY")):
        # The output commits to the bad policy, so that only the policy check can refuse it.
        bad_spent = [(value, output_script(policy_hash(bad)))]
        yield case(name, tx, bad_spent, sign(tx, 0, bad_spent, keys[:2], bad), expected)

    items = [chunk for sig, pk in part[:2] for chunk in (sig[:520], sig[520:], pk[:520], pk[520:])]
    for i, name in enumerate(("sig a", "sig b", "pk a", "pk b")):
        for signer in (0, 1):
            for what, change in (("short", lambda b: b[1:]), ("long", lambda b: b"\1" + b)):
                if what == "long" and len(items[i]) == MAX_ELEMENT:
                    continue
                wrong = list(items)
                wrong[4 * signer + i] = change(wrong[4 * signer + i])
                yield case("%s of signer %d one byte too %s" % (name, signer + 1, what), tx, spent,
                           b"".join(push(x) for x in wrong) + push(policy), "PQ_CHUNK")
    shifted = list(items)                                # right total length, wrong split
    shifted[0], shifted[1] = (items[0] + items[1])[:519], (items[0] + items[1])[519:]
    yield case("signature split at 519", tx, spent, b"".join(push(x) for x in shifted) + push(policy), "PQ_CHUNK")

    for hash_type in (0x02, 0x03, 0x81, 0x00, 0x11):
        typed = sighash(tx, 0, spent[0][1], value, BRANCH_PQREADY, hash_type)
        both = [part[0], (sign_message(keys[1], typed, "spend", hash_type), keys[1]["pk"])]
        yield case("hash type 0x%02x" % hash_type, tx, spent, script_sig(both, policy), "SIG_HASHTYPE")

    flipped = part[0][0][:100] + bytes([part[0][0][100] ^ 1]) + part[0][0][101:]
    yield case("first signature changed", tx, spent, script_sig([(flipped, part[0][1]), part[1]], policy),
               "PQ_MULTISIG_SIG")
    two_tx, two_spent = fixture(policy, 2)
    for_first = sign(two_tx, 0, two_spent, keys[:2], policy)
    yield case("two inputs, input 1", two_tx, two_spent, for_first, "OK")
    yield case("signatures for another input", two_tx, two_spent, for_first, "PQ_MULTISIG_SIG", n_in=1)
    yield case("another amount", tx, [(value + 1, spent[0][1])], good, "PQ_MULTISIG_SIG")
    moved = tx.copy()
    moved.vout[0] = (out[0], P2SH)
    yield case("another output", moved, spent, good, "PQ_MULTISIG_SIG")
    moved = tx.copy()
    moved.vin[0][2] = 0
    yield case("another sequence", moved, spent, good, "PQ_MULTISIG_SIG")
    moved = tx.copy()
    moved.expiry += 1
    yield case("another expiry height", moved, spent, good, "PQ_MULTISIG_SIG")
    yield case("another branch ID", tx, spent, good, "PQ_MULTISIG_SIG", branch=BRANCH_VAULT)

    single = [(value, single_script(hashes[0]))]
    single_message = sighash(tx, 0, single[0][1], value, BRANCH_PQREADY)
    single_sig = sign_message(keys[0], single_message, "spend")
    one_policy = make_policy(1, hashes[:1])
    one_spent = [(value, output_script(policy_hash(one_policy)))]
    yield case("a single-key signature reused", tx, one_spent, script_sig([(single_sig, keys[0]["pk"])], one_policy),
               "PQ_MULTISIG_SIG")

    def single_input(sig, pk):
        return b"".join(push(x) for x in (sig[:520], sig[520:], b"\2", pk[:520], pk[520:], b"\2"))

    yield case("the single-key spend itself", tx, single, single_input(single_sig, keys[0]["pk"]), "OK", RELAY_FLAGS)
    one_sig = sign_message(keys[0], sighash(tx, 0, one_spent[0][1], value, BRANCH_PQREADY), "spend")
    yield case("a multisig signature on the single-key coin", tx, single, single_input(one_sig, keys[0]["pk"]),
               "EVAL_FALSE")

    out_script = spent[0][1]
    for scheme in (1, 3):
        yield case("scheme %d" % scheme, tx, [(value, out_script[:33] + bytes([0x50 + scheme]) + out_script[34:])], good,
                   "PQ_SCHEME")
    yield case("scheme as two bytes", tx, [(value, out_script[:33] + b"\x02\x02\x00" + out_script[34:])], good,
               "PQ_SCHEME")
    yield case("policy hash of 31 bytes", tx, [(value, b"\x1f" + out_script[2:])], good, "PQ_SIZE")
    yield case("Falcon off", tx, spent, good, "PQ_SCHEME", ("P2SH", "CHECKLOCKTIMEVERIFY", "PQ"))
    yield case("post-quantum rules off", tx, spent, good, "BAD_OPCODE", ("P2SH", "CHECKLOCKTIMEVERIFY"))
    yield case("post-quantum rules off, Falcon on", tx, spent, good, "BAD_OPCODE", ("P2SH", "PQ_FALCON"))

    # Scripts of other shapes: consensus evaluates them, relay does not know them.
    def bare(script, count):
        """A valid spend of `count` signer groups for a script that has the opcode more than once."""
        m = sighash(tx, 0, script, value, BRANCH_PQREADY)
        group = script_sig([(sign_message(key, m, "spend"), key["pk"]) for key in keys[:2]], policy)
        return [(value, script)], group * count

    twice = out_script + b"\x69" + out_script
    s, sig = bare(twice, 2)
    yield case("0xc3 twice", tx, s, sig, "PQ_COUNT")
    mixed = out_script + b"\x69" + single[0][1]
    s, sig = bare(mixed, 1)
    m = sighash(tx, 0, mixed, value, BRANCH_PQREADY)
    alone = single_input(sign_message(keys[0], m, "spend"), keys[0]["pk"])
    yield case("0xc3 and then 0xc2", tx, s, alone + sig, "PQ_COUNT")
    mixed = single[0][1] + b"\x69" + out_script
    s, sig = bare(mixed, 1)
    m = sighash(tx, 0, mixed, value, BRANCH_PQREADY)
    alone = single_input(sign_message(keys[0], m, "spend"), keys[0]["pk"])
    yield case("0xc2 and then 0xc3", tx, s, sig + alone, "PQ_COUNT")
    skipped = b"\x00\x63\xc3\x68\x51"                                        # 0 IF 0xc3 ENDIF 1
    yield case("0xc3 not executed", tx, [(value, skipped)], b"", "OK")
    yield case("0xc3 not executed, post-quantum rules off", tx, [(value, skipped)], b"", "OK", ("P2SH",))

    yield case("extra push below, block", tx, spent, b"\x51" + good, "OK")
    yield case("extra push below, relay", tx, spent, b"\x51" + good, "CLEANSTACK", RELAY_FLAGS)
    # Two faults: the earlier step names the error.
    yield case("bad policy and bad hash", tx, spent, script_sig(part[:2], raw_policy(0, 3, hashes)),
               "PQ_MULTISIG_POLICY")
    yield case("bad hash type and unknown key", tx, spent,
               script_sig([(other[0][:-1] + b"\2", other[1]), part[2]], policy), "SIG_HASHTYPE")
    s, sig = bare(twice, 2)
    yield case("0xc3 twice, post-quantum rules off", tx, s, sig, "BAD_OPCODE", ("P2SH",))
    s, sig = bare(out_script + b"\x69\xc3", 1)
    yield case("0xc3 again, on an empty stack", tx, s, sig, "PQ_COUNT")
    yield case("empty stack and scheme 1", tx, [(value, out_script[:33] + b"\x51\xc3")], b"", "INVALID_STACK_OPERATION")
    short_hash = b"\x1f" + out_script[2:]
    yield case("scheme 1 and a policy hash of 31 bytes", tx, [(value, short_hash[:32] + b"\x51\xc3")], good, "PQ_SCHEME")
    yield case("policy hash of 31 bytes and bad policy", tx, [(value, short_hash)],
               script_sig(part[:2], raw_policy(0, 3, hashes)), "PQ_SIZE")
    yield case("bad hash and one signer too few", tx, spent, script_sig(part[:1], changed), "PQ_MULTISIG_HASH")
    yield case("one signer too few, with a short key", tx, spent,
               b"".join(push(x) for x in items[:3] + [items[3][1:]]) + push(policy), "INVALID_STACK_OPERATION")
    typed = [items[0], items[1][:-1] + b"\2"] + items[2:7] + [items[7][1:]]
    yield case("bad hash type and a short key", tx, spent, b"".join(push(x) for x in typed) + push(policy), "PQ_CHUNK")
    spoiled = other[0][:100] + bytes([other[0][100] ^ 1]) + other[0][101:]
    yield case("unknown key with a changed signature", tx, spent, script_sig([(spoiled, other[1]), part[2]], policy),
               "PQ_MULTISIG_KEY")
    yield case("first signature changed, then an unknown key", tx, spent,
               script_sig([(flipped, part[0][1]), other], policy), "PQ_MULTISIG_SIG")
    yield case("unknown key first, then a changed signature", tx, spent,
               script_sig([other, (flipped, part[0][1])], policy), "PQ_MULTISIG_KEY")


def check_false_amounts(c):
    """Spec 4.3: why nobody signs unchecked amounts. Two containers for one transaction, each with one false amount and
    therefore a small fee. The signatures of the two together spend both coins, and the fee is the difference."""
    true, keys = container_fixture(inputs=2, label="b")
    halves = []
    for wrong in (0, 1):
        amounts = list(true.amounts)
        amounts[wrong] -= 60_000_000
        true.tx.vout = [(100_000_000, P2PKH)]
        shown = Container("regtest", BRANCH_PQREADY, true.tx, true.policy, amounts).add(keys[0]).add(keys[1])
        c.that(shown.summary()["fee"] == 40_000_001, "the fee that each session shows")
        final = shown.finalize()
        c.that([evaluate(final.serialize(), i, true.spent(), BLOCK_FLAGS) for i in (0, 1)]
               == ["PQ_MULTISIG_SIG" if i == wrong else "OK" for i in (0, 1)], "one session alone is worth nothing")
        halves.append(final)
    joined = true.tx.copy()
    joined.vin[0][1], joined.vin[1][1] = halves[1].vin[0][1], halves[0].vin[1][1]
    c.that([evaluate(joined.serialize(), i, true.spent(), BLOCK_FLAGS) for i in (0, 1)] == ["OK", "OK"],
           "the two sessions together are valid")
    c.that(true.summary()["fee"] == 100_000_001, "the fee that is paid")
    print("  false amounts in two sessions: shown fees 40,000,001 zat, paid fee 100,000,001 zat")


def check_spend(m, c, case):
    name, tx, n_in, spent, flags, branch, expected = case
    raw = m.Tx.parse(tx.serialize())
    checker = m.Checker(raw, n_in, spent[n_in][0], branch)
    got = m.evaluate(raw, n_in, spent, flags, branch, checker)
    c.that(got == expected, "%s: %s, not %s" % (name, got, expected))
    if name == "first signature changed":
        c.that(checker.verifications == 1, "a bad first signature must stop at one verification")
    if got in ("PQ_MULTISIG_POLICY", "PQ_MULTISIG_HASH", "PQ_CHUNK", "SIG_HASHTYPE"):
        c.that(checker.verifications == 0, "%s: a verification before the checks were done" % name)
    relayed = m.standard_input(tx.vin[n_in][1])
    if name.startswith("6-of-16") or name.startswith("extra push"):
        c.that(not relayed, "%s must not be relayed" % name)
    elif expected == "OK" and "-of-" in name:
        c.that(relayed, "%s must be relayed" % name)
    return got, checker.verifications


def cmd_selftest():
    c = Checks()
    accepted = rejected = 0
    for case in spend_cases():
        name, expected = case[0], case[-1]
        got, verifications = check_spend(sys.modules[__name__], c, case)
        accepted, rejected = accepted + (expected == "OK"), rejected + (expected != "OK")
        print("  %-52s %-26s verifications %d" % (name, got, verifications))
    check_false_amounts(c)
    print("%d accepted, %d rejected" % (accepted, rejected))
    return c.done("selftest")


def swapped(first, second, between=""):
    return first + between + second, second + between + first


STEPS = {                                          # the opcode's steps as they stand in the source
    3: """    if stack[-1] != bytes([SCHEME_FALCON]) or not flags & FLAGS["PQ_FALCON"]:   # 3
        raise ScriptError("PQ_SCHEME")
""",
    4: """    if len(stack[-2]) != 32:                                                 # 4
        raise ScriptError("PQ_SIZE")
""",
    5: """    policy = parse_policy(stack[-3])                                         # 5
    if policy is None:
        raise ScriptError("PQ_MULTISIG_POLICY")
""",
    6: """    if policy_hash(stack[-3]) != stack[-2]:                                  # 6
        raise ScriptError("PQ_MULTISIG_HASH")
""",
    7: """    if len(stack) < 3 + 4 * k:                                               # 7
        raise ScriptError("INVALID_STACK_OPERATION")
""",
    8: """    if any(len(chunk) != size for s in signers for chunk, size in zip(s, CHUNKS)):   # 8
        raise ScriptError("PQ_CHUNK")
""",
    9: """    if any(s[1][-1] != SIGHASH_ALL for s in signers):                        # 9
        raise ScriptError("SIG_HASHTYPE")
"""}
KEY_THEN_SIG = """        khash = key_hash(pk_a + pk_b)
        if khash not in hashes[position + 1:]:
            raise ScriptError("PQ_MULTISIG_KEY")
        position = hashes.index(khash)
        if not checker.check(SCHEME_FALCON, sig_a + sig_b, pk_a + pk_b, script):
            raise ScriptError("PQ_MULTISIG_SIG")
"""
SIG_THEN_KEY = """        if not checker.check(SCHEME_FALCON, sig_a + sig_b, pk_a + pk_b, script):
            raise ScriptError("PQ_MULTISIG_SIG")
        khash = key_hash(pk_a + pk_b)
        if khash not in hashes[position + 1:]:
            raise ScriptError("PQ_MULTISIG_KEY")
        position = hashes.index(khash)
"""
ALL_KEYS_FIRST = """        khash = key_hash(pk_a + pk_b)
        if khash not in hashes[position + 1:]:
            raise ScriptError("PQ_MULTISIG_KEY")
        position = hashes.index(khash)
    for sig_a, sig_b, pk_a, pk_b in signers:
        if not checker.check(SCHEME_FALCON, sig_a + sig_b, pk_a + pk_b, script):
            raise ScriptError("PQ_MULTISIG_SIG")
"""
READ_VERSION = """        if raw[4] != 1:                                                                                        # 2
            raise RpcError("pqmultisig-container-version")
"""
READ_CHECKSUM = """        if len(raw) < MIN_CONTAINER or sha256(raw[:-32]) != raw[-32:]:                                         # 3
            raise RpcError(MALFORMED)
"""
READ_NETWORK = """        if raw[5] >= len(NETWORKS) or NETWORKS[raw[5]] != network:                                             # 4
            raise RpcError("pqmultisig-container-network")
"""
READ_BRANCH = """        if branch_id not in BRANCHES:                                                                          # 5
            raise RpcError(MALFORMED)
"""
COUNT_BOUND = "count > MAX_KEYS or r.left()"
COMBINE_VALID = """    for c in containers:                                       # names the first in this order
        for index in sorted(c.signers):
            if not c.valid(index):
                raise RpcError("pqmultisig-signature-invalid", index)
"""
COMBINE_HEADS = """    if len({c.head() for c in containers}) != 1:
        raise RpcError("pqmultisig-container-mismatch")
"""
SUM_CHECK = """        total += value
        if not money(total):
            raise ValueError("sum out of range")
"""
SUM_LATE = """        total += value
    total = (total + 2 ** 63) % 2 ** 64 - 2 ** 63
    if not money(total):
        raise ValueError("sum out of range")
"""


def mutants():
    """(name, text of this file, what replaces it). Each breaks one rule of the specification."""
    sizes = STEPS[7] + """    base = len(stack) - 3 - 4 * k
    signers = [stack[base + 4 * j:base + 4 * j + 4] for j in range(k)]
""" + STEPS[8]
    hash_late = STEPS[7] + STEPS[6]
    yield "opcode: step 4 before 3", *swapped(STEPS[3], STEPS[4])
    yield "opcode: step 5 before 4", *swapped(STEPS[4], STEPS[5])
    yield "opcode: step 6 before 5", STEPS[5], STEPS[6] + STEPS[5]
    yield "opcode: step 7 before 6", STEPS[6] + "    k, _, hashes = policy\n" + STEPS[7], \
        "    k, _, hashes = policy\n" + hash_late
    yield "opcode: step 8 before 7", sizes, sizes.replace(STEPS[7], "").replace(
        "stack[base + 4 * j:base + 4 * j + 4]", "stack[max(base + 4 * j, 0):max(base + 4 * j + 4, 0)]") + STEPS[7]
    yield "opcode: step 9 before 8", *swapped(STEPS[8], STEPS[9])
    yield "opcode: signature before key, for each signer", KEY_THEN_SIG, SIG_THEN_KEY
    yield "opcode: all keys, then all signatures", KEY_THEN_SIG, ALL_KEYS_FIRST
    yield "opcode: signers in any order", "if khash not in hashes[position + 1:]", "if khash not in hashes"
    yield "opcode: a counter of its own", "            pq_checks += 1 ", \
        "            pq_checks += op == OP_CHECKPQMULTISIG "
    yield "opcode: counted after its stack check", "            if pq_checks > 1:", \
        "            if pq_checks > 1 and len(stack) > 2:"
    yield "opcode: any hash type", STEPS[9], ""
    yield "opcode: pushes false on a bad signature", """        if not checker.check(SCHEME_FALCON, sig_a + sig_b, pk_a + pk_b, script):
            raise ScriptError("PQ_MULTISIG_SIG")
    del stack[base:]                                                         # 11
""", """        if not checker.check(SCHEME_FALCON, sig_a + sig_b, pk_a + pk_b, script):
            stack.append(b"")
            return
    del stack[base:]                                                         # 11
"""
    yield "policy: hashes in any order", "    if any(a >= b for a, b in zip(hashes, hashes[1:])):", "    if False:"
    yield "policy: a hash twice", "    if any(a >= b for a, b in zip(hashes, hashes[1:])):", \
        "    if any(a > b for a, b in zip(hashes, hashes[1:])):"

    yield "derivation: today's label", "def derive_seed(ikm, scheme, index, info=COSIGNER_KEY_INFO):", \
        "def derive_seed(ikm, scheme, index, info=WALLET_KEY_INFO):"
    yield "derivation: index little-endian", 'struct.pack(">I", index)', 'struct.pack("<I", index)'
    yield "wallet: one key is a policy", "    if not 2 <= n <= MAX_KEYS:", "    if not 1 <= n <= MAX_KEYS:"
    yield "wallet: 6 signatures", 'return "pqmultisig-k-not-relayable" if k > MAX_STANDARD_K else ""', 'return ""'
    yield "wallet: k before n", """    if not 2 <= n <= MAX_KEYS:
        return "pqmultisig-n-out-of-range"
    if not 1 <= k <= n:
        return "pqmultisig-k-out-of-range"
""", """    if not 1 <= k <= n:
        return "pqmultisig-k-out-of-range"
    if not 2 <= n <= MAX_KEYS:
        return "pqmultisig-n-out-of-range"
"""
    yield "wallet: k above 5 before k above n", """    if not 1 <= k <= n:
        return "pqmultisig-k-out-of-range"
""", """    if not 1 <= k <= max(n, MAX_STANDARD_K):
        return "pqmultisig-k-not-relayable"
    if k > n:
        return "pqmultisig-k-out-of-range"
"""
    yield "wallet: keys before k", """    if error:
        raise RpcError(error)
    hashes = [key_entry(network, text) for text in entries]
""", """    hashes = [key_entry(network, text) for text in entries]
    if error:
        raise RpcError(error)
"""
    yield "wallet: a key twice", "    if len(set(hashes)) != len(hashes):", "    if False:"
    yield "wallet: a key twice before the scheme", "    hashes = [key_entry(network, text) for text in entries]\n", \
        '    if len(set(entries)) != len(entries):\n        raise RpcError("pqmultisig-duplicate-key")\n' \
        "    hashes = [key_entry(network, text) for text in entries]\n"
    yield "wallet: another scheme is an invalid key", 'raise RpcError("pqmultisig-key-scheme")', \
        'raise RpcError("pqmultisig-key-invalid")'
    yield "wallet: any first byte of a key", "        if pk[0] != 0x09:", "        if False:"
    yield "record: the address is not compared", "    if make_record(network, policy) != record:", "    if False:"
    yield "record: unknown fields are ignored", "set(record) != set(want)", "not set(want) <= set(record)"
    yield "sigops: always 320", "SIGOP_COST * policy[0] if policy else", "SIGOP_COST * MAX_KEYS if policy else"
    yield "sigops: 20 for each key", "SIGOP_COST * policy[0] if policy else", "SIGOP_COST * policy[1] if policy else"
    yield "sigops: added to the flat count", "        spent = SIGOP_COST * policy[0] if policy else", \
        "        spent = SIGOP_COST * policy[0] + flat_sigops(script_pubkey) if policy else"
    yield "sigops: the scriptSig is not counted", "    return flat_sigops(script_sig) + spent", "    return spent"
    yield "sigops: 20 for one opcode", "OP_CHECKPQMULTISIG: SIGOP_COST * MAX_KEYS}", "OP_CHECKPQMULTISIG: SIGOP_COST}"
    yield "dust: the price of 2-of-3", "largest = 1575 * MAX_STANDARD_K + 2 + 32 * MAX_KEYS + 3", \
        "largest = 1575 * 2 + 2 + 32 * 3 + 2"
    yield "dust: without the output", "return 3 * ((8 + 1 + 35 + largest + 43)", "return 3 * ((largest + 43)"

    yield "reader: checksum before version", *swapped(READ_VERSION, READ_CHECKSUM)
    yield "reader: network before checksum", *swapped(READ_CHECKSUM, READ_NETWORK)
    yield "reader: branch ID before network", READ_NETWORK, \
        '        if int.from_bytes(raw[6:10], "little") not in BRANCHES:\n            raise RpcError(MALFORMED)\n' + READ_NETWORK
    yield "reader: branch ID after the transaction", READ_BRANCH + "        try: ", "        try: "
    yield "reader: version before magic", " or raw[:4] != MAGIC: ", " or raw[4] == 1 and raw[:4] != MAGIC: "
    yield "reader: version before base64", "        if base64.b64encode(raw).decode() != text or len(raw) < 5", \
        "        if raw[4:5] == b'\\1' and base64.b64encode(raw).decode() != text or len(raw) < 5"
    yield "reader: policy before shape", """            tx = Tx.parse(raw_tx)
            check_shape(tx)
        except ValueError as e:
            raise RpcError(SHAPE) from e
""", """            here = r.pos
            if parse_policy(r.var()) is None:
                raise RpcError(MALFORMED)
            r.pos = here
            tx = Tx.parse(raw_tx)
            check_shape(tx)
        except ValueError as e:
            raise RpcError(SHAPE) from e
"""
    yield "reader: shape before the length", """        if n < least:
            raise ValueError("compactSize is not minimal")
""", ""
    yield "reader: minimum 38 bytes", "\nMIN_CONTAINER = 45 ", "\nMIN_CONTAINER = 38 "
    yield "reader: minimum 43 bytes", "\nMIN_CONTAINER = 45 ", "\nMIN_CONTAINER = 43 "
    yield "reader: minimum 46 bytes", "\nMIN_CONTAINER = 45 ", "\nMIN_CONTAINER = 46 "
    yield "reader: no text bound", "        if len(text) > MAX_CONTAINER_TEXT:", "        if False:"
    yield "reader: no byte bound", "        if len(raw) > MAX_CONTAINER: ", "        if False: "
    yield "reader: byte bound one lower", "        if len(raw) > MAX_CONTAINER: ", "        if len(raw) >= MAX_CONTAINER: "
    yield "reader: 17 signers", COUNT_BOUND, "r.left()"
    yield "reader: signer indexes in any order", "if not last < index < parsed[1]:", "if not index < parsed[1]:"
    yield "reader: the key is not compared", "if key_hash(pk) != parsed[2][index]:", "if False:"
    yield "reader: no bound on sums", SUM_CHECK, "        total += value\n"
    yield "reader: sums checked at the end, in 64 bits", SUM_CHECK, SUM_LATE
    yield "reader: no bound on the sum of the amounts", "            if money_sum(amounts) <", \
        "            if sum(map(money_sum, ([a] for a in amounts))) <"
    yield "reader: the sum of the amounts wraps", "            if money_sum(amounts) <", \
        "            if sum(map(money_sum, ([a] for a in amounts))) % 2 ** 64 <"
    yield "reader: no bound on the sum of the outputs", "    money_sum(v for v, _ in tx.vout)\n", \
        "    any(money_sum([v]) < 0 for v, _ in tx.vout)\n"
    yield "reader: refuses a policy with k above 5", "            if parsed is None:", \
        "            if parsed is None or parsed[0] > MAX_STANDARD_K:"
    yield "reader: refuses a Bonsai output", "script[33] - 0x50 in (1, 2, 3)", "script[33] - 0x50 in (1, 2)"
    yield "reader: takes an output of scheme 4", "script[33] - 0x50 in (1, 2, 3)", "script[33] - 0x50 in (1, 2, 3, 4)"
    yield "reader: outputs above the amounts", "if money_sum(amounts) < sum(v for v, _ in tx.vout):", \
        "if money_sum(amounts) < 0:"
    yield "reader: refuses a fee of 0", "if money_sum(amounts) < sum", "if money_sum(amounts) <= sum"
    yield "reader: an outpoint twice", "    if len({i[0] for i in tx.vin}) != len(tx.vin):", "    if False:"
    yield "reader: refuses two outputs of one transaction", "len({i[0] for i in tx.vin})", "len({i[0][:32] for i in tx.vin})"
    yield "reader: no output", "    if not tx.vout:", "    if False:"
    yield "reader: any expiry height", "    if tx.expiry >= EXPIRY_THRESHOLD:", "    if False:"
    yield "reader: expiry height one too high", "tx.expiry >= EXPIRY_THRESHOLD", "tx.expiry > EXPIRY_THRESHOLD"
    yield "reader: refuses the highest expiry height", "tx.expiry >= EXPIRY_THRESHOLD", "tx.expiry >= EXPIRY_THRESHOLD - 1"
    yield "reader: refuses expiry height 0", "tx.expiry >= EXPIRY_THRESHOLD", "not 0 < tx.expiry < EXPIRY_THRESHOLD"
    yield "reader: any lock time", "    if tx.lock_time != 0:", "    if False:"
    yield "reader: lock time as a date only", "    if tx.lock_time != 0:", "    if tx.lock_time >= EXPIRY_THRESHOLD:"
    yield "reader: any sequence", "    if any(i[2] != FINAL_SEQUENCE for i in tx.vin):", "    if False:"
    yield "reader: sequence of the first input only", "for i in tx.vin):\n        raise ValueError(\"a sequence\")", \
        "for i in tx.vin[:1]):\n        raise ValueError(\"a sequence\")"
    yield "reader: sequence 0xfffffffe", "i[2] != FINAL_SEQUENCE", "i[2] < FINAL_SEQUENCE - 1"
    yield "reader: any branch ID", READ_BRANCH, ""
    yield "reader: a wrong branch ID is a wrong network", READ_BRANCH, READ_BRANCH.replace(
        "MALFORMED", '"pqmultisig-container-network"')
    for name in ("PQREADY", "VAULT", "YUGEN"):
        yield "reader: refuses the branch ID of " + name, "\nBRANCHES = (BRANCH_PQREADY, BRANCH_VAULT, BRANCH_YUGEN)", \
            "\nBRANCHES = tuple({BRANCH_PQREADY, BRANCH_VAULT, BRANCH_YUGEN} - {BRANCH_%s})" % name

    yield "records: hash type not compared", "        return all(sig[-1] == SIGHASH_ALL\n                   and pq", \
        "        return all(pq"
    yield "records: only the first signature counts", "enumerate(zip(sigs, self.spent())))", \
        "enumerate(zip(sigs[:1], self.spent())))"
    yield "have: invalid records count", "        have = len(self.good())", "        have = len(self.signers)"
    yield "sign: only k may sign", "        result, added = self, 0\n", \
        "        result, added = self, 0\n        held = held if len(self.good()) < parse_policy(self.policy)[0] else []\n"
    yield "sign: an invalid record stays", "            if index not in self.signers or not self.valid(index):", \
        "            if index not in self.signers:"
    yield "sign: a valid record is made again", "            if index not in self.signers or not self.valid(index):", \
        "            if True:"
    yield "sign: one key only", "        for key in held:", "        for key in held[:1]:"
    yield "sign: no key is no error", "        if not held:", "        if False:"
    yield "finalize: the first k records, valid or not", "        good = self.good()", \
        "        good = sorted(self.signers)[:k]"
    yield "finalize: every record must be valid", "        if len(good) < k:", \
        "        if len(good) < k or len(good) < len(self.signers):"
    yield "finalize: the last k valid records", "for j in good[:k]]", "for j in good[-k:]]"
    yield "finalize: every valid record", "for j in good[:k]]", "for j in good]"
    yield "combine: signatures before mismatch", *swapped(COMBINE_HEADS, COMBINE_VALID)
    yield "combine: an invalid record is dropped", COMBINE_VALID, """    containers = [Container(c.network, c.branch_id, c.tx, c.policy, c.amounts, {i: c.signers[i] for i in c.good()})
                  for c in containers]
"""
    yield "combine: names the last container", "    for c in containers:                                       # n", \
        "    for c in containers[::-1]:  # n"
    yield "combine: names the highest key", "        for index in sorted(c.signers):\n            if", \
        "        for index in sorted(c.signers, reverse=True):\n            if"
    yield "combine: names the lowest key of all containers", "    for c in containers:                                       # n", \
        "    for c in sorted(containers, key=lambda c: [i for i in c.signers if not c.valid(i)] or [99]):  # n"
    yield "combine: the first valid record stays", \
        ' or b"".join(record[1]) < b"".join(union[index][1]):', ":"
    yield "combine: the larger record stays", 'b"".join(record[1]) < b"".join(union', 'b"".join(record[1]) > b"".join(union'
    yield "combine: no bound on the union", "    if len(result.body()) + 32 > MAX_CONTAINER:", "    if False:"
    yield "combine: bound on the union one lower", "    if len(result.body()) + 32 > MAX_CONTAINER:", \
        "    if len(result.body()) + 32 >= MAX_CONTAINER:"
    yield "combine: an empty list is a mismatch", "    if not containers:", "    if False:"


class Noticed(Exception):
    pass


class FirstFailure:
    """Checks for a mutant: the first difference is enough."""

    def that(self, ok, what):
        if not ok:
            raise Noticed(what)


def cmd_mutants(path):
    """Replay the vector file, the spends of 3.9 and the bounds with one rule changed at a time. Regenerating the file is not
    part of it: what is measured is whether the vectors would notice such a fault in a node or a wallet."""
    c = Checks()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    with open(os.path.abspath(__file__), encoding="utf-8") as f:
        source = f.read()
    source = source[:source.index("\ndef swapped(")]                          # without the texts of the mutants
    spends = list(spend_cases())

    def run(text):
        m = types.ModuleType("pq_multisig_mutant")
        m.__file__ = __file__
        exec(compile(text, "mutant", "exec"), m.__dict__)
        m.falcon, m.pq_verify = falcon, pq_verify                            # one signature cache for all
        m.sign_message = sign_message
        first = FirstFailure()
        try:
            for case in spends:
                check_spend(m, first, case)
            replay(m, first, data)
            replay_bounds(m, first, data)
        except Noticed as e:
            return str(e)
        except Exception as e:                                               # a crash is noticed too
            return "%s: %s" % (type(e).__name__, e)
        return ""

    c.that(run(source) == "", "the unchanged model fails: " + run(source))
    killed = 0
    for name, old, new in mutants():
        if source.count(old) != 1 or old == new:
            c.that(False, "%s: its text is in the source %d times" % (name, source.count(old)))
            continue
        how = run(source.replace(old, new))
        killed += bool(how)
        print("  %-52s %s" % (name, how or "NOT NOTICED"))
        c.that(bool(how), "no vector notices: " + name)
    print("%d mutants, %d noticed" % (c.count - 1, killed))
    return c.done("mutants")


def cmd_evaluate(path):
    """Replay pq_multisig_spends.json (spec 3.9)."""
    c = Checks()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    c.that(data.get("format") == "ycash-pq-multisig-spends-1", "format")
    rows = data.get("spends") or []
    c.that(bool(rows), "no rows under \"spends\"")
    for row in rows:
        tx, n_in = Tx.parse(bytes.fromhex(row["tx"])), row["nIn"]
        sig, script = bytes.fromhex(row["scriptSig"]), bytes.fromhex(row["scriptPubKey"])
        c.that(tx.vin[n_in][1] in (b"", sig), row["name"] + ": tx and scriptSig disagree")
        tx.vin[n_in][1] = sig
        spent = [(0, b"")] * len(tx.vin)
        spent[n_in] = (row["amount"], script)
        branch = int(row["branchId"], 16)
        got = evaluate(tx, n_in, spent, row["flags"], branch)
        c.that(got == row["result"], "%s: the model says %s, the file %s" % (row["name"], got, row["result"]))
        if "sighash" in row:
            c.that(sighash(tx, n_in, script, row["amount"], branch).hex() == row["sighash"], row["name"] + ": sighash")
    return c.done("evaluate")


def main():
    global _ycash6_dir
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("command", choices=("prove", "sizes", "vectors", "check", "selftest", "mutants", "evaluate"))
    p.add_argument("file", nargs="?", help="evaluate: the spends file; check: another copy of the static file")
    p.add_argument("--ycash6", default=os.environ.get("YCASH6_DIR"), help="a ycash6 source tree")
    p.add_argument("--write", action="store_true", help="vectors: write the file instead of printing it")
    a = p.parse_args()
    _ycash6_dir = a.ycash6
    if a.command == "prove":
        return cmd_prove()
    if a.command == "sizes":
        return cmd_sizes()
    if a.command == "check":
        return cmd_check(a.file or STATIC_FILE)
    if a.command == "selftest":
        return cmd_selftest()
    if a.command == "mutants":
        return cmd_mutants(a.file or STATIC_FILE)
    if a.command == "evaluate":
        if not a.file:
            p.error("evaluate needs a file")
        return cmd_evaluate(a.file)
    text = dump(static_vectors())
    if a.write:
        os.makedirs(os.path.dirname(STATIC_FILE), exist_ok=True)
        with open(STATIC_FILE, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        print("wrote %s, SHA-256 %s" % (os.path.relpath(STATIC_FILE), sha256(text.encode()).hex()))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
