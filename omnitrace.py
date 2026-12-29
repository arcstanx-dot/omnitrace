#!/usr/bin/env python3
"""OmniTrace — offline-verifiable AI decision receipts.

Pure Python stdlib, including a from-spec Ed25519 (RFC 8032)
implementation. An issuer turns a JSON record + decision into a small
receipt: every field becomes a salted hash commitment, commitments form
a Merkle tree, and the Merkle root + decision + timestamp are signed.
A third party verifies OFFLINE with only the public key. Selective
disclosure: revealed fields carry value+salt+inclusion proof; hidden
fields appear only as hashes (their plaintext never enters the receipt).

Honest limits: this is NOT zero-knowledge proof; hidden low-entropy
values rely on the per-field random salt staying secret. Pure-Python
Ed25519 is not constant-time — fine for receipts, not for HSM duty.
Key custody is the issuer's problem; a stolen private key forges.

Also included: AppendOnlyLog, a local append-only Merkle transparency
log in the spirit of sigstore/rekor and Certificate Transparency —
signed checkpoints (tree heads), inclusion proofs and consistency
proofs, all verifiable offline. It is a LOCAL log, not a public
transparency log: there are no witnesses/monitors, so an operator can
still show different forks to different people (split-view attack).
"""
import argparse, base64, hashlib, json, os, sys, time

# ---------------------------------------------------------------- Ed25519
# Implemented from RFC 8032 section 6 reference math (public spec).
_b, _q = 256, 2**255 - 19
_l = 2**252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _q - 2, _q) % _q
_I = pow(2, (_q - 1) // 4, _q)

def _H(m): return hashlib.sha512(m).digest()
def _expmod(b, e): return pow(b, e, _q)
def _inv(x): return pow(x, _q - 2, _q)
def _xrecover(y):
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x

_By = 4 * _inv(5) % _q
_Bx = _xrecover(_By)
_B = [_Bx % _q, _By % _q]

def _edwards(P, Q):
    x1, y1 = P; x2, y2 = Q
    denom = _inv(1 + _d * x1 * x2 * y1 * y2)
    x3 = (x1 * y2 + x2 * y1) * denom % _q
    denom2 = _inv(1 - _d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _q
    return [x3, y3]

def _scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q

def _encodeint(y):
    return bytes((y >> (8 * i)) & 0xFF for i in range(_b // 8))

def _encodepoint(P):
    bits = [(P[1] >> i) & 1 for i in range(_b - 1)] + [P[0] & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(_b // 8))

def _decodeint(s):
    return sum(2**i * ((s[i // 8] >> (i % 8)) & 1) for i in range(_b))

def _decodepoint(s):
    y = sum(2**i * ((s[i // 8] >> (i % 8)) & 1) for i in range(_b - 1))
    if y >= _q:
        raise ValueError("non-canonical point encoding (y >= q)")
    x = _xrecover(y)
    if x & 1 != ((s[(_b - 1) // 8] >> ((_b - 1) % 8)) & 1):
        x = _q - x
    # Reject points that are not on the curve at all (_xrecover returns a
    # bogus x for y values with no square root).
    if (-x * x + y * y - 1 - _d * x * x * y * y) % _q != 0:
        raise ValueError("point is not on the Ed25519 curve")
    return [x, y]

def _is_small_order(P):
    """True if P has order dividing the cofactor 8. Such public keys /
    R values make the verification equation forgeable (e.g. identity key:
    pick any S, set R=[S]B, and [S]B == R + [h]A holds for every message),
    so verifiers must reject them outright."""
    Q = P
    for _ in range(3):
        Q = _edwards(Q, Q)
    return Q == [0, 1]

def _Hint(m):
    h = _H(m)
    return sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(2 * _b))

def _check_secret(secret32):
    if not isinstance(secret32, (bytes, bytearray)) or len(secret32) != 32:
        raise ValueError("Ed25519 secret key must be exactly 32 bytes")
    return bytes(secret32)

def ed25519_publickey(secret32: bytes) -> bytes:
    h = _H(_check_secret(secret32))
    a = 2**(_b - 2) + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, _b - 2))
    return _encodepoint(_scalarmult(_B, a))

def ed25519_sign(secret32: bytes, msg: bytes) -> bytes:
    secret32 = _check_secret(secret32)
    if not isinstance(msg, (bytes, bytearray)):
        raise TypeError("msg must be bytes")
    msg = bytes(msg)
    h = _H(secret32)
    a = 2**(_b - 2) + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, _b - 2))
    pk = _encodepoint(_scalarmult(_B, a))
    r = _Hint(h[_b // 8:_b // 4] + msg)
    R = _scalarmult(_B, r)
    S = (r + _Hint(_encodepoint(R) + pk + msg) * a) % _l
    return _encodepoint(R) + _encodeint(S)

def ed25519_verify(public32: bytes, msg: bytes, sig64: bytes) -> bool:
    if not isinstance(public32, (bytes, bytearray)) \
            or not isinstance(sig64, (bytes, bytearray)) \
            or not isinstance(msg, (bytes, bytearray)):
        return False
    if len(sig64) != 64 or len(public32) != 32:
        return False
    try:
        R = _decodepoint(bytes(sig64[:32]))
        A = _decodepoint(bytes(public32))
        if _is_small_order(A) or _is_small_order(R):
            return False
        S = _decodeint(sig64[32:])
        if S >= _l:
            return False
        h = _Hint(sig64[:32] + public32 + msg)
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False

# ---------------------------------------------------------------- Merkle
def _leaf(field, value, salt_hex):
    canon = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(b"leaf:" + field.encode() + b":" +
                          bytes.fromhex(salt_hex) + b":" + canon).hexdigest()

def _node(left_hex, right_hex):
    return hashlib.sha256(b"node:" + bytes.fromhex(left_hex) +
                          bytes.fromhex(right_hex)).hexdigest()

def merkle_root(leaves):
    if not leaves:
        return hashlib.sha256(b"empty").hexdigest()
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]

def inclusion_proof(leaves, index):
    leaves = list(leaves)
    if not isinstance(index, int) or isinstance(index, bool) \
            or not 0 <= index < len(leaves):
        raise ValueError(f"index {index!r} out of range for {len(leaves)} leaves")
    proof, level, idx = [], leaves, index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = idx + 1 if idx % 2 == 0 else idx - 1
        proof.append({"hash": level[sibling], "side": "right" if idx % 2 == 0 else "left"})
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        idx //= 2
    return proof

def verify_proof(leaf_hex, proof, root_hex):
    """False (never an exception) on any malformed proof shape."""
    try:
        cur = leaf_hex
        for step in proof:
            if not isinstance(step, dict) or step.get("side") not in ("left", "right"):
                return False
            cur = (_node(cur, step["hash"]) if step["side"] == "right"
                   else _node(step["hash"], cur))
        return cur == root_hex
    except (TypeError, ValueError, KeyError):
        return False

# ---------------------------------------------------------------- Receipts
def _signed_payload(root, decision, timestamp):
    return json.dumps({"merkle_root": root, "decision": decision,
                       "timestamp": timestamp},
                      separators=(",", ":"), sort_keys=True).encode()

def issue(record: dict, decision: str, secret32: bytes, reveal=(), timestamp=None):
    if not isinstance(record, dict) or not all(
            isinstance(k, str) for k in record):
        raise ValueError("record must be a dict with string field names")
    if not isinstance(decision, str) or not decision:
        raise ValueError("decision must be a non-empty string")
    reveal = tuple(reveal)
    unknown = [f for f in reveal if f not in record]
    if unknown:
        raise ValueError(f"cannot reveal fields not in record: {unknown}")
    if timestamp is not None and (not isinstance(timestamp, int)
                                  or isinstance(timestamp, bool)
                                  or timestamp < 0):
        raise ValueError("timestamp must be a non-negative int")
    fields = sorted(record.keys())
    salts = {f: os.urandom(16).hex() for f in fields}
    leaves = [_leaf(f, record[f], salts[f]) for f in fields]
    root = merkle_root(leaves)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    receipt = {
        "version": "omnitrace/1",
        "decision": decision,
        "timestamp": ts,
        "merkle_root": root,
        "field_names": fields,
        "leaf_hashes": leaves,
        "revealed": {f: {"value": record[f], "salt": salts[f],
                         "proof": inclusion_proof(leaves, fields.index(f))}
                     for f in reveal},
        "public_key": ed25519_publickey(secret32).hex(),
    }
    receipt["signature"] = ed25519_sign(
        secret32, _signed_payload(root, decision, ts)).hex()
    return receipt

def verify(receipt: dict, public_key=None, max_age_seconds=None, now=None,
           revoked_merkle_roots=None):
    """Return (ok, reason). Checks signature, root, and revealed fields.

    The embedded public key is only trusted when the caller does not pin
    one: pass `public_key` (bytes or hex, obtained out-of-band) to pin the
    issuer. Own additions: `max_age_seconds` freshness window (with `now`
    injectable for tests) and `revoked_merkle_roots`, a set of roots the
    issuer has since revoked — a mathematically valid but revoked or stale
    receipt must not pass."""
    try:
        if not isinstance(receipt, dict):
            return False, "malformed receipt: not an object"
        leaf_hashes = receipt["leaf_hashes"]
        field_names = receipt["field_names"]
        revealed = receipt.get("revealed", {})
        if not isinstance(leaf_hashes, list) or not isinstance(field_names, list) \
                or len(leaf_hashes) != len(field_names) \
                or not all(isinstance(f, str) for f in field_names) \
                or len(set(field_names)) != len(field_names):
            return False, "malformed receipt: leaf_hashes/field_names mismatch"
        if not isinstance(revealed, dict):
            return False, "malformed receipt: revealed must be an object"
        root = merkle_root(leaf_hashes)
        if root != receipt["merkle_root"]:
            return False, "merkle root mismatch (leaf hashes tampered)"
        if revoked_merkle_roots and root in revoked_merkle_roots:
            return False, "receipt has been revoked (merkle root on revocation list)"
        embedded = bytes.fromhex(receipt["public_key"])
        pinned = (bytes.fromhex(public_key) if isinstance(public_key, str)
                  else public_key)
        if pinned is not None and bytes(pinned) != embedded:
            return False, "receipt public key does not match pinned key"
        payload = _signed_payload(root, receipt["decision"], receipt["timestamp"])
        if not ed25519_verify(embedded, payload,
                              bytes.fromhex(receipt["signature"])):
            return False, "Ed25519 signature mismatch"
        if max_age_seconds is not None:
            ts = receipt["timestamp"]
            if not isinstance(ts, int) or isinstance(ts, bool):
                return False, "malformed receipt: timestamp must be an int"
            current = int(time.time()) if now is None else now
            if ts > current:
                return False, "receipt timestamp is in the future"
            if current - ts > max_age_seconds:
                return False, f"receipt is stale (age {current - ts}s > {max_age_seconds}s)"
        for field, item in revealed.items():
            if not isinstance(item, dict) or field not in field_names:
                return False, f"malformed receipt: bad revealed field {field!r}"
            leaf = _leaf(field, item["value"], item["salt"])
            idx = field_names.index(field)
            if leaf_hashes[idx] != leaf:
                return False, f"revealed field {field!r} does not match its commitment"
            if not verify_proof(leaf, item["proof"], root):
                return False, f"inclusion proof failed for {field!r}"
        return True, "signature + merkle root + revealed fields all check out"
    except (KeyError, ValueError, TypeError, AttributeError) as e:
        return False, f"malformed receipt: {e}"

# ------------------------------------------------------- Append-only log
# Architecture borrowed (not code) from sigstore/rekor and Certificate
# Transparency (RFC 6962 / 9162): entries are leaves of an append-only
# Merkle tree; the operator periodically signs a checkpoint (signed tree
# head: origin + tree size + root hash + timestamp); anyone holding a
# checkpoint can verify offline that an entry is included, and that a
# newer checkpoint is consistent with (extends, never rewrites) an older
# one. Hashing uses CT-style domain separation — leaf: SHA256(0x00||data),
# node: SHA256(0x01||left||right), empty tree: SHA256("") — and the tree
# splits at the largest power of two below its size, so roots/proofs are
# well-defined for every size, not just powers of two. This differs from
# the receipt tree above (which duplicates an odd leaf); do not mix them.
def _log_leaf_hash(entry_bytes: bytes) -> str:
    return hashlib.sha256(b"\x00" + entry_bytes).hexdigest()

def _log_node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) +
                          bytes.fromhex(right_hex)).hexdigest()

def _split_point(n: int) -> int:
    """Largest power of two strictly below n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)

def _log_root(leaf_hashes) -> str:
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    k = _split_point(len(leaf_hashes))
    return _log_node_hash(_log_root(leaf_hashes[:k]), _log_root(leaf_hashes[k:]))

def _audit_path(leaf_hashes, index):
    """Sibling subtree roots proving leaf `index`, deepest first."""
    n = len(leaf_hashes)
    if n == 1:
        return []
    k = _split_point(n)
    if index < k:
        return _audit_path(leaf_hashes[:k], index) + [_log_root(leaf_hashes[k:])]
    return _audit_path(leaf_hashes[k:], index - k) + [_log_root(leaf_hashes[:k])]

def _root_from_audit_path(leaf_hash, index, tree_size, proof):
    """Recompute the root an audit path claims; None if shape is wrong."""
    if tree_size < 1 or not 0 <= index < tree_size:
        return None
    if tree_size == 1:
        return leaf_hash if not proof else None
    if not proof:
        return None
    k = _split_point(tree_size)
    if index < k:
        left = _root_from_audit_path(leaf_hash, index, k, proof[:-1])
        return None if left is None else _log_node_hash(left, proof[-1])
    right = _root_from_audit_path(leaf_hash, index - k, tree_size - k, proof[:-1])
    return None if right is None else _log_node_hash(proof[-1], right)

def _consistency_subproof(leaf_hashes, old_size, whole_old_tree):
    """Nodes proving the first `old_size` leaves are a prefix of this tree.

    `whole_old_tree` is True while the subtree under consideration still
    contains the entire old tree, in which case its root needs no proof
    node (the verifier already holds it from the old checkpoint).
    """
    n = len(leaf_hashes)
    if old_size == n:
        return [] if whole_old_tree else [_log_root(leaf_hashes)]
    k = _split_point(n)
    if old_size <= k:
        return (_consistency_subproof(leaf_hashes[:k], old_size, whole_old_tree)
                + [_log_root(leaf_hashes[k:])])
    return (_consistency_subproof(leaf_hashes[k:], old_size - k, False)
            + [_log_root(leaf_hashes[:k])])

def _consistency_roots(old_size, new_size, proof, whole_old_tree, old_root):
    """Reconstruct (old_root, new_root) a consistency proof claims.

    Returns None if the proof shape does not fit the two sizes. When the
    subtree is exactly the old tree, its root is the known old_root.
    """
    if old_size == new_size:
        if whole_old_tree:
            return (old_root, old_root) if not proof else None
        return (proof[0], proof[0]) if len(proof) == 1 else None
    if not proof:
        return None
    k = _split_point(new_size)
    if old_size <= k:
        sub = _consistency_roots(old_size, k, proof[:-1], whole_old_tree, old_root)
        if sub is None:
            return None
        return sub[0], _log_node_hash(sub[1], proof[-1])
    sub = _consistency_roots(old_size - k, new_size - k, proof[:-1], False, old_root)
    if sub is None:
        return None
    return _log_node_hash(proof[-1], sub[0]), _log_node_hash(proof[-1], sub[1])

def entry_bytes(entry) -> bytes:
    """Canonical bytes for a log entry: bytes as-is, str as UTF-8, anything
    else as canonical JSON (sorted keys), so dict key order cannot fork
    the leaf hash."""
    if isinstance(entry, bytes):
        return entry
    if isinstance(entry, str):
        return entry.encode()
    return json.dumps(entry, separators=(",", ":"), sort_keys=True).encode()

def verify_inclusion_proof(entry, index, tree_size, proof, root_hash) -> bool:
    """Offline, hash-only check: does `entry` sit at `index` in a tree of
    `tree_size` leaves whose root is `root_hash`? No log/server needed."""
    try:
        claimed = _root_from_audit_path(_log_leaf_hash(entry_bytes(entry)),
                                        index, tree_size, list(proof))
    except (TypeError, ValueError):
        return False
    return claimed is not None and claimed == root_hash

def verify_consistency_proof(old_size, old_root, new_size, new_root, proof) -> bool:
    """Offline, hash-only check: is the tree (old_size, old_root) a prefix
    of the tree (new_size, new_root)? False on truncation, rewrite, fork,
    or a malformed proof. An empty old tree is consistent with anything."""
    try:
        proof = list(proof)
        if old_size < 0 or new_size < old_size:
            return False
        if old_size == 0:
            return not proof and old_root == hashlib.sha256(b"").hexdigest()
        if old_size == new_size:
            return not proof and old_root == new_root
        roots = _consistency_roots(old_size, new_size, proof, True, old_root)
    except (TypeError, ValueError):
        return False
    return roots is not None and roots == (old_root, new_root)

def _checkpoint_payload(origin, tree_size, root_hash, timestamp):
    return b"omnitrace-checkpoint/1:" + json.dumps(
        {"origin": origin, "tree_size": tree_size, "root_hash": root_hash,
         "timestamp": timestamp},
        separators=(",", ":"), sort_keys=True).encode()

def verify_checkpoint(checkpoint, public_key=None):
    """Return (ok, reason). Checks the checkpoint signature. The embedded
    public key is only trusted if the caller does not pin one: pass
    `public_key` (bytes or hex) obtained out-of-band to pin the operator."""
    try:
        embedded = bytes.fromhex(checkpoint["public_key"])
        pinned = (bytes.fromhex(public_key) if isinstance(public_key, str)
                  else public_key)
        if pinned is not None and pinned != embedded:
            return False, "checkpoint public key does not match pinned key"
        payload = _checkpoint_payload(checkpoint["origin"],
                                      checkpoint["tree_size"],
                                      checkpoint["root_hash"],
                                      checkpoint["timestamp"])
        if not ed25519_verify(embedded, payload,
                              bytes.fromhex(checkpoint["signature"])):
            return False, "checkpoint signature mismatch"
        return True, "checkpoint signature checks out"
    except (KeyError, ValueError, TypeError) as e:
        return False, f"malformed checkpoint: {e}"

def verify_log_inclusion(entry, proof, checkpoint, public_key=None):
    """Full offline check: checkpoint signature + entry included under it.
    `proof` is the dict from AppendOnlyLog.inclusion_proof()."""
    ok, why = verify_checkpoint(checkpoint, public_key)
    if not ok:
        return False, why
    if not isinstance(proof, dict):
        return False, "malformed inclusion proof: not an object"
    if proof.get("tree_size") != checkpoint["tree_size"]:
        return False, "proof tree_size does not match checkpoint"
    if proof.get("root_hash") != checkpoint["root_hash"]:
        return False, "proof root does not match checkpoint root"
    if not verify_inclusion_proof(entry, proof.get("index"), proof["tree_size"],
                                  proof.get("proof"), checkpoint["root_hash"]):
        return False, "inclusion proof does not recompute the checkpoint root"
    return True, "entry is included under the signed checkpoint"

def verify_log_consistency(old_checkpoint, new_checkpoint, proof, public_key=None):
    """Full offline check: both checkpoints signed by the (pinned) operator
    and the new tree provably extends the old one without rewriting it."""
    for cp in (old_checkpoint, new_checkpoint):
        ok, why = verify_checkpoint(cp, public_key)
        if not ok:
            return False, why
    if not isinstance(proof, dict):
        return False, "malformed consistency proof: not an object"
    if old_checkpoint["origin"] != new_checkpoint["origin"]:
        return False, "checkpoints are from different log origins"
    if (proof.get("old_size") != old_checkpoint["tree_size"]
            or proof.get("new_size") != new_checkpoint["tree_size"]
            or proof.get("old_root") != old_checkpoint["root_hash"]
            or proof.get("new_root") != new_checkpoint["root_hash"]):
        return False, "consistency proof does not match the checkpoints"
    if not verify_consistency_proof(old_checkpoint["tree_size"],
                                    old_checkpoint["root_hash"],
                                    new_checkpoint["tree_size"],
                                    new_checkpoint["root_hash"],
                                    proof.get("proof")):
        return False, "new checkpoint does not extend the old one (rewrite/fork/truncation)"
    return True, "new checkpoint is consistent with the old one"

class AppendOnlyLog:
    """A local append-only Merkle transparency log.

    Entries can only be appended through this API (no update/delete);
    `entries` hands out an immutable copy. That is an API guarantee, not
    tamper-proofing of the process memory or of an exported file — the
    protection is that any rewrite changes the root and breaks inclusion
    and consistency proofs against previously signed checkpoints.
    """

    def __init__(self, secret32=None, origin="omnitrace-local", entries=()):
        self._secret = secret32
        self.origin = origin
        self._entries = [entry_bytes(e) for e in entries]

    def __len__(self):
        return len(self._entries)

    @property
    def tree_size(self):
        return len(self._entries)

    @property
    def entries(self):
        return tuple(self._entries)

    def leaf_hashes(self):
        return [_log_leaf_hash(e) for e in self._entries]

    def root_hash(self, tree_size=None):
        n = len(self._entries) if tree_size is None else tree_size
        if not isinstance(n, int) or isinstance(n, bool) \
                or not 0 <= n <= len(self._entries):
            raise ValueError(f"tree_size {n} out of range 0..{len(self._entries)}")
        return _log_root(self.leaf_hashes()[:n])

    def append(self, entry) -> int:
        """Append an entry (bytes/str/JSON-able); returns its index."""
        self._entries.append(entry_bytes(entry))
        return len(self._entries) - 1

    def checkpoint(self, secret32=None, timestamp=None):
        """Signed tree head for the current state. Needs the operator key
        (constructor or argument); anyone can verify it offline."""
        secret = self._secret if secret32 is None else secret32
        if secret is None:
            raise ValueError("checkpoint needs the operator secret key")
        ts = int(time.time()) if timestamp is None else int(timestamp)
        root = self.root_hash()
        return {
            "version": "omnitrace-checkpoint/1",
            "origin": self.origin,
            "tree_size": len(self._entries),
            "root_hash": root,
            "timestamp": ts,
            "public_key": ed25519_publickey(secret).hex(),
            "signature": ed25519_sign(
                secret, _checkpoint_payload(self.origin, len(self._entries),
                                            root, ts)).hex(),
        }

    def inclusion_proof(self, index, tree_size=None):
        """Audit path for `index` as of `tree_size` (default: current)."""
        n = len(self._entries) if tree_size is None else tree_size
        if not isinstance(index, int) or isinstance(index, bool) \
                or not isinstance(n, int) or isinstance(n, bool) \
                or not 0 <= index < n <= len(self._entries):
            raise ValueError(f"index {index} out of range for tree_size {n}")
        leaves = self.leaf_hashes()[:n]
        return {"index": index, "tree_size": n,
                "leaf_hash": leaves[index],
                "proof": _audit_path(leaves, index),
                "root_hash": _log_root(leaves)}

    def consistency_proof(self, old_size, new_size=None):
        """Proof that the first `old_size` entries are an untouched prefix
        of the tree at `new_size` (default: current)."""
        n = len(self._entries) if new_size is None else new_size
        if not isinstance(old_size, int) or isinstance(old_size, bool) \
                or not isinstance(n, int) or isinstance(n, bool) \
                or not 0 <= old_size <= n <= len(self._entries):
            raise ValueError(f"need 0 <= old_size <= new_size <= {len(self._entries)}")
        leaves = self.leaf_hashes()
        proof = ([] if old_size in (0, n)
                 else _consistency_subproof(leaves[:n], old_size, True))
        return {"old_size": old_size, "new_size": n,
                "old_root": _log_root(leaves[:old_size]),
                "new_root": _log_root(leaves[:n]),
                "proof": proof}

    def check_consistency(self, old_checkpoint, public_key=None):
        """(ok, reason): does this log, as it stands now, still extend the
        tree an old signed checkpoint committed to? Catches entries that
        were rewritten or truncated after that checkpoint was issued."""
        if not isinstance(old_checkpoint, dict) \
                or not isinstance(old_checkpoint.get("tree_size"), int) \
                or isinstance(old_checkpoint.get("tree_size"), bool) \
                or old_checkpoint["tree_size"] < 0:
            return False, "malformed checkpoint"
        if old_checkpoint.get("origin") != self.origin:
            return False, "checkpoint is from a different log origin"
        if old_checkpoint["tree_size"] > len(self._entries):
            return False, "log is shorter than the checkpoint (truncated)"
        proof = self.consistency_proof(old_checkpoint["tree_size"])
        ok, why = verify_checkpoint(old_checkpoint, public_key)
        if not ok:
            return False, why
        if proof["old_root"] != old_checkpoint["root_hash"]:
            return False, "entries under the old checkpoint were rewritten"
        if not verify_consistency_proof(old_checkpoint["tree_size"],
                                        old_checkpoint["root_hash"],
                                        len(self._entries), proof["new_root"],
                                        proof["proof"]):
            return False, "consistency proof failed (rewrite/fork/truncation)"
        return True, "log still extends the old checkpoint"

    def to_dict(self):
        """JSON-able export. Entries are stored in plaintext (hex) — this
        is the log itself, not a proof; share checkpoints/proofs instead
        when entry contents must stay private."""
        return {"version": "omnitrace-log/1", "origin": self.origin,
                "entries_hex": [e.hex() for e in self._entries]}

    @classmethod
    def from_dict(cls, data, secret32=None):
        if not isinstance(data, dict) or data.get("version") != "omnitrace-log/1":
            raise ValueError("not an omnitrace-log/1 export")
        entries_hex = data.get("entries_hex")
        if not isinstance(data.get("origin"), str) \
                or not isinstance(entries_hex, list) \
                or not all(isinstance(h, str) for h in entries_hex):
            raise ValueError("malformed omnitrace-log/1 export")
        return cls(secret32=secret32, origin=data["origin"],
                   entries=[bytes.fromhex(h) for h in entries_hex])

    # Offline verifiers, also available as module-level functions.
    verify_inclusion = staticmethod(verify_log_inclusion)
    verify_consistency = staticmethod(verify_log_consistency)
    verify_checkpoint = staticmethod(verify_checkpoint)

# ------------------------------------------------- DSSE / in-toto / TUF
# Fusion round (clean-room, mechanism only, no upstream code):
#  * DSSE (dsse-lf/dsse, Apache-2.0 repo; spec under Community
#    Specification License 1.0): PAE pre-auth encoding binds payloadType
#    into the signed bytes, so an envelope cannot be re-typed after signing.
#  * in-toto Attestation Framework (in-toto/attestation, Apache-2.0):
#    Statement = subject digests + predicateType + predicate, separating
#    "what artifact" from "what claim".
#  * TUF (theupdateframework/python-tuf, Apache-2.0 OR MIT): threshold
#    signing — m-of-n distinct authorized keys; repeated signatures from
#    one key count once, so a single compromised key cannot reach quorum.
#  * Own innovation: verify() freshness window + revocation list above.

INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"


def dsse_pae(payload_type, payload):
    """DSSE pre-auth encoding: DSSEv1 SP len(type) SP type SP len(body) SP body."""
    type_bytes = payload_type.encode()
    return (b"DSSEv1 " + str(len(type_bytes)).encode() + b" " + type_bytes
            + b" " + str(len(payload)).encode() + b" " + payload)


def dsse_sign(payload, payload_type, secret32, keyid=""):
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    if not isinstance(payload_type, str) or not payload_type:
        raise ValueError("payload_type must be a non-empty string")
    envelope = {"payloadType": payload_type,
                "payload": base64.b64encode(bytes(payload)).decode(),
                "signatures": []}
    return dsse_add_signature(envelope, secret32, keyid)


def dsse_add_signature(envelope, secret32, keyid=""):
    payload = base64.b64decode(envelope["payload"], validate=True)
    sig = ed25519_sign(secret32, dsse_pae(envelope["payloadType"], payload))
    envelope["signatures"].append(
        {"keyid": keyid, "sig": base64.b64encode(sig).decode()})
    return envelope


def dsse_verify(envelope, public_keys, threshold=1):
    """Return (ok, reason, payload|None).

    public_keys: {keyid: public32 bytes/hex} or a list of keys (keyid ""
    matches any listed key). Counts DISTINCT authorized keys with a valid
    signature; needs at least `threshold` of them (TUF mechanism)."""
    try:
        if not isinstance(envelope, dict):
            return False, "malformed envelope: not an object", None
        if not isinstance(threshold, int) or isinstance(threshold, bool) \
                or threshold < 1:
            return False, "threshold must be a positive int", None
        payload_type = envelope["payloadType"]
        payload = base64.b64decode(envelope["payload"], validate=True)
        signatures = envelope["signatures"]
        if not isinstance(payload_type, str) or not isinstance(signatures, list):
            return False, "malformed envelope: bad payloadType/signatures", None
        if isinstance(public_keys, dict):
            authorized = {kid: (bytes.fromhex(k) if isinstance(k, str) else bytes(k))
                          for kid, k in public_keys.items()}
        else:
            authorized = {"": None}
            listed = [(bytes.fromhex(k) if isinstance(k, str) else bytes(k))
                      for k in public_keys]
        pae = dsse_pae(payload_type, payload)
        counted = set()
        for entry in signatures:
            if not isinstance(entry, dict):
                continue
            try:
                sig = base64.b64decode(entry.get("sig", ""), validate=True)
            except (ValueError, TypeError):
                continue
            keyid = entry.get("keyid", "")
            if isinstance(public_keys, dict):
                key = authorized.get(keyid)
                candidates = [(keyid, key)] if key is not None else []
            else:
                candidates = [(k.hex(), k) for k in listed]
            for identity, key in candidates:
                if identity not in counted and ed25519_verify(key, pae, sig):
                    counted.add(identity)
        if len(counted) >= threshold:
            return True, f"{len(counted)} distinct authorized signature(s) " \
                         f">= threshold {threshold}", payload
        return False, f"only {len(counted)} distinct authorized signature(s), " \
                      f"threshold is {threshold}", None
    except (KeyError, ValueError, TypeError, AttributeError) as e:
        return False, f"malformed envelope: {e}", None


def _receipt_digest(receipt):
    canon = json.dumps(receipt, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(canon).hexdigest()


def make_statement(subjects, predicate_type, predicate):
    """in-toto-style Statement with structural validation."""
    if not isinstance(subjects, list) or not subjects:
        raise ValueError("subjects must be a non-empty list")
    for s in subjects:
        digest = s.get("digest") if isinstance(s, dict) else None
        if not isinstance(s, dict) or not isinstance(s.get("name"), str) \
                or not isinstance(digest, dict) \
                or not isinstance(digest.get("sha256"), str) \
                or len(digest["sha256"]) != 64:
            raise ValueError(f"bad subject (want name + sha256 digest): {s!r}")
        bytes.fromhex(digest["sha256"])     # raises ValueError if not hex
    if not isinstance(predicate_type, str) or not predicate_type:
        raise ValueError("predicate_type must be a non-empty string")
    if not isinstance(predicate, dict):
        raise ValueError("predicate must be an object")
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": subjects, "predicateType": predicate_type,
            "predicate": predicate}


def issue_attestation(record, decision, secret32, reveal=(), timestamp=None,
                      keyid=""):
    """Receipt wrapped as an in-toto Statement in a DSSE envelope: the
    subject digest binds the exact receipt bytes, the predicate carries
    the receipt itself (selective disclosure unchanged)."""
    receipt = issue(record, decision, secret32, reveal=reveal,
                    timestamp=timestamp)
    statement = make_statement(
        subjects=[{"name": "omnitrace-receipt",
                   "digest": {"sha256": _receipt_digest(receipt)}}],
        predicate_type="https://omnitrace.example/decision-receipt/v1",
        predicate={"receipt": receipt})
    payload = json.dumps(statement, separators=(",", ":"),
                         sort_keys=True).encode()
    return dsse_sign(payload, INTOTO_PAYLOAD_TYPE, secret32, keyid=keyid)


def verify_attestation(envelope, public_keys, threshold=1, **verify_kwargs):
    """Envelope quorum + statement shape + subject digest + receipt."""
    ok, why, payload = dsse_verify(envelope, public_keys, threshold)
    if not ok:
        return False, why
    if envelope.get("payloadType") != INTOTO_PAYLOAD_TYPE:
        return False, f"unexpected payloadType {envelope.get('payloadType')!r}"
    try:
        statement = json.loads(payload)
        receipt = statement["predicate"]["receipt"]
        digest = statement["subject"][0]["digest"]["sha256"]
    except (ValueError, KeyError, TypeError, IndexError) as e:
        return False, f"malformed statement: {e}"
    if statement.get("_type") != "https://in-toto.io/Statement/v1":
        return False, "not an in-toto Statement v1"
    if _receipt_digest(receipt) != digest:
        return False, "subject digest does not match the receipt in predicate"
    return verify(receipt, **verify_kwargs)

# ---------------------------------------------------------------- CLI
def demo():
    secret = os.urandom(32)
    record = {"applicant": "demo-user", "income_cny": 18500,
              "credit_score": 712, "city": "China", "note": "synthetic demo data"}
    receipt = issue(record, decision="APPROVE", secret32=secret,
                    reveal=["credit_score"])
    print("=== OmniTrace 全景溯源 demo (synthetic data) ===")
    print(json.dumps(receipt, indent=2)[:1200], "...")
    # Exact check, not substring: "18500" can occur inside a hex hash by
    # chance and would false-alarm this line.
    print("hidden fields in receipt plaintext?",
          any(f in receipt["revealed"] for f in ("applicant", "income_cny"))
          or json.dumps(record["applicant"]) in json.dumps(receipt))
    ok, why = verify(receipt)
    print(f"[{'VERIFIED: MATHEMATICALLY SOUND' if ok else 'VERIFY FAILED'}] {why}")
    tampered = json.loads(json.dumps(receipt))
    tampered["decision"] = "REJECT"
    ok2, why2 = verify(tampered)
    print(f"tamper decision APPROVE->REJECT: [{'VERIFIED' if ok2 else 'VERIFY FAILED'}] {why2}")
    return 0 if ok and not ok2 else 1

def log_demo():
    secret = os.urandom(32)
    public = ed25519_publickey(secret)
    log = AppendOnlyLog(secret32=secret, origin="omnitrace-demo")
    entries = [{"receipt": i, "decision": d} for i, d in
               enumerate(["APPROVE", "REJECT", "APPROVE", "APPROVE", "REJECT"])]
    for e in entries[:3]:
        log.append(e)
    cp_old = log.checkpoint()
    print("=== OmniTrace append-only log demo (synthetic data) ===")
    print(f"checkpoint @3 entries: root={cp_old['root_hash'][:16]}... "
          f"sig={cp_old['signature'][:16]}...")
    for e in entries[3:]:
        log.append(e)
    cp_new = log.checkpoint()
    print(f"checkpoint @5 entries: root={cp_new['root_hash'][:16]}...")
    proof = log.inclusion_proof(1)
    ok, why = verify_log_inclusion(entries[1], proof, cp_new, public_key=public)
    print(f"inclusion proof entry #1 ({len(proof['proof'])} hashes, offline): "
          f"[{'VERIFIED' if ok else 'VERIFY FAILED'}] {why}")
    cproof = log.consistency_proof(cp_old["tree_size"])
    ok2, why2 = verify_log_consistency(cp_old, cp_new, cproof, public_key=public)
    print(f"consistency proof 3 -> 5 entries ({len(cproof['proof'])} hashes, offline): "
          f"[{'VERIFIED' if ok2 else 'VERIFY FAILED'}] {why2}")
    forged = AppendOnlyLog(origin="omnitrace-demo",
                           entries=[entries[0], {"receipt": 1, "decision": "APPROVE"}]
                           + entries[2:])
    ok3, why3 = forged.check_consistency(cp_old, public_key=public)
    print(f"rewrite history (entry #1 REJECT->APPROVE): "
          f"[{'VERIFIED' if ok3 else 'VERIFY FAILED'}] {why3}")
    tampered_cp = dict(cp_new, tree_size=99)
    ok4, why4 = verify_checkpoint(tampered_cp, public_key=public)
    print(f"tamper checkpoint tree_size 5->99: "
          f"[{'VERIFIED' if ok4 else 'VERIFY FAILED'}] {why4}")
    return 0 if ok and ok2 and not ok3 and not ok4 else 1

def main(argv=None):
    p = argparse.ArgumentParser(description="OmniTrace verifiable decision receipts")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    log_cmd = sub.add_parser("log", help="append-only transparency log")
    log_cmd.add_subparsers(dest="log_cmd", required=True).add_parser("demo")
    k = sub.add_parser("keygen"); k.add_argument("--out", default="omnitrace.key")
    i = sub.add_parser("issue")
    i.add_argument("--input", required=True); i.add_argument("--decision", required=True)
    i.add_argument("--key", default="omnitrace.key"); i.add_argument("--reveal", default="")
    i.add_argument("--out", default="receipt.json")
    v = sub.add_parser("verify"); v.add_argument("receipt")
    args = p.parse_args(argv)
    if args.cmd == "demo":
        return demo()
    if args.cmd == "log":
        return log_demo()
    if args.cmd == "keygen":
        secret = os.urandom(32)
        with open(args.out, "w") as f:
            f.write(secret.hex())
        print(f"secret key -> {args.out} (keep private)\n"
              f"public key: {ed25519_publickey(secret).hex()}")
        return 0
    if args.cmd == "issue":
        record = json.load(open(args.input))
        secret = bytes.fromhex(open(args.key).read().strip())
        reveal = [s for s in args.reveal.split(",") if s]
        receipt = issue(record, args.decision, secret, reveal)
        json.dump(receipt, open(args.out, "w"), indent=2)
        print(f"receipt -> {args.out}  root={receipt['merkle_root'][:16]}... "
              f"revealed={reveal}")
        return 0
    if args.cmd == "verify":
        ok, why = verify(json.load(open(args.receipt)))
        print(f"[{'VERIFIED: MATHEMATICALLY SOUND' if ok else 'VERIFY FAILED'}] {why}")
        return 0 if ok else 1
    return 2

if __name__ == "__main__":
    sys.exit(main())
