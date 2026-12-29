# OmniTrace

**The offline-verifiable receipt engine for AI decisions — trust, but verify mathematically.**

Demand accountability from autonomous intelligence. OmniTrace binds every decision into a salted Merkle tree and signs root, decision and timestamp with pure-Python Ed25519 (RFC 8032), producing AI decision receipts any third party can verify offline with only the public key. Selective disclosure reveals exactly what you choose; hidden fields exist in the receipt as hashes only, never plaintext.

Anchored by an append-only transparency log of signed checkpoints with inclusion and consistency proofs — drawing on DSSE, in-toto and TUF threshold mechanisms — OmniTrace turns opaque AI behaviour into verifiable evidence. 31 tests, zero dependencies, no server to trust.

中文文档: [README.zh-CN.md](README.zh-CN.md)

## Quick start

```bash
python3 omnitrace.py demo
python3 omnitrace.py log demo
python3 omnitrace.py keygen --out omnitrace.key
python3 omnitrace.py issue --input record.json --decision APPROVE --key omnitrace.key --reveal credit_score --out receipt.json
python3 omnitrace.py verify receipt.json    # exit 0 = VERIFIED
python3 -m unittest -v
```

```python
from omnitrace import AppendOnlyLog, verify_log_inclusion, verify_log_consistency
log = AppendOnlyLog(secret32=secret, origin="my-log")
log.append({"receipt": 0, "decision": "APPROVE"})   # -> index 0
cp_old = log.checkpoint()                            # signed tree head
log.append({"receipt": 1, "decision": "REJECT"})
cp_new = log.checkpoint()
verify_log_inclusion({"receipt": 0, "decision": "APPROVE"},
                     log.inclusion_proof(0), cp_new, public_key=public)
verify_log_consistency(cp_old, cp_new,
                       log.consistency_proof(cp_old["tree_size"]),
                       public_key=public)
log.check_consistency(cp_old, public_key=public)     # does the local log still extend the old checkpoint?
```

## What's inside

- **Receipts** — salted per-field hash commitments → Merkle root → Ed25519
  signature over root + decision + timestamp; selective disclosure with
  inclusion proofs; hidden fields never appear in plaintext.
- **AppendOnlyLog** — CT-style Merkle tree (domain-separated hashing
  `SHA256(0x00‖data)` / `SHA256(0x01‖left‖right)`, empty root `SHA256("")`,
  split at the largest power of two), signed checkpoints, inclusion and
  consistency proofs, JSON export/import. Note: the log tree and the receipt
  tree use different definitions (the receipt tree duplicates odd leaves) —
  do not mix them.
- **DSSE envelopes** — PAE pre-auth encoding binds the payload type into the
  signature (`dsse_sign` / `dsse_verify`).
- **in-toto-style attestations** — Statement (subject digest + predicateType
  + predicate) via `issue_attestation` / `verify_attestation`, with the
  receipt digest as subject.
- **Threshold signatures** — m-of-n distinct authorised keys required; the
  same key signing twice counts once.
- **Verification policy** — `verify()` supports public-key pinning, a
  freshness window (`max_age_seconds`), and a revocation list
  (`revoked_merkle_roots`): a mathematically valid but revoked or expired
  receipt does not pass.
- **Hardened Ed25519 verification** — rejects small-order/identity public
  keys and R points (which would otherwise allow universal forgery),
  non-canonical y ≥ q, and off-curve points; malformed receipts/proofs
  return `(False, reason)` instead of raising.

## Measured results (2026-12-29, see DEMO.txt)

- Pure-Python Ed25519 passes RFC 8032 official test vector 1 exactly (public
  key and empty-message signature byte-for-byte).
- Receipt verification passes; tampering with the decision, a revealed
  value, or any leaf hash fails verification; hidden-field plaintext does not
  appear in the receipt.
- Log: inclusion proofs verified for every index at sizes 1–17 and
  consistency proofs for every (old, new) pair up to size 20 in tests
  (exhaustively checked below size 40 during development). History rewrite,
  truncation, forking, tampering with any checkpoint field, and pinning the
  wrong public key all fail verification.
- 31/31 tests pass (`test_omnitrace.py` + `test_omnitrace_edge.py`). Cost:
  pure-Python scalar multiplication is slow — the full suite takes ~35s and
  single sign/verify operations are sub-second-to-seconds, not high-frequency
  material.

## Inspiration and licenses

Architecture learned, no upstream code copied; clean-room reimplementation in
pure standard-library Python:

- [sigstore/rekor](https://github.com/sigstore/rekor) (Apache-2.0) —
  append-only transparency log, Merkle inclusion proofs, signed tree heads /
  checkpoints, offline verification.
- Certificate Transparency (RFC 6962 / 9162) — domain-separated leaf/node
  hashing, largest-power-of-two tree splitting, audit paths and consistency
  proofs.
- [DSSE](https://github.com/secure-systems-lab/dsse) (repo Apache-2.0, spec
  Community Specification License 1.0) — PAE pre-auth encoding.
- [in-toto Attestation](https://github.com/in-toto/attestation) (Apache-2.0)
  — Statement structure.
- [python-tuf](https://github.com/theupdateframework/python-tuf)
  (Apache-2.0 OR MIT) — threshold signatures.

Differences: single file, zero dependencies (rekor is a Go server + Trillian
storage + REST API); signing uses the bundled pure-Python Ed25519; entries are
arbitrary bytes/str/JSON (canonical encoding, so dict key order cannot fork
a leaf hash) aimed at AI decision receipts rather than software-signing
metadata; no server, no tile storage, no witness cosigning, no gossip/monitor
ecosystem; export/import is JSON with entries as plaintext hex, while proofs
and checkpoints themselves contain no entry plaintext.

## Honest limitations

This is **not** a zero-knowledge proof. Hidden low-entropy fields rely on the
random salt staying secret — leak the salt and they can be brute-forced. The
pure-Python Ed25519 is not constant-time and is unsuitable for high-security
or high-frequency use. Private-key custody and identity binding (whose key is
this?) are unsolved: a checkpoint's public key only means something if the
verifier pins it out of band.

The log is a **local log, not a public transparency log**: with no witnesses,
monitors, or public gossip, an operator can still show different forked logs
to different people (split-view) as long as nobody compares two checkpoints.
A consistency proof only guarantees "unchanged relative to the old checkpoint
you hold". `append-only` is an API guarantee (no update/delete, immutable
entry copies), not tamper-proofing of process memory or exported files —
protection comes from the fact that any rewrite changes the root and breaks
old checkpoints' proofs. No persistence atomicity or crash recovery;
timestamps are operator-asserted; exported entries are plaintext. Entry `1`
and `"1"` have the same canonical encoding (type confusion — callers must
keep types consistent).

## License

MIT. See [LICENSE](LICENSE).
