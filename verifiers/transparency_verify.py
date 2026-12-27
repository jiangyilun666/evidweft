#!/usr/bin/env python3
"""Independent Python verifier for Evidweft transparency logs (stdlib only).

Verifies: entries, Merkle roots per checkpoint, signed checkpoint chain,
pinned log key, witness cosignature threshold on the latest checkpoint,
certificate inclusion, and (optionally) a consistency proof.

    python verifiers/transparency_verify.py --log log.json --log-key log.pub.json \
      [--witness-key w.pub.json]... [--threshold N] [--certificate cert.json] \
      [--consistency proof.json] --json
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidweft_verify as ev  # noqa: E402

ZERO = "0" * 64
FORMAT = "evidweft.transparency/v1"


def leaf_hash(digest: str) -> str:
    return ev.sha256_hex(b"\x00" + digest.encode("utf-8"))


def node_hash(l: str, r: str) -> str:
    return ev.sha256_hex(b"\x01" + bytes.fromhex(l) + bytes.fromhex(r))


def largest_pow2_less_than(n: int) -> int:
    k = 1
    while k * 2 < n: k *= 2
    return k


def mth(hashes):
    if not hashes: return ev.sha256_hex(b"")
    if len(hashes) == 1: return hashes[0]
    k = largest_pow2_less_than(len(hashes))
    return node_hash(mth(hashes[:k]), mth(hashes[k:]))


def merkle_root(digests):
    return mth([leaf_hash(d) for d in digests])


def checkpoint_core(cp):
    return {"treeSize": cp["treeSize"], "rootHash": cp["rootHash"], "issuedAt": cp["issuedAt"],
            "log": {"name": cp["log"]["name"], "keyId": cp["log"]["keyId"], "publicKey": cp["log"]["publicKey"]},
            "prevCheckpointHash": cp["prevCheckpointHash"]}


def checkpoint_hash(cp): return ev.sha256_hex(ev.canonical(checkpoint_core(cp)))


def verify_consistency(old_size, new_size, old_root, new_root, proof) -> bool:
    try:
        if not isinstance(old_size, int) or not isinstance(new_size, int) or old_size < 1 or old_size > new_size or not isinstance(proof, list): return False
        for r in (old_root, new_root):
            if not isinstance(r, str) or len(r) != 64 or any(c not in "0123456789abcdef" for c in r): return False
        if old_size == new_size: return len(proof) == 0 and old_root == new_root
        is_pow2 = (old_size & (old_size - 1)) == 0
        fn = old_size - 1; sn = new_size - 1
        if is_pow2:
            fr = sr = old_root; idx = 0
        else:
            if not proof: return False
            first = proof[0]
            if not isinstance(first, str) or len(first) != 64: return False
            fr = sr = first; idx = 1
        while fn & 1:
            fn >>= 1; sn >>= 1
        for c in proof[idx:]:
            if not isinstance(c, str) or len(c) != 64: return False
            if sn == 0: return False
            if (fn & 1) == 1 or fn == sn:
                fr = node_hash(c, fr); sr = node_hash(c, sr)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1; sn >>= 1
            else:
                sr = node_hash(sr, c)
            fn >>= 1; sn >>= 1
        return sn == 0 and fr == old_root and sr == new_root
    except Exception:
        return False


def verify_log(log, log_public_key=None, witness_keys=None, threshold=0, expected_digest=None, consistency=None):
    witness_keys = witness_keys or []
    errors = []; checks = {"format": False, "entries": False, "checkpoints": False, "roots": False, "chain": False, "signatures": False, "cosignatures": None, "certificate": None, "consistency": None}
    def add(code, message, where=None):
        d = {"code": code, "message": message}
        if where is not None: d["where"] = where
        errors.append(d)
    if not ev.is_obj(log) or log.get("format") != FORMAT or log.get("version") != 1:
        add("E_LOG_FORMAT", "not an evidweft.transparency/v1 log"); return {"ok": False, "checks": checks, "errors": errors}
    checks["format"] = True
    entries = log.get("entries")
    if not isinstance(entries, list) or not entries:
        add("E_LOG_ENTRIES", "log entries missing/empty"); return {"ok": False, "checks": checks, "errors": errors}
    entries_ok = True
    for i, e in enumerate(entries):
        if not ev.is_obj(e) or e.get("index") != i or not isinstance(e.get("certificateDigest"), str) or not ev.is_hex64(e.get("certificateDigest")):
            add("E_LOG_ENTRIES", f"entry {i + 1} malformed", i); entries_ok = False
    checks["entries"] = entries_ok
    checkpoints = log.get("checkpoints")
    if not isinstance(checkpoints, list) or not checkpoints:
        add("E_LOG_CHECKPOINTS", "checkpoints missing/empty"); return {"ok": False, "checks": checks, "errors": errors}
    if not log_public_key: add("E_LOG_KEY", "pinned log public key required")
    roots_ok = chain_ok = sig_ok = True; prev_hash = ZERO
    digests = [e.get("certificateDigest") for e in entries]
    for i, cp in enumerate(checkpoints):
        if not ev.is_obj(cp) or not ev.is_obj(cp.get("log")) or not isinstance(cp.get("treeSize"), int) or cp.get("treeSize") < 1 or cp.get("treeSize") > len(entries):
            add("E_LOG_CHECKPOINTS", f"checkpoint {i + 1} malformed", i); chain_ok = roots_ok = sig_ok = False; continue
        if not isinstance(cp.get("rootHash"), str) or not isinstance(cp.get("issuedAt"), str):
            add("E_LOG_CHECKPOINTS", f"checkpoint {i + 1} missing root/timestamp", i); chain_ok = roots_ok = sig_ok = False; continue
        if cp.get("prevCheckpointHash") != prev_hash: add("E_LOG_CHAIN", f"checkpoint {i + 1} prevCheckpointHash mismatch", i); chain_ok = False
        if i > 0 and cp["treeSize"] <= checkpoints[i - 1].get("treeSize", 0): add("E_LOG_CHAIN", f"checkpoint {i + 1} treeSize not strictly increasing", i); chain_ok = False
        if cp.get("rootHash") != merkle_root(digests[:cp["treeSize"]]): add("E_LOG_ROOT", f"checkpoint {i + 1} root mismatch", i); roots_ok = False
        core = checkpoint_core(cp)
        if log_public_key:
            if cp["log"].get("publicKey") != log_public_key: add("E_LOG_KEY", f"checkpoint {i + 1} signed by different log key", i); sig_ok = False
            elif not ev.is_obj(cp.get("signature")) or cp["signature"].get("alg") != "Ed25519" or not ev.verify_ed25519(log_public_key, ev.canonical(core), cp["signature"].get("value", "")):
                add("E_LOG_SIGNATURE", f"checkpoint {i + 1} signature invalid", i); sig_ok = False
        else: sig_ok = False
        prev_hash = checkpoint_hash(cp)
    checks["roots"] = roots_ok; checks["chain"] = chain_ok; checks["signatures"] = sig_ok
    latest = checkpoints[-1]
    if threshold > 0 or witness_keys:
        if not isinstance(threshold, int) or threshold < 1:
            add("E_LOG_THRESHOLD", "threshold must be positive"); checks["cosignatures"] = False
        else:
            pinned = set(witness_keys); verified = set(); cosigs = latest.get("cosignatures") if isinstance(latest.get("cosignatures"), list) else []
            core = checkpoint_core(latest)
            for i, c in enumerate(cosigs):
                if not ev.is_obj(c) or not ev.is_obj(c.get("witness")) or not isinstance(c["witness"].get("publicKey"), str):
                    add("E_LOG_COSIG_FORMAT", f"cosignature {i + 1} malformed", i); continue
                if c["witness"]["publicKey"] not in pinned: continue
                ok = ev.is_obj(c.get("signature")) and c["signature"].get("alg") == "Ed25519" and ev.verify_ed25519(c["witness"]["publicKey"], ev.canonical(core), c["signature"].get("value", ""))
                if not ok: add("E_LOG_COSIG_SIGNATURE", f"cosignature {i + 1} invalid", i); continue
                verified.add(c["witness"]["publicKey"])
            checks["cosignatures"] = len(verified) >= threshold
            if not checks["cosignatures"]: add("E_LOG_THRESHOLD", f"only {len(verified)} distinct valid cosignature(s); threshold is {threshold}")
    if expected_digest is not None:
        checks["certificate"] = expected_digest in digests
        if not checks["certificate"]: add("E_LOG_CERTIFICATE", "certificate digest not present in log")
    if consistency is not None:
        try:
            ok = verify_consistency(consistency["oldSize"], consistency["newSize"], consistency["oldRoot"], consistency["newRoot"], consistency["proof"]) and consistency["newSize"] == latest.get("treeSize") and consistency["newRoot"] == latest.get("rootHash")
            checks["consistency"] = ok
            if not ok: add("E_CONSISTENCY", "consistency proof invalid or does not match latest checkpoint")
        except Exception as exc:
            checks["consistency"] = False; add("E_CONSISTENCY", f"consistency proof malformed: {exc}")
    return {"ok": not errors, "checks": checks, "errors": errors, "entries": len(entries), "checkpoints": len(checkpoints), "treeSize": latest.get("treeSize"), "rootHash": latest.get("rootHash"), "certifiedIndex": digests.index(expected_digest) if expected_digest is not None and expected_digest in digests else (None if expected_digest is not None else None)}


def main() -> int:
    try: sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass
    ap = argparse.ArgumentParser(description="Evidweft Python transparency-log verifier")
    ap.add_argument("--log", required=True)
    ap.add_argument("--log-key", required=True)
    ap.add_argument("--witness-key", action="append", default=[])
    ap.add_argument("--threshold", type=int, default=0)
    ap.add_argument("--certificate")
    ap.add_argument("--certificate-digest")
    ap.add_argument("--consistency")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    log = json.loads(Path(a.log).read_text(encoding="utf-8"))
    log_pub = ev.load_pub(a.log_key).get("publicKey")
    wkeys = [ev.load_pub(k).get("publicKey") for k in a.witness_key]
    digest = a.certificate_digest
    if a.certificate:
        cert = json.loads(Path(a.certificate).read_text(encoding="utf-8")); digest = ev.sha256_hex(ev.canonical({k: v for k, v in cert.items() if k != "signature"}))
    cons = json.loads(Path(a.consistency).read_text(encoding="utf-8")) if a.consistency else None
    res = verify_log(log, log_pub, wkeys, a.threshold, digest, cons)
    if a.json: print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(("VERIFIED" if res["ok"] else "REJECTED") + " — python transparency verifier")
        for e in res["errors"]: print(f"  - {e['code']}: {e['message']}")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
