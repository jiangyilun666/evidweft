#!/usr/bin/env python3
"""Independent Python verifier for Evidweft witness logs / witness quorum (stdlib only).

    python verifiers/witness_verify.py --certificate cert.json \
      --witness-log witness.json --witness-key witness.pub.json \
      [--witness-log other.json --witness-key other.pub.json] --threshold N --json
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidweft_verify as ev  # noqa: E402


def canonical(value): return ev.canonical(value)
def sha256_hex(v): return ev.sha256_hex(v)


def witness_body(e):
    return {"seq": e["seq"], "prevHash": e["prevHash"], "certificateDigest": e["certificateDigest"], "at": e["at"],
            "witness": {"name": e["witness"]["name"], "keyId": e["witness"]["keyId"], "publicKey": e["witness"]["publicKey"]}}


def verify_witness_log(log, public_key, expected_certificate_digest=None):
    errors = []; checks = {"format": False, "chain": False, "signatures": False, "certificate": None}
    def add(code, message, seq=None):
        d = {"code": code, "message": message}
        if seq is not None: d["seq"] = seq
        errors.append(d)
    if not isinstance(log, list) or not log:
        add("E_WITNESS_FORMAT", "witness log must be a non-empty array"); return {"ok": False, "checks": checks, "errors": errors, "entries": 0}
    checks["format"] = True
    if not public_key: add("E_WITNESS_KEY", "pinned witness public key required")
    prev = "0" * 64; ok_chain = True; ok_sig = True
    for i, e in enumerate(log):
        seq = i + 1
        if not ev.is_obj(e) or not ev.is_obj(e.get("witness")) or not isinstance(e.get("hash"), str) or not isinstance(e.get("signature"), str):
            add("E_WITNESS_FORMAT", f"entry {seq} malformed", seq); ok_chain = False; ok_sig = False; continue
        if e.get("seq") != seq: add("E_WITNESS_SEQ", f"entry {seq}: seq mismatch", seq); ok_chain = False
        if e.get("prevHash") != prev: add("E_WITNESS_CHAIN", f"entry {seq}: prevHash mismatch", seq); ok_chain = False
        if sha256_hex(canonical(witness_body(e))) != e.get("hash"): add("E_WITNESS_HASH", f"entry {seq}: hash mismatch", seq); ok_chain = False
        if public_key:
            if e["witness"].get("publicKey") != public_key: add("E_WITNESS_KEY", f"entry {seq}: witness key differs from pinned key", seq); ok_sig = False
            elif not ev.verify_ed25519(public_key, e["hash"], e.get("signature", "")): add("E_WITNESS_SIGNATURE", f"entry {seq}: signature invalid", seq); ok_sig = False
        else: ok_sig = False
        prev = e.get("hash", "")
    bad = {"E_WITNESS_SEQ", "E_WITNESS_CHAIN", "E_WITNESS_HASH", "E_WITNESS_FORMAT"}
    checks["chain"] = ok_chain and not any(x.get("code") in bad for x in errors)
    checks["signatures"] = ok_sig
    if expected_certificate_digest is not None:
        checks["certificate"] = any(ev.is_obj(e) and e.get("certificateDigest") == expected_certificate_digest for e in log)
        if not checks["certificate"]: add("E_WITNESS_MISSING_CERTIFICATE", "certificate digest is not present in the witness log")
    return {"ok": not errors, "checks": checks, "errors": errors, "entries": len(log), "head": prev}


def verify_witness_quorum(witnesses, threshold, expected_certificate_digest=None):
    errors = []; checks = {"threshold": False, "logs": False}
    def add(code, message, index=None):
        d = {"code": code, "message": message}
        if index is not None: d["witnessIndex"] = index
        errors.append(d)
    if not isinstance(witnesses, list) or not witnesses:
        add("E_WITNESS_FORMAT", "at least one witness {publicKey, log} is required"); return {"ok": False, "checks": checks, "errors": errors, "witnessCount": 0, "threshold": threshold, "logs": []}
    if not isinstance(threshold, int) or threshold < 1:
        add("E_WITNESS_THRESHOLD", "threshold must be a positive integer"); return {"ok": False, "checks": checks, "errors": errors, "witnessCount": 0, "threshold": threshold, "logs": []}
    seen_keys = set(); seen_ids = set(); results = []; valid = 0; all_ok = True
    for i, w in enumerate(witnesses):
        if not ev.is_obj(w) or not isinstance(w.get("publicKey"), str) or not isinstance(w.get("log"), list):
            add("E_WITNESS_FORMAT", f"witness {i + 1} malformed", i); all_ok = False; results.append({"ok": False}); continue
        r = verify_witness_log(w["log"], w["publicKey"], expected_certificate_digest)
        ids = {f"{e.get('witness', {}).get('keyId')}:{e.get('witness', {}).get('id') or e.get('witness', {}).get('name') or ''}" for e in w["log"] if ev.is_obj(e) and ev.is_obj(e.get("witness"))}
        unique_id = next(iter(ids)) if len(ids) == 1 else None
        duplicate = w["publicKey"] in seen_keys or (unique_id is not None and unique_id in seen_ids)
        if r["ok"] and not duplicate:
            valid += 1; seen_keys.add(w["publicKey"])
            if unique_id is not None: seen_ids.add(unique_id)
        if not r["ok"]:
            all_ok = False
            for e in r["errors"]: add(e["code"], f"witness {i + 1}: {e['message']}", i)
        results.append({"ok": r["ok"], "entries": r["entries"], "head": r["head"], "duplicate": bool(duplicate)})
    checks["logs"] = all_ok; checks["threshold"] = valid >= threshold
    if not checks["threshold"]: add("E_WITNESS_THRESHOLD", f"only {valid} distinct valid witness log(s); threshold is {threshold}")
    return {"ok": not errors and checks["threshold"] and checks["logs"], "checks": checks, "errors": errors, "witnessCount": valid, "threshold": threshold, "logs": results}


def main() -> int:
    try: sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass
    ap = argparse.ArgumentParser(description="Evidweft Python witness verifier")
    ap.add_argument("--certificate")
    ap.add_argument("--witness-log", action="append", default=[])
    ap.add_argument("--witness-key", action="append", default=[])
    ap.add_argument("--threshold", type=int, default=None)
    ap.add_argument("--certificate-digest")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not a.witness_log or len(a.witness_log) != len(a.witness_key):
        print("--witness-log and --witness-key must be supplied the same number of times", file=sys.stderr); return 2
    digest = a.certificate_digest
    if digest is None and a.certificate:
        cert = json.loads(Path(a.certificate).read_text(encoding="utf-8"))
        digest = sha256_hex(canonical({k: v for k, v in cert.items() if k != "signature"}))
    witnesses = []
    for lf, kf in zip(a.witness_log, a.witness_key):
        witnesses.append({"log": json.loads(Path(lf).read_text(encoding="utf-8")), "publicKey": ev.load_pub(kf)["publicKey"]})
    if a.threshold is not None:
        res = verify_witness_quorum(witnesses, a.threshold, digest)
    else:
        res = verify_witness_log(witnesses[0]["log"], witnesses[0]["publicKey"], digest)
    if a.json: print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(("VERIFIED" if res["ok"] else "REJECTED") + " — python witness verifier")
        for e in res["errors"]: print(f"  - {e['code']}: {e['message']}")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
