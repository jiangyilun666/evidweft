#!/usr/bin/env python3
"""Independent Python verifier for Evidweft DSSE/in-toto envelopes (stdlib only).

Verifies the Ed25519 DSSE PAE signature against a pinned key, in-toto Statement v1
shape, urn:evidweft:certificate:v1 predicate type, and subject.sha256 ==
certificateDigest (canonical certificate without signature). Claims are verified
by `evidweft_verify.py` on the bundle; DSSE alone binds signer + statement.

    python verifiers/dsse_verify.py --envelope attestation.intoto.json --public-key issuer.pub.json --json
"""
from __future__ import annotations
import argparse, base64, hashlib, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_ref  # noqa: E402


class CanonicalError(ValueError):
    pass


def canonical(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise CanonicalError("floats are not supported in signed canonical JSON")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(x) for x in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(value[k]) for k in keys) + "}"
    raise CanonicalError(f"unsupported type: {type(value).__name__}")


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def b64url_decode(text: str) -> bytes:
    s = str(text).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def load_pub(path: str) -> str:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(d, dict) and isinstance(d.get("publicKey"), str):
        return d["publicKey"]
    if isinstance(d, dict) and isinstance(d.get("public_key"), str):
        return d["public_key"]
    raise ValueError("unsupported public key format")


def verify(envelope, public_key: str) -> dict:
    errors = []
    checks = {"format": False, "signature": False, "statement": False, "subject": False}
    if not isinstance(envelope, dict) or envelope.get("payloadType") != "application/vnd.in-toto+json" or not isinstance(envelope.get("payload"), str) or not isinstance(envelope.get("signatures"), list) or not envelope["signatures"]:
        errors.append({"code": "E_DSSE_FORMAT", "message": "not a DSSE envelope with application/vnd.in-toto+json payload and signatures"})
        return {"ok": False, "checks": checks, "errors": errors}
    checks["format"] = True
    try:
        payload = b64url_decode(envelope["payload"])
    except Exception as exc:
        errors.append({"code": "E_DSSE_PAYLOAD", "message": str(exc)})
        return {"ok": False, "checks": checks, "errors": errors}
    pae = b"DSSEv1 " + str(len(envelope["payloadType"].encode())).encode() + b" " + envelope["payloadType"].encode() + b" " + str(len(payload)).encode() + b" " + payload
    good = False
    for s in envelope["signatures"]:
        try:
            if isinstance(s, dict) and isinstance(s.get("sig"), str):
                if ed25519_ref.verify(b64url_decode(public_key), pae, b64url_decode(s["sig"])):
                    good = True
        except Exception:
            continue
    checks["signature"] = good
    if not good:
        errors.append({"code": "E_DSSE_SIGNATURE", "message": "no DSSE signature verified against the pinned key"})
    try:
        statement = json.loads(payload.decode("utf-8"))
    except Exception as exc:
        errors.append({"code": "E_DSSE_STATEMENT", "message": f"payload is not JSON: {exc}"})
        return {"ok": False, "checks": checks, "errors": errors, "certificateDigest": None}
    if statement.get("_type") != "https://in-toto.io/Statement/v1" or statement.get("predicateType") != "urn:evidweft:certificate:v1":
        errors.append({"code": "E_DSSE_STATEMENT", "message": "not an in-toto Statement v1 with urn:evidweft:certificate:v1"})
    else:
        checks["statement"] = True
    subject = (statement.get("subject") or [None])[0] if isinstance(statement.get("subject"), list) else None
    digest = (subject or {}).get("digest", {}).get("sha256") if isinstance(subject, dict) else None
    cert = statement.get("predicate")
    cert_digest = None
    if isinstance(cert, dict):
        cert_digest = sha256_hex(canonical({k: v for k, v in cert.items() if k != "signature"}))
    if isinstance(digest, str) and cert_digest and digest == cert_digest:
        checks["subject"] = True
    else:
        errors.append({"code": "E_DSSE_SUBJECT", "message": "subject digest does not match the embedded certificate digest"})
    return {"ok": len(errors) == 0, "checks": checks, "errors": errors, "statement": statement, "certificateDigest": digest, "predicateType": statement.get("predicateType")}


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Evidweft DSSE/in-toto Python verifier")
    ap.add_argument("--envelope", required=True)
    ap.add_argument("--public-key", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    env = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    res = verify(env, load_pub(args.public_key))
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(("VERIFIED" if res["ok"] else "REJECTED") + " — python DSSE verifier")
        for e in res["errors"]:
            print(f"  - {e['code']}: {e['message']}")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
