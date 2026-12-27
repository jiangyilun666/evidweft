#!/usr/bin/env python3
"""Evidweft Python verifier (stdlib only) — independent second implementation.

Verifies: certificate Ed25519 signature (pinned key), evidence sha256 binding,
adapter facts/assurance re-derivation for trustgate / mcp-audit / generic /
agent-supply / omni-guard / agent-sandbox, claim facts + assurance comparison,
freshness (validUntil/--now), and a policy subset (requireEvidence,
requireClaims, requireFacts, requireFresh, maxAgeSeconds, requireIndependence,
requireNoContradictions). It does NOT re-verify assumptions/unknowns text, and
does not cover revocation, counter-evidence, witness logs, transparency logs or
the omni-receipt adapter (use the Node verifier for those). Unsupported adapter
=> explicit error (fail closed).

    python verifiers/evidweft_verify.py --bundle examples/bundles/pass \
      --public-key examples/keys/demo-issuer.pub.json \
      --trust-key trustgate=examples/vendor/trustgate/issuer.pub.json \
      --policy examples/policy-require.json --now 2026-12-25T12:05:00Z --json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_ref  # noqa: E402

CERT_FORMAT = "evidweft.certificate/v1"
EVIDENCE_RANK = {"E0": 0, "E1": 1, "E2": 2, "E3": 3, "E4": 4}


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
        raise CanonicalError("floating point numbers are not supported in signed canonical JSON")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(x) for x in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(value[k]) for k in keys) + "}"
    raise CanonicalError(f"unsupported value type: {type(value).__name__}")


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def b64url_decode(text: str) -> bytes:
    s = str(text).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def is_obj(v):
    return isinstance(v, dict)


def load_pub(path: str) -> dict:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(d, dict) and d.get("format") == "evidweft.omni-receipt-keyring/v1":
        return {"keyring": d, "publicKey": (d.get("supply") or {}).get("public_key"), "keyId": None}
    if isinstance(d, dict) and isinstance(d.get("publicKey"), str):
        return {"publicKey": d["publicKey"], "keyId": d.get("keyId")}
    if isinstance(d, dict) and isinstance(d.get("public_key"), str):
        return {"publicKey": d["public_key"], "keyId": d.get("key_id")}
    raise ValueError(f"public key file format not supported: {path}")


def parse_time(s: str) -> datetime:
    if not isinstance(s, str):
        raise ValueError("timestamp must be string")
    t = s
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    d = datetime.fromisoformat(t)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def is_hex64(s):
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def sig_ok(public_key: str, message: str, sig_b64: str) -> bool:
    try:
        return ed25519_ref.verify(b64url_decode(public_key), message.encode("utf-8"), b64url_decode(sig_b64))
    except Exception:
        return False


# ---------------- adapters (facts/grade only; must mirror JS facts) ----------------
def analyze_trustgate(art, digest, trust_key):
    if not is_obj(art) or art.get("format") != "trustgate.evidence/v1" or art.get("version") != 1:
        raise ValueError("not a trustgate.evidence/v1 bundle")
    policy = art.get("policy") if is_obj(art.get("policy")) else {}
    if not is_obj(policy.get("raw")):
        raise ValueError("policy.raw missing")
    policy_digest = sha256_hex(canonical(policy["raw"]))
    if policy.get("digest") != policy_digest:
        raise ValueError("policy digest mismatch")
    calls = art.get("calls"); receipts = art.get("receipts")
    if not isinstance(calls, list) or not isinstance(receipts, list) or len(calls) != len(receipts):
        raise ValueError("calls/receipts mismatch")
    counts = art.get("counts")
    if not is_obj(counts) or counts.get("calls") != len(receipts):
        raise ValueError("counts.calls mismatch")
    prev = "0" * 64
    tools = set()
    expected = {"calls": len(receipts), "allow": 0, "deny": 0, "approvalRequired": 0}
    for i, (c, r) in enumerate(zip(calls, receipts)):
        if not is_obj(c) or not is_obj(r) or r.get("seq") != i + 1 or r.get("tool") != c.get("tool"):
            raise ValueError(f"call/receipt {i + 1} mismatch")
        body = {k: v for k, v in r.items() if k != "hash"}
        if sha256_hex(canonical(body)) != r.get("hash"):
            raise ValueError(f"receipt {i + 1} hash mismatch")
        if r.get("prevHash") != prev:
            raise ValueError(f"receipt {i + 1} prevHash mismatch")
        prev = r["hash"]
        args = c.get("arguments", {}) if c.get("arguments") is not None else {}
        fp = sha256_hex(canonical(args))
        if fp != c.get("paramsFingerprint") or r.get("paramsFingerprint") != fp:
            raise ValueError(f"call {i + 1} fingerprint mismatch")
        if r.get("policyDigest") != policy_digest:
            raise ValueError(f"receipt {i + 1} policyDigest mismatch")
        tools.add(r.get("tool"))
        dec = r.get("decision")
        if dec == "allow":
            expected["allow"] += 1
        elif dec == "approval_required":
            expected["approvalRequired"] += 1
        elif dec == "deny":
            expected["deny"] += 1
        else:
            raise ValueError(f"receipt {i + 1}: unknown decision")
    if art.get("chainHead") is not None and art.get("chainHead") != prev:
        raise ValueError("chainHead mismatch")
    for k in ("calls", "allow", "deny", "approvalRequired"):
        if counts.get(k) != expected[k]:
            raise ValueError(f"counts.{k} mismatch")
    grade = "E2"; signature = "absent"
    sig = art.get("signature")
    if sig is not None:
        if not is_obj(sig) or sig.get("alg") != "Ed25519" or not isinstance(sig.get("value"), str):
            raise ValueError("malformed TrustGate signature")
        if trust_key:
            if trust_key["publicKey"] != sig.get("publicKey"):
                raise ValueError("TrustGate signature key does not match trusted key")
            unsigned = {k: v for k, v in art.items() if k != "signature"}
            if not sig_ok(trust_key["publicKey"], canonical(unsigned), sig["value"]):
                raise ValueError("TrustGate signature verification failed")
            grade = "E3"; signature = "verified"
        else:
            signature = "not_checked"
    guard = art.get("guard") if is_obj(art.get("guard")) else None
    plugins = []
    if is_obj(art.get("plugins")) and isinstance(art["plugins"].get("plugins"), list):
        for p in art["plugins"]["plugins"]:
            if is_obj(p) and is_obj(p.get("manifest")) and p["manifest"].get("name"):
                plugins.append(p["manifest"]["name"])
    facts = {
        "calls": expected["calls"], "allow": expected["allow"], "deny": expected["deny"],
        "approvalRequired": expected["approvalRequired"], "policy": policy.get("name"),
        "policyDigest": policy_digest, "tools": sorted(tools),
        "guard": {"version": guard.get("version"), "source": guard.get("source")} if guard else None,
        "plugins": plugins, "signature": signature,
    }
    return "runtime.decision_trace", facts, grade


def analyze_mcp_audit(art, digest, trust_key):
    if not is_obj(art) or art.get("format") != "mcp-tool-poisoning-audit.evidence/v1" or art.get("protocolVersion") != "mcp-audit/v1":
        raise ValueError("not a mcp-tool-poisoning-audit.evidence/v1 pack")
    t = art.get("target") if is_obj(art.get("target")) else {}
    if not isinstance(t.get("sample"), str) or not isinstance(t.get("snapshotDigest"), str) or not isinstance(t.get("declaredTools"), list):
        raise ValueError("target sample/snapshotDigest/declaredTools missing")
    findings = art.get("findings"); quarantine = art.get("quarantine")
    if not isinstance(findings, list) or not isinstance(quarantine, list):
        raise ValueError("findings/quarantine missing")
    declared = {x.get("name") for x in t["declaredTools"] if is_obj(x) and isinstance(x.get("name"), str)}
    qnames = []
    for q in quarantine:
        if not is_obj(q) or not isinstance(q.get("tool"), str):
            raise ValueError("malformed quarantine")
        if q["tool"] in qnames:
            raise ValueError("duplicate quarantine tool")
        if q["tool"] not in declared:
            raise ValueError("quarantine tool not declared")
        qnames.append(q["tool"])
    for f in findings:
        if not is_obj(f) or not isinstance(f.get("code"), str) or f.get("severity") not in ("info", "warning", "error") or not isinstance(f.get("message"), str) or not isinstance(f.get("sources"), list):
            raise ValueError("malformed finding")
    errors = [f for f in findings if f.get("severity") == "error"]
    warnings = [f for f in findings if f.get("severity") == "warning"]
    exp = "fail" if errors else ("review" if warnings else "pass")
    if art.get("verdict") != exp:
        raise ValueError("verdict does not match findings")
    if exp == "fail":
        if len(qnames) != len(declared) or not declared.issubset(set(qnames)):
            raise ValueError("fail verdict must quarantine every declared tool")
    elif qnames:
        raise ValueError("non-fail verdict must not quarantine")
    checks = art.get("checks") if is_obj(art.get("checks")) else {}
    if art.get("confidence") == "high" and checks.get("attestationVerified") is not True:
        raise ValueError("high confidence requires verified attestation")
    facts = {
        "verdict": art.get("verdict"), "sample": t.get("sample"), "targetName": t.get("name"),
        "targetVersion": t.get("version"), "snapshotDigest": t.get("snapshotDigest"),
        "quarantine": sorted(qnames), "errors": len(errors), "warnings": len(warnings),
        "findings": len(findings), "confidence": art.get("confidence", "unknown"),
        "attestationVerified": True if checks.get("attestationVerified") is True else (False if checks.get("attestationVerified") is False else None),
        "errorCodes": sorted({f.get("code") for f in errors}),
    }
    return "pre_admission.tool_poisoning", facts, "E2"


def analyze_generic(art, digest, trust_key, media_type="application/octet-stream"):
    return "artifact.present", {"digest": digest, "bytes": None, "mediaType": media_type}, "E1"


def analyze_agent_supply(art, digest, trust_key):
    if not is_obj(art) or art.get("attestationVersion") != 1 or not isinstance(art.get("kind"), str) or art.get("verdict") not in ("pass", "review", "fail"):
        raise ValueError("not an agent-supply attestation v1")
    findings = art.get("findings")
    if not isinstance(findings, list):
        raise ValueError("findings missing")
    body = {k: v for k, v in art.items() if k not in ("attestationDigest", "signature")}
    if sha256_hex(canonical(body)) != art.get("attestationDigest"):
        raise ValueError("agent-supply attestationDigest mismatch")
    sev = {"info": 0, "warning": 0, "error": 0}
    for f in findings:
        if not is_obj(f) or not isinstance(f.get("code"), str) or f.get("severity") not in sev:
            raise ValueError("malformed finding")
        sev[f["severity"]] += 1
    summ = art.get("summary") if is_obj(art.get("summary")) else {}
    if "errors" in summ and summ["errors"] != sev["error"]:
        raise ValueError("summary.errors mismatch")
    if "warnings" in summ and summ["warnings"] != sev["warning"]:
        raise ValueError("summary.warnings mismatch")
    if "info" in summ and summ["info"] != sev["info"]:
        raise ValueError("summary.info mismatch")
    grade = "E2"; signature = "absent"
    sig = art.get("signature")
    if sig is not None:
        if not is_obj(sig) or sig.get("alg") != "Ed25519":
            raise ValueError("malformed signature")
        if trust_key:
            if not sig_ok(trust_key["publicKey"], "agent-supply-v1:attestation:" + art["attestationDigest"], sig.get("value", "")):
                raise ValueError("agent-supply signature verification failed")
            if trust_key.get("keyId") and sig.get("keyId") and trust_key["keyId"] != sig.get("keyId"):
                raise ValueError("agent-supply keyId mismatch")
            grade = "E3"; signature = "verified"
        else:
            signature = "not_checked"
    skill = art.get("skill") if is_obj(art.get("skill")) else {}
    facts = {
        "kind": art.get("kind"), "verdict": art.get("verdict"), "skill": skill.get("name"),
        "version": skill.get("version"), "files": len(skill.get("files") or []) if isinstance(skill.get("files"), list) else 0,
        "errors": sev["error"], "warnings": sev["warning"], "info": sev["info"],
        "attestationDigest": art.get("attestationDigest"), "issuedAt": art.get("issuedAt"),
        "signature": signature,
    }
    return "supply.skill_audit", facts, grade


def analyze_omni_guard(art, digest, trust_key):
    if not is_obj(art) or art.get("reportSchemaVersion") != 1 or art.get("kind") != "bounded-verification-report":
        raise ValueError("not an omni-guard report")
    body = {k: v for k, v in art.items() if k not in ("contentDigest", "generatedAt", "nodeVersion", "gitCommit")}
    if sha256_hex(canonical(body)) != art.get("contentDigest"):
        raise ValueError("omni-guard contentDigest mismatch")
    s = art.get("summary") if is_obj(art.get("summary")) else {}
    if s.get("ok") is not True or s.get("bounded") is not True:
        raise ValueError("report summary not ok/bounded")
    tool = art.get("tool") if is_obj(art.get("tool")) else {}
    facts = {
        "reportSchemaVersion": 1, "kind": art.get("kind"), "tool": tool.get("name"), "version": tool.get("version"),
        "bounded": True, "ok": True,
        "policyPropertiesHolding": s.get("policyPropertiesHolding"), "policyPropertiesTotal": s.get("policyPropertiesTotal"),
        "mutantsCaught": s.get("mutantsCaught"), "mutantsTotal": s.get("mutantsTotal"),
        "approvalInvariantsHolding": s.get("approvalInvariantsHolding"), "approvalInvariantsTotal": s.get("approvalInvariantsTotal"),
        "contentDigest": art.get("contentDigest"),
    }
    return "guard.bounded_verification", facts, "E2"


def analyze_agent_sandbox(art, digest, trust_key):
    if not is_obj(art) or art.get("schema") != "agent-sandbox.attestation/v5" or art.get("predicateType") != "SandboxAttestationPredicate":
        raise ValueError("not an agent-sandbox attestation v5")
    p = art.get("predicate") if is_obj(art.get("predicate")) else {}
    if p.get("type") != "SandboxAttestationPredicate":
        raise ValueError("predicate missing")
    if art.get("code_sha256") != p.get("codeSha256") or art.get("policy_sha256") != p.get("policyHash"):
        raise ValueError("hash mismatch")
    if art.get("checks_passed") != p.get("staticChecksPassed"):
        raise ValueError("checks_passed mismatch")
    if not isinstance(art.get("violations"), list) or not isinstance(p.get("violations"), list) or len(art["violations"]) != len(p["violations"]):
        raise ValueError("violations mismatch")
    code = art.get("code") if is_obj(art.get("code")) else {}
    policy = art.get("policy") if is_obj(art.get("policy")) else {}
    if code.get("sha256") != art.get("code_sha256") or policy.get("sha256") != art.get("policy_sha256"):
        raise ValueError("code/policy sha mismatch")
    if art.get("verdict") != p.get("verdict"):
        raise ValueError("verdict mismatch")
    ex = art.get("execution") if is_obj(art.get("execution")) else {}
    facts = {
        "schema": art.get("schema"), "codeSha256": art.get("code_sha256"), "policySha256": art.get("policy_sha256"),
        "checksPassed": art.get("checks_passed") is True, "violations": len(art["violations"]), "verdict": art.get("verdict"),
        "degraded": p.get("degraded") is True, "backend": ex.get("backend"), "exitCode": ex.get("exitCode"),
        "executionSuccess": ex.get("success"), "auditEventCount": p.get("auditEventCount"),
        "codePath": code.get("path"), "codeBytes": code.get("size"),
        "hostSyscallDenylist": art.get("hostSyscallDenylist") if isinstance(art.get("hostSyscallDenylist"), list) else [],
    }
    return "sandbox.execution_evidence", facts, "E2"



# ---------------- P-256 ES256 verification (stdlib only) -------------------
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
      0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _p_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p; x2, y2 = q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1 + _A) * pow(2 * y1, -1, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    return (x3, (lam * (x1 - x3) - y1) % _P)


def _p_mul(k, p):
    out = None
    while k:
        if k & 1:
            out = _p_add(out, p)
        p = _p_add(p, p)
        k >>= 1
    return out


def verify_es256(public_key_jwk, signature_b64: str, message) -> bool:
    try:
        if not isinstance(public_key_jwk, dict) or public_key_jwk.get("kty") != "EC" or public_key_jwk.get("crv") != "P-256":
            return False
        x = int.from_bytes(b64url_decode(public_key_jwk["x"]), "big")
        y = int.from_bytes(b64url_decode(public_key_jwk["y"]), "big")
        if (y * y - (x * x * x + _A * x + _B)) % _P != 0:
            return False
        sig = b64url_decode(signature_b64)
        if len(sig) != 64:
            return False
        r = int.from_bytes(sig[:32], "big"); s = int.from_bytes(sig[32:], "big")
        if not (1 <= r < _N and 1 <= s < _N):
            return False
        data = message.encode("utf-8") if isinstance(message, str) else message
        z = int.from_bytes(hashlib.sha256(data).digest(), "big")
        w = pow(s, -1, _N)
        R = _p_add(_p_mul((z * w) % _N, _G), _p_mul((r * w) % _N, (x, y)))
        return R is not None and R[0] % _N == r
    except Exception:
        return False


GUARD_FIELDS = ['seq', 'prevHash', 'ts', 'type', 'actor', 'agent', 'action', 'service', 'resource', 'riskLevel', 'verdict', 'result', 'paramsMasked', 'reasonKeys', 'requestId', 'errorCode', 'approvalId', 'approver', 'fingerprint', 'note']


def _guard_hash(ev):
    o = {k: (ev.get(k) if ev.get(k) is not None else '') if k in ('requestId', 'errorCode', 'approvalId', 'approver', 'fingerprint', 'note') else ev.get(k) for k in GUARD_FIELDS}
    if 'evidenceId' in ev and ev.get('evidenceId') is not None:
        o['evidenceId'] = ev['evidenceId']
    return canonical(o)


def analyze_omni_receipt(art, digest, trust_key):
    PREFIX = "agent-supply-v1:attestation:"
    if not is_obj(art) or art.get("evidenceVersion") not in (1, 2):
        raise ValueError("not an omni-receipt evidence pack")
    p = art; ev_v = p["evidenceVersion"]
    if not is_hex64(p.get("evidenceId")):
        raise ValueError("evidenceId must be 64 lowercase hex")
    supply = p.get("supply"); receipt = p.get("receipt"); guard = p.get("guard")
    if not is_obj(supply) or not is_obj(receipt) or not is_obj(receipt.get("body")) or not is_obj(guard):
        raise ValueError("supply/receipt/guard missing")
    audit = guard.get("audit")
    if not isinstance(audit, list):
        raise ValueError("guard.audit must be an array")
    sb = {k: v for k, v in supply.items() if k not in ("attestationDigest", "signature")}
    supply_digest = sha256_hex(canonical(sb))
    if supply.get("attestationDigest") != supply_digest:
        raise ValueError("supply.attestationDigest mismatch")
    body = receipt["body"]; action = body.get("action")
    if not is_obj(action) or not isinstance(action.get("action"), str) or not isinstance(action.get("paramsFingerprint"), str):
        raise ValueError("receipt.body.action missing action/paramsFingerprint")
    evidence_id = sha256_hex(canonical({"action": action["action"], "paramsFingerprint": action["paramsFingerprint"], "supplyDigest": supply_digest}))
    if evidence_id != p["evidenceId"]:
        raise ValueError("evidenceId does not match receipt action + supplyDigest")
    receipt_digest = sha256_hex(canonical(body))
    if body.get("auditAnchor") != guard.get("root"):
        raise ValueError("receipt.auditAnchor does not match guard.root")
    prev = "0" * 64
    for i, ev in enumerate(audit):
        if not is_obj(ev) or ev.get("id") != "evt-%06d" % (i + 1) or ev.get("seq") != i + 1 or ev.get("prevHash") != prev:
            raise ValueError(f"guard event {i + 1} id/seq/prev mismatch")
        if sha256_hex(_guard_hash(ev)) != ev.get("hash"):
            raise ValueError(f"guard event {i + 1} hash mismatch")
        prev = ev["hash"]
    guard_root = prev
    if guard.get("root") != guard_root:
        raise ValueError("guard.root mismatch")
    evidence_events = [ev for ev in audit if ev.get("evidenceId") == p["evidenceId"]]
    if not evidence_events:
        raise ValueError("no guard event binds this evidenceId")
    anchor = None; witness_count = 0; timestamp = False
    if ev_v == 2:
        anchor = guard.get("anchor")
        if not is_obj(anchor) or anchor.get("anchorVersion") != 1:
            raise ValueError("guard.anchor missing/unsupported")
        if anchor.get("auditRoot") != guard_root:
            raise ValueError("guard.anchor.auditRoot mismatch")
        if anchor.get("chainLength") != len(audit):
            raise ValueError("guard.anchor.chainLength mismatch")
        if not isinstance(p.get("witnesses"), list) or not p["witnesses"]:
            raise ValueError("v2 requires witnesses")
        seen = set()
        for i, w in enumerate(p["witnesses"]):
            if not is_obj(w) or w.get("evidenceWitnessVersion") != 1 or w.get("kind") != "evidence-pack":
                raise ValueError(f"witness {i + 1} malformed")
            if w.get("evidenceId") != p["evidenceId"] or w.get("supplyDigest") != supply_digest or w.get("guardRoot") != guard_root or w.get("receiptDigest") != receipt_digest:
                raise ValueError(f"witness {i + 1} does not agree on evidenceId/supply/guard/receipt")
            wid = f"{w.get('witness', {}).get('keyId')}:{w.get('witness', {}).get('id')}"
            if wid in seen:
                raise ValueError(f"duplicate witness {wid}")
            seen.add(wid)
        witness_count = len(p["witnesses"]); timestamp = is_obj(p.get("timestamp"))
    elif isinstance(p.get("witnesses"), list):
        witness_count = len(p["witnesses"])

    grade = "E2"; signature = "absent"; es = None
    keyring = trust_key.get("keyring") if isinstance(trust_key, dict) else None
    sig = supply.get("signature")
    if is_obj(sig) and sig.get("alg") == "Ed25519":
        if trust_key:
            supply_key = keyring["supply"]["public_key"] if keyring else trust_key.get("publicKey")
            if not supply_key:
                raise ValueError("keyring missing supply Ed25519 key")
            if not verify_ed25519(supply_key, PREFIX + supply_digest, sig.get("value", "")):
                raise ValueError("embedded agent-supply signature verification failed")
            if keyring:
                if keyring["supply"].get("key_id") and sig.get("keyId") and keyring["supply"]["key_id"] != sig.get("keyId"):
                    raise ValueError("embedded agent-supply keyId mismatch")
            elif trust_key.get("keyId") and sig.get("keyId") and trust_key["keyId"] != sig.get("keyId"):
                raise ValueError("embedded agent-supply keyId mismatch")
            grade = "E3"; signature = "verified"
        else:
            signature = "not_checked"
    if keyring:
        es = {"supply": "verified", "receipt": "not_checked", "approval": "absent", "guardAnchor": "not_checked", "witnesses": 0, "timestamp": "not_checked"}
        def check_es(jwk, esig, msg, label):
            if not is_obj(esig) or esig.get("alg") != "ES256" or not isinstance(esig.get("value"), str):
                raise ValueError(f"{label} ES256 signature missing")
            if not verify_es256(jwk, esig["value"], msg):
                raise ValueError(f"{label} ES256 signature verification failed")
        if not is_obj(receipt.get("signature")) or receipt["signature"].get("alg") != "ES256":
            raise ValueError("receipt ES256 signature missing")
        if body.get("issuer", {}).get("keyId") and keyring["issuer"].get("keyId") and body["issuer"]["keyId"] != keyring["issuer"]["keyId"]:
            raise ValueError("receipt issuer keyId mismatch")
        check_es(keyring["issuer"]["publicKeyJwk"], receipt["signature"], "omni-receipt-v1:receipt:" + receipt_digest, "receipt"); es["receipt"] = "verified"
        if body.get("approval") is not None:
            ap = body["approval"]
            if not is_obj(ap) or not is_obj(ap.get("payload")) or not is_obj(ap.get("signature")):
                raise ValueError("malformed receipt approval")
            if ap["payload"].get("approver", {}).get("keyId") and keyring["approver"].get("keyId") and ap["payload"]["approver"]["keyId"] != keyring["approver"]["keyId"]:
                raise ValueError("approver keyId mismatch")
            check_es(keyring["approver"]["publicKeyJwk"], ap["signature"], "omni-receipt-v1:approval:" + sha256_hex(canonical(ap["payload"])), "approval"); es["approval"] = "verified"
        if anchor:
            if anchor.get("signer", {}).get("keyId") and keyring["guardAnchor"].get("keyId") and anchor["signer"]["keyId"] != keyring["guardAnchor"]["keyId"]:
                raise ValueError("guard anchor signer keyId mismatch")
            ab = {k: v for k, v in anchor.items() if k != "signature"}
            check_es(keyring["guardAnchor"]["publicKeyJwk"], anchor.get("signature"), "omni-receipt-v1:guard-anchor:" + sha256_hex(canonical(ab)), "guard anchor"); es["guardAnchor"] = "verified"
        else:
            es["guardAnchor"] = "absent"
        if ev_v == 2:
            pinned = {w["keyId"]: w["publicKeyJwk"] for w in keyring.get("witnesses", [])}
            verified = set()
            for w in p["witnesses"]:
                wid = w.get("witness", {}).get("keyId")
                if wid not in pinned:
                    raise ValueError(f"witness {wid} not in keyring")
                wb = {k: v for k, v in w.items() if k != "signature"}
                check_es(pinned[wid], w.get("signature"), "omni-receipt-v1:evidence-witness:" + sha256_hex(canonical(wb)), f"witness {wid}")
                verified.add(wid)
            if len(verified) < keyring.get("witnessThreshold", 1):
                raise ValueError("witness threshold not met")
            es["witnesses"] = len(verified)
    facts = {
        "evidenceVersion": ev_v, "evidenceId": evidence_id, "supplyDigest": supply_digest, "guardRoot": guard_root,
        "receiptDigest": receipt_digest, "supplyKind": supply.get("kind"), "supplyVerdict": supply.get("verdict"),
        "receiptAction": action["action"], "receiptDecision": (body.get("decision") or {}).get("decision"),
        "receiptOutcome": (body.get("outcome") or {}).get("status"), "guardEvents": len(audit),
        "guardEventsForEvidence": len(evidence_events),
        "anchor": {"anchorVersion": anchor.get("anchorVersion"), "chainLength": anchor.get("chainLength"), "signer": (anchor.get("signer") or {}).get("id")} if anchor else None,
        "witnesses": witness_count, "timestampPresent": timestamp, "supplySignature": signature,
        "es256": es if es else "not_checked",
    }
    return "receipt.evidence_pack", facts, grade


ADAPTERS = {
    "trustgate": analyze_trustgate, "mcp-audit": analyze_mcp_audit, "omni-receipt": analyze_omni_receipt,
    "agent-supply": analyze_agent_supply, "omni-guard": analyze_omni_guard, "agent-sandbox": analyze_agent_sandbox,
}


# ---------------- v0.4: revocation, counter-evidence/resolution (parity) --------
def verify_ed25519(public_key: str, message: str, sig_b64: str) -> bool:
    return sig_ok(public_key, message, sig_b64)


def verify_revocation_list_py(lst, public_key: str, now_iso: str | None = None, max_age=None):
    errs = []
    if not is_obj(lst) or lst.get("format") != "evidweft.revocations/v1" or lst.get("version") != 1:
        return [{"code": "E_REVOCATION_FORMAT", "message": "not a revocation list"}], None
    unsigned = {k: v for k, v in lst.items() if k != "signature"}
    sig = lst.get("signature")
    if not public_key:
        errs.append({"code": "E_REVOCATION_KEY", "message": "pinned revocation key required"})
    elif not is_obj(sig) or sig.get("alg") != "Ed25519" or sig.get("publicKey") != public_key:
        errs.append({"code": "E_REVOCATION_KEY", "message": "revocation signature key mismatch/malformed"})
    elif not verify_ed25519(public_key, canonical(unsigned), sig.get("value", "")):
        errs.append({"code": "E_REVOCATION_SIGNATURE", "message": "revocation list signature invalid"})
    if now_iso is not None:
        try:
            now_dt = parse_time(now_iso); issued = parse_time(lst.get("issuedAt"))
            if issued > now_dt:
                errs.append({"code": "E_REVOCATION_NOT_YET_VALID", "message": "revocation list from the future"})
            if lst.get("nextUpdateAt") is not None and now_dt > parse_time(lst["nextUpdateAt"]):
                errs.append({"code": "E_REVOCATION_STALE", "message": "revocation list expired (nextUpdateAt)"})
            if max_age is not None and (now_dt - issued).total_seconds() > max_age:
                errs.append({"code": "E_REVOCATION_STALE", "message": "revocation list too old"})
        except Exception as exc:
            errs.append({"code": "E_REVOCATION_FORMAT", "message": f"invalid revocation timestamps: {exc}"})
    if not isinstance(lst.get("entries"), list):
        errs.append({"code": "E_REVOCATION_FORMAT", "message": "entries must be an array"})
    return errs, (lst.get("entries") if isinstance(lst.get("entries"), list) else [])


def _verify_counter_binding(rebuttal, cert, cert_digest, public_key):
    errs = []
    if not is_obj(rebuttal) or rebuttal.get("format") != "evidweft.counterevidence/v1" or rebuttal.get("version") != 1:
        return ["not a counterevidence/v1 statement"]
    unsigned = {k: v for k, v in rebuttal.items() if k != "signature"}
    sig = rebuttal.get("signature")
    if not is_obj(sig) or sig.get("alg") != "Ed25519":
        errs.append("signature malformed")
    elif rebuttal.get("submittedBy", {}).get("publicKey") != public_key:
        errs.append("rebuttal signed by a different key than pinned")
    elif not verify_ed25519(public_key, canonical(unsigned), sig.get("value", "")):
        errs.append("rebuttal signature invalid")
    if rebuttal.get("certificateDigest") != cert_digest:
        errs.append("rebuttal does not reference this certificate")
    claim_ids = {c.get("id") for c in (cert.get("claims") or []) if isinstance(c, dict)}
    if rebuttal.get("claimId") not in claim_ids:
        errs.append("rebuttal references unknown claim")
    if not isinstance(rebuttal.get("statement"), str) or not rebuttal["statement"].strip():
        errs.append("statement missing")
    if not isinstance(rebuttal.get("evidenceDigests"), list) or any(not is_hex64(x) for x in rebuttal["evidenceDigests"]):
        errs.append("evidenceDigests invalid")
    return errs


def _verify_resolution_binding(resolution, rebuttal, cert, cert_digest, public_key):
    errs = []
    if not is_obj(resolution) or resolution.get("format") != "evidweft.counterevidence-resolution/v1" or resolution.get("version") != 1:
        return ["not a counterevidence-resolution/v1 statement"]
    unsigned = {k: v for k, v in resolution.items() if k != "signature"}
    sig = resolution.get("signature")
    if not is_obj(sig) or sig.get("alg") != "Ed25519":
        errs.append("resolution signature malformed")
    elif resolution.get("resolvedBy", {}).get("publicKey") != public_key:
        errs.append("resolution signed by a different key than pinned")
    elif not verify_ed25519(public_key, canonical(unsigned), sig.get("value", "")):
        errs.append("resolution signature invalid")
    if resolution.get("certificateDigest") != cert_digest:
        errs.append("resolution certificate binding mismatch")
    if resolution.get("rebuttalDigest") != sha256_hex(canonical(rebuttal)):
        errs.append("resolution rebuttal binding mismatch")
    if resolution.get("claimId") != (rebuttal or {}).get("claimId"):
        errs.append("resolution claimId mismatch")
    if resolution.get("decision") not in ("accepted", "rejected"):
        errs.append("resolution decision invalid")
    if not isinstance(resolution.get("statement"), str) or not resolution["statement"].strip():
        errs.append("resolution statement missing")
    return errs



def policy_check(policy, cert, effective):
    errors = []
    if not is_obj(policy) or policy.get("version") != 1 or not isinstance(policy.get("name"), str):
        return [{"code": "E_POLICY", "message": "invalid policy"}]
    if policy.get("requireFresh") is True and effective["freshness"] != "fresh":
        errors.append({"code": "E_POLICY_FRESHNESS", "message": "not fresh"})
    if policy.get("requireEvidence") and EVIDENCE_RANK.get(effective["evidence"], -1) < EVIDENCE_RANK.get(policy["requireEvidence"], 99):
        errors.append({"code": "E_POLICY_EVIDENCE", "message": "evidence below required"})
    if policy.get("requireIndependence") and effective["independence"] not in policy["requireIndependence"]:
        errors.append({"code": "E_POLICY_INDEPENDENCE", "message": "independence not allowed"})
    if policy.get("maxAgeSeconds") is not None and effective["ageSeconds"] > policy["maxAgeSeconds"]:
        errors.append({"code": "E_POLICY_AGE", "message": "certificate too old"})
    if policy.get("requireNoContradictions") is True and effective["contradictions"]:
        errors.append({"code": "E_POLICY_CONTRADICTION", "message": "contradictions present"})
    if policy.get("requireNoCounterEvidence") is True and (effective.get("openCounterEvidence", 0) + effective.get("acceptedCounterEvidence", 0)) > 0:
        errors.append({"code": "E_POLICY_COUNTEREVIDENCE", "message": "open/accepted counter-evidence present"})
    props = {c.get("property") for c in cert.get("claims", [])}
    for req in policy.get("requireClaims") or []:
        if req not in props:
            errors.append({"code": "E_POLICY_CLAIM", "message": f"required claim missing: {req}"})
    def subset(exp, act):
        if isinstance(exp, list):
            return isinstance(act, list) and len(exp) == len(act) and all(subset(a, b) for a, b in zip(exp, act))
        if is_obj(exp):
            return is_obj(act) and all(k in act and subset(v, act[k]) for k, v in exp.items())
        return exp == act
    for prop, expected in (policy.get("requireFacts") or {}).items():
        ms = [c for c in cert.get("claims", []) if c.get("property") == prop]
        if not ms:
            errors.append({"code": "E_POLICY_FACT", "message": f"facts claim missing: {prop}"})
        for c in ms:
            if not subset(expected, c.get("facts") or {}):
                errors.append({"code": "E_POLICY_FACT", "message": f"claim {prop} facts do not satisfy required subset"})
    return errors


def verify_bundle(bundle_dir: str, public_key: str, trust_keys: dict, now: str | None = None, policy: dict | None = None, revocations=None, revocation_key: str | None = None, revocation_max_age=None, counter_evidence=None, counter_resolutions=None) -> dict:
    errors = []; checks = {"format": False, "signature": False, "evidence": False, "claims": False, "assurance": False, "freshness": None, "policy": None, "revocations": None, "counterEvidence": None}
    root = Path(bundle_dir)
    cert = json.loads((root / "certificate.json").read_text(encoding="utf-8"))
    if not is_obj(cert) or cert.get("format") != CERT_FORMAT or cert.get("version") != 1:
        errors.append({"code": "E_FORMAT", "message": "unsupported certificate format"})
        return {"ok": False, "checks": checks, "errors": errors, "verifier": "python"}
    checks["format"] = True
    unsigned = {k: v for k, v in cert.items() if k != "signature"}
    cert_digest = sha256_hex(canonical(unsigned))
    sig = cert.get("signature")
    if not is_obj(sig) or sig.get("alg") != "Ed25519" or sig.get("publicKey") != public_key:
        errors.append({"code": "E_SIGNATURE", "message": "signature block malformed or key mismatch"})
    elif not sig_ok(public_key, canonical(unsigned), sig.get("value", "")):
        errors.append({"code": "E_SIGNATURE", "message": "certificate signature invalid"})
    else:
        checks["signature"] = True
    evidence = cert.get("evidence") if isinstance(cert.get("evidence"), list) else []
    claims = cert.get("claims") if isinstance(cert.get("claims"), list) else []
    evidence_ok = True; claims_ok = True
    grades = []; evidence_bytes = {}
    for i, e in enumerate(evidence):
        if not is_obj(e) or not isinstance(e.get("digest"), str) or not isinstance(e.get("adapter"), str):
            errors.append({"code": "E_EVIDENCE", "message": f"evidence {i + 1} malformed"}); evidence_ok = False; claims_ok = False; continue
        f = root / "evidence" / (e["digest"] + ".json")
        if not f.exists():
            errors.append({"code": "E_EVIDENCE", "message": f"missing evidence {e['digest']}"}); evidence_ok = False; claims_ok = False; continue
        b = f.read_bytes(); evidence_bytes[e["digest"]] = b
        if sha256_hex(b) != e["digest"] or e.get("bytes") != len(b):
            errors.append({"code": "E_EVIDENCE", "message": f"evidence digest/size mismatch {e['digest']}"}); evidence_ok = False; claims_ok = False; continue
        try:
            art = json.loads(b.decode("utf-8"))
        except Exception:
            art = None
        try:
            if e["adapter"] == "generic":
                mt = "application/json" if art is not None else "application/octet-stream"
                prop, facts, grade = analyze_generic(art, e["digest"], trust_keys.get("generic"), mt)
                facts["bytes"] = len(b)
            elif e["adapter"] in ADAPTERS:
                if art is None:
                    raise ValueError("evidence is not valid JSON")
                prop, facts, grade = ADAPTERS[e["adapter"]](art, e["digest"], trust_keys.get(e["adapter"]))
            else:
                raise ValueError(f"unknown adapter: {e['adapter']}")
            grades.append(grade)
            # find the certificate claim for this evidence + property
            matches = [c for c in claims if isinstance(c, dict) and c.get("evidence") == e["digest"] and c.get("property") == prop]
            if len(matches) != 1:
                raise ValueError(f"cannot map claim for evidence {e['digest']} / {prop}")
            c = matches[0]
            if c.get("assurance") != grade:
                errors.append({"code": "E_ASSURANCE", "message": f"claim {prop} assurance {c.get('assurance')} != recomputed {grade}"}); claims_ok = False
            if canonical(c.get("facts")) != canonical(facts):
                errors.append({"code": "E_CLAIMS", "message": f"claim {prop} facts do not match recomputed facts"}); claims_ok = False
        except Exception as exc:
            errors.append({"code": "E_EVIDENCE", "message": f"evidence {e['digest']} failed {e['adapter']}: {exc}"}); evidence_ok = False; claims_ok = False
    checks["evidence"] = evidence_ok; checks["claims"] = claims_ok
    computed_evidence = "E0"
    if grades:
        computed_evidence = min(grades, key=lambda g: EVIDENCE_RANK[g])
    claimed = cert.get("assurance") if is_obj(cert.get("assurance")) else {}
    claimed_ev = claimed.get("evidence")
    assurance_ok = bool(claimed_ev in EVIDENCE_RANK and evidence_ok and EVIDENCE_RANK[claimed_ev] <= EVIDENCE_RANK.get(computed_evidence, -1))
    if not assurance_ok:
        errors.append({"code": "E_ASSURANCE", "message": f"claimed evidence {claimed_ev} not derivable (computed {computed_evidence})"})
    checks["assurance"] = assurance_ok
    # graph relations (cycles/refs only; contradiction policy)
    relations = cert.get("relations", []) if isinstance(cert.get("relations", []), list) else []
    ids = {c.get("id") for c in claims if isinstance(c, dict)}
    contradictions = []
    for r in relations:
        if not is_obj(r) or r.get("from") not in ids or r.get("to") not in ids or r.get("type") not in ("supports", "contradicts", "derived-from", "supersedes") or r.get("from") == r.get("to"):
            errors.append({"code": "E_GRAPH_FORMAT", "message": "invalid relation"}); claims_ok = False
        elif r.get("type") == "contradicts":
            contradictions.append(r)
    if relations:
        adj = {i: [] for i in ids}
        for r in relations:
            if is_obj(r) and r.get("from") in ids and r.get("to") in ids:
                adj[r["from"]].append(r["to"])
        color = {}
        def dfs(u):
            color[u] = 1
            for v in adj[u]:
                if color.get(v) == 1:
                    return True
                if color.get(v) is None and dfs(v):
                    return True
            color[u] = 2
            return False
        for i in ids:
            if color.get(i) is None and dfs(i):
                errors.append({"code": "E_GRAPH_CYCLE", "message": "cycle in relations"}); break
    now_dt = parse_time(now) if now else datetime.now(timezone.utc)
    try:
        issued = parse_time(cert.get("issuedAt")); until = parse_time(cert.get("validUntil"))
    except Exception as exc:
        errors.append({"code": "E_TIME", "message": f"invalid timestamps: {exc}"}); issued = now_dt; until = now_dt
    age = max(0.0, (now_dt - issued).total_seconds())
    freshness = "fresh"
    if now_dt > until:
        freshness = "stale"; errors.append({"code": "E_STALE", "message": "certificate expired"})
    if now_dt < issued:
        freshness = "unknown"; errors.append({"code": "E_NOT_YET_VALID", "message": "certificate not yet valid"})
    checks["freshness"] = freshness
    indep = (claimed.get("independence") or {}).get("level", "unknown") if is_obj(claimed.get("independence")) else "unknown"
    effective = {"evidence": computed_evidence, "freshness": freshness, "independence": indep, "ageSeconds": age, "contradictions": contradictions}
    # optional revocation list (authenticated + freshness)
    if revocations is not None:
        rerrs, entries = verify_revocation_list_py(revocations, revocation_key or "", now_iso=now, max_age=revocation_max_age)
        if rerrs:
            for e in rerrs:
                errors.append(e)
            checks["revocations"] = "invalid"
        else:
            hit = next((e for e in (entries or []) if e.get("certificateDigest") == cert_digest), None)
            if hit:
                errors.append({"code": "E_REVOKED", "message": f"certificate revoked: {hit.get('reason')} ({hit.get('revokedAt')})"})
                checks["revocations"] = "revoked"
            else:
                checks["revocations"] = "not-revoked"
    # optional signed counter-evidence + resolutions
    counter_results = []
    for item in counter_evidence or []:
        reb = item.get("rebuttal"); ckey = item.get("publicKey")
        cerrs = _verify_counter_binding(reb, cert, cert_digest, ckey or "")
        for e in cerrs:
            errors.append({"code": "E_COUNTEREVIDENCE_BINDING", "message": e})
        status = "open"; resolution_info = None
        if not cerrs:
            matching = []
            for ritem in counter_resolutions or []:
                rr = _verify_resolution_binding(ritem.get("resolution"), reb, cert, cert_digest, ritem.get("publicKey") or "")
                if not rr:
                    matching.append(ritem["resolution"])
                else:
                    for e in rr:
                        errors.append({"code": "E_COUNTEREVIDENCE_RESOLUTION_BINDING", "message": e})
            if matching:
                decisions = {m.get("decision") for m in matching}
                if len(decisions) > 1:
                    errors.append({"code": "E_COUNTEREVIDENCE_RESOLUTION_CONFLICT", "message": "conflicting resolutions"})
                resolution_info = matching[0]; status = resolution_info.get("decision")
            if status == "open":
                errors.append({"code": "E_COUNTEREVIDENCE_OPEN", "message": f"open counter-evidence against claim {reb.get('claimId')}"})
            elif status == "accepted":
                errors.append({"code": "E_COUNTEREVIDENCE_ACCEPTED", "message": f"counter-evidence accepted for claim {reb.get('claimId')}"})
        counter_results.append({"claimId": (reb or {}).get("claimId"), "status": status, "ok": not cerrs, "resolution": resolution_info})
    if counter_evidence:
        checks["counterEvidence"] = counter_results
    effective["openCounterEvidence"] = sum(1 for r in counter_results if r.get("ok") and r.get("status") == "open")
    effective["acceptedCounterEvidence"] = sum(1 for r in counter_results if r.get("ok") and r.get("status") == "accepted")
    effective["resolvedCounterEvidence"] = sum(1 for r in counter_results if r.get("ok") and r.get("status") == "rejected")
    effective["disputed"] = bool(contradictions) or effective["openCounterEvidence"] > 0 or effective["acceptedCounterEvidence"] > 0
    policy_result = None
    if policy:
        perrs = policy_check(policy, cert, effective)
        for e in perrs:
            errors.append(e)
        policy_result = {"name": policy.get("name"), "ok": len(perrs) == 0, "errors": perrs}
        checks["policy"] = policy_result["ok"]
    return {"ok": len(errors) == 0, "checks": checks, "errors": errors, "effective": effective, "policyResult": policy_result, "certificateDigest": cert_digest, "verifier": "python"}


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Evidweft Python verifier (stdlib only)")
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--public-key", required=True)
    ap.add_argument("--trust-key", action="append", default=[])
    ap.add_argument("--revocations")
    ap.add_argument("--revocation-key")
    ap.add_argument("--revocation-max-age", type=float)
    ap.add_argument("--counter-evidence", action="append", default=[])
    ap.add_argument("--counter-key")
    ap.add_argument("--counter-resolution", action="append", default=[])
    ap.add_argument("--resolution-key")
    ap.add_argument("--policy")
    ap.add_argument("--now")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    trust_keys = {}
    for spec in args.trust_key:
        if "=" not in spec:
            print("--trust-key must be <adapter>=<pub.json>", file=sys.stderr); return 2
        a, p = spec.split("=", 1)
        trust_keys[a] = load_pub(p)
    policy = json.loads(Path(args.policy).read_text(encoding="utf-8")) if args.policy else None
    revocations = json.loads(Path(args.revocations).read_text(encoding="utf-8")) if args.revocations else None
    rev_key = load_pub(args.revocation_key)["publicKey"] if args.revocation_key else None
    counter_evidence = []
    if args.counter_evidence:
        if not args.counter_key:
            print("--counter-key is required with --counter-evidence", file=sys.stderr); return 2
        ckey = load_pub(args.counter_key)["publicKey"]
        counter_evidence = [{"rebuttal": json.loads(Path(f).read_text(encoding="utf-8")), "publicKey": ckey} for f in args.counter_evidence]
    counter_resolutions = []
    if args.counter_resolution:
        if not args.resolution_key:
            print("--resolution-key is required with --counter-resolution", file=sys.stderr); return 2
        rkey = load_pub(args.resolution_key)["publicKey"]
        counter_resolutions = [{"resolution": json.loads(Path(f).read_text(encoding="utf-8")), "publicKey": rkey} for f in args.counter_resolution]
    res = verify_bundle(args.bundle, load_pub(args.public_key)["publicKey"], trust_keys, args.now, policy, revocations=revocations, revocation_key=rev_key, revocation_max_age=args.revocation_max_age, counter_evidence=counter_evidence, counter_resolutions=counter_resolutions)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(("VERIFIED" if res["ok"] else "REJECTED") + f" — python verifier · evidence {res.get('effective', {}).get('evidence')} · freshness {res.get('effective', {}).get('freshness')}" + (f" · policy {'PASS' if res['policyResult']['ok'] else 'FAIL'}" if res.get("policyResult") else ""))
        for k, v in res["checks"].items():
            print(f"  {k}: {v}")
        for e in res["errors"]:
            print(f"  - {e['code']}: {e['message']}")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
