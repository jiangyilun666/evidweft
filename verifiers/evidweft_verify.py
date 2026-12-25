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


ADAPTERS = {
    "trustgate": analyze_trustgate, "mcp-audit": analyze_mcp_audit,
    "agent-supply": analyze_agent_supply, "omni-guard": analyze_omni_guard, "agent-sandbox": analyze_agent_sandbox,
}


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


def verify_bundle(bundle_dir: str, public_key: str, trust_keys: dict, now: str | None = None, policy: dict | None = None) -> dict:
    errors = []; checks = {"format": False, "signature": False, "evidence": False, "claims": False, "assurance": False, "freshness": None, "policy": None}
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
            elif e["adapter"] == "omni-receipt":
                raise ValueError("omni-receipt adapter is not supported by the Python verifier; use the Node verifier")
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
    policy_result = None
    if policy:
        perrs = policy_check(policy, cert, effective)
        for e in perrs:
            errors.append(e)
        policy_result = {"name": policy.get("name"), "ok": len(perrs) == 0, "errors": perrs}
        checks["policy"] = policy_result["ok"]
    return {"ok": len(errors) == 0, "checks": checks, "errors": errors, "effective": effective, "policyResult": policy_result, "certificateDigest": cert_digest, "verifier": "python"}


def main() -> int:
    ap = argparse.ArgumentParser(description="Evidweft Python verifier (stdlib only)")
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--public-key", required=True)
    ap.add_argument("--trust-key", action="append", default=[])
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
    res = verify_bundle(args.bundle, load_pub(args.public_key)["publicKey"], trust_keys, args.now, policy)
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
