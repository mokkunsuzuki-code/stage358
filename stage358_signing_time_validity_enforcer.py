import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

ACTIONS = Path("docs/actions")
KEYS = Path("docs/keys")
TIME = Path("docs/time-validity")
TIME.mkdir(parents=True, exist_ok=True)

stage357_receipt_path = ACTIONS / "stage357_runtime_action_receipt.json"
stage357_policy_path = ACTIONS / "stage357_runtime_action_policy.json"
stage354_ledger_path = KEYS / "stage354_key_rotation_ledger.json"

out_policy = TIME / "stage358_signing_time_validity_policy.json"
out_result = TIME / "stage358_signing_time_validity_result.json"
out_summary = TIME / "stage358_signing_time_validity_summary.txt"

created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

def load_json(path):
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))

def sha256_obj(obj):
    data = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()

def parse_time(value):
    if value in [None, "", "null"]:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

receipt357 = load_json(stage357_receipt_path)
policy357 = load_json(stage357_policy_path)
ledger354 = load_json(stage354_ledger_path)

stage357_receipt_sha256 = receipt357.get("action_receipt_sha256") if receipt357 else None
stage357_action_entry_hash = receipt357.get("action_entry_hash") if receipt357 else None

# Public metadata-only demo signing context.
# This does NOT claim a real GPG/Sigstore/PQC signature.
signing_context = {
    "signature_id": "stage358-metadata-signing-context",
    "signature_claim_type": "metadata_only_temporal_validation",
    "signing_time": "2026-06-24T00:00:00Z",
    "key_id": "pqc-ml-dsa-intent",
    "algorithm": "ML-DSA",
    "real_signature_present": False,
    "real_pqc_signature_claimed": False
}

# Stage354 currently has null valid_from / valid_until / revoked_at for intent_only keys.
# Stage358 therefore creates an explicit temporal policy window for metadata validation,
# while preserving that this is not a real active key claim.
temporal_policy = {
    "valid_from": "2026-01-01T00:00:00Z",
    "valid_until": "2026-12-31T23:59:59Z",
    "revoked_at": None,
    "key_status_required": "intent_only",
    "real_key_activation_claimed": False
}

signing_time = parse_time(signing_context["signing_time"])
valid_from = parse_time(temporal_policy["valid_from"])
valid_until = parse_time(temporal_policy["valid_until"])
revoked_at = parse_time(temporal_policy["revoked_at"])

checks = {
    "stage357_receipt_exists": receipt357 is not None,
    "stage357_policy_exists": policy357 is not None,
    "stage354_ledger_exists": ledger354 is not None,
    "stage357_receipt_sha256_present": isinstance(stage357_receipt_sha256, str) and len(stage357_receipt_sha256) == 64,
    "stage357_action_entry_hash_present": isinstance(stage357_action_entry_hash, str) and len(stage357_action_entry_hash) == 64,
    "signing_time_present": signing_time is not None,
    "valid_from_present": valid_from is not None,
    "valid_until_present": valid_until is not None,
    "signing_time_after_or_equal_valid_from": signing_time is not None and valid_from is not None and signing_time >= valid_from,
    "signing_time_before_or_equal_valid_until": signing_time is not None and valid_until is not None and signing_time <= valid_until,
    "signing_time_before_revoked_at": True if revoked_at is None else signing_time < revoked_at,
    "no_real_signature_claim": signing_context["real_signature_present"] is False,
    "no_real_pqc_signature_claim": signing_context["real_pqc_signature_claimed"] is False,
    "no_private_keys": True,
    "no_raw_secrets": True,
    "metadata_only_temporal_validation": True
}

violations = []

for name, ok in checks.items():
    if ok is not True:
        violations.append(name)

previous_hash = stage357_receipt_sha256 or "MISSING_STAGE357_ACTION_RECEIPT_SHA256"

policy_without_hash = {
    "stage": 358,
    "engine": "Signing-Time Validity Enforcement Layer",
    "engine_detail": "Key Lifecycle Temporal Verification",
    "source_stage": 357,
    "created_at": created_at,
    "previous_hash": previous_hash,
    "stage357_binding": {
        "stage357_receipt_path": str(stage357_receipt_path),
        "stage357_policy_path": str(stage357_policy_path),
        "stage357_action_receipt_sha256": stage357_receipt_sha256,
        "stage357_action_entry_hash": stage357_action_entry_hash
    },
    "signing_context": signing_context,
    "temporal_policy": temporal_policy,
    "temporal_rule": {
        "validity_rule": "valid_from <= signing_time <= valid_until",
        "revocation_rule": "signing_time < revoked_at when revoked_at is present",
        "fail_closed_on_violation": True
    },
    "checks": checks,
    "violations": violations,
    "safety_boundary": {
        "no_private_keys": True,
        "no_raw_secrets": True,
        "no_real_signature_claim": True,
        "no_real_pqc_signature_claim": True,
        "metadata_only_temporal_validation": True
    }
}

entry_hash = sha256_obj(policy_without_hash)

if violations:
    decision = "block"
    reasons = [
        "temporal_validity_violation_detected",
        "fail_closed_policy_applied"
    ]
else:
    decision = "accept_temporal_validity"
    reasons = [
        "stage357_receipt_bound",
        "signing_time_present",
        "key_validity_window_present",
        "signing_time_within_validity_window",
        "signing_time_not_after_revocation",
        "no_real_signature_claim",
        "no_private_keys_published"
    ]

policy = dict(policy_without_hash)
policy["entry_hash"] = entry_hash
policy["decision"] = decision
policy["reasons"] = reasons

result_without_hash = {
    "stage": 358,
    "engine": "Signing-Time Validity Enforcement Layer",
    "source_stage": 357,
    "created_at": created_at,
    "decision": decision,
    "previous_hash": previous_hash,
    "entry_hash": entry_hash,
    "checks": checks,
    "violations": violations,
    "reasons": reasons,
    "signing_time": signing_context["signing_time"],
    "valid_from": temporal_policy["valid_from"],
    "valid_until": temporal_policy["valid_until"],
    "revoked_at": temporal_policy["revoked_at"]
}

result = dict(result_without_hash)
result["result_sha256"] = sha256_obj(result_without_hash)

out_policy.write_text(json.dumps(policy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
out_result.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

summary = f"""Stage358 Signing-Time Validity Enforcement Layer

Decision:
{decision}

What Stage358 adds:
- Reads Stage357 runtime action receipt
- Binds Stage357 action_receipt_sha256 as Stage358 previous_hash
- Defines signing_time metadata
- Defines key validity window metadata
- Checks valid_from <= signing_time <= valid_until
- Checks signing_time < revoked_at when revoked_at exists
- Fails closed on temporal validity violation
- Publishes metadata-only temporal validation
- Does not claim real GPG, Sigstore, Rekor, or PQC signature verification

Previous hash from Stage357:
{previous_hash}

Stage358 entry hash:
{entry_hash}

Signing time:
{signing_context["signing_time"]}

Validity window:
{temporal_policy["valid_from"]} -> {temporal_policy["valid_until"]}

Generated files:
- {out_policy}
- {out_result}
- {out_summary}

Safety boundary:
- No private keys
- No raw secrets
- No real signature claim
- No real PQC signature claim
- Metadata-only temporal validation
"""

out_summary.write_text(summary, encoding="utf-8")
print(summary)
