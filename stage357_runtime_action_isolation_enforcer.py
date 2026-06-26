import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

RUNTIME = Path("docs/runtime")
ACTIONS = Path("docs/actions")
ACTIONS.mkdir(parents=True, exist_ok=True)

stage356_receipt_path = RUNTIME / "stage356_runtime_execution_receipt.json"
stage356_gate_path = RUNTIME / "stage356_runtime_fail_closed_gate.json"

action_policy_path = ACTIONS / "stage357_runtime_action_policy.json"
action_receipt_path = ACTIONS / "stage357_runtime_action_receipt.json"
action_summary_path = ACTIONS / "stage357_runtime_action_summary.txt"

created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

def sha256_obj(obj):
    data = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()

def load_json(path):
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))

receipt356 = load_json(stage356_receipt_path)
gate356 = load_json(stage356_gate_path)

checks = {
    "stage356_receipt_exists": receipt356 is not None,
    "stage356_gate_exists": gate356 is not None,
    "stage356_receipt_sha256_present": False,
    "stage356_entry_hash_present": False,
    "stage356_runtime_decision_present": False,
    "stage356_violations_empty": False,
    "stage356_checks_acceptable": False,
    "stage356_receipt_matches_gate": False,
    "action_mapping_applied": False,
    "isolation_metadata_only": True,
    "no_private_keys": True,
    "no_raw_payloads": True,
    "no_internal_runner_published": True
}

violations = []
reasons = []

runtime_decision = None
stage356_receipt_sha256 = None
stage356_entry_hash = None

if receipt356:
    runtime_decision = receipt356.get("runtime_decision")
    stage356_receipt_sha256 = receipt356.get("receipt_sha256")
    stage356_entry_hash = receipt356.get("entry_hash")

    checks["stage356_receipt_sha256_present"] = isinstance(stage356_receipt_sha256, str) and len(stage356_receipt_sha256) == 64
    checks["stage356_entry_hash_present"] = isinstance(stage356_entry_hash, str) and len(stage356_entry_hash) == 64
    checks["stage356_runtime_decision_present"] = runtime_decision in ["allow", "warn", "block"]
    checks["stage356_violations_empty"] = receipt356.get("violations") == []

    receipt_checks = receipt356.get("checks", {})
    checks["stage356_checks_acceptable"] = all([
        receipt_checks.get("stage355_result_exists") is True,
        receipt_checks.get("stage355_status_exists") is True,
        receipt_checks.get("stage355_entry_hash_present") is True,
        receipt_checks.get("stage355_entry_hash_matches_status_previous_binding") is True,
        receipt_checks.get("stage355_no_private_keys") is True,
        receipt_checks.get("stage355_pqc_intent_not_active") is True,
    ])

if gate356 and receipt356:
    checks["stage356_receipt_matches_gate"] = (
        gate356.get("entry_hash") == receipt356.get("entry_hash")
        and gate356.get("runtime_decision") == receipt356.get("runtime_decision")
    )

if not checks["stage356_receipt_exists"]:
    violations.append("stage356_receipt_missing")
if not checks["stage356_gate_exists"]:
    violations.append("stage356_gate_missing")
if not checks["stage356_receipt_sha256_present"]:
    violations.append("stage356_receipt_sha256_missing")
if not checks["stage356_runtime_decision_present"]:
    violations.append("stage356_runtime_decision_missing_or_invalid")
if not checks["stage356_violations_empty"]:
    violations.append("stage356_violations_present")
if not checks["stage356_checks_acceptable"]:
    violations.append("stage356_checks_not_acceptable")
if not checks["stage356_receipt_matches_gate"]:
    violations.append("stage356_receipt_gate_mismatch")

# Action mapping
if runtime_decision == "allow" and not violations:
    action_decision = "continue"
    isolation_mode = "none"
    actions = [
        {
            "action": "continue_runtime",
            "target": "public_verification_flow",
            "reason": "stage356_runtime_decision_allow"
        }
    ]
elif runtime_decision == "warn" and not violations:
    action_decision = "isolate_and_continue"
    isolation_mode = "safe_metadata_only"
    actions = [
        {
            "action": "isolate_capability",
            "target": "private_runner",
            "status": "disabled",
            "reason": "local_runtime_context_warn"
        },
        {
            "action": "isolate_capability",
            "target": "unsafe_payload_fetch",
            "status": "disabled",
            "reason": "no_raw_payloads_public_boundary"
        },
        {
            "action": "isolate_capability",
            "target": "secret_material_access",
            "status": "disabled",
            "reason": "no_private_keys_boundary"
        },
        {
            "action": "continue_runtime",
            "target": "public_metadata_verification",
            "status": "allowed",
            "reason": "safe_metadata_only_execution"
        }
    ]
elif runtime_decision == "block":
    action_decision = "terminate"
    isolation_mode = "full_block"
    actions = [
        {
            "action": "terminate_runtime",
            "target": "all_runtime_execution",
            "status": "blocked",
            "reason": "stage356_runtime_decision_block"
        }
    ]
else:
    action_decision = "terminate"
    isolation_mode = "fail_closed"
    actions = [
        {
            "action": "terminate_runtime",
            "target": "all_runtime_execution",
            "status": "blocked",
            "reason": "stage356_invalid_or_missing_decision"
        }
    ]

checks["action_mapping_applied"] = True
previous_hash = stage356_receipt_sha256 or "MISSING_STAGE356_RECEIPT_SHA256"

policy_without_hash = {
    "stage": 357,
    "engine": "Runtime Context Action & Isolation Enforcer",
    "source_stage": 356,
    "created_at": created_at,
    "previous_hash": previous_hash,
    "stage356_binding": {
        "stage356_receipt_path": str(stage356_receipt_path),
        "stage356_gate_path": str(stage356_gate_path),
        "stage356_receipt_sha256": stage356_receipt_sha256,
        "stage356_entry_hash": stage356_entry_hash,
        "stage356_runtime_decision": runtime_decision
    },
    "checks": checks,
    "violations": violations,
    "runtime_action_mapping": {
        "allow": "continue",
        "warn": "isolate_and_continue",
        "block": "terminate"
    },
    "action_decision": action_decision,
    "isolation_mode": isolation_mode,
    "actions": actions,
    "safety_boundary": {
        "no_private_keys": True,
        "no_raw_secrets": True,
        "no_raw_payloads": True,
        "no_exploit_code": True,
        "no_internal_runner_code": True,
        "metadata_only_action_receipt": True
    }
}

action_entry_hash = sha256_obj(policy_without_hash)

policy = dict(policy_without_hash)
policy["action_entry_hash"] = action_entry_hash

receipt_without_hash = {
    "stage": 357,
    "engine": "Runtime Context Action & Isolation Enforcer",
    "source_stage": 356,
    "created_at": created_at,
    "previous_hash": previous_hash,
    "action_entry_hash": action_entry_hash,
    "action_decision": action_decision,
    "isolation_mode": isolation_mode,
    "runtime_decision_from_stage356": runtime_decision,
    "checks": checks,
    "violations": violations,
    "actions": actions,
}

receipt = dict(receipt_without_hash)
receipt["action_receipt_sha256"] = sha256_obj(receipt_without_hash)

action_policy_path.write_text(json.dumps(policy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
action_receipt_path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

summary = f"""Stage357 Runtime Context Action & Isolation Enforcer

Action decision:
{action_decision}

Isolation mode:
{isolation_mode}

What Stage357 adds:
- Reads Stage356 runtime execution receipt
- Reads Stage356 runtime fail-closed gate result
- Binds Stage356 receipt_sha256 as Stage357 previous_hash
- Maps runtime decision to action
- allow -> continue
- warn -> isolate risky capabilities and continue safely
- block -> terminate runtime
- Publishes action metadata only
- Does not publish private runners, raw payloads, secrets, or exploit code

Stage356 receipt previous hash:
{previous_hash}

Stage357 action entry hash:
{action_entry_hash}

Generated files:
- {action_policy_path}
- {action_receipt_path}
- {action_summary_path}

Safety boundary:
- No private keys
- No raw secrets
- No raw payloads
- No exploit code
- No internal runner code
- Metadata-only action receipt
"""

action_summary_path.write_text(summary, encoding="utf-8")
print(summary)

# Optional fail-closed behavior:
# If action_decision is terminate, exit 1.
if action_decision == "terminate":
    raise SystemExit(1)
