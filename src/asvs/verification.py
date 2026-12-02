"""Resolve reviewed declarative policies for bounded grey-box instruments.

Policy content stays untrusted data, never executable instructions or permission.
Each instrument validates its own closed case vocabulary; network/activity guards
remain authoritative. Resolution does not create an ASVS result.
"""
from __future__ import annotations

import json
import uuid

from src.asvs import owner, service
from src.asvs.models import ASVSAssessment, _thaw


METHODS = frozenset({"browser.policy", "authz.policy", "session.policy",
                     "auth.policy", "token.policy", "federation.policy", "injection.policy",
                     "browser.injection_policy"})


async def resolve_policy(session, run, method, params):
    """Return (policy, admitted reference), or reject before any target request.

    The supervisor already owns the run; this internal function has no public
    unauthenticated route. Owner submission/review uses the existing run ACLs.
    A work order must pin the inspected evidence checksum, not just its ID.
    """
    if method not in METHODS:
        service.reject("Unsupported policy verification method")
    try:
        assessment_id = uuid.UUID(str(params.get("assessment_id", "")))
        policy_id = str(uuid.UUID(str(params.get("policy_id", ""))))
    except ValueError:
        service.reject("An explicit assessment and inspected policy reference are required")
    assessment = await session.get(ASVSAssessment, assessment_id)
    if (assessment is None or assessment.mode != "greybox"
            or assessment.greybox_run_id != run.id):
        service.reject("Verification policy is outside this run/snapshot")
    if any(_thaw(getattr(assessment, key)) != value
           for key, value in service.run_context(run, "greybox").items()):
        service.reject("Run context changed since policy snapshot", 409)
    row = await owner.submission(session, assessment, policy_id)
    payload = _thaw(row.payload)
    if (payload.get("evidence_kind") != "policy"
            or payload.get("media_type") != "application/json"
            or payload.get("snapshot_sha256") != owner.snapshot_hash(assessment)):
        service.reject("Verification requires snapshot-bound JSON owner policy evidence")
    checksum = service.digest({key: value for key, value in payload.items()
                               if key not in ("sha256", "request_sha256")})
    if checksum != payload.get("sha256"):
        service.reject("Verification policy content checksum changed", 409)
    reference = await owner.resolve(session, assessment, policy_id, row.requirement_id)
    if reference["sha256"] != params.get("policy_sha256"):
        service.reject("Inspect and pin the current accepted policy checksum", 409)
    try:
        policy = json.loads(payload["text"])
    except (ValueError, TypeError, KeyError):
        service.reject("Verification policy must be valid redacted JSON")
    if (not isinstance(policy, dict)
            or policy.get("schema") != "vigilo.asvs.verification/1"
            or policy.get("method") != method
            or not isinstance(policy.get("cases"), list)
            or not 1 <= len(policy["cases"]) <= 40):
        service.reject("Unsupported verification policy schema, method or case count")
    return policy, {key: reference[key] for key in
                    ("assessment_id", "kind", "id", "sha256")}
