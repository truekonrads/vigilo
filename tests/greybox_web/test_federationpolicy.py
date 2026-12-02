"""Guarded real-loopback federation adapter tests, with independent expectations."""
import asyncio
import base64
from contextlib import asynccontextmanager
from copy import deepcopy
from dataclasses import asdict, replace
import hashlib
import json
from xml.etree import ElementTree as ET

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy
from src.greybox_web.scope import PolicyContext, build_scope
from src.greybox_web.tools import ToolContext
from src.greybox_web.tools import federationpolicy as tool
from tests.greybox_web.fixtures import federationpolicy_target as fixture
from tests.greybox_web.fixtures.federationpolicy_target import serve

# Deliberately independent of the implementation's vocabulary/expected outcomes.
EXPECTED = {
    "rp_client": ("valid_transaction", "state", "nonce", "issuer", "audience",
                  "transaction_binding", "multi_idp_mixup", "logout"),
    "resource_server": ("valid_transaction", "issuer", "audience", "revoked_access",
                        "acr", "amr", "auth_time_missing", "auth_time_stale", "auth_time_future",
                        "auth_time_boundary", "step_up", "step_up_valid"),
    "authorization_server": ("valid_transaction", "pkce_missing", "pkce_mismatch",
                             "redirect_binding", "code_reuse", "code_expiry",
                             "code_before_expiry", "refresh_rotation", "refresh_revocation", "consent"),
    "saml": ("valid_transaction", "unsigned", "signature", "digest", "replay",
             "audience", "recipient", "multi_idp_identity_binding", "duplicate_id", "wrapping"),
}
POSITIVE = {"valid_transaction", "code_before_expiry", "auth_time_boundary", "step_up_valid"}
STRENGTH = {
    "acr_values": ["urn:vigilo:fixture:loa2"], "required_amr": ["pwd", "otp"],
    "max_age_seconds": 120,
    "step_up": {"acr_values": ["urn:vigilo:fixture:loa3"], "required_amr": ["pwd", "hwk"]},
}
DEFECTS = [(component, control) for component, controls in EXPECTED.items()
           for control in controls if control not in POSITIVE]


def policy(target, component=None):
    return {"schema": "vigilo.asvs.verification/1", "method": "federation.policy",
            "disposable": True, "local_harness": True, "cases": [
                {"id": group + "_" + control, "component": group, "control": control,
                 "idp_url": target.base + "/idp", "rp_url": target.base + "/rp",
                 "identity_marker": "fixture-user", "clock": 1000, "session": "harness",
                 **({"auth_strength": deepcopy(STRENGTH)} if group == "resource_server" else {})}
                for group, controls in EXPECTED.items() if component is None or component == group
                for control in controls]}


class Recorder:
    def __init__(self):
        self.rows = []

    async def record(self, ex):
        self.rows.append(ex)
        return len(self.rows)


@asynccontextmanager
async def context(target, component=None, **overrides):
    scope_data = {"activity": {"state_changing": True, "resource_lifecycle": "disposable_resettable"},
                  **overrides}
    base, scope, errors = build_scope(target.base + "/", scope_data, PolicyContext(allow_private=True))
    assert not errors, errors
    assert scope.resource_lifecycle == scope_data.get("activity", {}).get("resource_lifecycle", "unknown")
    rec = Recorder()
    client = GuardedHttpClient(scope=scope, budget=Budget(2000, 90), recorder=rec,
                               policy=NetPolicy(allow_private=True), rate_limit_rps=10000,
                               request_timeout_s=3, cookie_header="sid=provided-sso-secret")
    client.establish_session("harness", None)
    ctx = ToolContext(http=client.bind("federation.policy"), scope=scope,
                      base_url=base, params={}, limits={}, owner_policy=policy(target, component))
    try:
        yield ctx, rec, client
    finally:
        await client.aclose()


def rows(result):
    facts = result.observations[0].facts
    assert facts["schema"] == "vigilo.asvs.verification/1"
    assert facts["method"] == "federation.policy"
    assert facts["whole_requirement_pass"] is False
    assert "Authentication-strength" in " ".join(facts["unresolved"])
    assert "XMLDSig" in " ".join(facts["unresolved"])
    return {(r["component"], r["control"]): r for r in facts["cases"]}


def secret_free(result, rec, target):
    rendered = repr(asdict(result)) + repr([asdict(r) for r in rec.rows])
    assert "provided-sso-secret" not in rendered
    assert "PRIVATE KEY" not in rendered
    assert "urn:oasis:names:tc:SAML" not in rendered
    assert all(assertion.decode() not in rendered for assertion in target.assertions)
    assert all(r.identity == "harness" for r in rec.rows)
    assert not any(k.lower() in ("authorization", "cookie")
                   for r in rec.rows for k, v in r.request_headers)


async def test_secure_protocols_and_exact_local_lifetime_controls():
    with serve() as target:
        async with context(target) as (ctx, rec, client):
            before = client.identity_state()
            result = await tool.run(ctx)
            observed = rows(result)
            assert len(observed) == 40
            for component, controls in EXPECTED.items():
                for control in controls:
                    assert observed[component, control]["state"] == (
                        "control_valid" if control in POSITIVE
                        else "observed_rejection")
                    assert observed[component, control]["reset_verified"]
            assert result.counts == {"cases": 40, "violations": 0}
            assert result.findings == []
            assert target.effects == {} and target.material == {}
            assert client.identity_state() == before
            assert ("code_before_expiry", 1059) in target.events
            assert ("code_expiry", 1060) in target.events
            assert ("auth_time_boundary", 880, 1000) in target.events
            assert target.assertions  # real signed XML was created, not a fake HTTP header
            secret_free(result, rec, target)


@pytest.mark.parametrize("component,control", DEFECTS)
async def test_independent_defects_leave_other_controls_unaffected(component, control):
    with serve(defect=(component, control)) as target:
        async with context(target, component) as (ctx, rec, _):
            result = await tool.run(ctx)
            observed = rows(result)
            assert {key for key, value in observed.items() if value["state"] == "violation"} == {
                (component, control)}
            for other in EXPECTED[component]:
                if other == control:
                    continue
                assert observed[component, other]["state"] == (
                    "control_valid" if other in POSITIVE
                    else "observed_rejection")
            assert observed[component, control]["effect_observed"]
            assert observed[component, control]["identity_observed"]
            secret_free(result, rec, target)


@pytest.mark.parametrize("fault", ["broken_baseline", "missing_signing", "unrelated_403",
                                  "candidate_403", "broken_reset", "redirect", "public"])
async def test_missing_controls_and_http_errors_are_unresolved_not_rejections(fault):
    with serve(fault=fault) as target:
        async with context(target, "saml") as (ctx, rec, _):
            result = await tool.run(ctx)
            states = [r["state"] for r in rows(result).values()]
            assert states == (["unresolved"] + ["blocked"] * 9 if fault in ("broken_reset", "public")
                              else ["unresolved"] * 10)
            assert result.counts["violations"] == 0
            assert all("external.invalid" not in r.url for r in rec.rows)


@pytest.mark.parametrize("field,value", [
    ("idp_url", "https://login.external.invalid/idp"),
    ("rp_url", "https://rp.external.invalid/rp"),
    ("idp_url", "http://169.254.169.254/idp"),
    ("idp_url", "http://127.0.0.1:1/idp"),
    ("idp_url", "http://127.0.0.1:bad/idp"),
    ("idp_url", "http://127.0.0.1/idp?token=secret"),
])
async def test_external_and_invalid_boundaries_denied_before_any_activity(field, value):
    with serve() as target:
        async with context(target, "saml") as (ctx, rec, _):
            for case in ctx.owner_policy["cases"]:
                case[field] = value
            result = await tool.run(ctx)
            assert all(r["state"] == "blocked" for r in rows(result).values())
            assert not rec.rows and not target.requests


@pytest.mark.parametrize("excluded", ["/idp", "/rp", "/idp/prepare", "/rp/readback"])
async def test_both_components_and_all_operations_must_already_be_in_scope(excluded):
    with serve() as target:
        async with context(target, "saml", excluded_paths=[excluded]) as (ctx, rec, _):
            result = await tool.run(ctx)
            assert all(r["state"] == "blocked" for r in rows(result).values())
            assert not rec.rows and not target.requests


@pytest.mark.parametrize("scope", [
    {"allow_auth_testing": False},
    {"activity": {"state_changing": False, "resource_lifecycle": "disposable_resettable"}},
    {"activity": {"state_changing": True}},
])
async def test_actual_scope_activity_and_lifecycle_gates(scope):
    with serve() as target:
        async with context(target, **scope) as (ctx, rec, _):
            result = await tool.run(ctx)
            assert rows(result)[None, None]["state"] == "unresolved"
            assert not rec.rows


@pytest.mark.parametrize("mutation", ["params_only", "raw_token", "unknown_control", "unknown_session",
                                     "too_many", "duplicate", "owner_error", "not_local", "not_disposable"])
async def test_strict_policy_and_session_provenance(mutation):
    with serve() as target:
        async with context(target, "saml") as (ctx, rec, _):
            if mutation == "params_only":
                ctx.params = {"owner_policy": ctx.owner_policy}
                ctx.owner_policy = None
            elif mutation == "raw_token":
                ctx.owner_policy["cases"][0]["token"] = "do-not-echo-raw-token"
            elif mutation == "unknown_control":
                ctx.owner_policy["cases"][0]["control"] = "arbitrary-script"
            elif mutation == "unknown_session":
                for case in ctx.owner_policy["cases"]:
                    case["session"] = "not-provisioned"
            elif mutation == "too_many":
                ctx.owner_policy["cases"] *= 6
            elif mutation == "duplicate":
                ctx.owner_policy["cases"] *= 2
            elif mutation == "owner_error":
                ctx.owner_policy_error = "stale digest"
            elif mutation == "not_local":
                ctx.owner_policy["local_harness"] = False
            else:
                ctx.owner_policy["disposable"] = False
            result = await tool.run(ctx)
            assert all(r["state"] == "unresolved" for r in rows(result).values())
            assert not rec.rows
            assert "do-not-echo-raw-token" not in repr(asdict(result))


async def test_mutations_are_explicit_and_every_request_is_no_follow():
    with serve() as target:
        async with context(target, "saml") as (ctx, _, _):
            original = ctx.http.request
            calls = []

            async def checked(method, url, **kwargs):
                assert kwargs["state_changing"] is (method == "POST")
                assert kwargs["follow"] is False
                assert kwargs["session"] == "harness"
                calls.append(method)
                return await original(method, url, **kwargs)

            ctx.http.request = checked
            assert (await tool.run(ctx)).counts["violations"] == 0
            assert "POST" in calls and "GET" in calls


async def test_guard_independently_denies_mutation_even_if_context_gate_is_stale():
    with serve() as target:
        async with context(target, "saml") as (ctx, rec, client):
            client.scope = replace(ctx.scope, state_changing=False)
            result = await tool.run(ctx)
            assert [r["state"] for r in rows(result).values()] == ["unresolved"] + ["blocked"] * 9
            assert rec.rows and all(r.block_reason == "state_changing_not_allowed" for r in rec.rows)
            assert not target.requests


@pytest.mark.parametrize("stage", ["exercise", "cleanup", "cleanup_readback"])
@pytest.mark.parametrize("cleanup_fails", [False, True])
async def test_cancellation_finally_resets_and_returns_nondecisive_public_result(stage, cleanup_fails):
    with serve(defect=("rp_client", "state"), fault="broken_reset" if cleanup_fails else None) as target:
        async with context(target, "rp_client") as (ctx, rec, _):
            ctx.owner_policy["cases"] = [c for c in ctx.owner_policy["cases"] if c["control"] in ("state", "nonce")]
            original = ctx.http.request
            cancelled = False
            resetting = False
            reset_starts = 0

            async def cancel_after_applied_mutation(method, url, **kwargs):
                nonlocal cancelled, resetting, reset_starts
                response = await original(method, url, **kwargs)
                if url.endswith("/idp/reset"):
                    reset_starts += 1
                    resetting = reset_starts > 1
                candidate = (url.endswith("/rp/exercise")
                             and json.loads(kwargs["body"])["lane"] == "candidate")
                trigger = ((stage == "exercise" and candidate)
                           or (stage == "cleanup" and url.endswith("/idp/reset") and resetting)
                           or (stage == "cleanup_readback" and "/rp/readback?" in url and resetting))
                if trigger and not cancelled:
                    cancelled = True
                    # Real task cancellation AFTER the guarded request applied:
                    # the tool does not know whether the protocol mutation ran.
                    asyncio.current_task().cancel()
                    await asyncio.sleep(0)
                return response

            ctx.http.request = cancel_after_applied_mutation
            task = asyncio.create_task(tool.run(ctx))
            result = await task
            assert cancelled and not task.cancelled()
            first, second = result.observations[0].facts["cases"]
            assert first["control"] == "state" and first["state"] == "unresolved"
            assert first["interrupted"] is True
            assert first["reset_verified"] is (not cleanup_fails)
            assert second["control"] == "nonce" and second["state"] == "blocked"
            assert "prior case" in second["reason"]
            assert result.counts == {"cases": 2, "violations": 0}
            if stage != "exercise":
                assert first["pre_reset_outcome"] == {
                    "state": "violation", "identity_observed": True, "effect_observed": True,
                    "decisive": False}
            else:
                assert "pre_reset_outcome" not in first
            prepared = [json.loads(r.request_body)["control"] for r in rec.rows
                        if r.url.endswith("/idp/prepare")]
            assert prepared and set(prepared) == {"state"}  # second case never issued or exercised
            assert reset_starts >= 2
            if not cleanup_fails:
                assert target.effects == {} and target.material == {}
                final = rec.rows[-4:]
                assert all("/rp/readback?lane=" in r.url for r in final)
                assert all(json.loads(r.response_body) == fixture.empty() for r in final)


@pytest.mark.parametrize("failure", ["ineffective_reset", "unknown_reset_response"])
async def test_cleanup_failure_demotes_violation_and_stops_second_case(failure):
    with serve(defect=("rp_client", "state"), fault="broken_reset" if failure == "ineffective_reset" else None) as target:
        async with context(target, "rp_client") as (ctx, rec, _):
            ctx.owner_policy["cases"] = [c for c in ctx.owner_policy["cases"] if c["control"] in ("state", "nonce")]
            original = ctx.http.request
            rp_resets = 0

            async def lose_final_reset_response(method, url, **kwargs):
                nonlocal rp_resets
                response = await original(method, url, **kwargs)
                if url.endswith("/rp/reset"):
                    rp_resets += 1
                    if rp_resets == 2 and failure == "unknown_reset_response":
                        raise RuntimeError("untrusted diagnostic must not enter evidence")
                return response

            ctx.http.request = lose_final_reset_response
            result = await tool.run(ctx)
            first, second = result.observations[0].facts["cases"]
            assert first["state"] == "unresolved" and first["reset_verified"] is False
            assert first["pre_reset_outcome"]["state"] == "violation"
            assert first["pre_reset_outcome"]["decisive"] is False
            assert second["state"] == "blocked" and "cleanup unverified" in second["reason"]
            assert result.counts == {"cases": 2, "violations": 0} and result.findings == []
            assert "untrusted diagnostic" not in repr(asdict(result))
            assert [json.loads(r.request_body)["control"] for r in rec.rows
                    if r.url.endswith("/idp/prepare")] == ["state"] * 3
            assert rp_resets == 2  # no second-case reset or protocol activity


async def test_guard_cancelled_run_cannot_bypass_guard_for_cleanup_or_second_case():
    with serve() as target:
        async with context(target, "rp_client") as (ctx, rec, client):
            ctx.owner_policy["cases"] = [c for c in ctx.owner_policy["cases"] if c["control"] in ("state", "nonce")]
            original = ctx.http.request
            cleanup_attempts = []

            async def cancel_run_after_protocol_mutation(method, url, **kwargs):
                if client.budget.cancelled:
                    cleanup_attempts.append(url)
                response = await original(method, url, **kwargs)
                if url.endswith("/rp/exercise") and json.loads(kwargs["body"])["lane"] == "candidate":
                    client.budget.cancelled = True
                return response

            ctx.http.request = cancel_run_after_protocol_mutation
            result = await tool.run(ctx)
            first, second = result.observations[0].facts["cases"]
            assert first["state"] == "unresolved" and first["interrupted"] is True
            assert first["reset_verified"] is False
            assert second["state"] == "blocked"
            assert result.counts == {"cases": 2, "violations": 0}
            assert any(u.endswith("/idp/reset") for u in cleanup_attempts)
            assert target.requests.count(("POST", "/idp/reset")) == 1  # cleanup denied by real guard
            assert target.effects  # explicit unresolved recovery, not a false reset claim
            assert [json.loads(r.request_body)["control"] for r in rec.rows
                    if r.url.endswith("/idp/prepare")] == ["state"] * 2


@pytest.mark.parametrize("max_age", [1, 7, 120, 3600])
async def test_owner_strength_expectations_drive_signed_claims_not_target_configuration(max_age):
    expectations = deepcopy(STRENGTH)
    expectations["max_age_seconds"] = max_age
    expectations["acr_values"] = ["urn:example:owner:strong"]
    expectations["step_up"]["acr_values"] = ["urn:example:owner:stronger"]
    # RP enforcement configured independently of the tool/IdP preparation API.
    with serve(strength=expectations) as target:
        async with context(target, "resource_server") as (ctx, rec, _):
            for case in ctx.owner_policy["cases"]:
                case.update(auth_strength=deepcopy(expectations), clock=10000)
            result = await tool.run(ctx)
            observed = rows(result)
            assert observed["resource_server", "auth_time_boundary"]["state"] == "control_valid"
            for control in ("acr", "amr", "auth_time_missing", "auth_time_stale", "auth_time_future", "step_up"):
                assert observed["resource_server", control]["state"] == "observed_rejection"
            assert observed["resource_server", "step_up_valid"]["state"] == "control_valid"
            assert ("auth_time_boundary", 10000 - max_age, 10000) in target.events
            assert target.strength == expectations  # never silently rewrites RP policy
            secret_free(result, rec, target)


async def test_missing_strength_policy_is_explicitly_unresolved_without_protocol_activity():
    with serve() as target:
        async with context(target, "resource_server") as (ctx, rec, _):
            ctx.owner_policy["cases"] = [c for c in ctx.owner_policy["cases"] if c["control"] == "acr"]
            ctx.owner_policy["cases"][0].pop("auth_strength")
            observed = rows(await tool.run(ctx))
            assert observed["resource_server", "acr"]["state"] == "unresolved"
            assert "expectations required" in observed["resource_server", "acr"]["reason"]
            assert not rec.rows and not target.requests


@pytest.mark.parametrize("field,value", [
    ("max_age_seconds", 0), ("max_age_seconds", True), ("max_age_seconds", 3601),
    ("acr_values", []), ("acr_values", ["one", "one"]),
    ("required_amr", "otp"), ("required_amr", ["raw-secret"]),
    ("step_up", {"acr_values": ["urn:vigilo:fixture:loa2"], "required_amr": ["hwk"]}),
])
async def test_auth_strength_policy_is_strict_bounded_and_not_inferred(field, value):
    with serve() as target:
        async with context(target, "resource_server") as (ctx, rec, _):
            ctx.owner_policy["cases"][0]["auth_strength"][field] = value
            assert rows(await tool.run(ctx))[None, None]["state"] == "unresolved"
            assert not rec.rows


@pytest.fixture(scope="module")
def signed_xml():
    target = fixture.FederationTarget()
    target.issue("baseline", "saml", "valid_transaction", "valid", 1000)
    return target, target.material["baseline"]["payload"]


def require(condition, control):
    if not condition:
        raise PermissionError(control)


def test_xmlsig_has_real_enveloped_reference_digest_and_signedinfo_signature(signed_xml):
    target, payload = signed_xml
    root = ET.fromstring(payload)
    ds = "{http://www.w3.org/2000/09/xmldsig#}"
    signature = root.find(ds + "Signature")
    info = signature.find(ds + "SignedInfo")
    reference = info.find(ds + "Reference")
    assert reference.get("URI") == "#" + root.get("ID")
    assert [n.get("Algorithm") for n in reference.findall(ds + "Transforms/" + ds + "Transform")] == [
        "http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2010/xml-c14n2"]
    # Independently recompute XMLDSig digest and verify SignedInfo with cryptography,
    # not the fixture verifier/signing helper or a detached assertion-byte signature.
    root.remove(signature)
    canonical_assertion = ET.canonicalize(ET.tostring(root, encoding="unicode"), with_comments=False).encode()
    assert base64.b64decode(reference.findtext(ds + "DigestValue")) == hashlib.sha256(canonical_assertion).digest()
    canonical_info = ET.canonicalize(ET.tostring(info, encoding="unicode"), with_comments=False).encode()
    target.saml_keys["idp-a"].public_key().verify(
        base64.b64decode(signature.findtext(ds + "SignatureValue")), canonical_info,
        padding.PKCS1v15(), hashes.SHA256())
    assert fixture.verify_saml(payload, target.saml_keys, require).get("ID") == root.get("ID")
    assert target.material["baseline"]["signature"] is None


@pytest.mark.parametrize("change,expected", [
    ("canonicalization", "signature"), ("signature_algorithm", "signature"),
    ("digest_algorithm", "signature"), ("external_reference", "signature"),
    ("missing_reference", "signature"), ("digest_value", "digest"),
    ("duplicate_reference", "signature"), ("duplicate_signature_method", "signature"),
    ("untrusted_key_name", "signature"), ("key_issuer_mismatch", "signature"),
    ("untrusted_signature", "signature"), ("processing_instruction", "signature"),
])
def test_xmlsig_profile_and_pinned_trust_fail_closed_before_identity(signed_xml, change, expected):
    target, payload = signed_xml
    root = ET.fromstring(payload)
    ds = fixture.DS
    signature = root.find(ds + "Signature")
    info = signature.find(ds + "SignedInfo")
    reference = info.find(ds + "Reference")
    if change == "canonicalization":
        info.find(ds + "CanonicalizationMethod").set("Algorithm", "unsupported-c14n")
    elif change == "signature_algorithm":
        info.find(ds + "SignatureMethod").set("Algorithm", "http://www.w3.org/2000/09/xmldsig#rsa-sha1")
    elif change == "digest_algorithm":
        reference.find(ds + "DigestMethod").set("Algorithm", "unsupported-digest")
    elif change == "external_reference":
        reference.set("URI", "https://outside.invalid/assertion")
    elif change == "missing_reference":
        info.remove(reference)
    elif change == "duplicate_reference":
        info.append(deepcopy(reference))
    elif change == "duplicate_signature_method":
        info.append(deepcopy(info.find(ds + "SignatureMethod")))
    elif change == "digest_value":
        reference.find(ds + "DigestValue").text = base64.b64encode(b"wrong-digest").decode()
    elif change in ("untrusted_key_name", "key_issuer_mismatch"):
        signature.find(ds + "KeyInfo/" + ds + "KeyName").text = (
            "external-key" if change == "untrusted_key_name" else "idp-b")
    elif change == "untrusted_signature":
        root.remove(signature)
        fixture.sign_saml(root, "idp-a", rsa.generate_private_key(public_exponent=65537, key_size=2048))
    payload = ET.tostring(root)
    if change == "processing_instruction":
        payload = b"<?outside something?>" + payload
    with pytest.raises(PermissionError, match="^" + expected + "$"):
        fixture.verify_saml(payload, target.saml_keys, require)
