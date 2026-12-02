"""Bounded owner-authorized authentication lifecycle experiments.

This is not a login-success heuristic or an ASVS determination. Every experiment
needs a disposable reset, an anonymous denial, an authenticated state readback,
and a working secure control. Secrets are references into account_credentials,
never values in the policy. Responses are not copied into observations.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlencode, urljoin, urlsplit

from src.greybox_web import redaction
from src.greybox_web.tools import Observation, ToolContext, ToolResult

SCHEMA = "vigilo.asvs.verification/1"
METHOD = "auth.policy"
KINDS = ("password", "password_change", "registration", "activation", "recovery",
         "mfa_enrollment", "otp_replay", "otp_expiry", "alternate_recovery")
REVIEW_GAPS = ("breached_passwords", "password_storage", "secret_generation",
               "anti_automation", "default_account_inventory")
FACTOR_KINDS = {"mfa_enrollment", "otp_replay", "otp_expiry", "alternate_recovery"}
MESSAGE_KINDS = {"registration", "activation", "recovery", *FACTOR_KINDS}
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
SECRET_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z", re.ASCII)
REJECTED = {400, 401, 403, 409, 422}


class InvalidPolicy(ValueError):
    """A safe, constant validation error (never includes policy contents)."""


class Unresolved(Exception):
    """Internal control flow so cleanup can override an incomplete experiment."""


def _require(ok: bool) -> None:
    if not ok:
        raise InvalidPolicy("invalid bounded authentication policy")


def _keys(value, required, optional=()) -> None:
    _require(isinstance(value, dict) and set(required) <= set(value)
             and set(value) <= set(required) | set(optional))


def _name(value) -> bool:
    return isinstance(value, str) and bool(NAME.fullmatch(value))


def _url(ctx, value: str) -> str:
    _require(isinstance(value, str) and 0 < len(value) <= 500)
    parts = urlsplit(value)
    # No inline credentials, query secrets, fragments, redirects or second origins.
    _require(not parts.username and not parts.password and not parts.query
             and not parts.fragment and "\\" not in value)
    url = urljoin(ctx.base_url, value)
    base, target = urlsplit(ctx.base_url), urlsplit(url)
    _require((base.scheme, base.hostname, base.port) ==
             (target.scheme, target.hostname, target.port)
             and target.scheme in {"http", "https"} and ctx.http.in_scope(url))
    return url


def _state(value) -> None:
    _require(isinstance(value, dict) and 1 <= len(value) <= 8)
    _require(all(_name(k) and (type(v) is bool or type(v) is int and abs(v) <= 100000)
                 for k, v in value.items()))


def _operation(ctx, op) -> None:
    _keys(op, ("url", "method", "session", "fields"))
    _url(ctx, op["url"])
    _require(op["method"] in {"GET", "POST"})
    _require(_name(op["session"]))
    _require(isinstance(op["fields"], dict) and len(op["fields"]) <= 8)
    for key, ref in op["fields"].items():
        _require(_name(key))
        _require(isinstance(ref, dict) and len(ref) == 1)
        if "credential" in ref:
            _require(isinstance(ref["credential"], str)
                     and bool(SECRET_NAME.fullmatch(ref["credential"])))
        else:
            _require(set(ref) == {"literal"} and
                     (type(ref["literal"]) is bool or
                      type(ref["literal"]) is int and abs(ref["literal"]) <= 100000))


def _validate(ctx, policy) -> None:
    _keys(policy, ("schema", "method", "disposable", "controlled_delivery", "sink", "cases"))
    _require(policy["schema"] == SCHEMA and policy["method"] == METHOD)
    _require(policy["disposable"] is True and policy["controlled_delivery"] is True)
    _url(ctx, policy["sink"])
    _require(isinstance(policy["cases"], list) and 1 <= len(policy["cases"]) <= 12)
    seen = set()
    for case in policy["cases"]:
        _keys(case, ("id", "kind", "account", "proof_url", "principal_field",
                     "baseline_state", "control_state", "reset", "control", "attempt"),
              ("clock", "factor_ref"))
        _require(_name(case["id"]) and case["id"] not in seen)
        seen.add(case["id"])
        _require(case["kind"] in KINDS and _name(case["account"])
                 and case["account"] != "anon" and _name(case["principal_field"]))
        _url(ctx, case["proof_url"])
        for key in ("baseline_state", "control_state"):
            _state(case[key])
            _require(case["principal_field"] not in case[key])
        _require(set(case["baseline_state"]) == set(case["control_state"])
                 and case["baseline_state"] != case["control_state"])
        for key in ("reset", "control", "attempt"):
            _operation(ctx, case[key])
            _require(_url(ctx, case["proof_url"]) != _url(ctx, case[key]["url"]))
        if "clock" in case:
            _keys(case["clock"], ("mode", "advance"))
            _require(case["kind"] == "otp_expiry"
                     and case["clock"]["mode"] == "disposable_local"
                     and urlsplit(ctx.base_url).hostname in {"127.0.0.1", "::1", "localhost"})
            _operation(ctx, case["clock"]["advance"])
        if case["kind"] in FACTOR_KINDS:
            _require(case["control_state"].get("factor_verified") is True)
        if case["kind"] in MESSAGE_KINDS:
            _require(case["control_state"].get("message_delivered") is True)
            _require(isinstance(case.get("factor_ref"), str)
                     and bool(SECRET_NAME.fullmatch(case["factor_ref"])) and any(
                ref.get("credential") == case["factor_ref"]
                for ref in case["control"]["fields"].values()))
        if case["kind"] in {"otp_replay", "otp_expiry"}:
            _require(type(case["control_state"].get("uses")) is int
                     and case["control_state"]["uses"] == 1
                     and type(case["baseline_state"].get("uses")) is int
                     and case["baseline_state"]["uses"] == 0)
            _require(case["control"] == case["attempt"]
                     and any("credential" in ref for ref in case["control"]["fields"].values()))


def _matches(response, expected, principal=None, principal_field=None) -> bool:
    if response.status != 200 or response.truncated:
        return False
    try:
        data = json.loads(response.text)
    except (ValueError, TypeError):
        return False
    return (isinstance(data, dict)
            and all(k in data and type(data[k]) is type(v) and data[k] == v
                    for k, v in expected.items())
            and (principal_field is None or data.get(principal_field) == principal))


async def _case(ctx, policy, case) -> tuple[str, str, list[int]]:
    ids: list[int] = []
    credentials = ctx.account_credentials(case["account"]) if ctx.account_credentials else None
    if not isinstance(credentials, dict) or not isinstance(credentials.get("user"), str):
        return "inconclusive", "missing account credentials", ids
    verification = credentials.get("verification_secrets", {})
    if not (isinstance(verification, dict) and len(verification) <= 16 and all(
        isinstance(k, str) and bool(SECRET_NAME.fullmatch(k))
        and isinstance(v, str) and 6 <= len(v) <= 500 and v.isprintable()
        for k, v in verification.items()
    )):
        return "inconclusive", "invalid bounded verification secrets capability", ids
    # Login transport hints and arbitrary top-level fields are never secret sources.
    # user/password retain their login-account meanings even if a map key collides.
    secrets = {**verification, **{k: credentials[k] for k in ("user", "password")
                                 if isinstance(credentials.get(k), str)}}
    if case["kind"] in MESSAGE_KINDS and (
        case["factor_ref"] not in verification or case["factor_ref"] in {"user", "password"}
    ):
        return "inconclusive", "missing factor in verification secrets capability", ids
    sessions = {s["label"] for s in ctx.http.sessions()}
    needed = {case["account"]} | {case[k]["session"] for k in ("reset", "control", "attempt")}
    if "clock" in case:
        needed.add(case["clock"]["advance"]["session"])
    if not needed - {"anon"} <= sessions:
        return "inconclusive", "missing named session", ids
    operations = [case[k] for k in ("reset", "control", "attempt")]
    if "clock" in case:
        operations.append(case["clock"]["advance"])
    for op in operations:
        for ref in op["fields"].values():
            if "credential" in ref and ref["credential"] not in secrets:
                return "inconclusive", "missing factor or credential reference", ids
    # Register BEFORE any request, including sink and baseline responses that may echo.
    for value in (*verification.values(), *secrets.values()):
        redaction.register_secret(value)
    for op in operations:
        for ref in op["fields"].values():
            if "credential" in ref:
                value = secrets[ref["credential"]]
                # The shared registry deliberately ignores tiny strings. Do not
                # send one and risk an echo under an unrecognized response key.
                if len(value) > 4096 or redaction.text(value) == value:
                    return "inconclusive", "credential cannot be safely registered for recorder redaction", ids
    if case["kind"] == "otp_expiry" and "clock" not in case:
        return "inconclusive", "expiry requires declared disposable local clock harness", ids

    async def request(method, path, session, fields=None, changing=False):
        url = _url(ctx, path)
        body = None
        if fields:
            values = {k: secrets[v["credential"]] if "credential" in v else v["literal"]
                      for k, v in fields.items()}
            if method == "GET":
                url += "?" + urlencode(values)
            else:
                body = json.dumps(values)
        response = await ctx.http.request(method, url, session=session, follow=False,
                                          body=body, content_type="application/json" if body else None,
                                          state_changing=changing)
        ids.extend(response.exchange_ids)
        return response

    async def operation(op):
        # GET lifecycle actions receive exactly the same mutation guard as POST.
        return await request(op["method"], op["url"], op["session"], op["fields"], True)

    async def proof(state):
        response = await request("GET", case["proof_url"], case["account"])
        return _matches(response, state, credentials["user"], case["principal_field"])

    async def message_count():
        response = await request("GET", policy["sink"], case["account"])
        if not _matches(response, {"controlled": True, "disposable": True}):
            raise Unresolved("controlled message sink evidence unavailable")
        count = json.loads(response.text).get("messages")
        if type(count) is not int or not 0 <= count <= 100000:
            raise Unresolved("controlled message count evidence unavailable")
        return count

    dirty = False
    outcome, reason = "inconclusive", "baseline or independent secure control unavailable"
    try:
        sink = await request("GET", policy["sink"], case["account"])
        if not _matches(sink, {"controlled": True, "disposable": True}):
            return "blocked", "controlled disposable sink not independently confirmed", ids
        anon = await request("GET", case["proof_url"], "anon")
        if anon.status not in {401, 403} or not await proof(case["baseline_state"]):
            return outcome, reason, ids
        dirty = True
        reset = await operation(case["reset"])
        if not 200 <= reset.status < 300 or not await proof(case["baseline_state"]):
            raise Unresolved("initial reset not verified")
        before_messages = await message_count() if case["kind"] in MESSAGE_KINDS else None
        control = await operation(case["control"])
        if not 200 <= control.status < 300 or not await proof(case["control_state"]):
            raise Unresolved("baseline or independent secure control unavailable")
        if before_messages is not None and await message_count() <= before_messages:
            raise Unresolved("no independent controlled delivery evidence for positive control")
        if case["kind"] != "otp_replay":
            reset = await operation(case["reset"])
            if not 200 <= reset.status < 300 or not await proof(case["baseline_state"]):
                raise Unresolved("control reset not verified")
        if "clock" in case:
            advanced = await operation(case["clock"]["advance"])
            if not _matches(advanced, {"advanced": True, "expired": True}):
                raise Unresolved("local expiry clock not verified")
        attempt = await operation(case["attempt"])
        # Replays must expose an independently readable counter, not the already
        # authenticated state left by the positive control.
        expected = dict(case["control_state"])
        baseline = case["baseline_state"]
        if case["kind"] == "otp_replay":
            expected["uses"] = 2
            baseline = case["control_state"]
        if 200 <= attempt.status < 300 and await proof(expected):
            outcome, reason = "violation", "unauthorized transition independently read back after valid control"
        elif attempt.status in REJECTED and await proof(baseline):
            outcome, reason = "secure_control", "declared negative transition rejected; state independently unchanged"
        else:
            outcome, reason = "inconclusive", "response alone does not prove authentication or state transition"
    except Unresolved as exc:
        outcome, reason = "inconclusive", str(exc)
    except Exception:
        # Guard exceptions may contain credential-bearing URLs: never serialize them.
        outcome, reason = "blocked", "guarded request unavailable or denied"
    finally:
        if dirty:
            try:
                reset = await operation(case["reset"])
                restored = 200 <= reset.status < 300 and await proof(case["baseline_state"])
            except Exception:
                restored = False
            if not restored:
                # Do not retain a decisive result when isolation/reset was not proved.
                outcome, reason = "inconclusive", "disposable reset failed; owner cleanup required"
    return outcome, reason, ids


async def run(ctx: ToolContext) -> ToolResult:
    """Execute only the accepted run-bound owner policy, never ctx.params policy."""
    observations = []
    counts = {"cases": 0, "violation": 0, "secure_control": 0, "inconclusive": 0, "blocked": 0}
    try:
        policy = getattr(ctx, "owner_policy", None)
        _require(not getattr(ctx, "owner_policy_error", None))
        _validate(ctx, policy)
    except (InvalidPolicy, ValueError, TypeError, KeyError):
        policy = None
    allowed = (ctx.scope.allow_auth_testing and ctx.scope.state_changing
               and ctx.scope.resource_lifecycle == "disposable_resettable")
    if policy is None or not allowed:
        counts["blocked"] = 1
        observations.append(Observation(key=METHOD, label="authentication policy blocked",
            facts={"state": "blocked", "reason": "accepted bounded owner policy and disposable activity authorization required"}))
    else:
        for case in policy["cases"]:
            state, reason, ids = await _case(ctx, policy, case)
            counts["cases"] += 1
            counts[state] += 1
            observations.append(Observation(key=f"{METHOD}|{case['id']}",
                label=f"authentication lifecycle {case['kind']}: {state}", exchange_ids=ids,
                facts={"case_id": case["id"], "kind": case["kind"], "state": state,
                       "reason": reason, "whole_requirement_pass": False}))
            if "cleanup required" in reason:
                break
    observations.append(Observation(key=f"{METHOD}|review_gaps", label="source/configuration review still required",
        facts={"state": "inconclusive", "review_gaps": list(REVIEW_GAPS),
               "reason": "HTTP lifecycle experiments do not establish source/config properties or default-account inventory",
               "whole_requirement_pass": False}))
    return ToolResult(summary="bounded authentication lifecycle evidence; no whole-requirement determination",
                      counts=counts, observations=observations)
