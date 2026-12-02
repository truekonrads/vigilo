"""Bounded owner-authorized session lifecycle replay (never a whole ASVS pass).

Policy is ONLY ctx.owner_policy, admitted by the supervisor for this snapshot.
Requests have literal origin-relative paths, no credentials, templates or scripts.
Named HTTP identities are frozen by ToolHttp: responses do not update its session
store. In particular a logout Set-Cookie cannot erase the credential replayed here.
Workflow issuance registers fresh private labels, never replacing original labels.

The optional ``workflow`` is a fixed JSON protocol adapter (validated below), not
arbitrary request scripting. ``actor`` is the existing administrator/clock identity;
``affected``, ``peer`` and ``control`` are owner-bound synthetic identities. Public
inventory IDs must match their labels and MUST NOT be bearer credentials. Inventory
order in owner policy is oldest first; concurrency checks bounded FIFO eviction.
Credentials come only from supervisor-held ``account_credentials(label)``. Password
replacement references a second credential label for the same user, never a value.
State expectations are bounded public boolean/count objects, fetched separately
from operation acknowledgements. Local clock endpoints are mandatory for freshness.
"""
from __future__ import annotations

import json
import re
import asyncio
from dataclasses import replace
from urllib.parse import urlsplit

from src.greybox_web import redaction
from src.greybox_web.tools import Observation, ToolContext, ToolResult
from src.greybox_web.tools.auth import cookie_from_response, token_from_body

METHOD = "session.policy"
KINDS = ("login_rotation", "logout", "account_disable", "factor_change",
         "termination", "concurrency", "reauthentication", "idle_timeout",
         "absolute_timeout", "inventory")
LIFECYCLE = set(KINDS[:7])
TIMEOUTS = {"idle_timeout", "absolute_timeout"}
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
GAPS = {
    "login_rotation": ["new credential issuance, entropy and fixation not verified"],
    "concurrency": ["session-limit counting and simultaneous-login races not verified"],
    "termination": ["inventory completeness and interactive termination selection not verified"],
    "factor_change": ["factor replacement/recovery authentication ceremony not verified"],
    "account_disable": ["account lifecycle semantics beyond acknowledged event not verified"],
    "reauthentication": ["reauthentication workflow capability not declared"],
    "inventory": ["inventory workflow capability not declared"],
}


def _keys(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() \
            or value.keys() - set(required) - set(optional):
        raise ValueError("invalid shape")


def _name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value) or value == "anon":
        raise ValueError("invalid name")


def _path(value):
    # No URL credentials, query parameters, escapes or fragment-based ambiguity.
    if not isinstance(value, str) or len(value) > 256 \
            or not re.fullmatch(r"/[A-Za-z0-9/_-]*", value) \
            or "//" in value or ".." in value:
        raise ValueError("invalid literal path")


def _validate(case):
    _keys(case, ("id", "kind", "affected", "control", "probe"),
          ("event", "clock", "boundary_seconds", "boundary_session", "workflow", "reset"))
    _validate_reset(case.get("reset"))
    for key in ("id", "affected", "control"):
        _name(case[key])
    if case["affected"] == case["control"] or case["kind"] not in KINDS:
        raise ValueError("invalid case")
    probe = case["probe"]
    _keys(probe, ("path", "marker_key", "marker_value"))
    _path(probe["path"])
    _name(probe["marker_key"])
    # Public, synthetic identity marker, not response snippets or tokens.
    _name(probe["marker_value"])
    if "workflow" in case:
        _validate_workflow(case)
        return
    if case["kind"] in LIFECYCLE:
        if set(case) & {"clock", "boundary_seconds", "boundary_session"}:
            raise ValueError("unexpected clock")
        event = case.get("event")
        _keys(event, ("path", "method", "session", "status"))
        _path(event["path"])
        _name(event["session"])
        if event["method"] not in ("GET", "POST") \
                or type(event["status"]) is not int \
                or event["status"] not in (200, 204):
            raise ValueError("invalid event")
    elif case["kind"] in TIMEOUTS:
        if "event" in case:
            raise ValueError("unexpected event")
        clock = case.get("clock")
        _keys(clock, ("path", "session", "local_test_harness"))
        _path(clock["path"])
        _name(clock["session"])
        if clock["local_test_harness"] is not True:
            raise ValueError("clock is not a local test harness")
        if type(case.get("boundary_seconds")) is not int \
                or not 2 <= case["boundary_seconds"] <= 86400:
            raise ValueError("invalid boundary")
        _name(case.get("boundary_session"))
        if len({case["affected"], case["control"], case["boundary_session"]}) != 3:
            raise ValueError("independent boundary session required")


def _validate_reset(reset):
    _keys(reset, ("path", "session", "readback_path", "expected", "local_test_harness"))
    _path(reset["path"])
    _path(reset["readback_path"])
    _name(reset["session"])
    if reset["local_test_harness"] is not True:
        raise ValueError("only explicitly declared local disposable reset supported")
    expected = reset["expected"]
    if not isinstance(expected, dict) or not 1 <= len(expected) <= 16:
        raise ValueError("bounded reset state required")
    for key, value in expected.items():
        _name(key)
        if type(value) not in (bool, int) or type(value) is int and not 0 <= value <= 100000:
            raise ValueError("reset state must be public bounded boolean/count data")


def _validate_workflow(case):
    kind, w = case["kind"], case["workflow"]
    common = ("inventory_path", "expected_sessions", "peer")
    fields = {
        "inventory": common,
        "termination": common + ("operation_path",),
        "concurrency": common + ("login_path", "account", "create_count", "limit"),
        "reauthentication": ("account", "reauth_path", "action_path", "other_action_path",
                             "clock_path", "fresh_seconds", "local_test_harness", "state_path", "before", "after", "peer"),
    }.get(kind, ("state_path", "before", "after", "operation_path", "account", "peer"))
    if kind == "login_rotation":
        fields += ("login_path",)
    if kind == "factor_change":
        fields += ("replacement_account", "login_path")
    if kind in ("account_disable", "factor_change"):
        fields += ("verify_login_path",)
    if kind in TIMEOUTS:
        raise ValueError("timeout uses clock case, not workflow")
    _keys(w, fields)
    if set(case) - {"id", "kind", "affected", "control", "probe", "workflow", "reset"}:
        raise ValueError("workflow and legacy event cannot mix")
    for key, value in w.items():
        if key.endswith("_path"):
            _path(value)
        elif key in ("account", "replacement_account", "peer"):
            _name(value)
        elif key in ("before", "after"):
            if not isinstance(value, dict) or not 1 <= len(value) <= 8:
                raise ValueError("invalid public state")
            for k, v in value.items():
                _name(k)
                if type(v) not in (int, bool) or (type(v) is int and not 0 <= v <= 100):
                    raise ValueError("only bounded public numeric state")
        elif key == "expected_sessions":
            if not isinstance(value, list) or not 1 <= len(value) <= 8 or len(set(value)) != len(value):
                raise ValueError("invalid expected sessions")
            for label in value:
                _name(label)
        elif key in ("create_count", "limit", "fresh_seconds"):
            if type(value) is not int or not 1 <= value <= (86400 if key == "fresh_seconds" else 8):
                raise ValueError("invalid workflow bound")
        elif key == "local_test_harness" and value is not True:
            raise ValueError("local clock required")
    if "peer" in w and (w["peer"] == case["affected"] or w["peer"] == case["control"]):
        raise ValueError("independent same-account peer required")
    if kind == "concurrency" and w["create_count"] > 4:
        raise ValueError("at most four creations")
    if "expected_sessions" in w and not {case["affected"], w["peer"]} <= set(w["expected_sessions"]):
        raise ValueError("inventory must bind affected and peer public IDs")
    if kind == "concurrency":
        survivors = (w["expected_sessions"] + ["new"] * w["create_count"])[-w["limit"]:]
        if w["peer"] not in survivors or len(w["expected_sessions"]) > w["limit"]:
            raise ValueError("bounded sequence must preserve same-account control")
    if kind == "reauthentication" and (w["fresh_seconds"] < 2 or w["action_path"] == w["other_action_path"]):
        raise ValueError("independent action and freshness boundaries required")


async def _workflow(ctx, case, base, ids, temporary):
    """Small fixed protocol adapter; owner paths/expectations, never executable policy."""
    w, kind = case["workflow"], case["kind"]

    async def request(path, session, payload=None):
        response = await ctx.http.request(
            "GET" if payload is None else "POST", base + path, session=session,
            follow=False, state_changing=payload is not None,
            body=None if payload is None else json.dumps(payload),
            content_type=None if payload is None else "application/json")
        ids.extend(response.exchange_ids)
        return response

    def doc(response):
        if response.truncated:
            raise ValueError("truncated oracle")
        value = json.loads(response.text)
        if not isinstance(value, dict):
            raise ValueError("invalid oracle")
        return value

    async def access(label):
        state = _access(await request(case["probe"]["path"], label), case["probe"])
        if state == "unknown":
            raise ValueError("ambiguous protected-access oracle")
        return state

    async def inventory():
        response = await request(w["inventory_path"], case["affected"] if kind == "inventory" else w["peer"])
        if response.status != 200:
            raise ValueError("inventory unavailable")
        items = doc(response).get("sessions")
        if not isinstance(items, list) or len(items) > 16:
            raise ValueError("invalid inventory")
        labels = []
        for item in items:
            _keys(item, ("id",))
            _name(item["id"])
            labels.append(item["id"])
        if len(set(labels)) != len(labels):
            raise ValueError("duplicate inventory")
        return labels

    def credentials(label):
        secret = ctx.account_credentials(label) if ctx.account_credentials else None
        if not isinstance(secret, dict) or not all(isinstance(secret.get(k), str) and secret[k]
                                                  for k in ("user", "password")):
            raise ValueError("supervisor credential capability missing")
        redaction.register_secret(secret["password"])
        return secret

    async def login(path, session, account=None):
        secret = credentials(account or w["account"])
        response = await request(path, session, {"user": secret["user"], "password": secret["password"]})
        if response.status != 200:
            raise ValueError("credential issuance unavailable")
        public_id = doc(response).get("session_id")
        _name(public_id)
        cookie = cookie_from_response(response)
        token, scheme = token_from_body(response)
        if not cookie and not token:
            raise ValueError("no issued credential")
        # A fresh private label preserves every original identity for replay.
        label = "session-policy-" + ctx.token()
        if label in {s["label"] for s in ctx.http.sessions()}:
            raise ValueError("private label collision")
        authorization = f"{scheme} {token}" if token else None
        temporary[label] = {"cookie": cookie, "authorization": authorization}
        ctx.http.establish_session(label, cookie, authorization)
        replay = await request(case["probe"]["path"], label)
        if _access(replay, case["probe"]) != "allow" or doc(replay).get("session_id") != public_id:
            raise ValueError("issued credential identity not independently confirmed")
        return label, public_id

    async def clock(advance, elapsed):
        response = await request(w["clock_path"], "actor", {"advance_seconds": advance})
        if response.status != 200 or doc(response) != {"advanced_seconds": advance, "elapsed_seconds": elapsed}:
            raise ValueError("clock acknowledgement mismatch")

    if "account" in w:
        credentials(w["account"])
    if "replacement_account" in w:
        old, new = credentials(w["account"]), credentials(w["replacement_account"])
        if old["user"] != new["user"] or old["password"] == new["password"]:
            raise ValueError("replacement credential must bind the same synthetic account")
    if [await access(case["affected"]), await access(case["control"]), await access("anon")] != ["allow", "allow", "deny"]:
        raise ValueError("independent access baseline failed")
    if await access(w["peer"]) != "allow":
        raise ValueError("same-account baseline unavailable")
    ok = True
    if kind in ("inventory", "termination", "concurrency"):
        if await access(w["peer"]) != "allow":
            raise ValueError("same-account control unavailable")
        expected = list(w["expected_sessions"])
        initial = await inventory()
        ok = set(initial) == set(expected)
        if not ok and kind != "inventory":
            raise ValueError("inventory baseline mismatch prevents mutation")
        if kind == "termination":
            response = await request(w["operation_path"], w["peer"], {"session_id": case["affected"]})
            if response.status != 200 or doc(response) != {"terminated": case["affected"]}:
                raise ValueError("termination unconfirmed")
            expected.remove(case["affected"])
            ok &= set(await inventory()) == set(expected) and await access(case["affected"]) == "deny"
        elif kind == "concurrency":
            identities = {label: label for label in expected}
            for _ in range(w["create_count"]):
                label, public_id = await login(w["login_path"], "anon")
                if public_id in identities:
                    ok = False
                identities[public_id] = label
                expected.append(public_id)
                expected = expected[-w["limit"]:]
                ok &= set(await inventory()) == set(expected)
                for sid, identity in identities.items():
                    ok &= await access(identity) == ("allow" if sid in expected else "deny")
        if await access(w["peer"]) != "allow":
            raise ValueError("same-account control lost")
    elif kind == "reauthentication":
        secret = credentials(w["account"])
        await clock(0, 0)
        state = await request(w["state_path"], "actor")
        if state.status != 200 or doc(state) != w["before"]:
            raise ValueError("sensitive operation baseline unavailable")
        first = await request(w["action_path"], case["affected"], {})
        challenge = doc(first).get("challenge")
        if first.status != 401 or not isinstance(challenge, str) or not 16 <= len(challenge) <= 256:
            if await access(case["control"]) != "allow" or await access("anon") != "deny":
                raise ValueError("sensitive operation control failed")
            return "violated", "sensitive action did not require a fresh-factor challenge"
        redaction.register_secret(challenge)
        wrong_challenge = await request(w["reauth_path"], case["affected"],
                                        {"password": secret["password"], "challenge": "invalid-" + ctx.token(),
                                         "action": w["action_path"]})
        ok &= wrong_challenge.status == 403
        wrong = await request(w["reauth_path"], case["affected"],
                              {"password": "invalid-" + ctx.token(), "challenge": challenge,
                               "action": w["action_path"]})
        ok &= wrong.status == 403
        proof = await request(w["reauth_path"], case["affected"],
                              {"password": secret["password"], "challenge": challenge,
                               "action": w["action_path"]})
        if proof.status != 200 or doc(proof) != {"reauthenticated": True}:
            raise ValueError("fresh factor proof unavailable")
        wrong_action = await request(w["other_action_path"], case["affected"], {})
        ok &= wrong_action.status == 401
        peer_action = await request(w["action_path"], w["peer"], {})
        ok &= peer_action.status == 401
        fresh = await request(w["action_path"], case["affected"], {})
        ok &= fresh.status == 200 and doc(fresh) == {"changed": True}
        await clock(w["fresh_seconds"] - 1, w["fresh_seconds"] - 1)
        fresh = await request(w["action_path"], case["affected"], {})
        ok &= fresh.status == 200 and doc(fresh) == {"changed": True}
        await clock(1, w["fresh_seconds"])
        expired = await request(w["action_path"], case["affected"], {})
        ok &= expired.status == 401
        state = await request(w["state_path"], "actor")
        ok &= state.status == 200 and doc(state) == w["after"]
    else:
        state = await request(w["state_path"], "actor")
        if state.status != 200 or doc(state) != w["before"]:
            raise ValueError("independent initial operation state mismatch")
        if kind == "login_rotation":
            old = await request(case["probe"]["path"], case["affected"])
            label, public_id = await login(w["login_path"], case["affected"])
            ok &= public_id != doc(old).get("session_id") and await access(label) == "allow"
        else:
            payload = {}
            if kind == "factor_change":
                replacement = credentials(w["replacement_account"])
                payload = {"password": replacement["password"]}
            event = await request(w["operation_path"], case["affected"] if kind == "logout" else "actor", payload)
            if event.status != 200:
                raise ValueError("operation unavailable")
        state = await request(w["state_path"], "actor")
        if state.status != 200 or doc(state) != w["after"]:
            raise ValueError("independent operation state confirmation failed")
        ok &= await access(case["affected"]) == "deny"
        ok &= await access(w["peer"]) == ("deny" if kind in ("account_disable", "factor_change") else "allow")
        if kind in ("account_disable", "factor_change"):
            secret = credentials(w["account"])
            old_login = await request(w["verify_login_path"], "anon",
                                      {"user": secret["user"], "password": secret["password"]})
            ok &= old_login.status == 403
            if kind == "factor_change":
                await login(w["login_path"], "anon", w["replacement_account"])
    if await access(case["control"]) != "allow" or await access("anon") != "deny":
        raise ValueError("unaffected/anonymous control failed")
    return ("satisfied" if ok else "violated"), "bounded independently observed workflow; not whole-requirement compliance"


def _access(response, probe):
    if response.status in (401, 403):
        return "deny"
    if response.status == 200 and not response.truncated:
        try:
            doc = json.loads(response.text)
        except ValueError:
            return "unknown"
        if isinstance(doc, dict) and doc.get(probe["marker_key"]) == probe["marker_value"]:
            return "allow"
    return "unknown"


async def _execute(ctx: ToolContext, temporary) -> ToolResult:
    """Replay frozen named synthetic identities; report only bounded subcases.

    Envelope: schema, method, disposable, cases (1..16). Each lifecycle case has
    id/kind/affected/control/probe/event. Probe is a protected read endpoint with
    a public JSON marker shared by the synthetic test subjects. Event is an
    already authenticated named-session GET/POST, no body, status 200/204.
    Timeout cases replace event with clock/boundary_seconds/boundary_session;
    clock POST receives {advance_seconds: N}, returns {advanced_seconds: N,
    elapsed_seconds: T}. Initial advance=0 additionally returns session_ages
    mapping affected/boundary_session labels to zero: existing, fresh harness
    sessions are mandatory; the tool never silently resets their lifetimes. The
    boundary session is untouched between baseline and exact expiry; the other
    subject is read at t=boundary-1 (activity must not extend absolute timeout).
    The unrelated control must remain usable (e.g. a clock-exempt harness user).
    """
    observations = []
    counts = {"satisfied": 0, "violated": 0, "unresolved": 0}

    def record(case_id, kind, state, reason, exchanges=(), workflow=False):
        counts[state] += 1
        observations.append(Observation(
            key=f"{METHOD}|{case_id}", label=f"{kind}: {state}",
            facts={"method": METHOD, "case_id": case_id, "subcase": kind,
                   "state": state, "reason": reason, "whole_requirement_pass": False,
                   "assurance": "owner-declared endpoints and expectations, observed HTTP controls; not source review",
                   "method_gaps": (["simultaneous-login races outside bounded sequential method"]
                                   if workflow and kind == "concurrency" else
                                   ["entropy and browser fixation outside issuance/replay method"]
                                   if workflow and kind == "login_rotation" else
                                   [] if workflow else GAPS.get(kind, []))},
            exchange_ids=list(exchanges)))

    policy = ctx.owner_policy
    try:
        if ctx.owner_policy_error is not None:
            raise ValueError("owner policy resolution failed")
        _keys(policy, ("schema", "method", "cases", "disposable"))
        if policy["schema"] != "vigilo.asvs.verification/1" \
                or policy["method"] != METHOD or type(policy["disposable"]) is not bool \
                or not isinstance(policy["cases"], list) \
                or not 1 <= len(policy["cases"]) <= 16:
            raise ValueError("invalid envelope")
        for case in policy["cases"]:
            _validate(case)
        if len({c["id"] for c in policy["cases"]}) != len(policy["cases"]):
            raise ValueError("duplicate id")
    except (ValueError, TypeError):
        for kind in KINDS:
            record(kind, kind, "unresolved", "missing or invalid accepted owner policy/case capability")
        return ToolResult(summary="session policy unresolved: owner policy required", counts=counts,
                          observations=observations)

    present = {c["kind"] for c in policy["cases"]}
    for kind in KINDS:
        if kind not in present:
            record(kind, kind, "unresolved", "no owner-declared case capability")
    labels = {s["label"] for s in ctx.http.sessions()}
    origin = urlsplit(ctx.base_url)
    base = f"{origin.scheme}://{origin.netloc}"
    for case in policy["cases"]:
        kind, case_id = case["kind"], case["id"]
        ids = []
        if "workflow" in case:
            w = case["workflow"]
            needed = {case["affected"], case["control"], "actor"}
            needed.update(w.get("expected_sessions", []))
            if "peer" in w:
                needed.add(w["peer"])
            paths = [case["probe"]["path"]] + [v for k, v in w.items() if k.endswith("_path")]
            try:
                if not needed <= labels:
                    raise ValueError("named workflow sessions unavailable")
                if not ctx.scope.allow_auth_testing or not ctx.scope.state_changing \
                        or ctx.scope.resource_lifecycle != "disposable_resettable" or not policy["disposable"]:
                    raise ValueError("workflow activity not authorized")
                if kind == "reauthentication" and origin.hostname not in ("localhost", "127.0.0.1", "::1"):
                    raise ValueError("reauthentication clock requires local harness")
                if not all(ctx.http.in_scope(base + path) for path in paths):
                    raise ValueError("workflow scope denied")
                state, reason = await _workflow(ctx, case, base, ids, temporary)
                record(case_id, kind, state, reason, ids, workflow=True)
            except Exception:
                record(case_id, kind, "unresolved", "workflow capability, state oracle or guard failed", ids,
                       workflow=True)
            continue
        if kind in ("inventory", "reauthentication"):
            record(case_id, kind, "unresolved", "missing declared inventory/reauthentication workflow capability")
            continue
        event = case.get("event") or case.get("clock")
        needed = {case["affected"], case["control"], event["session"]}
        if kind in TIMEOUTS:
            needed.add(case["boundary_session"])
        if not needed <= labels:
            record(case_id, kind, "unresolved", "missing named session capability")
            continue
        if not ctx.scope.allow_auth_testing or not ctx.scope.state_changing \
                or ctx.scope.resource_lifecycle != "disposable_resettable" or policy["disposable"] is not True:
            record(case_id, kind, "unresolved", "auth/activity/disposable authorization required")
            continue
        if kind in TIMEOUTS and origin.hostname not in ("localhost", "127.0.0.1", "::1"):
            record(case_id, kind, "unresolved", "clock endpoint must be a declared local disposable harness")
            continue
        if not all(ctx.http.in_scope(base + path) for path in
                   (case["probe"]["path"], event["path"])):
            record(case_id, kind, "unresolved", "scope denied")
            continue

        async def probe(session):
            response = await ctx.http.get(base + case["probe"]["path"],
                                          session=session, follow=False)
            ids.extend(response.exchange_ids)
            return _access(response, case["probe"])

        async def mutate(advance=None, elapsed=None):
            response = await ctx.http.request(
                "POST" if advance is not None else event["method"],
                base + event["path"], session=event["session"], follow=False,
                state_changing=True,
                body=json.dumps({"advance_seconds": advance}) if advance is not None else None,
                content_type="application/json" if advance is not None else None)
            ids.extend(response.exchange_ids)
            if advance is not None:
                if response.status != 200 or response.truncated:
                    return False
                try:
                    expected_clock = {"advanced_seconds": advance, "elapsed_seconds": elapsed}
                    if advance == 0:
                        expected_clock["session_ages"] = {
                            case["affected"]: 0, case["boundary_session"]: 0}
                    return json.loads(response.text) == expected_clock
                except ValueError:
                    return False
            return response.status == event["status"]

        try:
            if kind in TIMEOUTS and not await mutate(0, 0):
                record(case_id, kind, "unresolved", "clock lacks verified zero-age initial session epoch", ids)
                continue
            baseline = [await probe(case["affected"]), await probe(case["control"]),
                        await probe("anon")]
            if kind in TIMEOUTS:
                baseline.append(await probe(case["boundary_session"]))
            if baseline != (["allow", "allow", "deny"] + (["allow"] if kind in TIMEOUTS else [])):
                record(case_id, kind, "unresolved", "independent authenticated/anonymous/control baseline failed", ids)
                continue
            if kind in TIMEOUTS:
                if not await mutate(case["boundary_seconds"] - 1, case["boundary_seconds"] - 1):
                    record(case_id, kind, "unresolved", "clock capability failed", ids)
                    continue
                before_boundary = await probe(case["affected"])
                if not await mutate(1, case["boundary_seconds"]):
                    record(case_id, kind, "unresolved", "clock capability failed", ids)
                    continue
                after = await probe(case["boundary_session"])
                active_after = await probe(case["affected"])
                expected_active = "deny" if kind == "absolute_timeout" else "allow"
                expected = before_boundary == "allow" and after == "deny" and active_after == expected_active
                unknown = "unknown" in (before_boundary, after, active_after)
            else:
                if not await mutate():
                    record(case_id, kind, "unresolved", "lifecycle event not acknowledged", ids)
                    continue
                after = await probe(case["affected"])
                expected, unknown = after == "deny", after == "unknown"
            control = await probe(case["control"])
            anonymous = await probe("anon")
            if control != "allow" or anonymous != "deny" or unknown:
                record(case_id, kind, "unresolved", "post-event independent controls or access oracle failed", ids)
            else:
                record(case_id, kind, "satisfied" if expected else "violated",
                       "bounded frozen-session replay and unaffected control; not requirement compliance", ids)
        except Exception:  # fail closed; exception messages may contain credentials/URLs
            record(case_id, kind, "unresolved", "guarded request/event/clock capability failed", ids)
    return ToolResult(summary="bounded session subcases only; uncovered behavior remains unresolved",
                      counts=counts, observations=observations)


async def run(ctx: ToolContext) -> ToolResult:
    """Run isolated experiments only with an explicit, verified local reset.

    Every case requires reset={path, session, readback_path, expected,
    local_test_harness:true}. POST path with {} is the sole authorized reset;
    its acknowledgement is never sufficient: separate GET readback_path must
    exactly match the bounded owner expected object, both before and after.
    Reset runs in finally once the baseline has been verified, including unknown
    operation outcomes/cancellation. Failure stops all subsequent experiments.
    No retry, implicit password restoration or production account re-enable.
    """
    policy = ctx.owner_policy
    try:
        _keys(policy, ("schema", "method", "disposable", "cases"))
        if ctx.owner_policy_error is not None or policy["schema"] != "vigilo.asvs.verification/1" \
                or policy["method"] != METHOD or type(policy["disposable"]) is not bool \
                or not isinstance(policy["cases"], list) or not 1 <= len(policy["cases"]) <= 16:
            raise ValueError("invalid accepted policy")
        for case in policy["cases"]:
            _validate(case)
        if len({c["id"] for c in policy["cases"]}) != len(policy["cases"]):
            raise ValueError("duplicate case")
    except (ValueError, TypeError):
        return await _execute(ctx, {})  # shared value-free invalid-policy result

    observations = []
    counts = {"satisfied": 0, "violated": 0, "unresolved": 0}

    def emit(case, state, reason, ids=(), cleanup="not_started", experiment_state=None):
        counts[state] += 1
        observations.append(Observation(
            key=f"{METHOD}|{case['kind']}|{case['id']}", label=f"{case['kind']}: {state}",
            facts={"method": METHOD, "case_id": case["id"], "subcase": case["kind"],
                   "state": state, "reason": reason, "whole_requirement_pass": False,
                   "cleanup": cleanup, "experiment_state": experiment_state}, exchange_ids=list(ids)))

    for kind in KINDS:
        if kind not in {c["kind"] for c in policy["cases"]}:
            emit({"id": kind, "kind": kind}, "unresolved", "no owner-declared case capability")
    origin = urlsplit(ctx.base_url)
    base = f"{origin.scheme}://{origin.netloc}"
    stopped = False
    for case in policy["cases"]:
        if stopped:
            emit(case, "unresolved", "previous cleanup failed; further experiments stopped", cleanup="blocked")
            continue
        if case["kind"] in ("inventory", "reauthentication") and "workflow" not in case:
            emit(case, "unresolved", "missing declared inventory/reauthentication workflow capability")
            continue
        reset, ids, temporary = case["reset"], [], {}
        ready = False
        state, reason, cleanup = "unresolved", "reset/session/scope/activity baseline capability unavailable", "not_started"
        inner_observation = None

        async def readback():
            response = await ctx.http.get(base + reset["readback_path"], session=reset["session"], follow=False)
            ids.extend(response.exchange_ids)
            if response.status != 200 or response.truncated:
                return False
            try:
                # JSON encoding also distinguishes boolean true from numeric 1.
                return json.dumps(json.loads(response.text), sort_keys=True) == json.dumps(reset["expected"], sort_keys=True)
            except ValueError:
                return False

        try:
            if origin.hostname not in ("localhost", "127.0.0.1", "::1") \
                    or not ctx.scope.allow_auth_testing or not ctx.scope.state_changing \
                    or ctx.scope.resource_lifecycle != "disposable_resettable" or not policy["disposable"]:
                raise ValueError("local disposable authorization required")
            labels = {s["label"] for s in ctx.http.sessions()}
            needed = {case["affected"], case["control"], reset["session"]}
            paths = [case["probe"]["path"], reset["path"], reset["readback_path"]]
            for capability in (case.get("event"), case.get("clock"), case.get("workflow")):
                if capability:
                    paths.extend(v for k, v in capability.items() if k == "path" or k.endswith("_path"))
                    if "session" in capability:
                        needed.add(capability["session"])
            if "boundary_session" in case:
                needed.add(case["boundary_session"])
            if "workflow" in case:
                needed.add("actor")
                needed.add(case["workflow"]["peer"])
                needed.update(case["workflow"].get("expected_sessions", []))
            if not needed <= labels or not all(ctx.http.in_scope(base + path) for path in paths):
                raise ValueError("preflight failed")
            # Guard currently exposes no public remove-session API. Require its
            # exact identity store before writes; cleanup removes only our own
            # recorded label/material pairs and not concurrent unrelated work.
            guard = ctx.http._client
            if not isinstance(guard._sessions, dict):
                raise ValueError("temporary identity cleanup capability missing")
            if not await readback():
                raise ValueError("reset baseline not independently verified")
            ready = True
            inner = await _execute(replace(ctx, owner_policy={**policy, "cases": [case]}), temporary)
            inner_observation = next(o for o in inner.observations if o.facts["case_id"] == case["id"])
            ids.extend(inner_observation.exchange_ids)
            state, reason = inner_observation.facts["state"], inner_observation.facts["reason"]
        except asyncio.CancelledError:
            reason = "experiment interrupted; operation outcome unknown"
            stopped = True
        except Exception:
            pass  # messages and response bodies may contain credentials
        finally:
            if ready:
                cleanup = "failed"
                try:
                    response = await ctx.http.request("POST", base + reset["path"], session=reset["session"],
                                                      body="{}", content_type="application/json",
                                                      state_changing=True, follow=False)
                    ids.extend(response.exchange_ids)
                    if response.status == 200 and await readback():
                        cleanup = "restored"
                except (Exception, asyncio.CancelledError):
                    pass
                finally:
                    for label, material in temporary.items():
                        if guard._sessions.get(label) == material:
                            del guard._sessions[label]
                            guard._jars.pop(label, None)
                        elif label in guard._sessions:
                            cleanup = "failed"  # never delete material we no longer own
                    if temporary:
                        guard._identity_changed()
        experiment_state = state
        if cleanup == "failed":
            counts["cleanup_failed"] = counts.get("cleanup_failed", 0) + 1
            state, reason, stopped = "unresolved", "cleanup failed: baseline or temporary identities not restored", True
        emit(case, state, reason, ids, cleanup, experiment_state)
        if inner_observation:
            for key in ("method_gaps", "assurance"):
                if key in inner_observation.facts:
                    observations[-1].facts[key] = inner_observation.facts[key]
    return ToolResult(summary="bounded session experiments with explicit verified cleanup", counts=counts,
                      observations=observations)
