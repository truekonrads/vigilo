"""A browser login must carry an SPA's OIDC Bearer token through the guard."""
from __future__ import annotations

import threading
import time
import json
from dataclasses import replace

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy
from src.greybox_web.scope import PolicyContext, build_scope
from src.greybox_web.tools import ToolContext, auth, browser
from src.webapi.credential_guard import parse_login_secret
from tests.greybox_web.conftest import create_target, h, other_user_token

pytestmark = [pytest.mark.slow, pytest.mark.skipif(not browser.available(),
              reason="Playwright is not installed")]
TOKEN = "fixture-access-token-long-enough"


def test_browser_login_credential_is_accepted():
    parsed = parse_login_secret(
        '{"user":"tester","password":"test-password","body":"browser"}')
    assert parsed["body"] == "browser"


async def app(request: Request):
    return HTMLResponse("""<html><body><script>
      if (location.search.includes('code=ok')) {
        fetch('/token', {method:'POST'}).then(r => r.json()).then(t =>
          fetch('/api/me', {headers:{Authorization:'Bearer ' + t.access_token}})
        ).then(r => {document.body.textContent = r.ok ? 'Workspace' : 'Login failed';});
      } else { location.href = '/auth'; }
    </script></body></html>""")


async def form(request: Request):
    return HTMLResponse("""<html><body><form method="post" action="/authenticate">
      <input name="username"><input name="password" type="password">
      <input type="submit" value="Sign in"></form></body></html>""")


async def authenticate(request: Request):
    data = await request.form()
    if data.get("username") == "tester" and data.get("password") == "test-password":
        return RedirectResponse("/?code=ok", status_code=302)
    return HTMLResponse("Invalid credentials", status_code=401)


async def token(_request: Request):
    return JSONResponse({"access_token": TOKEN, "token_type": "Bearer"})


async def me(request: Request):
    if request.headers.get("authorization") == "Bearer " + TOKEN:
        return JSONResponse({"user": "tester"})
    return JSONResponse({"error": "unauthorized"}, status_code=401)


async def token_only_app(request: Request):
    return HTMLResponse("""<html><body><script>
      if (location.search.includes('code=ok')) {
        fetch('/realms/test/protocol/openid-connect/token', {method:'POST'})
          .then(r => r.json()).then(() => {
            localStorage.setItem('tokenOnlySignedIn', 'yes');
            document.body.textContent = 'Workspace';
          });
      } else if (localStorage.getItem('tokenOnlySignedIn') === 'yes') {
        document.body.textContent = 'Workspace';
      } else { location.href = '/token-only-auth'; }
    </script></body></html>""")


async def token_only_form(request: Request):
    return HTMLResponse("""<html><body><form method="post" action="/token-only-authenticate">
      <input name="username"><input name="password" type="password">
      <input type="submit" value="Sign in"></form></body></html>""")


async def token_only_authenticate(request: Request):
    data = await request.form()
    if data.get("username") == "tester" and data.get("password") == "test-password":
        return RedirectResponse("/token-only?code=ok", status_code=302)
    return HTMLResponse("Invalid credentials", status_code=401)


async def sticky_app(request: Request):
    return HTMLResponse("""<html><body><script>
      if (location.search.includes('code=ok')) {
        fetch('/token', {method:'POST'}).then(r => r.json()).then(t =>
          fetch('/api/me', {headers:{Authorization:'Bearer ' + t.access_token}})
        ).then(r => {
          if (r.ok) localStorage.setItem('signedIn', 'yes');
          document.body.textContent = r.ok ? 'Workspace' : 'Login failed';
        });
      } else if (localStorage.getItem('signedIn') === 'yes') {
        document.body.textContent = 'Workspace';
      } else { location.href = '/sticky-auth'; }
    </script></body></html>""")


async def sticky_form(request: Request):
    return HTMLResponse("""<html><body><form method="post"
      action="/sticky-authenticate"><input name="username">
      <input name="password" type="password"><input type="submit" value="Sign in">
      </form></body></html>""")


async def sticky_authenticate(request: Request):
    data = await request.form()
    if data.get("username") == "tester" and data.get("password") == "test-password":
        return RedirectResponse("/sticky?code=ok", status_code=302)
    return HTMLResponse("Invalid credentials", status_code=401)


@pytest.fixture
def oidc_app():
    import uvicorn

    service = Starlette(routes=[Route("/", app), Route("/auth", form),
        Route("/authenticate", authenticate, methods=["POST"]),
        Route("/token", token, methods=["POST"]), Route("/api/me", me),
        Route("/token-only", token_only_app),
        Route("/token-only-auth", token_only_form),
        Route("/token-only-authenticate", token_only_authenticate, methods=["POST"]),
        Route("/sticky", sticky_app), Route("/sticky-auth", sticky_form),
        Route("/sticky-authenticate", sticky_authenticate, methods=["POST"]),
        Route("/realms/test/protocol/openid-connect/token", token,
              methods=["POST"])])
    server = uvicorn.Server(uvicorn.Config(service, host="127.0.0.1", port=0,
        log_level="warning", lifespan="off", access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}/"
    server.should_exit = True


@pytest.mark.parametrize(("password", "expected"), [
    ("test-password", 1), ("wrong-password", 0)])
async def test_browser_login_establishes_only_a_valid_identity(oidc_app,
                                                               password, expected):
    _, scope, errors = build_scope(oidc_app, {}, PolicyContext(allow_private=True))
    assert not errors
    client = GuardedHttpClient(scope=scope, budget=Budget(100, 60),
        policy=NetPolicy(allow_private=True), rate_limit_rps=100)
    secret = {"user": "tester", "password": password, "body": "browser"}
    ctx = ToolContext(http=client.bind("auth.login"), base_url=oidc_app,
        scope=scope, limits={}, params={"url": oidc_app, "account": "tester"},
        account_credentials=lambda _: secret, run_id=f"browser-login-{expected}")
    try:
        result = await auth.login(ctx)
        assert result.counts["established"] == expected, result.summary
        assert password not in str(result)
        if expected:
            response = await client.bind("verify").get(oidc_app + "api/me",
                                                       session="tester")
            assert response.status == 200
        else:
            assert client.sessions() == []
            assert client.jar("tester") is None
    finally:
        await browser.close_run(ctx.run_id)
        await client.aclose()


async def test_browser_login_accepts_oidc_token_without_immediate_app_api_call(oidc_app):
    _, scope, errors = build_scope(oidc_app, {}, PolicyContext(allow_private=True))
    assert not errors
    client = GuardedHttpClient(scope=scope, budget=Budget(100, 60),
        policy=NetPolicy(allow_private=True), rate_limit_rps=100)
    secret = {"user": "tester", "password": "test-password", "body": "browser",
              "login_url": oidc_app + "token-only"}
    ctx = ToolContext(http=client.bind("auth.login"), base_url=oidc_app,
        scope=scope, limits={}, params={"url": oidc_app, "account": "tester"},
        account_credentials=lambda _: secret, run_id="browser-login-token-only")
    try:
        result = await auth.login(ctx)
        assert result.counts["established"] == 1, result.summary
        assert "application access unverified" in result.summary
        response = await client.bind("verify").get(oidc_app + "api/me",
                                                   session="tester")
        assert response.status == 200
        assert TOKEN not in str(result)
    finally:
        await browser.close_run(ctx.run_id)
        await client.aclose()


async def test_repeat_login_without_form_preserves_existing_session(oidc_app):
    _, scope, errors = build_scope(oidc_app, {}, PolicyContext(allow_private=True))
    assert not errors
    client = GuardedHttpClient(scope=scope, budget=Budget(160, 90),
        policy=NetPolicy(allow_private=True), rate_limit_rps=100)
    secret = {"user": "tester", "password": "test-password", "body": "browser",
              "login_url": oidc_app + "sticky"}
    ctx = ToolContext(http=client.bind("auth.login"), base_url=oidc_app,
        scope=scope, limits={}, params={"url": oidc_app, "account": "tester"},
        account_credentials=lambda _: secret, run_id="browser-login-repeat")
    try:
        first = await auth.login(ctx)
        assert first.counts["established"] == 1, first.summary
        assert {s["label"] for s in client.sessions()} == {"tester"}
        second = await auth.login(ctx)
        assert "no password form appeared" in second.summary
        assert {s["label"] for s in client.sessions()} == {"tester"}
        response = await client.bind("verify").get(oidc_app + "api/me",
                                                   session="tester")
        assert response.status == 200
        fresh = await auth.session_recover(replace(ctx, params={
            "account": "tester", "probe_url": oidc_app + "sticky",
            "browser_probe": True, "success_text_regex": "Workspace"}))
        assert fresh.counts["usable"] == 1
        missing_marker = await auth.session_recover(replace(ctx, params={
            "account": "tester", "probe_url": oidc_app + "sticky",
            "browser_probe": True, "success_text_regex": "NeverShown"}))
        assert missing_marker.counts["usable"] == 0
        assert TOKEN not in str(second)
    finally:
        await browser.close_run(ctx.run_id)
        await client.aclose()


async def test_browser_login_uses_configured_screen_when_work_order_has_no_url(oidc_app):
    _, scope, errors = build_scope(oidc_app, {}, PolicyContext(allow_private=True))
    assert not errors
    client = GuardedHttpClient(scope=scope, budget=Budget(100, 60),
        policy=NetPolicy(allow_private=True), rate_limit_rps=100)
    secret = {"user": "tester", "password": "test-password", "body": "browser",
              "login_url": oidc_app + "sticky"}
    ctx = ToolContext(http=client.bind("auth.login"), base_url=oidc_app,
        scope=scope, limits={}, params={"account": "tester"},
        account_credentials=lambda _: secret, run_id="browser-login-no-url")
    try:
        result = await auth.login(ctx)
        assert result.counts["established"] == 1, result.summary
        assert {s["label"] for s in client.sessions()} == {"tester"}
    finally:
        await browser.close_run(ctx.run_id)
        await client.aclose()


async def test_login_validation_api_is_scoped_and_creates_no_run(
        oidc_app, client, user_token, session_maker):
    credential = await client.post("/credentials", headers=h(user_token), json={
        "kind": "login_account", "label": "tester",
        "secret": json.dumps({"user": "tester", "password": "test-password",
                              "body": "browser"})})
    assert credential.status_code == 201, credential.text
    target = await create_target(client, user_token, base_url=oidc_app,
                                 account_ids=[credential.json()["id"]])
    endpoint = f"/greybox/targets/{target['id']}/validate-login"

    no_confirmation = await client.post(endpoint, headers=h(user_token), json={})
    assert no_confirmation.status_code == 422
    out_of_scope = await client.post(endpoint, headers=h(user_token), json={
        "authorization_confirmed": True,
        "login_url": "https://outside.example/login"})
    assert out_of_scope.status_code == 422
    outsider = await other_user_token(client, session_maker)
    denied = await client.post(endpoint, headers=h(outsider), json={
        "authorization_confirmed": True})
    assert denied.status_code == 404
    no_accounts = await create_target(client, user_token, base_url=oidc_app)
    missing = await client.post(
        f"/greybox/targets/{no_accounts['id']}/validate-login",
        headers=h(user_token), json={"authorization_confirmed": True})
    assert missing.status_code == 422
    auth_disabled = await create_target(
        client, user_token, base_url=oidc_app,
        scope={"allow_auth_testing": False},
        account_ids=[credential.json()["id"]])
    blocked = await client.post(
        f"/greybox/targets/{auth_disabled['id']}/validate-login",
        headers=h(user_token), json={"authorization_confirmed": True})
    assert blocked.status_code == 409

    response = await client.post(endpoint, headers=h(user_token), json={
        "authorization_confirmed": True, "login_url": "/auth"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is True
    assert body["accounts"][0]["label"] == "tester"
    assert body["accounts"][0]["established"] is True
    assert body["accounts"][0]["requests"] > 0
    assert "test-password" not in response.text
    assert TOKEN not in response.text
    repeat = await client.post(endpoint, headers=h(user_token), json={
        "authorization_confirmed": True})
    assert repeat.status_code == 429

    from sqlalchemy import func, select
    from src.greybox_web.models import GreyboxRun, GreyboxHttpExchange
    async with session_maker() as db:
        assert await db.scalar(select(func.count()).select_from(GreyboxRun)) == 0
        assert await db.scalar(select(func.count()).select_from(GreyboxHttpExchange)) == 0


async def test_login_validation_stream_reports_steps_and_result(
        oidc_app, client, user_token):
    credential = await client.post("/credentials", headers=h(user_token), json={
        "kind": "login_account", "label": "tester",
        "secret": json.dumps({"user": "tester", "password": "test-password",
                              "body": "browser"})})
    assert credential.status_code == 201
    target = await create_target(client, user_token, base_url=oidc_app,
                                 account_ids=[credential.json()["id"]])
    response = await client.post(
        f"/greybox/targets/{target['id']}/validate-login/stream",
        headers=h(user_token), json={"authorization_confirmed": True})
    assert response.status_code == 200, response.text
    events = [json.loads(line) for line in response.text.splitlines()]
    assert events[0].get("stage") == "scope", events
    assert [event.get("stage") for event in events if event["kind"] == "progress"] == [
        "scope", "account", "opening", "form", "submitting", "checking",
        "account_result"]
    assert events[-1]["kind"] == "done"
    assert events[-1]["result"]["ok"] is True
    assert "test-password" not in response.text
    assert TOKEN not in response.text

    blocked = await client.post(
        f"/greybox/targets/{target['id']}/validate-login/stream",
        headers=h(user_token), json={
            "authorization_confirmed": True,
            "login_url": "https://outside.example/login"})
    assert blocked.status_code == 200
    error_events = [json.loads(line) for line in blocked.text.splitlines()]
    assert error_events[-1] == {
        "kind": "error", "message": "The login screen is outside the target scope"}


async def test_success_url_verifies_session_and_is_saved_for_future_runs(
        oidc_app, client, user_token):
    credential = await client.post("/credentials", headers=h(user_token), json={
        "kind": "login_account", "label": "tester",
        "secret": json.dumps({"user": "tester", "password": "test-password",
                              "body": "browser", "login_url": oidc_app + "sticky"})})
    assert credential.status_code == 201
    target = await create_target(client, user_token, base_url=oidc_app,
                                 account_ids=[credential.json()["id"]])
    endpoint = f"/greybox/targets/{target['id']}/validate-login"
    outside = await client.post(endpoint, headers=h(user_token), json={
        "authorization_confirmed": True,
        "success_url": "https://outside.example/dashboard"})
    assert outside.status_code == 422
    invalid = await client.post(endpoint, headers=h(user_token), json={
        "authorization_confirmed": True,
        "success_url": "/sticky", "success_text_regex": "["})
    assert invalid.status_code == 422
    response = await client.post(endpoint, headers=h(user_token), json={
        "authorization_confirmed": True, "success_url": "/sticky",
        "success_text_regex": "Workspace"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is True
    assert body["accounts"][0]["application_verified"] is True
    assert body["accounts"][0]["success_url_reached"] is True
    assert body["accounts"][0]["success_text_matched"] is True
    assert body["success_url"] == oidc_app + "sticky"
    saved = await client.get(f"/greybox/targets/{target['id']}", headers=h(user_token))
    assert saved.json()["success_url"] == oidc_app + "sticky"
    assert saved.json()["success_text_regex"] == "Workspace"

    mismatch_target = await create_target(client, user_token, base_url=oidc_app,
                                         account_ids=[credential.json()["id"]])
    mismatch = await client.post(
        f"/greybox/targets/{mismatch_target['id']}/validate-login",
        headers=h(user_token), json={"authorization_confirmed": True,
                                     "success_url": "/sticky",
                                     "success_text_regex": "NeverShown"})
    assert mismatch.status_code == 200, mismatch.text
    assert mismatch.json()["ok"] is False
    assert mismatch.json()["accounts"][0]["success_text_matched"] is False
    unsaved = await client.get(f"/greybox/targets/{mismatch_target['id']}",
                               headers=h(user_token))
    assert unsaved.json()["success_url"] is None


async def test_public_spa_page_does_not_verify_login_without_protected_request(
        oidc_app, client, user_token):
    credential = await client.post("/credentials", headers=h(user_token), json={
        "kind": "login_account", "label": "tester",
        "secret": json.dumps({"user": "tester", "password": "test-password",
                              "body": "browser", "login_url": oidc_app + "token-only"})})
    assert credential.status_code == 201
    target = await create_target(client, user_token, base_url=oidc_app,
                                 account_ids=[credential.json()["id"]])
    response = await client.post(
        f"/greybox/targets/{target['id']}/validate-login", headers=h(user_token),
        json={"authorization_confirmed": True, "success_url": "/token-only",
              "success_text_regex": "Workspace"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is False
    assert body["accounts"][0]["established"] is True
    assert body["accounts"][0]["success_url_reached"] is True
    assert body["accounts"][0]["success_text_matched"] is True
    assert body["accounts"][0]["application_verified"] is False
    saved = await client.get(f"/greybox/targets/{target['id']}", headers=h(user_token))
    assert saved.json()["success_url"] is None
