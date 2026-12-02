"""A browser login must carry an SPA's OIDC Bearer token through the guard."""
from __future__ import annotations

import threading
import time

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy
from src.greybox_web.scope import PolicyContext, build_scope
from src.greybox_web.tools import ToolContext, auth, browser
from src.webapi.credential_guard import parse_login_secret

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


@pytest.fixture
def oidc_app():
    import uvicorn

    service = Starlette(routes=[Route("/", app), Route("/auth", form),
        Route("/authenticate", authenticate, methods=["POST"]),
        Route("/token", token, methods=["POST"]), Route("/api/me", me)])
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
