"""Native HTTP proxy safety and the original CDP/CORS failure, real Chromium."""
import asyncio

import pytest

from src.greybox_web.browser_transport import NativeExperiment, MAX_BODY, MAX_REQUESTS
from src.greybox_web.tools import browser
from tests.greybox_web.test_browser_capability import _ctx, _close
from tests.greybox_web.test_browserpolicy import origins  # noqa: F401 - shared real servers

pytestmark = pytest.mark.slow


def context(a, b, *, cookie=None, activity=True):
    ctx, rec, client = _ctx(a + "/", run_id="transport", cookie=cookie,
        extra_scope={"allowed_ports": [int(a.rsplit(":", 1)[1]), int(b.rsplit(":", 1)[1])],
            "activity": {"state_changing": activity,
                         "resource_lifecycle": "disposable_resettable"}})
    ctx.params = {"session": "anon"}
    ctx.http = client.bind("browser.policy")
    return ctx, rec, client


async def exchange(address, request):
    reader, writer = await asyncio.open_connection(*address)
    try:
        writer.write(request)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), 3)
    finally:
        writer.close()
        await writer.wait_closed()


async def test_route_fulfillment_bypasses_secure_cors_but_native_proxy_does_not(origins):
    _, _, a, b = origins
    ctx, rec, client = context(a, b)
    call = browser._Call()
    try:
        page, identity = await browser._page(ctx, call)
        try:
            await page.goto(a + "/secure/login")
            await page.goto(b + "/secure/shell")
            read = await page.evaluate("""async url => {
              try { return (await (await fetch(url,{credentials:'include'})).json()).secret !== undefined; }
              catch (_) { return false; }
            }""", a + "/secure/cors")
            assert read is True  # verified old-path failure, not assumed
            start = len(rec.rows)
            await page.evaluate("""url => fetch(url,{method:'POST',headers:{'X-Vigilo-Probe':'1',
              'Content-Type':'application/json'},body:'{}',credentials:'include'}).catch(()=>{})""",
                                a + "/secure/preflight")
            assert not any(r.method == "OPTIONS" for r in rec.rows[start:])
            await browser._protect_jar(page, ctx, identity)
        finally:
            await browser._close_page(page, ctx, identity)
        allowed = {b + "/secure/shell": {"GET"}, a + "/secure/cors": {"GET"},
                   a + "/vulnerable/cors": {"GET"},
                   a + "/secure/preflight": {"POST", "OPTIONS"}}
        native_call = browser._Call()
        async with NativeExperiment(ctx, native_call, allowed, mutation=True) as native:
            assert native.address[0] == "127.0.0.1"
            await native.page.goto(b + "/secure/shell")
            result = await native.page.evaluate("""async urls => Promise.all(urls.map(async url => {
              try { return (await (await fetch(url,{credentials:'include'})).json()).secret !== undefined; }
              catch (_) { return false; }
            }))""", [a + "/secure/cors", a + "/vulnerable/cors"])
            assert result == [False, True]
            start = len(rec.rows)
            await native.page.evaluate("""url => fetch(url,{method:'POST',headers:{'X-Vigilo-Probe':'1',
              'Content-Type':'application/json'},body:'{}',credentials:'include'}).catch(()=>{})""",
                                      a + "/secure/preflight")
            assert [r.method for r in rec.rows[start:]] == ["OPTIONS"]
            assert not native_call.blocked
    finally:
        await _close(ctx.run_id, client)


async def test_proxy_preserves_cookie_attributes_and_empty_override_not_guard_auth(origins):
    _, _, a, b = origins
    ctx, rec, client = context(a, b, cookie="sid=guard-must-not-be-injected")
    ctx.http.establish_session("guard-bearer", "sid=also-not-injected", "Bearer guard-secret")
    allowed = {a + "/secure/login": {"GET"}, a + "/vulnerable/cors": {"GET"}}
    try:
        async with NativeExperiment(ctx, browser._Call(), allowed) as n:
            await n.page.goto(a + "/secure/login")
            cookies = await n.page.context.cookies()
            assert cookies[0]["sameSite"] == "Lax"
            assert cookies[0]["httpOnly"] is False
            await n.page.evaluate("url => fetch(url,{credentials:'omit'})", a + "/vulnerable/cors")
            assert not any(k.lower() in {"cookie", "authorization"}
                           for k, _ in rec.rows[-1].request_headers)
            await n.page.evaluate("url => fetch(url,{credentials:'include'})", a + "/vulnerable/cors")
            h = {k.lower(): v for k, v in rec.rows[-1].request_headers}
            assert h.get("cookie") == "sid=browser-sensitive-cookie"
            assert "authorization" not in h
        assert ctx.http.jar("anon")[0]["sameSite"] == "Lax"
    finally:
        await _close(ctx.run_id, client)


async def test_proxy_rejects_connect_upgrades_ambiguity_caps_and_undeclared_egress(origins):
    target, second, a, b = origins
    ctx, rec, client = context(a, b)
    allowed = {a + "/secure/shell": {"GET"}}
    try:
        async with NativeExperiment(ctx, browser._Call(), allowed) as n:
            host = a.removeprefix("http://")
            base = f"GET {a}/secure/shell HTTP/1.1\r\nHost: {host}\r\n"
            invalid = [
                f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n",
                base + "Upgrade: websocket\r\n\r\n",
                base + "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                base + "Content-Length: 0\r\nContent-Length: 1\r\n\r\n",
                base + f"Content-Length: {MAX_BODY + 1}\r\n\r\n",
                base + "Cookie: a=1\r\nCookie: a=2\r\n\r\n",
                base + "Authorization: Bearer bad\r\n\r\n",
                base + "X-Long: " + "a" * 17000 + "\r\n\r\n",
                f"GET {b}/secure/shell HTTP/1.1\r\nHost: {b.removeprefix('http://')}\r\n\r\n",
                f"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
                f"POST {a}/secure/shell HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n",
            ]
            start = len(rec.rows)
            hits = len(target.hits), len(second.hits)
            for request in invalid:
                response = await exchange(n.address, request.encode())
                assert response.startswith(b"HTTP/1.1 502"), response[:50]
            assert len(rec.rows) == start
            assert (len(target.hits), len(second.hits)) == hits
            # Chromium must use the proxy even for a loopback origin; it cannot
            # exploit the usual implicit proxy-bypass exception.
            await n.page.goto(a + "/secure/shell")
            start = len(rec.rows)
            await n.page.evaluate("url => fetch(url).catch(()=>{})", b + "/secure/shell")
            assert len(rec.rows) == start and len(second.hits) == hits[1]
            # Exhaust the real connection budget with refused requests, not a
            # counter override. Even invalid input consumes the bounded budget.
            for _ in range(MAX_REQUESTS - n.count):
                response = await exchange(n.address, invalid[0].encode())
                assert response.startswith(b"HTTP/1.1 502")
            assert n.count == MAX_REQUESTS
            try:
                response = await exchange(n.address, (base + "\r\n").encode())
                assert not response
            except ConnectionResetError:
                pass
    finally:
        await _close(ctx.run_id, client)


async def test_timeout_closes_listener_clients_browser_and_does_not_contact_target(origins):
    _, _, a, b = origins
    ctx, rec, client = context(a, b)
    n = NativeExperiment(ctx, browser._Call(), {a + "/secure/shell": {"GET"}})
    writer = None
    try:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(2):
                async with n:
                    _, writer = await asyncio.open_connection(*n.address)
                    writer.write(b"GET ")
                    await writer.drain()
                    await asyncio.Event().wait()
        assert not n.server.is_serving() and not n.tasks and not n.writers
        assert n.driver._browser is None and not rec.rows
        with pytest.raises(OSError):
            await asyncio.open_connection(*n.address)
    finally:
        if writer:
            writer.close()
            await writer.wait_closed()
        await _close(ctx.run_id, client)


@pytest.mark.parametrize("url", ["https://127.0.0.1/", "http://example.com/"])
async def test_unsupported_or_unscoped_transport_never_opens_listener(origins, url):
    _, _, a, b = origins
    ctx, _, client = context(a, b)
    n = NativeExperiment(ctx, browser._Call(), {url: {"GET"}})
    try:
        with pytest.raises(ValueError):
            await n.__aenter__()
        assert n.server is None
    finally:
        await _close(ctx.run_id, client)
