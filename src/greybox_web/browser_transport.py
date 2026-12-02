"""Native Chromium HTTP experiments over a loopback-only guarded forward proxy.

Playwright route.fulfill uses CDP Fetch interception: a fulfilled cross-origin
response can bypass CORS and Chromium omits network preflight. This transport
does NOT intercept browser requests or implement CORS. Chromium's network stack
talks HTTP to this listener; only ctx.http talks to the target. There is no raw
outbound socket, CONNECT tunnel, TLS interception or credential injection.

This intentionally supports HTTP only, exact declared routes/methods, a bounded
request count/body/header size, one request per connection, and no WebSockets.
Ordinary browser tools still use their original dead-proxy routed transport.
"""
from __future__ import annotations

import asyncio
import re
from urllib.parse import urlsplit

from src.greybox_web.tools import browser

MAX_HEADERS = 16384
MAX_BODY = 65536
MAX_REQUESTS = 80
MAX_CONNECTIONS = 16
HOP = {"connection", "proxy-connection", "keep-alive", "transfer-encoding",
       "upgrade", "te", "trailer", "proxy-authenticate", "proxy-authorization"}
TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


class NativeExperiment:
    def __init__(self, ctx, call, allowed, *, mutation=False):
        self.ctx, self.call = ctx, call
        self.allowed = {u: frozenset(methods) for u, methods in allowed.items()}
        self.mutation = mutation
        self.server = self.driver = self.page = None
        self.tasks = set()
        self.writers = set()
        self.count = 0
        self.address = None

    async def __aenter__(self):
        if not self.allowed or any(urlsplit(u).scheme != "http" or
                not self.ctx.scope.check_url(u).allowed for u in self.allowed):
            raise ValueError("native experiments require declared scoped HTTP URLs")
        if self.ctx.scope.resource_lifecycle != "disposable_resettable":
            raise ValueError("native experiments require a disposable environment")
        if any(not methods or methods - {"GET", "HEAD", "POST", "OPTIONS"}
               for methods in self.allowed.values()):
            raise ValueError("unsupported native experiment method")
        if self.mutation and not self.ctx.scope.state_changing:
            raise ValueError("native mutations require disposable activity authorization")
        identity, seed, _ = browser._identity(self.ctx)
        metadata = self.ctx.http.sessions()
        if seed or any(s.get("authorization") and s.get("label") == identity for s in metadata):
            raise ValueError("native experiment cannot seed guard credentials")
        self.identity = identity
        try:
            self.server = await asyncio.start_server(self._accept, "127.0.0.1", 0,
                                                     limit=MAX_HEADERS)
            self.address = self.server.sockets[0].getsockname()
            self.driver = browser.BrowserSession(proxy_server=f"http://127.0.0.1:{self.address[1]}")
            jar = self.ctx.http.jar(identity) or []
            context = await self.driver.context(identity, None, self.ctx.base_url, jar=jar)
            self.page = await context.new_page()
            self.page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))
            self.page.on("popup", lambda p: asyncio.ensure_future(p.close()))
            return self
        except BaseException:
            await self.__aexit__(None, None, None)
            raise

    async def __aexit__(self, *_):
        if self.page:
            await browser._protect_jar(self.page, self.ctx, self.identity)
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        for writer in list(self.writers):
            writer.close()
        for task in list(self.tasks):
            task.cancel()
        if self.tasks:
            await asyncio.gather(*self.tasks, return_exceptions=True)
        if self.driver:
            await asyncio.wait_for(self.driver.close(), 5)

    def _accept(self, reader, writer):
        # Account accepted connections too, including partial/invalid requests.
        if len(self.tasks) >= MAX_CONNECTIONS or self.count >= MAX_REQUESTS:
            self.call.blocked.append({"reason": "native_proxy_cap"})
            writer.close()
            return
        self.count += 1
        self.writers.add(writer)
        task = asyncio.create_task(self._serve(reader, writer))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _serve(self, reader, writer):
        try:
            async with asyncio.timeout(10):
                await self._request(reader, writer)
        except Exception:
            self.call.blocked.append({"reason": "native_proxy_invalid_or_interrupted"})
            try:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
            except Exception:
                pass
        finally:
            writer.close()
            self.writers.discard(writer)
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _request(self, reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        if len(head) > MAX_HEADERS:
            raise ValueError("header cap")
        lines = head.decode("iso-8859-1").split("\r\n")
        method, url, version = lines[0].split(" ")
        p = urlsplit(url)
        if (version != "HTTP/1.1" or method == "CONNECT" or p.scheme != "http"
                or p.username or p.password or p.fragment or not p.hostname
                or url not in self.allowed or method not in self.allowed[url]
                or not self.ctx.scope.check_url(url).allowed):
            raise ValueError("undeclared request")
        if method not in {"GET", "HEAD", "OPTIONS"} and not self.mutation:
            raise ValueError("mutation denied")
        headers = []
        for line in lines[1:-2]:
            k, sep, v = line.partition(":")
            if not sep or not TOKEN.fullmatch(k) or any(ord(c) < 32 and c != "\t" for c in v):
                raise ValueError("malformed header")
            headers.append((k.lower(), v.strip()))
        names = [k for k, _ in headers]
        if any(names.count(k) > 1 for k in {"host", "content-length", "cookie"}):
            raise ValueError("ambiguous framing or identity")
        h = dict(headers)
        if (h.get("host") != p.netloc or "transfer-encoding" in h or "upgrade" in h
                or "authorization" in h or "proxy-authorization" in h
                or "expect" in h or h.get("connection", "").lower() not in {"", "close", "keep-alive"}):
            raise ValueError("unsupported protocol or credential")
        length = h.get("content-length", "0")
        if not length.isascii() or not length.isdecimal() or len(length) > 6 or int(length) > MAX_BODY:
            raise ValueError("body cap")
        body = await reader.readexactly(int(length))
        response = await self.ctx.http.request(method, url,
            headers=[(k, v) for k, v in headers if k not in HOP | {"cookie", "host", "content-length"}],
            body=body or None, content_type=h.get("content-type"), follow=False,
            cookie=h.get("cookie", ""), session="anon", state_changing=self.mutation)
        self.call.exchange_ids.extend(response.exchange_ids or [])
        self.call.requests.append({"method": method, "status": response.status})
        if response.truncated:
            raise ValueError("truncated upstream response")
        # Preserve CORS/cookie/cache headers, including repeated Set-Cookie. The
        # guard decodes gzip/deflate; remove only that corresponding encoding.
        rh = []
        for k, v in response.headers:
            lk = k.lower()
            if lk in HOP | {"content-length"}:
                continue
            if lk == "content-encoding" and v.lower().strip() in {"gzip", "x-gzip", "deflate"}:
                continue
            if not TOKEN.fullmatch(k) or "\r" in v or "\n" in v:
                raise ValueError("invalid upstream header")
            rh.append(f"{k}: {v}\r\n".encode("iso-8859-1"))
        payload = response.body or b""
        writer.write(f"HTTP/1.1 {response.status} Response\r\n".encode() + b"".join(rh)
            + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + (b"" if method == "HEAD" else payload))
        await writer.drain()
