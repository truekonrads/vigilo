"""Context encoding observations through real guarded loopback HTTP."""
import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from tests.greybox_web.test_accesspolicy import context
from src.greybox_web.tools import get as get_tool


@pytest.fixture
def target():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            server.hits.append(self.path)
            parts = urlsplit(self.path)
            mode, kind = parts.path.strip('/').split('/')
            value = parse_qs(parts.query, keep_blank_values=True).get('q', [''])[0]
            if mode == 'double':
                value = unquote(value)
            if kind == 'html_text':
                body = '<div id="sink">' + (value if mode == 'raw' else html.escape(value)) + '</div>'
            elif kind == 'html_attribute':
                body = '<input id="sink" value="' + (value if mode == 'raw' else html.escape(value, quote=True)) + '">'
            elif kind == 'url':
                body = '<a id="sink" href="/search?q=' + (value if mode == 'raw' else quote(value, safe='')) + '">search</a>'
            else:
                encoded = json.dumps(value).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026').replace("'", '\\u0027')
                body = '<script id="sink">const value = ' + ('"' + value + '"' if mode == 'raw' else encoded) + ';</script>'
            if mode == 'missing':
                body = '<html>unrelated page</html>'
            if mode == 'duplicate':
                body += body
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(body.encode())

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.hits = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f'http://127.0.0.1:{server.server_port}/'
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def policy(kind, mode):
    case = dict(id=f'{mode}-{kind}', url=f'/{mode}/{kind}', parameter='q', session='anon',
                context=kind, sink_id='sink')
    if kind in ('html_attribute', 'url'):
        case['attribute'] = 'value' if kind == 'html_attribute' else 'href'
    return dict(schema='vigilo.asvs.verification/1', method='injection.policy', cases=[case])


@pytest.mark.parametrize('kind', ['html_text', 'html_attribute', 'url', 'javascript'])
@pytest.mark.parametrize('mode', ['encoded', 'raw', 'double'])
async def test_context_encoding_and_canonicalization_controls(target, kind, mode):
    spec = get_tool('injection.policy')
    assert spec is not None
    async with context(target) as (ctx, rec):
        ctx.owner_policy = policy(kind, mode)
        result = await spec.run(ctx)
    assert len(target[0].hits) == 3
    assert len(rec.rows) == 3
    assert not result.findings
    facts = result.observations[0].facts
    assert facts['state'] == 'inconclusive' and facts['coverage'] == 'partial'
    assert facts['execution_proven'] is False
    assert len(facts['probes']) == 3
    labels = {row['kind']: row['outcome'] for row in facts['probes']}
    if mode == 'encoded':
        assert set(labels.values()) == {'encoding_observed'}
    elif mode == 'raw':
        assert labels['metacharacters'] == 'unencoded_indicator'
    else:
        assert labels['encoded_literal'] == 'changed_literal_or_unsupported_encoding'
        assert labels['literal_control'] == 'changed_literal_or_unsupported_encoding'
    assert all(row['exchange_ids'] for row in facts['probes'])


@pytest.mark.parametrize('mode', ['missing', 'duplicate'])
async def test_ambiguous_or_unrelated_sinks_do_not_count_as_safe_encoding(target, mode):
    spec = get_tool('injection.policy')
    assert spec is not None
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy('html_text', mode)
        result = await spec.run(ctx)
    assert all(probe['outcome'] == 'context_unresolved' for probe in result.observations[0].facts['probes'])


async def test_unreviewed_invalid_denied_and_budgeted_encoding_cases(target):
    spec = get_tool('injection.policy')
    assert spec is not None
    async with context(target) as (ctx, _):
        ctx.params['policy'] = policy('html_text', 'encoded')
        assert (await spec.run(ctx)).observations[0].facts['state'] == 'blocked'
        ctx.owner_policy = policy('html_text', 'encoded')
        ctx.owner_policy['cases'][0]['script'] = 'never execute policy text'
        assert (await spec.run(ctx)).observations[0].facts['state'] == 'blocked'
        ctx.owner_policy = policy('html_text', 'encoded')
        ctx.owner_policy['cases'][0]['session'] = 'unknown-user'
        assert (await spec.run(ctx)).observations[0].facts['state'] == 'blocked'
    assert target[0].hits == []
    async with context(target, excluded=['/encoded']) as (ctx, _):
        ctx.owner_policy = policy('html_text', 'encoded')
        assert (await spec.run(ctx)).observations[0].facts['state'] == 'blocked'
    assert target[0].hits == []
    async with context(target, budget=1) as (ctx, _):
        ctx.owner_policy = policy('html_text', 'encoded')
        facts = (await spec.run(ctx)).observations[0].facts
        assert facts['state'] == 'blocked' and len(facts['probes']) == 1
    assert len(target[0].hits) == 1
