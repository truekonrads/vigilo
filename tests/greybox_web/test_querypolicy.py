"""Real SQLite interpretation versus bound parameters over guarded loopback."""
import copy
import json
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from src.greybox_web.tools.injection import bounded_query
from tests.greybox_web.test_accesspolicy import context


@pytest.fixture
def target():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parts = urlsplit(self.path)
            value = parse_qs(parts.query)['id'][0]
            server.hits.append((parts.path, value, self.headers.get('Cookie')))
            if parts.path == '/double':
                value = unquote(value)
            # Each request runs a real isolated database, with an extra record
            # to detect accidental result-set expansion. No shared mutable DB.
            with sqlite3.connect(':memory:') as db:
                db.execute('CREATE TABLE synthetic (id INTEGER, marker TEXT)')
                db.executemany('INSERT INTO synthetic VALUES (?, ?)',
                               [(7, 'vgl-synthetic-7'), (8, 'not-authorized-for-probe')])
                if parts.path == '/secure':
                    rows = db.execute('SELECT id, marker FROM synthetic WHERE id = ?', (value,)).fetchall()
                elif re.fullmatch(r'[0-9]+(?: AND 1=[01])?', value):
                    # Deliberately vulnerable numeric query; the fixture's
                    # ingress grammar rejects malformed literals without SQL
                    # errors, but still permits these boolean expressions.
                    rows = db.execute('SELECT id, marker FROM synthetic WHERE id = ' + value).fetchall()
                else:
                    rows = []
                server.results.append(rows)
            body = json.dumps({'records': [dict(id=n, marker=m) for n, m in rows]})
            status = 200
            if parts.path == '/status-only':
                body = '{}'
            elif parts.path == '/canned-error':
                body = 'sqlite3.OperationalError: SQL syntax error'
            elif parts.path == '/wrong-resource':
                body = '{"records":[{"id":8,"marker":"other"}]}'
            elif parts.path == '/duplicate':
                body = '{"records":[],"records":[]}'
            elif parts.path == '/expanded':
                body = '{"records":[{"id":7,"marker":"vgl-synthetic-7"},{"id":8,"marker":"other"}]}'
            elif parts.path == '/boolean-id':
                body = '{"records":[{"id":true,"marker":"vgl-synthetic-7"}]}'
            elif parts.path == '/redirect':
                status = 302
            elif parts.path == '/large':
                body += ' ' * 5000
            elif parts.path == '/unstable' and len(server.hits) == 6:
                body = '{"records":[]}'
            self.send_response(status)
            self.send_header('Content-Type', 'text/html' if parts.path == '/html' else 'application/json')
            if status == 302:
                self.send_header('Location', '/vulnerable?id=7')
            self.end_headers()
            self.wfile.write(body.encode())

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.hits, server.results = [], []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f'http://127.0.0.1:{server.server_port}/'
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def policy(mode='vulnerable'):
    return dict(schema='vigilo.asvs.verification/1', method='injection.query_policy', cases=[dict(
        id='sqlite-lookup', url='/' + mode, parameter='id', session='owner', engine='sqlite',
        record_id=7, marker='vgl-synthetic-7', inventory=dict(input_ref='input-7',
            boundary='synthetic-lookup', build_id='fixture-v1', query_shape='single_numeric_id_equality',
            purpose='read_only_synthetic_lookup', source=dict(file='fixture.py', line=1,
                sink='sqlite.execute', build_id='fixture-v1')))])


@pytest.mark.parametrize('mode,expected,rows', [
    ('vulnerable', 'bounded_query_interpretation_observed', [1, 1, 1, 0, 0, 1]),
    ('secure', 'no_interpretation_observed', [1, 1, 0, 0, 0, 1]),
    ('double', 'query_boundary_unresolved', [1, 1, 1, 0, 1, 1]),
])
async def test_independently_predicted_database_controls(target, mode, expected, rows):
    async with context(target) as (ctx, rec):
        ctx.http = ctx.http._client.bind('injection.query_policy')
        ctx.owner_policy = policy(mode)
        result = await bounded_query(ctx)
    facts = result.observations[0].facts
    assert facts['outcome'] == expected
    assert [len(r) for r in target[0].results] == rows
    assert len(rec.rows) == 6
    assert all(cookie == 'sid=owner' for _, _, cookie in target[0].hits)
    assert [v for _, v, _ in target[0].hits] == [
        '7', '0007', '7 AND 1=1', '7 AND 1=0', '7%20AND%201%3D1', '7']
    assert facts['interpretation_observed'] == (mode == 'vulnerable')
    assert facts['state'] == 'inconclusive' and facts['coverage'] == 'partial'
    assert facts['boundary'] == 'synthetic-lookup'
    assert all(p['exchange_ids'] for p in facts['probes'])
    assert not result.findings
    assert 'not-authorized-for-probe' not in json.dumps(facts)
    assert 'vgl-synthetic-7' not in json.dumps(facts)


@pytest.mark.parametrize('mode', ['status-only', 'canned-error', 'wrong-resource', 'duplicate',
                                  'expanded', 'html', 'redirect', 'large', 'unstable', 'boolean-id'])
async def test_response_or_status_alone_never_proves_predicate(target, mode):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy(mode)
        if mode == 'boolean-id':
            ctx.owner_policy['cases'][0]['record_id'] = 1
        result = await bounded_query(ctx)
    facts = result.observations[0].facts
    assert facts['outcome'] == 'query_boundary_unresolved'
    assert not facts['interpretation_observed']
    assert len(target[0].hits) == (6 if mode == 'unstable' else 1)


@pytest.mark.parametrize('source,build', [(None, 'fixture-v1'),
    (dict(file='fixture.py', line=1, sink='sqlite.execute', build_id='different'), 'fixture-v1'),
    (dict(file='fixture.py', line=1, sink='sqlite.execute', build_id='unknown'), 'unknown')])
async def test_missing_source_or_build_remains_gap(target, source, build):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy()
        ctx.owner_policy['cases'][0]['inventory'].update(source=source, build_id=build)
        facts = (await bounded_query(ctx)).observations[0].facts
    assert facts['interpretation_observed']
    assert 'source_correspondence_missing_or_unresolved' in facts['gaps']


@pytest.mark.parametrize('change', [dict(sql='SELECT 1'), dict(record_id=True), dict(engine='postgres'),
    dict(session='unknown'), dict(url='/vulnerable?extra=1'), dict(record_id=0),
    dict(inventory=None), dict(marker='unsafe marker')])
async def test_closed_contract_denies_before_traffic(target, change):
    async with context(target) as (ctx, _):
        ctx.owner_policy = policy()
        ctx.owner_policy['cases'][0].update(change)
        facts = (await bounded_query(ctx)).observations[0].facts
    assert facts['state'] == 'blocked' and target[0].hits == []


async def test_only_resolved_current_policy_is_used(target):
    async with context(target) as (ctx, _):
        ctx.params['policy'] = policy()
        assert (await bounded_query(ctx)).observations[0].facts['state'] == 'blocked'
        ctx.owner_policy = policy()
        ctx.owner_policy_error = 'revoked'
        assert (await bounded_query(ctx)).observations[0].facts['state'] == 'blocked'
    assert target[0].hits == []


@pytest.mark.parametrize('options', [dict(excluded=['/vulnerable']), dict(auth_testing=False),
                                   dict(private=False)])
async def test_policy_cannot_grant_scope_identity_or_network(target, options):
    async with context(target, **options) as (ctx, _):
        ctx.owner_policy = policy()
        assert (await bounded_query(ctx)).observations[0].facts['state'] == 'blocked'
    assert target[0].hits == []


@pytest.mark.parametrize('cancel', [False, True])
async def test_budget_and_cancellation_stop_remaining_cases(target, cancel):
    async with context(target, budget=2) as (ctx, rec):
        ctx.owner_policy = policy()
        ctx.owner_policy['cases'].append(copy.deepcopy(ctx.owner_policy['cases'][0]))
        if cancel:
            ctx.http._client.budget.cancelled = True
        result = await bounded_query(ctx)
    facts = result.observations[0].facts
    assert facts['state'] == 'blocked'
    assert facts['gap'] == ('RunCancelled' if cancel else 'BudgetExhausted')
    assert len(target[0].hits) == len(rec.rows) == (0 if cancel else 2)
    assert result.counts['unattempted_cases'] == 1
