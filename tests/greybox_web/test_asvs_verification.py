"""Reviewed policy admission and observation export through authenticated APIs."""
import json
import uuid

import pytest
from fastapi import HTTPException

from src.asvs.verification import resolve_policy
from src.greybox_web.models import GreyboxGraphNode, GreyboxRun, GreyboxWorkOrder
from tests.greybox_web.test_asvs_api import (
    case, create, endpoint, owner_ref, result, review_document, upload,
)


def policy(method='authz.policy'):
    return dict(schema='vigilo.asvs.verification/1', method=method,
                cases=[dict(id='read-control')])


async def reviewed(client, c, a, method='authz.policy', **changes):
    doc = await upload(client, c, a, media_type='application/json',
                       evidence_kind='policy', coverage='partial',
                       text=json.dumps(policy(method)), **changes)
    await review_document(client, c, a, doc)
    ref = await owner_ref(client, c, a, doc)
    return doc, dict(assessment_id=a['id'], policy_id=doc['id'],
                     policy_sha256=ref['sha256'])


async def test_policy_execution_requires_current_review_and_pinned_snapshot(
        client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    doc = await upload(client, c, a, media_type='application/json', evidence_kind='policy',
                       coverage='partial', text=json.dumps(policy()))
    params = dict(assessment_id=a['id'], policy_id=doc['id'], policy_sha256='0' * 64)
    async with session_maker() as s:
        run = await s.get(GreyboxRun, c['grey'])
        with pytest.raises(HTTPException):
            await resolve_policy(s, run, 'authz.policy', params)
    await review_document(client, c, a, doc)
    ref = await owner_ref(client, c, a, doc)
    params['policy_sha256'] = ref['sha256']
    async with session_maker() as s:
        run = await s.get(GreyboxRun, c['grey'])
        if c['mode'] == 'whitebox':
            with pytest.raises(HTTPException, match='outside this run'):
                await resolve_policy(s, run, 'authz.policy', params)
            return
        value, admitted = await resolve_policy(s, run, 'authz.policy', params)
        assert value == policy() and admitted == ref
        for changed in ({'policy_sha256': 'f' * 64}, {'assessment_id': str(uuid.uuid4())}):
            with pytest.raises(HTTPException):
                await resolve_policy(s, run, 'authz.policy', {**params, **changed})
        with pytest.raises(HTTPException, match='schema, method'):
            await resolve_policy(s, run, 'session.policy', params)
    await review_document(client, c, a, doc, expected_revision=1, decision='rejected')
    async with session_maker() as s:
        run = await s.get(GreyboxRun, c['grey'])
        with pytest.raises(HTTPException, match='acceptance'):
            await resolve_policy(s, run, 'authz.policy', params)


async def test_policy_snapshot_change_and_supersession_fail_closed(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    doc, params = await reviewed(client, c, a)
    if c['mode'] == 'whitebox':
        return
    await upload(client, c, a, supersedes=doc['id'], version='new-policy',
                 media_type='application/json', evidence_kind='policy', coverage='partial',
                 text=json.dumps(policy()))
    async with session_maker() as s:
        run = await s.get(GreyboxRun, c['grey'])
        with pytest.raises(HTTPException, match='superseded'):
            await resolve_policy(s, run, 'authz.policy', params)
        run.scope = {'include': ['/changed']}
        await s.commit()
        with pytest.raises(HTTPException, match='context changed'):
            await resolve_policy(s, run, 'authz.policy', params)


async def test_completed_instrument_observations_are_partial_checksummed_evidence(
        client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    doc, params = await reviewed(client, c, a)
    policy_reference = await owner_ref(client, c, a, doc)
    async with session_maker() as s:
        work = GreyboxWorkOrder(run_id=c['grey'], dedup_key='policy-test', kind='discovery',
            tool='authz.policy', title='Bounded field check', reason='Reviewed test policy',
            params=params, created_seq=1, status='done')
        s.add(work)
        await s.flush()
        node = GreyboxGraphNode(run_id=c['grey'], kind='observation', key='policy-test',
            label='Protected field read', status='recorded', work_order_id=work.id,
            version=1, created_version=1,
            data={'facts': {'state': 'fail', 'coverage': 'partial', 'observed': True,
                            '_policy_reference': policy_reference}})
        s.add(node)
        await s.commit()
        node_id, work_id = node.id, work.id
    prefix = f"/asvs/assessments/{a['id']}"
    path = prefix + f'/evidence/observation/{node_id}'
    response = await client.get(path, headers=c['owner'])
    if c['mode'] == 'whitebox':
        assert response.status_code == 422
        return
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['coverage'] == 'partial' and data['content']['tool'] == 'authz.policy'
    assert (await client.get(path, headers=c['reader'])).status_code == 404
    candidates = (await client.get(prefix + '/candidates?kind=observation', headers=c['owner'])).json()
    assert [v['id'] for v in candidates['items']] == [str(node_id)]
    ref = {k: data[k] for k in ('assessment_id', 'kind', 'id', 'sha256')}
    body = result('fail', evidence_refs=[ref])
    body['subresults'][0].update(method='authz.policy', state='fail')
    accepted = await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])
    assert accepted.status_code == 200, accepted.text
    exported = (await client.get(prefix + '/export/json', headers=c['owner'])).json()
    assert exported['totals']['fail'] == 1 and exported['totals']['pass'] == 0
    async with session_maker() as s:
        node = await s.get(GreyboxGraphNode, node_id)
        node.data = {'facts': {'state': 'inconclusive', '_policy_reference': policy_reference}}
        node.version = 2
        await s.commit()
    stale = result('fail', revision=1, evidence_refs=[ref])
    assert (await client.post(endpoint(a, 'determination'), json=stale, headers=c['owner'])).status_code == 409
    async with session_maker() as s:
        node = await s.get(GreyboxGraphNode, node_id)
        node.version = 1
        node.data = data['content']['data']
        await s.commit()
    await review_document(client, c, a, doc, expected_revision=1, decision='rejected')
    matrix = (await client.get(prefix, headers=c['owner'])).json()
    row = next(r for r in matrix['requirements'] if r['requirement_id'] == 'V3.4.1')
    assert row['state'] == 'fail' and row['stale']
    assert (await client.get(path, headers=c['owner'])).status_code == 422
    async with session_maker() as s:
        work = await s.get(GreyboxWorkOrder, work_id)
        work.status = 'failed'
        await s.commit()
    assert (await client.get(path, headers=c['owner'])).status_code == 422


async def test_observation_candidate_paging_keeps_shared_version_batch(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    if c['mode'] == 'whitebox':
        return
    async with session_maker() as s:
        work = GreyboxWorkOrder(run_id=c['grey'], dedup_key='paging-test', kind='discovery',
            tool='authz.policy', title='Bounded observations', reason='Reviewed policy',
            params={}, created_seq=1, status='done')
        s.add(work)
        await s.flush()
        for index in range(103):
            s.add(GreyboxGraphNode(run_id=c['grey'], kind='observation', key=f'paging-{index}',
                label='Partial observation', status='recorded', work_order_id=work.id,
                version=1, created_version=1, data={}))
        await s.commit()
    path = f"/asvs/assessments/{a['id']}/candidates?kind=observation"
    first = (await client.get(path, headers=c['owner'])).json()
    second = (await client.get(path + f"&after={first['next_after']}", headers=c['owner'])).json()
    assert len(first['items']) == 100 and len(second['items']) == 3
    assert second['next_after'] is None
    assert len({row['id'] for row in first['items'] + second['items']}) == 103


@pytest.mark.parametrize('method', ['authz.policy', 'injection.policy', 'browser.injection_policy'])
async def test_supervisor_rechecks_owner_policy_before_instrument_execution(
        client, session_maker, case, method):
    from types import SimpleNamespace
    from src.greybox_web.netguard import Budget, GuardedHttpClient, NetPolicy, NullRecorder
    from src.greybox_web.scope import ScopePolicy
    from src.greybox_web.supervisor import RunSupervisor, WOJob
    c = case
    if c['mode'] == 'whitebox':
        return
    a, _ = await create(client, c)
    doc, params = await reviewed(client, c, a, method=method)
    scope = ScopePolicy.from_dict(dict(allowed_hosts=['example.test'],
        allowed_schemes=['https'], allowed_ports=[443], path_prefixes=['/run'],
        allow_auth_testing=True))
    http = GuardedHttpClient(scope=scope, budget=Budget(10, 10),
        policy=NetPolicy(), recorder=NullRecorder())
    supervisor = object.__new__(RunSupervisor)
    supervisor.factory = session_maker
    supervisor.run_id = c['grey']
    supervisor.snap = SimpleNamespace(scope=scope, limits={}, base_url='https://example.test',
                                      target_id=c['target'])
    supervisor.client, supervisor.net = http, None
    supervisor._account_secrets, supervisor.run_dynamic_tools = {}, {}
    job = WOJob(uuid.uuid4(), method, params, 'policy-execution', uuid.uuid4(), 1)
    try:
        admitted = await supervisor._run_tool('discovery-1', job)
        assert admitted.outcome == 'ok'
        provenance = admitted.result.observations[-1].facts
        assert provenance['policy_reference']['id'] == doc['id']
        assert provenance['coverage'] == 'partial' and not provenance['automatic_determination']
        assert http.budget.used == 0  # invalid case cannot create target traffic
        await review_document(client, c, a, doc, expected_revision=1, decision='rejected')
        rejected = await supervisor._run_tool('discovery-1', job)
        assert rejected.result.observations[0].facts['state'] == 'blocked'
        assert 'acceptance' in rejected.result.observations[0].facts['reason']
    finally:
        await http.aclose()
