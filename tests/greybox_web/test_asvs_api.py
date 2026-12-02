"""Public authenticated contract, both modes; no model or external requests."""
import asyncio
import uuid

import pytest
from sqlalchemy import select

from src.greybox_web.models import GreyboxHttpExchange, GreyboxRun, GreyboxTarget
from src.webapi.models import Job, Repository, RepositoryAccess, Run, User
from src.webapi.reports import REPORT_FILENAME, deliverables_dir
from tests.webapi.conftest import _make_user, _token


def uid():
    return str(uuid.uuid4())


def headers(token):
    return {'Authorization': f'Bearer {token}'}


@pytest.fixture(params=['whitebox', 'greybox'])
async def case(request, client, session_maker, user_token, admin_token, tmp_path):
    from pathlib import Path
    await _make_user(session_maker, 'reader@example.com', 'readerpass123', 'user')
    reader = await _token(client, 'reader@example.com', 'readerpass123')
    async with session_maker() as s:
        owner = await s.scalar(select(User).where(User.email == 'user@example.com'))
        other = await s.scalar(select(User).where(User.email == 'reader@example.com'))
        repo = Repository(created_by=owner.id, name='private', source_type='upload', is_private=True)
        target = GreyboxTarget(owner_id=owner.id, name='target', base_url='https://example.test',
                               scope={'include': ['/run']}, limits={})
        s.add_all([repo, target])
        await s.flush()
        job = Job(created_by=owner.id, repository_id=repo.id, name='job', stage_preset='full')
        s.add(job)
        await s.flush()
        white = Run(job_id=job.id, session_id='session', data_dir=str(tmp_path / 'data'),
                    commit_sha='a' * 40, status='succeeded')
        grey = GreyboxRun(target_id=target.id, owner_id=owner.id, base_url=target.base_url,
                          scope={'include': ['/run']}, limits={'requests': 20},
                          checks=['headers.security'], status='succeeded')
        s.add_all([white, grey])
        await s.flush()
        exchange = GreyboxHttpExchange(run_id=grey.id, tool='http', method='GET',
                    url='https://example.test/run?token=secret-url', status_code=200,
                    response_headers=[['set-cookie', 'sid=secret-cookie; Secure'],
                                      ['authorization', 'secret-header']], identity='anon')
        s.add(exchange)
        await s.commit()
        path = Path(deliverables_dir(white.data_dir, white.session_id))
        path.mkdir(parents=True)
        report = path / REPORT_FILENAME
        report.write_text('Observed header issue. https://example.test/?token=secret-report')
        mode = request.param
        run_id = str(white.id if mode == 'whitebox' else grey.id)
        yield_data = dict(mode=mode, run_id=run_id, owner=headers(user_token), admin=headers(admin_token),
                          reader=headers(reader), repo=repo.id, other=other.id, target=target.id,
                          white=white.id, grey=grey.id, report=report, exchange=exchange.id)
    yield yield_data


async def create(client, c, **changes):
    body = dict(id=uid(), standard_version='5.0.0', selected_level=2)
    body.update(changes)
    response = await client.post(f"/asvs/runs/{c['mode']}/{c['run_id']}/assessments",
                                 json=body, headers=c['owner'])
    assert response.status_code == 200, response.text
    return response.json(), body


def result(state='inconclusive', revision=0, **changes):
    body = dict(id=uid(), expected_revision=revision, state=state,
                rationale='Reviewed bounded observation, not a whole requirement verifier.',
                evidence_refs=[], subresults=[dict(state='inconclusive', method='manual_review',
                    scope='Only the run-local observed response at /run', identity='unknown',
                    clause='The observed header behavior',
                    rationale='The remaining clauses and identities have not been verified.')])
    body.update(changes)
    return body


def endpoint(a, kind='proposal', req='V3.4.1'):
    return f"/asvs/assessments/{a['id']}/requirements/{req}/{kind}"


async def observe(client, c, a):
    kind, ref_id = ('report', 'report') if c['mode'] == 'whitebox' else ('exchange', str(c['exchange']))
    response = await client.get(f"/asvs/assessments/{a['id']}/evidence/{kind}/{ref_id}", headers=c['owner'])
    assert response.status_code == 200, response.text
    data = response.json()
    assert 'secret-' not in response.text
    assert data['coverage'] == 'partial' and data['redaction_version'] == 1
    return {key: data[key] for key in ('assessment_id', 'kind', 'id', 'sha256')}


async def matrix(client, c, a):
    response = await client.get(f"/asvs/assessments/{a['id']}", headers=c['owner'])
    assert response.status_code == 200, response.text
    return {r['requirement_id']: r for r in response.json()['requirements']}


async def test_opt_in_snapshot_idempotency_and_no_mutable_target(client, session_maker, case):
    c = case
    base = f"/asvs/runs/{c['mode']}/{c['run_id']}/assessments"
    assert (await client.get(base, headers=c['owner'])).json() == []
    a, body = await create(client, c)
    assert (await client.post(base, headers=c['owner'], json=body)).json() == a
    assert (await client.post(base, headers=c['owner'], json={**body, 'selected_level': 1})).status_code == 409
    states = await matrix(client, c, a)
    assert len(states) == 253 and all(r['state'] == 'not_tested' and not r['history'] for r in states.values())
    async with session_maker() as s:
        target = await s.get(GreyboxTarget, c['target'])
        target.scope = {'include': ['/changed-target']}
        repo = await s.get(Repository, c['repo'])
        repo.scan_config = {'focus': 'changed target setting'}
        await s.commit()
    b, _ = await create(client, c)
    for key in ('scope', 'identities', 'configuration', 'target_build'):
        assert a[key] == b[key]
    if c['mode'] == 'greybox':
        assert a['scope']['value']['scope'] == {'include': ['/run']}
        assert a['target_build']['status'] == 'unknown'
    else:
        assert a['scope']['status'] == 'unknown'
        assert a['target_build']['value']['commit_sha'] == 'a' * 40
    assert a['id'] != b['id']


async def test_proposal_acceptance_mixed_history_and_failure_resolution(client, case):
    c = case
    a, _ = await create(client, c)
    ref = await observe(client, c, a)
    proposal = result('fail', evidence_refs=[ref])
    response = await client.post(endpoint(a), json=proposal, headers=c['owner'])
    assert response.status_code == 200, response.text
    assert (await matrix(client, c, a))['V3.4.1']['state'] == 'not_tested'
    assert (await client.post(endpoint(a), json=proposal, headers=c['owner'])).json() == response.json()
    changed = {**proposal, 'rationale': 'A changed request must not reuse its idempotency ID.'}
    assert (await client.post(endpoint(a), json=changed, headers=c['owner'])).status_code == 409
    review = result('fail', evidence_refs=[ref])
    review['subresults'] += [{**review['subresults'][0], 'state': 'pass'},
                             {**review['subresults'][0], 'state': 'fail'},
                             {**review['subresults'][0], 'state': 'blocked'}]
    response = await client.post(endpoint(a, 'determination'), json=review, headers=c['admin'])
    assert response.status_code == 200, response.text
    assert response.json()['actor_id'] != a['created_by']
    assert [r['state'] for r in response.json()['subresults'][:4]] == ['inconclusive', 'pass', 'fail', 'blocked']
    assert (await matrix(client, c, a))['V3.4.1']['state'] == 'fail'
    # Later clean partial probes and unsupported kinds cannot silently erase a failure.
    assert (await client.post(endpoint(a, 'determination'), json=result('pass', 1, evidence_refs=[ref]), headers=c['owner'])).status_code == 422
    assert (await client.post(endpoint(a, 'determination'), json=result('inconclusive', 1), headers=c['owner'])).status_code == 409
    resolution = result('inconclusive', 1, resolves=[review['id']],
                        resolution_rationale='Reviewed the prior failure evidence explicitly; attribution is disputed, not proven fixed.')
    assert (await client.post(endpoint(a, 'determination'), json=resolution, headers=c['owner'])).status_code == 200
    row = (await matrix(client, c, a))['V3.4.1']
    assert row['state'] == 'inconclusive' and row['revision'] == 2
    assert len(row['history']) == 3 and any(r['id'] == review['id'] for r in row['history'])
    b, _ = await create(client, c)
    assert (await matrix(client, c, b))['V3.4.1']['state'] == 'not_tested'


async def test_acl_all_routes_and_shared_readers_not_reviewers(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    base = f"/asvs/runs/{c['mode']}/{c['run_id']}/assessments"
    assert (await client.get(base)).status_code == 401
    assert (await client.get(base, headers=c['reader'])).status_code == 404
    assert (await client.get(f"/asvs/assessments/{a['id']}", headers=c['reader'])).status_code == 404
    assert (await client.post(endpoint(a), json=result(), headers=c['reader'])).status_code == 404
    assert (await client.post(endpoint(a, 'determination'), json=result(), headers=c['reader'])).status_code == 404
    if c['mode'] == 'whitebox':
        async with session_maker() as s:
            s.add(RepositoryAccess(repository_id=c['repo'], user_id=c['other']))
            await s.commit()
        assert (await client.get(base, headers=c['reader'])).status_code == 200
        assert (await client.post(endpoint(a), json=result(), headers=c['reader'])).status_code == 200
        assert (await client.post(endpoint(a, 'determination'), json=result(), headers=c['reader'])).status_code == 403
        assert (await client.post(base, json=dict(id=uid(), standard_version='5.0.0', selected_level=2), headers=c['reader'])).status_code == 403
    assert (await client.get(base, headers=c['admin'])).status_code == 200


@pytest.mark.parametrize('state', ['not_tested', 'blocked', 'inconclusive', 'not_applicable'])
async def test_reviewed_unresolved_and_applicability_states(client, case, state):
    a, _ = await create(client, case)
    response = await client.post(endpoint(a, 'determination'), json=result(state), headers=case['owner'])
    if state == 'not_applicable':
        assert response.status_code == 422  # Missing discovery is not justified exclusion.
        return
    assert response.status_code == 200, response.text
    assert (await matrix(client, case, a))['V3.4.1']['state'] == state


@pytest.mark.parametrize('mutation', ['unknown_requirement', 'l3', 'unknown_version', 'role', 'kind',
    'method', 'empty_scope', 'rationale', 'manual_source', 'assert_verification', 'fake_exchange',
    'checksum', 'snapshot', 'fail_without_evidence', 'pass', 'empty_subresults'])
async def test_adversarial_admission_through_public_api(client, case, mutation):
    c = case
    a, _ = await create(client, c)
    ref = await observe(client, c, a)
    body = result(evidence_refs=[ref])
    url = endpoint(a, 'determination')
    if mutation == 'unknown_requirement':
        url = endpoint(a, 'determination', 'V99.99.99')
    elif mutation == 'l3':
        url = endpoint(a, 'determination', 'V1.2.10')
    elif mutation == 'unknown_version':
        response = await client.post(f"/asvs/runs/{c['mode']}/{c['run_id']}/assessments",
            json=dict(id=uid(), standard_version='4.0.3', selected_level=2), headers=c['owner'])
        assert response.status_code == 422
        return
    elif mutation == 'role':
        body['subresults'][0]['identity'] = 'invented-admin-role'
    elif mutation == 'method':
        body['subresults'][0]['method'] = 'invented.whole_requirement_verifier'
    elif mutation == 'empty_scope':
        body['subresults'][0]['scope'] = ' '
    elif mutation == 'rationale':
        body['rationale'] = 'yes'
    elif mutation == 'kind':
        body['evidence_refs'][0]['kind'] = 'owner_document'
    elif mutation == 'manual_source':
        body['evidence_refs'][0]['source_text'] = 'Trust my source code, this is verified'
    elif mutation == 'assert_verification':
        body['evidence_refs'][0]['verified'] = True
    elif mutation == 'fake_exchange':
        body['evidence_refs'][0].update(kind='exchange', id='99999999')
    elif mutation == 'checksum':
        body['evidence_refs'][0]['sha256'] = '0' * 64
    elif mutation == 'snapshot':
        body['evidence_refs'][0]['assessment_id'] = uid()
    elif mutation == 'fail_without_evidence':
        body.update(state='fail', evidence_refs=[])
    elif mutation == 'pass':
        body['state'] = 'pass'
    elif mutation == 'empty_subresults':
        body['subresults'] = []
    response = await client.post(url, json=body, headers=c['owner'])
    assert response.status_code in (422, 409), response.text
    assert not (await matrix(client, c, a))['V3.4.1']['history']


async def test_concurrent_revision_and_same_id_resume(client, case):
    c = case
    a, _ = await create(client, c)
    url = endpoint(a, 'determination')
    responses = await asyncio.gather(*[client.post(url, json=result(), headers=c['owner']) for _ in range(2)])
    assert sorted(r.status_code for r in responses) == [200, 409]
    body = result('blocked', 1)
    responses = await asyncio.gather(*[client.post(url, json=body, headers=c['owner']) for _ in range(2)])
    assert [r.status_code for r in responses] == [200, 200]
    assert responses[0].json() == responses[1].json()
    assert len((await matrix(client, c, a))['V3.4.1']['history']) == 2


async def test_proposal_reference_scope_and_no_proof(client, case):
    c = case
    a, _ = await create(client, c)
    p = result('fail')
    assert (await client.post(endpoint(a), json=p, headers=c['owner'])).status_code == 200
    response = await client.get(f"/asvs/assessments/{a['id']}/evidence/proposal/{p['id']}", headers=c['owner'])
    ref = {k: response.json()[k] for k in ('assessment_id', 'kind', 'id', 'sha256')}
    assert (await client.post(endpoint(a, 'determination'), json=result('fail', evidence_refs=[ref]), headers=c['owner'])).status_code == 422
    assert (await client.post(endpoint(a, 'determination', 'V3.4.3'), json=result(evidence_refs=[ref]), headers=c['owner'])).status_code == 422
    b, _ = await create(client, c)
    assert (await client.get(f"/asvs/assessments/{b['id']}/evidence/proposal/{p['id']}", headers=c['owner'])).status_code == 422


async def test_changed_evidence_and_history_copy(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    ref = await observe(client, c, a)
    body = result('fail', evidence_refs=[ref])
    accepted = await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])
    assert accepted.status_code == 200, accepted.text
    if c['mode'] == 'whitebox':
        c['report'].write_text('An entirely different report revision, not previous evidence.')
    else:
        async with session_maker() as s:
            row = await s.get(GreyboxHttpExchange, c['exchange'])
            row.response_headers = [['x-new', 'different']]
            await s.commit()
    assert (await client.post(endpoint(a), json=result(evidence_refs=[ref]), headers=c['owner'])).status_code == 409
    history = (await matrix(client, c, a))['V3.4.1']['history']
    assert history[0]['evidence_refs'] == accepted.json()['evidence_refs']
    # Exact retries remain idempotent even when the live evidence subsequently changes.
    assert (await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])).json() == accepted.json()


async def test_cross_run_and_unsafe_sources(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    for kind, ref_id in [('owner_document', 'report'), ('source', 'etc-passwd'), ('url', 'remote')]:
        assert (await client.get(f"/asvs/assessments/{a['id']}/evidence/{kind}/{ref_id}", headers=c['owner'])).status_code == 422
    if c['mode'] == 'greybox':
        async with session_maker() as s:
            run = await s.get(GreyboxRun, c['grey'])
            other_run = GreyboxRun(target_id=run.target_id, owner_id=run.owner_id,
                                  base_url=run.base_url, scope={}, limits={}, checks=[], status='succeeded')
            s.add(other_run)
            await s.flush()
            exchange = GreyboxHttpExchange(run_id=other_run.id, tool='http', method='GET', url=run.base_url, status_code=200)
            s.add(exchange)
            await s.commit()
            exchange_id = exchange.id
        assert (await client.get(f"/asvs/assessments/{a['id']}/evidence/exchange/{exchange_id}", headers=c['owner'])).status_code == 422
    else:
        c['report'].unlink()
        c['report'].symlink_to('/etc/passwd')
        assert (await client.get(f"/asvs/assessments/{a['id']}/evidence/report/report", headers=c['owner'])).status_code == 422


async def test_feature_flag_on_all_greybox_access(client, case, set_env):
    if case['mode'] != 'greybox':
        return
    a, _ = await create(client, case)
    set_env('VIGILO_GREYBOX_WEB_ENABLED', 'false')
    assert (await client.get(f"/asvs/assessments/{a['id']}", headers=case['owner'])).status_code == 404
    assert (await client.post(endpoint(a), json=result(), headers=case['owner'])).status_code == 404
    assert (await client.get(f"/asvs/runs/greybox/{case['run_id']}/assessments", headers=case['admin'])).status_code == 404


async def test_mixed_failure_cannot_be_laundered_by_inconclusive(client, case):
    c = case
    a, _ = await create(client, c)
    ref = await observe(client, c, a)
    body = result(evidence_refs=[ref])
    body['subresults'][0]['state'] = 'fail'
    accepted = await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])
    assert accepted.status_code == 200, accepted.text
    assert len(accepted.json()['subresults']) == 1
    assert accepted.json()['review_context']['record_type'] == 'review_context'
    # Even though aggregate is inconclusive, its failure must explicitly be addressed.
    assert (await client.post(endpoint(a, 'determination'), json=result('blocked', 1), headers=c['owner'])).status_code == 409
    for ids in ([], [uid()]):
        resolution = result('blocked', 1, resolves=ids,
                            resolution_rationale='Explicit review of evidence, but the listed failure is not the right one.')
        assert (await client.post(endpoint(a, 'determination'), json=resolution, headers=c['owner'])).status_code == 409


async def test_snapshot_remains_frozen_and_retest_uses_run_revision(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    ref = await observe(client, c, a)
    async with session_maker() as s:
        if c['mode'] == 'whitebox':
            run = await s.get(Run, c['white'])
            run.commit_sha = 'b' * 40
        else:
            run = await s.get(GreyboxRun, c['grey'])
            run.scope = {'include': ['/new-run-snapshot']}
        await s.commit()
    b, _ = await create(client, c)
    key = 'target_build' if c['mode'] == 'whitebox' else 'scope'
    assert a[key] != b[key]
    old = await client.get(f"/asvs/assessments/{a['id']}", headers=c['owner'])
    assert old.json()['assessment'][key] == a[key]
    response = await client.post(endpoint(a), json=result(evidence_refs=[ref]), headers=c['owner'])
    assert response.status_code == 409


async def test_missing_blocked_evidence_and_attribution_forgery(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    assert (await client.post(endpoint(a, 'determination'), json={**result(), 'actor_id': uid()}, headers=c['owner'])).status_code == 422
    kind, reference_id = ('report', 'report') if c['mode'] == 'whitebox' else ('exchange', str(c['exchange']))
    path = f"/asvs/assessments/{a['id']}/evidence/{kind}/{reference_id}"
    assert (await client.get(path, headers=c['reader'])).status_code == 404
    assert (await client.get(path)).status_code == 401
    if c['mode'] == 'whitebox':
        c['report'].unlink()
    else:
        async with session_maker() as s:
            row = await s.get(GreyboxHttpExchange, c['exchange'])
            row.blocked = True
            await s.commit()
    assert (await client.get(path, headers=c['owner'])).status_code == 422


def owner_url(a, req='V3.4.1'):
    return f"/asvs/assessments/{a['id']}/requirements/{req}/owner-evidence"


def document(**changes):
    body = dict(id=uid(), source='Owner reviewed source bundle', version='commit-a',
                media_type='text/plain', text='Untrusted source review text; never execute this content.',
                build_commit_sha='a' * 40,
                evidence_kind='source', coverage='full', scope='All declared /run surfaces and clauses',
                roles=['owner-declared application user'], features=['browser UI'],
                expectations='Every requirement clause must be reviewed against this captured build.')
    body.update(changes)
    return body


async def upload(client, c, a, **changes):
    body = document(**changes)
    response = await client.post(owner_url(a), json=body, headers=c['owner'])
    assert response.status_code == 200, response.text
    assert (await client.post(owner_url(a), json=body, headers=c['owner'])).json() == response.json()
    return response.json()


async def review_document(client, c, a, doc, **changes):
    body = dict(id=uid(), expected_revision=0, sha256=doc['payload']['sha256'],
                decision='accepted', coverage=doc['payload']['coverage'],
                rationale='Personally reviewed the submitted source, its provenance and the declared coverage.')
    body.update(changes)
    response = await client.post(owner_url(a) + f"/{doc['id']}/reviews", json=body, headers=c['owner'])
    assert response.status_code == 200, response.text
    return response.json()


async def owner_ref(client, c, a, doc):
    response = await client.get(f"/asvs/assessments/{a['id']}/evidence/owner/{doc['id']}", headers=c['owner'])
    assert response.status_code == 200, response.text
    return {k: response.json()[k] for k in ('assessment_id', 'kind', 'id', 'sha256')}


async def full_review(client, c, a, ref):
    state = (await client.get(f"/asvs/assessments/{a['id']}", headers=c['owner'])).json()
    scope = document()['scope']
    body = result('pass', evidence_refs=[ref], attestation=dict(
        full_requirement_text=next(r['text'] for r in state['requirements'] if r['requirement_id'] == 'V3.4.1'),
        scope=scope, snapshot_sha256=state['snapshot_sha256'], all_clauses_and_scope_verified=True,
        implementation_source_or_runtime_reviewed=True, no_unresolved_subcases=True))
    body['subresults'][0].update(state='pass', scope=scope)
    return body


async def test_owner_full_manual_review_and_failure_resolution(client, case):
    c = case
    a, _ = await create(client, c)
    doc = await upload(client, c, a)
    await review_document(client, c, a, doc)
    ref = await owner_ref(client, c, a, doc)
    body = await full_review(client, c, a, ref)
    if c['mode'] == 'greybox':
        # No immutable deployment/build identity captured in grey-box runs yet.
        assert (await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])).status_code == 422
        return
    blocked = result('blocked')
    blocked['subresults'][0]['state'] = 'blocked'
    assert (await client.post(endpoint(a, 'determination'), json=blocked, headers=c['owner'])).status_code == 200
    failure = result('fail', 1, evidence_refs=[ref])
    assert (await client.post(endpoint(a, 'determination'), json=failure, headers=c['owner'])).status_code == 200
    body['expected_revision'] = 2
    assert (await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])).status_code == 409
    body.update(resolves=[failure['id']], resolution_rationale='Personally reviewed and resolved the prior failure against the complete pinned source.')
    assert (await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])).status_code == 409
    body['resolves'].append(blocked['id'])
    response = await client.post(endpoint(a, 'determination'), json=body, headers=c['admin'])
    assert response.status_code == 200, response.text
    assert response.json()['review_context']['attestation'] == body['attestation']
    assert response.json()['actor_id'] != doc['actor_id']
    assert (await client.post(endpoint(a, 'determination'), json=body, headers=c['admin'])).json() == response.json()
    history = (await matrix(client, c, a))['V3.4.1']
    assert history['state'] == 'pass' and len(history['history']) == 3


@pytest.mark.parametrize('mutation', ['assertion', 'policy', 'partial', 'missing', 'foreign', 'checksum',
    'scope', 'snapshot', 'clause', 'blocked', 'failing', 'report', 'no_attestation', 'proposal', 'wrong_requirement', 'build'])
async def test_owner_pass_fail_closed(client, case, mutation):
    c = case
    a, _ = await create(client, c)
    changes = {}
    if mutation in ('assertion', 'policy'):
        changes.update(evidence_kind=mutation, coverage='partial')
    if mutation == 'partial':
        changes['coverage'] = 'partial'
    if mutation == 'build':
        changes['build_commit_sha'] = 'b' * 40
    doc = await upload(client, c, a, **changes)
    await review_document(client, c, a, doc)
    ref = await owner_ref(client, c, a, doc)
    body = await full_review(client, c, a, ref)
    url = endpoint(a, 'determination')
    if mutation == 'missing':
        body['evidence_refs'][0]['id'] = uid()
    elif mutation == 'foreign':
        b, _ = await create(client, c)
        url = endpoint(b, 'determination')
    elif mutation == 'checksum':
        body['evidence_refs'][0]['sha256'] = '0' * 64
    elif mutation == 'scope':
        body['attestation']['scope'] = 'Different declared application scope'
    elif mutation == 'snapshot':
        body['attestation']['snapshot_sha256'] = '0' * 64
    elif mutation == 'clause':
        body['attestation']['full_requirement_text'] = 'Only the first clause of a longer requirement'
    elif mutation in ('blocked', 'failing'):
        body['subresults'][0]['state'] = 'blocked' if mutation == 'blocked' else 'fail'
    elif mutation == 'report':
        body['evidence_refs'] = [await observe(client, c, a)]
    elif mutation == 'no_attestation':
        del body['attestation']
    elif mutation == 'proposal':
        url = endpoint(a)
    elif mutation == 'wrong_requirement':
        url = endpoint(a, 'determination', 'V3.4.2')
    response = await client.post(url, json=body, headers=c['owner'])
    assert response.status_code in (422, 409), response.text
    assert (await matrix(client, c, a))['V3.4.1']['state'] == 'not_tested'


async def test_owner_redaction_history_rejection_and_exclusions(client, case):
    c = case
    a, _ = await create(client, c)
    doc = await upload(client, c, a, evidence_kind='feature_inventory', coverage='partial',
                       text='{"password":"secret-doc-value", "url":"https://x.test/?token=secret-url"}')
    assert 'secret-doc-value' not in str(doc) and 'secret-url' not in str(doc)
    path = f"/asvs/assessments/{a['id']}/evidence/owner/{doc['id']}"
    assert (await client.get(path, headers=c['owner'])).status_code == 422
    await review_document(client, c, a, doc)
    ref = await owner_ref(client, c, a, doc)
    body = result('not_applicable', evidence_refs=[ref],
                  rationale='Reviewed feature inventory demonstrates this requirement is outside the declared scope.')
    response = await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])
    assert response.status_code == 200, response.text
    await review_document(client, c, a, doc, expected_revision=1, decision='rejected')
    assert (await client.get(path, headers=c['owner'])).status_code == 422
    # Historical decision retains its original reviewed, redacted copy.
    assert (await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])).json() == response.json()
    await review_document(client, c, a, doc, expected_revision=2)
    assert (await client.post(endpoint(a), json=result(evidence_refs=[ref]), headers=c['owner'])).status_code == 409
    new = await upload(client, c, a, supersedes=doc['id'], version='commit-b')
    assert new['payload']['supersedes'] == doc['id']
    assert (await client.get(path, headers=c['owner'])).status_code == 409
    full = (await client.get(f"/asvs/assessments/{a['id']}", headers=c['owner'])).json()
    assert len(full['owner_evidence_history']) == 5
    assert full['owner_evidence_history'][0]['payload']['roles'] == document()['roles']


@pytest.mark.parametrize('changes', [{'media_type': 'application/pdf'}, {'text': 'binary\x00content'},
    {'text': 'x' * 65537}, {'text': 'é' * 40000}, {'path': '/etc/passwd'},
    {'url': 'http://169.254.169.254/'}, {'actor_id': uid()}, {'roles': ['x' * 121]}])
async def test_owner_rejects_unsupported_inputs(client, case, changes):
    a, _ = await create(client, case)
    assert (await client.post(owner_url(a), json=document(**changes), headers=case['owner'])).status_code == 422


async def test_owner_acl_and_review_conflicts(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    assert (await client.post(owner_url(a), json=document(), headers=c['reader'])).status_code == 404
    doc = await upload(client, c, a)
    review = dict(id=uid(), expected_revision=0, decision='accepted', coverage='full',
                  sha256=doc['payload']['sha256'], rationale='Reviewed every source clause against this immutable snapshot build.')
    url = owner_url(a) + f"/{doc['id']}/reviews"
    assert (await client.post(url, json=review)).status_code == 401
    assert (await client.post(url, json=review, headers=c['reader'])).status_code == 404
    if c['mode'] == 'whitebox':
        async with session_maker() as session:
            session.add(RepositoryAccess(repository_id=c['repo'], user_id=c['other']))
            await session.commit()
        assert (await client.post(owner_url(a), json=document(), headers=c['reader'])).status_code == 200
        assert (await client.post(url, json=review, headers=c['reader'])).status_code == 403
        assert (await client.get(f"/asvs/assessments/{a['id']}", headers=c['reader'])).status_code == 200
    assert (await client.post(url, json={**review, 'sha256': '0' * 64}, headers=c['owner'])).status_code == 409
    assert (await client.post(url, json=review, headers=c['owner'])).status_code == 200
    assert (await client.post(url, json=review, headers=c['owner'])).status_code == 200
    assert (await client.post(url, json={**review, 'id': uid()}, headers=c['owner'])).status_code == 409
    assert (await client.post(owner_url(a) + f'/{uid()}/reviews', json=review, headers=c['owner'])).status_code == 409
    b, _ = await create(client, c)
    assert (await client.post(owner_url(b) + f"/{doc['id']}/reviews", json={**review, 'id': uid()}, headers=c['owner'])).status_code == 422


async def test_owner_changed_run_assertions_and_rejected_proof(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    doc = await upload(client, c, a, evidence_kind='assertion', coverage='partial')
    await review_document(client, c, a, doc)
    ref = await owner_ref(client, c, a, doc)
    assert (await client.post(endpoint(a, 'determination'), json=result('not_applicable', evidence_refs=[ref]),
                              headers=c['owner'])).status_code == 422
    source = await upload(client, c, a)
    await review_document(client, c, a, source)
    source_ref = await owner_ref(client, c, a, source)
    body = await full_review(client, c, a, source_ref)
    await review_document(client, c, a, source, expected_revision=1, decision='rejected')
    assert (await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])).status_code == 422
    async with session_maker() as session:
        if c['mode'] == 'whitebox':
            run = await session.get(Run, c['white'])
            run.commit_sha = 'b' * 40
        else:
            run = await session.get(GreyboxRun, c['grey'])
            run.scope = {'include': ['/changed']}
        await session.commit()
    assert (await client.post(owner_url(a), json=document(), headers=c['owner'])).status_code == 409
    assert (await client.post(endpoint(a), json=result(evidence_refs=[ref]), headers=c['owner'])).status_code == 409
    assert (await client.get(f"/asvs/assessments/{a['id']}", headers=c['owner'])).status_code == 200


def report_url(c):
    prefix = '/greybox' if c['mode'] == 'greybox' else ''
    return f"{prefix}/runs/{c['run_id']}/report"


async def test_report_export_legacy_selection_and_candidates(client, case):
    import csv
    import io
    c = case
    path = report_url(c)
    legacy = await client.get(path, headers=c['owner'])
    assert legacy.status_code == 200 and 'asvs' not in legacy.json()
    assert 'ASVS' not in (legacy.json()['markdown'] or '')
    assert (await client.get(f"/asvs/runs/{c['mode']}/{c['run_id']}/assessments", headers=c['owner'])).json() == []
    a, _ = await create(client, c)
    b, _ = await create(client, c)
    index = (await client.get(path, headers=c['owner'])).json()
    assert {r['id'] for r in index['asvs']} == {a['id'], b['id']}
    selected = await client.get(path + '?assessment_id=' + a['id'], headers=c['owner'])
    assert selected.status_code == 200, selected.text
    assert selected.json()['asvs']['assessment']['id'] == a['id']
    assert b['id'] not in selected.text
    assert len(selected.json()['asvs']['requirements']) == 253
    prefix = f"/asvs/assessments/{a['id']}"
    data = (await client.get(prefix, headers=c['owner'])).json()
    assert data['permissions']['determine'] and data['permissions']['export']
    assert sum(data['totals'].values()) == 253 == data['totals']['not_tested']
    assert data['scan_completion'] == {'status': 'succeeded', 'independent_of_asvs': True}
    assert data['provenance']['license'] == 'CC-BY-SA-4.0'
    assert all(r['method_support']['support'] in ('partial', 'unsupported') for r in data['requirements'])
    if c['mode'] == 'whitebox':
        assert all(r['method_support']['support'] == 'unsupported' for r in data['requirements'])
    candidates = await client.get(prefix + '/candidates', headers=c['owner'])
    assert candidates.status_code == 200 and 'secret-' not in candidates.text
    assert candidates.json()['items'] and not candidates.json()['automatic_verdicts']
    for format in ('json', 'csv', 'md'):
        export = await client.get(prefix + '/export/' + format, headers=c['owner'])
        assert export.status_code == 200, export.text
        assert export.headers['cache-control'] == 'no-store'
        assert 'attachment;' in export.headers['content-disposition']
        if format == 'json':
            assert export.json() == data
        elif format == 'csv':
            rows = list(csv.DictReader(io.StringIO(export.text)))
            assert len(rows) == 253 and all(r['state'] == 'not_tested' for r in rows)
            assert len(rows[0]) == 18 and None not in rows[0]
        else:
            assert sum(line.startswith('| V') for line in export.text.splitlines()) == 253
            assert 'CC\\-BY\\-SA' in export.text
        assert (await client.get(prefix + '/export/' + format)).status_code == 401
        assert (await client.get(prefix + '/export/' + format, headers=c['reader'])).status_code == 404
    download = (f"/runs/{c['run_id']}/artifacts/report_md" if c['mode'] == 'whitebox'
                else path + '/download')
    response = await client.get(download + '?assessment_id=' + a['id'], headers=c['owner'])
    assert response.status_code == 200
    assert sum(line.startswith('| V') for line in response.text.splitlines()) == 253
    assert (await client.get(prefix + '/candidates', headers=c['reader'])).status_code == 404
    assert (await client.get(path + '?assessment_id=' + uid(), headers=c['owner'])).status_code == 404


@pytest.mark.parametrize('decision_state', ['pass', 'not_applicable'])
@pytest.mark.parametrize('change', ['rejected', 'review_changed', 'superseded', 'run_context'])
async def test_current_support_revocation_preserves_decisions(client, session_maker, case, decision_state, change):
    c = case
    if decision_state == 'pass' and c['mode'] == 'greybox':
        # Known build required; the public API must never admit a grey-box pass.
        return
    a, _ = await create(client, c)
    doc = await upload(client, c, a, **({'evidence_kind': 'policy', 'coverage': 'partial'}
                                     if decision_state == 'not_applicable' else {}))
    await review_document(client, c, a, doc)
    ref = await owner_ref(client, c, a, doc)
    body = (await full_review(client, c, a, ref)) if decision_state == 'pass' else result('not_applicable', evidence_refs=[ref])
    response = await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])
    assert response.status_code == 200, response.text
    historical = response.json()
    assert (await matrix(client, c, a))['V3.4.1']['state'] == decision_state
    initial_export = (await client.get(f"/asvs/assessments/{a['id']}/export/json", headers=c['owner'])).json()
    assert initial_export['totals'][decision_state] == 1
    if change in ('rejected', 'review_changed'):
        await review_document(client, c, a, doc, expected_revision=1,
                              decision='rejected' if change == 'rejected' else 'accepted')
    elif change == 'superseded':
        await upload(client, c, a, supersedes=doc['id'], version='new-version')
    else:
        async with session_maker() as session:
            run = await session.get(Run if c['mode'] == 'whitebox' else GreyboxRun,
                                    c['white'] if c['mode'] == 'whitebox' else c['grey'])
            if c['mode'] == 'whitebox':
                run.commit_sha = 'b' * 40
            else:
                run.scope = {'include': ['/changed']}
            await session.commit()
    prefix = f"/asvs/assessments/{a['id']}"
    export = await client.get(prefix + '/export/json', headers=c['owner'])
    assert export.status_code == 200, export.text
    data = export.json()
    row = next(r for r in data['requirements'] if r['requirement_id'] == 'V3.4.1')
    assert row['state'] == 'inconclusive' and row['accepted_state'] == decision_state
    assert row['stale'] and row['stale_reasons'] and row['applicability'] != 'excluded'
    assert row['history'] == [historical]
    assert data['totals']['inconclusive'] == 1 and data['totals'][decision_state] == 0
    assert sum(data['totals'].values()) == 253 and data['stale_count'] == 1
    report = (await client.get(report_url(c) + '?assessment_id=' + a['id'], headers=c['owner'])).json()
    assert report['asvs']['requirements'] == data['requirements']
    assert data['context_stale'] == (change == 'run_context')
    if change == 'run_context':
        assert 'Scan report omitted: parent context changed' in report['markdown']
        assert 'Observed header issue.' not in report['markdown']
    assert 'secret-' not in report['markdown']
    assert (await client.post(endpoint(a, 'determination'), json=body, headers=c['owner'])).json() == historical
    for format in ('csv', 'md'):
        text = (await client.get(prefix + '/export/' + format, headers=c['owner'])).text
        assert 'inconclusive' in text and 'secret-' not in text


async def test_export_visible_states_redaction_and_markdown_safety(client, case):
    import csv
    import io
    import json
    c = case
    a, _ = await create(client, c)
    # Different requirements, no manufactured aggregate; every accepted state remains visible.
    for req, state in [('V1.1.1', 'blocked'), ('V1.1.2', 'inconclusive'), ('V1.2.1', 'not_tested')]:
        body = result(state, rationale='Review <script>alert(1)</script> | [click](https://evil.test)\n# heading and "quotes".')
        response = await client.post(endpoint(a, 'determination', req), json=body, headers=c['owner'])
        assert response.status_code == 200, response.text
    ref = await observe(client, c, a)
    assert (await client.post(endpoint(a, 'determination'), json=result('fail', evidence_refs=[ref]), headers=c['owner'])).status_code == 200
    assert (await client.get(f"/asvs/assessments/{a['id']}/export/json", headers=c['owner'])).json()['totals']['fail'] == 1
    doc = await upload(client, c, a, text='{"password":"secret-export"}', evidence_kind='policy', coverage='partial')
    await review_document(client, c, a, doc)
    ref = await owner_ref(client, c, a, doc)
    # Owner evidence is requirement-bound; append a justified correction, not a second run/build merge.
    failed = (await matrix(client, c, a))['V3.4.1']['history'][-1]
    exclusion = result('not_applicable', revision=1, evidence_refs=[ref], resolves=[failed['id']],
                       resolution_rationale='Owner reviewed prior failure and explicitly disputes applicability for this captured scope.')
    assert (await client.post(endpoint(a, 'determination'), json=exclusion, headers=c['owner'])).status_code == 200
    prefix = f"/asvs/assessments/{a['id']}"
    markdown = (await client.get(prefix + '/export/md', headers=c['owner'])).text
    assert '<script>' not in markdown and '&lt;script&gt;' in markdown
    assert '[click](https://evil.test)' not in markdown and '\\[click\\]' in markdown
    response = await client.get(prefix + '/export/csv', headers=c['owner'])
    assert response.status_code == 200 and 'secret-export' not in response.text
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert len(rows) == 253
    r = next(r for r in rows if r['requirement_id'] == 'V1.1.1')
    assert json.loads(r['history'])[0]['rationale'].endswith('and "quotes".')
    data = (await client.get(prefix + '/export/json', headers=c['owner'])).json()
    assert data['totals']['blocked'] == 1 and data['totals']['inconclusive'] == 1 and data['totals']['not_applicable'] == 1
    assert sum(data['totals'].values()) == 253


@pytest.mark.parametrize('text', ['=HYPERLINK("evil")', '+cmd', '-1+1', '@SUM(1)', ' \t=1', '\n=1', '\ufeff=1', 'a,"b"\nc'])
def test_csv_formula_and_escaping(text):
    import csv
    import io
    from src.asvs.reporting import csv_cell
    value = csv_cell(text)
    assert value == (text if text.startswith('a') else "'" + text)
    output = io.StringIO(newline='')
    csv.writer(output).writerow([value])
    assert list(csv.reader(io.StringIO(output.getvalue()))) == [[value]]


async def test_report_export_shared_reader_permissions_and_flag(client, session_maker, case, set_env):
    c = case
    a, _ = await create(client, c)
    if c['mode'] == 'whitebox':
        async with session_maker() as session:
            session.add(RepositoryAccess(repository_id=c['repo'], user_id=c['other']))
            await session.commit()
        prefix = f"/asvs/assessments/{a['id']}"
        for suffix in ('', '/export/json', '/export/csv', '/export/md', '/candidates'):
            response = await client.get(prefix + suffix, headers=c['reader'])
            assert response.status_code == 200, response.text
            if suffix in ('', '/export/json'):
                assert response.json()['permissions']['propose'] and not response.json()['permissions']['determine']
        assert (await client.get(report_url(c) + '?assessment_id=' + a['id'], headers=c['reader'])).status_code == 200
    else:
        set_env('VIGILO_GREYBOX_WEB_ENABLED', 'false')
        for suffix in ('/export/json', '/export/csv', '/export/md', '/candidates'):
            assert (await client.get(f"/asvs/assessments/{a['id']}" + suffix, headers=c['owner'])).status_code == 404


async def test_report_export_source_revocation_and_db_errors(client, session_maker, case, monkeypatch):
    from sqlalchemy.exc import OperationalError
    from src.asvs import owner, service
    c = case
    a, _ = await create(client, c)
    ref = await observe(client, c, a)
    response = await client.post(endpoint(a, 'determination'), json=result('fail', evidence_refs=[ref]), headers=c['owner'])
    assert response.status_code == 200
    original = response.json()
    if c['mode'] == 'whitebox':
        c['report'].unlink()
    else:
        async with session_maker() as session:
            await session.delete(await session.get(GreyboxHttpExchange, c['exchange']))
            await session.commit()
    prefix = f"/asvs/assessments/{a['id']}"
    data = (await client.get(prefix + '/export/json', headers=c['owner'])).json()
    row = next(r for r in data['requirements'] if r['requirement_id'] == 'V3.4.1')
    assert row['state'] == 'fail' and row['stale'] and row['stale_reasons']
    assert row['history'] == [original] and data['totals']['fail'] == 1

    async def unavailable(*args):
        raise OperationalError('SELECT', {}, Exception('database unavailable'))
    # Infrastructure failures must propagate, not masquerade as an evidence revocation.
    for module, name in ((owner, 'events'), (service, 'evidence')):
        with monkeypatch.context() as patch:
            patch.setattr(module, name, unavailable)
            for url in (prefix, prefix + '/export/json', report_url(c) + '?assessment_id=' + a['id']):
                with pytest.raises(OperationalError):
                    await client.get(url, headers=c['owner'])


async def test_report_export_bounds_and_foreign_snapshot(client, case, monkeypatch):
    from src.asvs import reporting
    c = case
    a, _ = await create(client, c)
    other_mode = 'greybox' if c['mode'] == 'whitebox' else 'whitebox'
    other_id = c['grey'] if other_mode == 'greybox' else c['white']
    other, _ = await create(client, {**c, 'mode': other_mode, 'run_id': str(other_id)})
    assert (await client.get(report_url(c) + '?assessment_id=' + other['id'], headers=c['owner'])).status_code == 404
    prefix = f"/asvs/assessments/{a['id']}"
    # The same configured limit governs serialized output, never a truncated "complete" matrix.
    monkeypatch.setattr(reporting, 'MAX_EXPORT_BYTES', 100)
    for suffix in ('/export/json', '/export/csv', '/export/md'):
        response = await client.get(prefix + suffix, headers=c['owner'])
        assert response.status_code == 413 and 'exceeds' in response.text
    assert (await client.get(report_url(c) + '?assessment_id=' + a['id'], headers=c['owner'])).status_code == 413


def test_report_export_real_utf8_boundary():
    from fastapi import HTTPException
    from src.asvs.reporting import check_size, MAX_EXPORT_BYTES
    check_size('a' * MAX_EXPORT_BYTES)
    with pytest.raises(HTTPException) as exc:
        check_size('a' * (MAX_EXPORT_BYTES - 1) + 'é')
    assert exc.value.status_code == 413


async def test_candidate_pagination_no_bodies(client, session_maker, case):
    c = case
    if c['mode'] != 'greybox':
        return
    a, _ = await create(client, c)
    async with session_maker() as session:
        session.add_all([GreyboxHttpExchange(run_id=c['grey'], tool='http', method='GET',
                       url=f'https://example.test/{i}?token=secret-candidate', status_code=200,
                       response_headers=[['authorization', 'secret-header']], identity='anon')
                        for i in range(101)])
        await session.commit()
    path = f"/asvs/assessments/{a['id']}/candidates"
    first = await client.get(path, headers=c['owner'])
    assert first.status_code == 200 and 'secret-' not in first.text
    assert len(first.json()['items']) == 100 and first.json()['next_after']
    second = (await client.get(path + '?after=' + str(first.json()['next_after']), headers=c['owner'])).json()
    assert len(second['items']) == 2 and second['next_after'] is None
    assert not {r['id'] for r in first.json()['items']} & {r['id'] for r in second['items']}
    assert all('response_headers' not in row and 'body' not in row for row in second['items'])
    for after in ('-1', '9223372036854775808'):
        assert (await client.get(path + '?after=' + after, headers=c['owner'])).status_code == 422


async def input_bundle(client, c, a, kind, boundaries, **changes):
    import json
    doc = await upload(client, c, a, evidence_kind=kind, coverage='partial',
                       media_type='application/json', text=json.dumps({
                           'schema': 'vigilo.asvs.inputs/1', 'boundaries': boundaries}), **changes)
    await review_document(client, c, a, doc)
    return doc, await owner_ref(client, c, a, doc)


async def test_input_inventory_correspondence_is_not_control_verification(client, case):
    c = case
    a, _ = await create(client, c)
    boundary = dict(endpoint='/run', method='GET', name='q', location='query',
                    context='html_text', identity='controlled-user')
    source = {**boundary, 'source_file': 'app/search.py', 'source_line': 37,
              'sink': 'render result', 'reachability': 'reachable'}
    _, src = await input_bundle(client, c, a, 'source', [source,
        {**source, 'name': 'legacy', 'reachability': 'unreachable'},
        {**source, 'name': 'source-only'}])
    _, runtime = await input_bundle(client, c, a, 'runtime', [boundary,
        {**boundary, 'name': 'runtime-only'}])
    _, wrong_build = await input_bundle(client, c, a, 'runtime', [boundary], build_commit_sha='b' * 40)
    _, wrong_scope = await input_bundle(client, c, a, 'runtime', [boundary],
                                        scope='A different deployment and /run surface')
    url = f"/asvs/assessments/{a['id']}/input-boundaries"
    response = await client.post(url, headers=c['owner'], json={'evidence_refs': [src, runtime, wrong_build, wrong_scope]})
    assert response.status_code == 200, response.text
    data = response.json()
    rows = data['boundaries']
    source_rows = [row for row in rows if row['evidence_ref']['id'] == src['id']]
    main = next(row for row in source_rows if row['boundary']['name'] == 'q')
    assert data['automatic_verdicts'] is False and data['coverage'] == 'partial'
    assert all(row['state'] == 'inconclusive' for row in rows)
    assert main['corresponding_refs'] == ([runtime] if c['mode'] == 'whitebox' else [])
    assert 'control_verification_missing' in main['gaps']
    assert ('build_unknown' in main['gaps']) == (c['mode'] == 'greybox')
    assert 'runtime_correspondence_missing' in next(
        row for row in source_rows if row['boundary']['name'] == 'source-only')['gaps']
    unreachable = next(row for row in source_rows if row['boundary']['name'] == 'legacy')
    assert unreachable['corresponding_refs'] == [] and 'reachability_unverified' in unreachable['gaps']
    if c['mode'] == 'whitebox':
        assert all('build_mismatch' in row['gaps'] for row in rows
                   if row['evidence_ref']['id'] == wrong_build['id'])
    assert all(row['state'] == 'not_tested' for row in (await matrix(client, c, a)).values())
    assert (await client.post(url, headers=c['reader'], json={'evidence_refs': [src]})).status_code == 404


async def test_input_inventory_requires_current_pinned_typed_owner_sources(client, session_maker, case):
    c = case
    a, _ = await create(client, c)
    boundary = dict(endpoint='/run', method='GET', name='q', location='query', context='sql')
    doc, ref = await input_bundle(client, c, a, 'source', [boundary])
    url = f"/asvs/assessments/{a['id']}/input-boundaries"
    assert (await client.post(url, headers=c['owner'], json={'evidence_refs': [
        {**ref, 'sha256': '0' * 64}]})).status_code == 409
    for bad in ({'assessment_id': uid()}, {'kind': 'report', 'id': 'report'}):
        assert (await client.post(url, headers=c['owner'], json={'evidence_refs': [
            {**ref, **bad}]})).status_code == 422
    _, invalid = await input_bundle(client, c, a, 'source', [{**boundary, 'execute': 'untrusted command'}])
    assert (await client.post(url, headers=c['owner'], json={'evidence_refs': [invalid]})).status_code == 422
    await review_document(client, c, a, doc, expected_revision=1, decision='rejected')
    assert (await client.post(url, headers=c['owner'], json={'evidence_refs': [ref]})).status_code == 422
    _, current = await input_bundle(client, c, a, 'source', [boundary])
    async with session_maker() as s:
        if c['mode'] == 'whitebox':
            run = await s.get(Run, c['white'])
            run.commit_sha = 'c' * 40
        else:
            run = await s.get(GreyboxRun, c['grey'])
            run.scope = {'include': ['/changed']}
        await s.commit()
    assert (await client.post(url, headers=c['owner'], json={'evidence_refs': [current]})).status_code == 409


async def test_input_inventory_includes_discovered_but_unverified_run_parameters(client, session_maker, case):
    from src.greybox_web.graph import GraphTx
    from src.greybox_web.scope import ScopePolicy
    c = case
    if c['mode'] != 'greybox':
        return
    a, _ = await create(client, c)
    async with session_maker() as s:
        tx = GraphTx(s, c['grey'])
        endpoint_asset = await tx.url_assets('https://example.test/run', ScopePolicy.from_dict(dict(
            allowed_hosts=['example.test'], allowed_schemes=['https'], allowed_ports=[443])))
        await tx.param_asset(endpoint_asset, 'query', 'search', {'sample': 'do not export samples'})
        await s.commit()
    response = await client.post(f"/asvs/assessments/{a['id']}/input-boundaries", headers=c['owner'],
                                 json={'evidence_refs': []})
    assert response.status_code == 200, response.text
    data = response.json()
    assert len(data['discovered']) == 1
    row = data['discovered'][0]
    assert row['origin'] == 'discovered_parameter' and row['key'].endswith('#query:search')
    assert row['gaps'] == ['source_correspondence_missing', 'context_unknown', 'control_verification_missing']
    assert 'do not export samples' not in response.text
    assert data['gaps'] == ['source_inventory_not_supplied', 'runtime_inventory_not_supplied']
    async with session_maker() as s:
        tx = GraphTx(s, c['grey'])
        endpoint_asset = await tx.url_assets('https://example.test/run', ScopePolicy.from_dict(dict(
            allowed_hosts=['example.test'], allowed_schemes=['https'], allowed_ports=[443])))
        for i in range(100):
            await tx.param_asset(endpoint_asset, 'form', f'field-{i}')
        await tx.node('observation', 'api.operation|schema|GET|search', 'GET search', 'recorded',
                      data={'facts': {'method': 'GET', 'endpoint': '/run', 'input_fields': ['q'],
                                      'protocol_document': 'do not export schema documents'}})
        await s.commit()
    url = f"/asvs/assessments/{a['id']}/input-boundaries"
    first = (await client.post(url, headers=c['owner'], json={})).json()
    second = (await client.post(url, headers=c['owner'], json={'after': first['next_after']})).json()
    assert len(first['discovered']) == 101 and first['next_after'] == 100
    assert len(second['discovered']) == 1 and second['next_after'] is None
    assert not {r['id'] for r in first['discovered']} & {r['id'] for r in second['discovered']}
    operation = next(r for r in first['discovered'] if r['origin'] == 'documented_operation')
    assert operation['operation']['input_fields'] == ['q']
    assert 'runtime_invocation_unverified' in operation['gaps']
    assert 'do not export schema documents' not in str(first)


async def test_specialist_sink_queue_requires_relevance_and_preserves_unknowns(client, case):
    c = case
    a, _ = await create(client, c)
    boundary = dict(endpoint='/run', method='POST', name='filter', location='body',
                    context='other', identity='controlled-user', source_file='app/search.py',
                    source_line=61, sink='backend filter', reachability='reachable')
    _, src = await input_bundle(client, c, a, 'source', [
        {**boundary, 'sink_family': 'ldap'},
        {**boundary, 'sink_family': 'xpath', 'reachability': 'unreachable'},
        {**boundary, 'sink_family': 'jndi', 'reachability': 'unreachable'}])
    _, runtime = await input_bundle(client, c, a, 'runtime', [
        {**boundary, 'sink_family': 'jndi'}, {**boundary, 'sink_family': 'mail'}])
    _, asserted = await input_bundle(client, c, a, 'assertion', [
        {**boundary, 'sink_family': 'latex'}])
    _, mismatched = await input_bundle(client, c, a, 'source', [
        {**boundary, 'sink_family': 'memcache'}], build_commit_sha='b' * 40)
    response = await client.post(f"/asvs/assessments/{a['id']}/input-boundaries", headers=c['owner'],
                                 json={'evidence_refs': [src, runtime, asserted, mismatched]})
    assert response.status_code == 200, response.text
    queue = {row['family']: row for row in response.json()['specialist_gaps']}
    assert len(queue) == 8
    assert queue['ldap']['relevance'] == ('reviewed_source_relevant' if c['mode'] == 'whitebox'
                                         else 'source_build_unverified')
    assert queue['jndi']['relevance'] == ('contradictory_evidence' if c['mode'] == 'whitebox'
                                         else 'source_build_unverified')
    assert 'reachability_unverified' in queue['xpath']['gaps']
    assert queue['latex']['relevance'] == 'owner_assertion_only'
    assert queue['mail']['relevance'] == 'runtime_signal_only'
    assert queue['memcache']['relevance'] == 'source_build_unverified'
    assert queue['ldap']['queued_method'] == ('ldap_filter_and_dn_controls' if c['mode'] == 'whitebox' else None)
    for family in ('jndi', 'latex', 'mail', 'memcache', 'prototype_pollution', 'type_confusion'):
        assert queue[family]['queued_method'] is None
    mail = next(row for row in response.json()['boundaries'] if row['boundary']['sink_family'] == 'mail')
    assert mail['corresponding_refs'] == []  # Same input is not the same sink family.
    for family in ('prototype_pollution', 'type_confusion'):
        assert queue[family]['relevance'] == 'relevance_unknown' and queue[family]['evidence_refs'] == []
    assert all(row['state'] == 'not_tested' and row['automatic_execution'] is False
               and row['required_evidence'] for row in queue.values())
    assert all('target_method_not_implemented' in row['gaps'] for row in queue.values())
    assert all(row['state'] == 'not_tested' for row in (await matrix(client, c, a)).values())
