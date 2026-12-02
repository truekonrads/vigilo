"""Run-owned ASVS admission. No model verdicts or remote fetches."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError

from src.asvs import get_catalogue
from src.asvs.models import ASVSAssessment, ASVSResult, _thaw
from src.greybox_web import redaction, settings
from src.greybox_web.acl import get_run_or_404
from src.greybox_web.models import GreyboxHttpExchange, GreyboxRun
from src.greybox_web.txn import sqlite_write_lock
from src.webapi.acl import is_owner_or_admin, require_run_access
from src.webapi.models import Run
from src.webapi.reports import REPORT_FILENAME, read_deliverable

State = Literal['not_tested', 'blocked', 'inconclusive', 'pass', 'fail', 'not_applicable']
Mode = Literal['whitebox', 'greybox']


class Input(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)


class AssessmentInput(Input):
    id: uuid.UUID
    standard_version: str
    selected_level: Literal[1, 2, 3]


class EvidenceInput(Input):
    assessment_id: uuid.UUID
    kind: Literal['exchange', 'observation', 'report', 'proposal', 'owner']
    id: str = Field(min_length=1, max_length=64)
    sha256: str = Field(pattern=r'^[a-f0-9]{64}$')


class SubresultInput(Input):
    state: State
    method: str = Field(min_length=3, max_length=120)
    scope: str = Field(min_length=12, max_length=2000)
    rationale: str = Field(min_length=20, max_length=4000)
    identity: str = Field(min_length=1, max_length=120)
    clause: str = Field(min_length=1, max_length=1000)
    evidence_refs: list[EvidenceInput] = Field(default_factory=list, max_length=20)


class Attestation(Input):
    full_requirement_text: str = Field(min_length=20, max_length=12000)
    scope: str = Field(min_length=12, max_length=2000)
    snapshot_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    all_clauses_and_scope_verified: Literal[True]
    implementation_source_or_runtime_reviewed: Literal[True]
    no_unresolved_subcases: Literal[True]


class ResultInput(Input):
    id: uuid.UUID
    expected_revision: int = Field(ge=0)
    state: State
    rationale: str = Field(min_length=20, max_length=8000)
    evidence_refs: list[EvidenceInput] = Field(default_factory=list, max_length=20)
    subresults: list[SubresultInput] = Field(min_length=1, max_length=40)
    resolves: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    resolution_rationale: str | None = Field(default=None, min_length=40, max_length=8000)
    attestation: Attestation | None = None

    @field_validator('subresults')
    @classmethod
    def bounded_methods(cls, values):
        # A method name describes a reviewed observation, never a whole verifier.
        for value in values:
            if value.method not in ('manual_review', 'scan_report', 'http_observation',
                                    'headers.security', 'cookies.flags',
                                    'browser.policy', 'authz.policy', 'session.policy',
                                    'auth.policy', 'token.policy', 'federation.policy', 'injection.policy',
                                    'browser.injection_policy'):
                raise ValueError('unsupported method')
        return values


def reject(detail, code=422):
    raise HTTPException(code, detail)


def serial(row):
    value = {c.name: _thaw(getattr(row, c.name)) for c in row.__table__.columns}
    for key, item in value.items():
        if isinstance(item, datetime):
            value[key] = item.replace(tzinfo=timezone.utc) if item.tzinfo is None else item.astimezone(timezone.utc)
    if isinstance(row, ASVSResult):
        contexts = [s for s in value['subresults'] if s.get('record_type') == 'review_context']
        value['review_context'] = contexts[-1] if contexts else None
        value['subresults'] = [s for s in value['subresults'] if s.get('record_type') != 'review_context']
    return value


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     default=str).encode()).hexdigest()


async def parent(session, user, mode, run_id, *, write=False):
    if mode == 'greybox':
        if not settings.enabled():
            reject('Not found', 404)
        return await get_run_or_404(session, user, run_id)
    if mode != 'whitebox':
        reject('Not found', 404)
    run = await session.get(Run, run_id)
    if run is None:
        reject('Not found', 404)
    repo = await require_run_access(session, user, run)
    if write and not is_owner_or_admin(user, repo):
        reject('Repository owner or admin required', 403)
    return run


async def assessment(session, user, assessment_id, *, write=False):
    row = await session.get(ASVSAssessment, assessment_id)
    if row is None:
        reject('Not found', 404)
    run = await parent(session, user, row.mode, row.run_id or row.greybox_run_id, write=write)
    return row, run


def known(value):
    return {'status': 'known', 'value': redaction.structured(value)}


def unknown():
    return {'status': 'unknown', 'reason': 'Not captured by this run'}


def run_context(run, mode):
    grey = mode == 'greybox'
    return dict(
        scope=known({'base_url': run.base_url, 'scope': run.scope}) if grey else unknown(),
        identities=known({'account_ids': run.account_ids,
                          'provided_cookie': run.credential_id is not None}) if grey else unknown(),
        target_build=unknown() if grey or not run.commit_sha else known({'commit_sha': run.commit_sha}),
        configuration=known({'limits': run.limits, 'checks': run.checks,
                             'model_backend': run.model_backend, 'model': run.model}) if grey else unknown())


async def create_assessment(session, user, mode, run_id, body):
    async with sqlite_write_lock(session):
        run = await parent(session, user, mode, run_id, write=True)
        try:
            catalogue = get_catalogue(body.standard_version)
            catalogue.select(body.selected_level)
        except ValueError as exc:
            reject(str(exc))
        old = await session.get(ASVSAssessment, body.id)
        if old is not None:
            if (old.mode == mode and (old.run_id or old.greybox_run_id) == run_id
                    and old.created_by == user.id and old.standard_version == body.standard_version
                    and old.selected_level == body.selected_level):
                return serial(old)
            reject('Idempotency ID already used', 409)
        grey = mode == 'greybox'
        row = ASVSAssessment(
            id=body.id, mode=mode, run_id=None if grey else run_id,
            greybox_run_id=run_id if grey else None, created_by=user.id,
            standard_version=body.standard_version, selected_level=body.selected_level,
            catalogue_checksum=catalogue.provenance.sha256,
            **run_context(run, mode))
        session.add(row)
        await commit(session)
        return serial(row)


async def commit(session):
    try:
        await session.commit()
    except (IntegrityError, OperationalError):
        await session.rollback()
        reject('Concurrent write or reused ID; reload and retry', 409)


async def evidence(session, a, run, kind, reference_id, requirement_id=None):
    """Resolve only allowlisted run-owned stores; persist a redacted immutable copy.

    Neither a finding's verification claims nor caller text/exchange lists are proof.
    These are partial observations, never full requirement pass evidence.
    """
    if kind != 'proposal' and any(_thaw(getattr(a, key)) != value
                                  for key, value in run_context(run, a.mode).items()):
        reject('Run context changed since snapshot; create a fresh assessment', 409)
    if kind == 'owner':
        from src.asvs.owner import resolve
        return await resolve(session, a, reference_id, requirement_id)
    if kind == 'exchange' and a.mode == 'greybox':
        if not reference_id.isdecimal() or len(reference_id) > 18:
            reject('Invalid exchange ID')
        row = await session.get(GreyboxHttpExchange, int(reference_id))
        if row is None or row.run_id != run.id:
            reject('Evidence not found in run', 422)
        if row.blocked or row.error or row.status_code is None:
            reject('Exchange is not a completed observation')
        # Header-only bounded observation: no bodies or client-asserted source text.
        value = {'id': row.id, 'tool': row.tool, 'method': row.method,
                 'url': redaction.url(row.url), 'identity': row.identity,
                 'status_code': row.status_code,
                 'response_headers': redaction.headers(row.response_headers),
                 'ts': row.ts.isoformat()}
    elif kind == 'observation' and a.mode == 'greybox':
        from src.greybox_web.models import GreyboxGraphNode, GreyboxWorkOrder
        from src.asvs.verification import METHODS, resolve_policy
        try:
            row = await session.get(GreyboxGraphNode, uuid.UUID(reference_id))
        except ValueError:
            reject('Invalid observation ID')
        if (row is None or row.run_id != run.id or row.kind != 'observation'
                or row.status != 'recorded' or row.work_order_id is None):
            reject('Observation not found in run')
        work = await session.get(GreyboxWorkOrder, row.work_order_id)
        if (work is None or work.run_id != run.id or work.status != 'done'
                or work.tool not in METHODS):
            reject('Observation requires a completed registered policy instrument')
        _, policy_reference = await resolve_policy(session, run, work.tool, work.params)
        if (policy_reference['assessment_id'] != str(a.id)
                or (row.data or {}).get('facts', {}).get('_policy_reference') != policy_reference):
            reject('Observation is missing matching reviewed policy provenance')
        value = {'id': str(row.id), 'tool': work.tool,
                 'work_order_id': str(work.id), 'version': row.version,
                 'label': row.label, 'data': row.data,
                 'scope': _thaw(a.scope), 'identities': _thaw(a.identities)}
    elif kind == 'report' and a.mode == 'whitebox' and reference_id == 'report':
        raw = read_deliverable(run.data_dir, run.session_id, REPORT_FILENAME, max_bytes=262145)
        if not raw or len(raw) > 262144:
            reject('Report unavailable or too large')
        value = {'text': redaction.body_text(raw.decode('utf-8', errors='replace')),
                 'source_sha256': hashlib.sha256(raw).hexdigest()}
    elif kind == 'proposal':
        try:
            row = await session.get(ASVSResult, uuid.UUID(reference_id))
        except ValueError:
            reject('Invalid proposal ID')
        if (row is None or row.assessment_id != a.id or row.kind != 'proposal'
                or requirement_id is not None and row.requirement_id != requirement_id):
            reject('Proposal is outside this requirement/snapshot')
        value = {'id': str(row.id), 'requirement_id': row.requirement_id,
                 'revision': row.revision, 'state': row.state, 'actor_id': str(row.actor_id),
                 'source_sha256': digest(serial(row))}
    else:
        reject('Unsupported evidence kind for this mode')
    value = redaction.structured(json.loads(json.dumps(value, default=str)))
    if len(json.dumps(value)) > 524288:
        reject('Evidence exceeds bounded admission size')
    return {'assessment_id': str(a.id), 'kind': kind, 'id': reference_id,
            'sha256': digest(value), 'redaction_version': 1, 'content': value,
            'coverage': 'partial'}


async def admit(session, a, run, refs, requirement_id):
    admitted = []
    for ref in refs:
        if ref.assessment_id != a.id:
            reject('Evidence belongs to another snapshot')
        resolved = await evidence(session, a, run, ref.kind, ref.id, requirement_id)
        if ref.sha256 != resolved['sha256']:
            reject('Evidence changed or checksum is invalid', 409)
        admitted.append(resolved)
    return admitted


async def add_result(session, user, assessment_id, requirement_id, kind, body):
    async with sqlite_write_lock(session):
        a, run = await assessment(session, user, assessment_id, write=kind == 'determination')
        selected = get_catalogue(a.standard_version).select(a.selected_level)
        if requirement_id not in {r.id for r in selected}:
            reject('Unknown or unselected requirement')
        # Hash the original strict request, not caller-supplied admission claims.
        request_hash = digest(body.model_dump(mode='json'))
        old = await session.get(ASVSResult, body.id)
        if old is not None:
            metadata = old.subresults[-1] if old.subresults else {}
            if (old.assessment_id == a.id and old.requirement_id == requirement_id
                    and old.kind == kind and old.actor_id == user.id
                    and metadata.get('request_sha256') == request_hash):
                return serial(old)
            reject('Idempotency ID already used', 409)
        history = (await session.scalars(select(ASVSResult).where(
            ASVSResult.assessment_id == a.id, ASVSResult.requirement_id == requirement_id
        ).order_by(ASVSResult.revision))).all()
        revision = max((r.revision for r in history if r.kind == kind), default=0)
        if body.expected_revision != revision:
            reject('Stale revision; reload history', 409)
        if len(body.evidence_refs) + sum(len(s.evidence_refs) for s in body.subresults) > 20:
            reject('At most 20 evidence references per decision')
        refs = await admit(session, a, run, body.evidence_refs, requirement_id)
        subs = []
        identities = {'unknown'}
        if a.mode == 'greybox':
            identities.add('anon')
            captured = a.identities.get('value', {})
            identities.update(str(i) for i in captured.get('account_ids', []))
            if captured.get('provided_cookie'):
                identities.add('provided-cookie')
        for sub in body.subresults:
            if sub.identity not in identities:
                reject('Identity/role was not captured by this run snapshot')
            value = sub.model_dump(mode='json')
            value['evidence_refs'] = await admit(session, a, run, sub.evidence_refs, requirement_id)
            subs.append(redaction.structured(value))
        all_refs = refs + [ref for sub in subs for ref in sub['evidence_refs']]
        if body.state == 'pass':
            from src.asvs.owner import verify_pass
            verify_pass(a, requirement_id, body, all_refs, kind)
        if body.state == 'not_applicable' or any(sub.state == 'not_applicable' for sub in body.subresults):
            if not any(r['kind'] == 'owner' and r['content']['submission']['payload']['evidence_kind']
                       in ('policy', 'feature_inventory') for r in all_refs):
                reject('Exclusion requires reviewed policy context or feature inventory, not missing discovery')
        if kind == 'determination':
            def observation(r):
                return r['kind'] in ('exchange', 'observation', 'report') or (r['kind'] == 'owner' and
                    r['content']['submission']['payload']['evidence_kind'] in ('implementation', 'source', 'runtime'))
            if body.state == 'fail' and not any(observation(r) for r in all_refs):
                reject('A failure requires existing run observation evidence, not a proposal alone')
            for sub in subs:
                if sub['state'] in ('pass', 'fail') and not any(
                        observation(r) for r in refs + sub['evidence_refs']):
                    reject('Decisive subresults require existing observation evidence')
            failures = set()
            unresolved_states = {'fail', 'blocked'} if body.state == 'pass' else {'fail'}
            for prior in history:
                if prior.kind != 'determination':
                    continue
                if prior.state in unresolved_states or any(s.get('state') in unresolved_states for s in prior.subresults
                                               if s.get('record_type') != 'review_context'):
                    failures.add(prior.id)
                for sub in prior.subresults:
                    if sub.get('record_type') == 'review_context':
                        failures.difference_update(uuid.UUID(i) for i in sub.get('resolves', []))
            if failures and body.state != 'fail':
                if set(body.resolves) != failures or not body.resolution_rationale:
                    reject('Explicit reviewed resolution must address all prior failure/blocked decisions', 409)
            if body.resolves and (set(body.resolves) != failures or not body.resolution_rationale):
                reject('Resolution must reference outstanding failure/blocked decisions with rationale', 409)
            if any(sub.state == 'fail' for sub in body.subresults) and body.state not in ('fail', 'inconclusive'):
                reject('Mixed failures cannot be hidden by this aggregate state')
        subs.append({'record_type': 'review_context', 'state': body.state, 'request_sha256': request_hash,
                     'attestation': redaction.structured(body.attestation.model_dump(mode='json')) if body.attestation else None,
                     'resolves': [str(i) for i in body.resolves],
                     'resolution_rationale': redaction.scrub(body.resolution_rationale)})
        row = ASVSResult(id=body.id, assessment_id=a.id, requirement_id=requirement_id,
                         kind=kind, revision=revision + 1, state=body.state,
                         rationale=redaction.scrub(body.rationale), evidence_refs=refs,
                         subresults=subs, actor_id=user.id)
        session.add(row)
        await commit(session)
        return serial(row)


async def full_state(session, a):
    rows = (await session.scalars(select(ASVSResult).where(
        ASVSResult.assessment_id == a.id).order_by(ASVSResult.revision))).all()
    from dataclasses import asdict
    from src.asvs.owner import events, snapshot_hash
    owner_history = await events(session, a.id)
    run = await session.get(Run if a.mode == 'whitebox' else GreyboxRun,
        a.run_id or a.greybox_run_id)
    context_changed = run is None or any(_thaw(getattr(a, k)) != v
        for k, v in run_context(run, a.mode).items())
    source_checks = {}
    result = []
    for req in get_catalogue(a.standard_version).select(a.selected_level):
        history = [r for r in rows if r.requirement_id == req.id]
        accepted = [r for r in history if r.kind == 'determination']
        latest = serial(accepted[-1]) if accepted else None
        stale = []
        if latest:
            if context_changed:
                stale.append('Run context changed since snapshot; create a fresh assessment')
            refs = latest['evidence_refs'] + [ref for sub in latest['subresults']
                                            for ref in sub.get('evidence_refs', [])]
            for ref in refs:
                if ref['kind'] == 'owner':
                    source_id = ref['id']
                    reviews = sorted((e for e in owner_history if e.event == 'review'
                                      and str(e.stream_id) == source_id), key=lambda e: e.revision)
                    if any(e.event == 'submission' and e.payload.get('supersedes') == source_id
                           for e in owner_history):
                        stale.append(f'Owner evidence {source_id} superseded')
                    elif not reviews or reviews[-1].payload['decision'] != 'accepted':
                        stale.append(f'Owner evidence {source_id} revoked or missing review')
                    elif str(reviews[-1].id) != ref['content']['review']['id']:
                        stale.append(f'Owner evidence {source_id} review changed')
                elif ref['kind'] in ('exchange', 'observation', 'report') and not context_changed:
                    key = (ref['kind'], ref['id'])
                    if key not in source_checks:
                        try:
                            current = await evidence(session, a, run, *key, req.id)
                            source_checks[key] = current['sha256']
                        except HTTPException as exc:
                            if exc.status_code not in (404, 409, 422):
                                raise
                            source_checks[key] = None
                    if source_checks[key] != ref['sha256']:
                        stale.append(f'{ref["kind"]} evidence {ref["id"]} changed or unavailable')
        historical_state = latest['state'] if latest else 'not_tested'
        # A stale failure remains visible as a failure, never a clean result.
        effective = 'inconclusive' if stale and historical_state != 'fail' else historical_state
        mapping = asdict(get_catalogue(a.standard_version).mappings_for(req.id))
        mapping['methods'] = [m for m in mapping['methods'] if m['mode'] == a.mode]
        if not mapping['methods']:
            mapping.update(support='unsupported', reason='No reviewed method for this run mode; manual review required.')
        result.append({'requirement_id': req.id, 'text': req.text,
                       'minimum_level': req.minimum_level, 'method_support': mapping,
                       'state': effective, 'accepted_state': historical_state,
                       'stale': bool(stale), 'stale_reasons': sorted(set(stale)),
                       'applicability': ('excluded' if effective == 'not_applicable' else
                                         'applicable' if effective in ('pass', 'fail') and not stale
                                         else 'undetermined'),
                       'revision': accepted[-1].revision if accepted else 0,
                       'history': [serial(r) for r in history]})
    states = ('not_tested', 'blocked', 'inconclusive', 'pass', 'fail', 'not_applicable')
    return {'assessment': serial(a), 'requirements': result,
            'provenance': asdict(get_catalogue(a.standard_version).provenance),
            'totals': {state: sum(r['state'] == state for r in result) for state in states},
            'selected_count': len(result), 'stale_count': sum(r['stale'] for r in result),
            'context_stale': context_changed,
            'scan_completion': {'status': run.status if run else 'missing',
                                'independent_of_asvs': True},
            'snapshot_sha256': snapshot_hash(a),
            'owner_evidence_history': [serial(r) for r in owner_history]}
