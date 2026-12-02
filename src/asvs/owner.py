"""Text-only untrusted evidence. Review, not content/schema, is the trust boundary."""
import uuid
import hashlib
import json

from pydantic import Field, StringConstraints, field_validator
from sqlalchemy import select
from typing import Annotated, Literal

from src.asvs import get_catalogue
from src.asvs.models import ASVSOwnerEvidence, _thaw
from src.asvs import service as s
from src.greybox_web import redaction
from src.greybox_web.txn import sqlite_write_lock


class Submission(s.Input):
    id: uuid.UUID
    source: str = Field(min_length=3, max_length=200)
    version: str = Field(min_length=1, max_length=120)
    supersedes: uuid.UUID | None = None
    media_type: Literal['text/plain', 'text/markdown', 'application/json', 'application/yaml']
    text: Annotated[str, StringConstraints(strip_whitespace=False)] = Field(min_length=1, max_length=65536)
    evidence_kind: Literal['assertion', 'policy', 'feature_inventory', 'implementation', 'source', 'runtime']
    coverage: Literal['partial', 'full'] = 'partial'
    build_commit_sha: str | None = Field(default=None, pattern=r'^[a-f0-9]{40}$')
    scope: str = Field(min_length=12, max_length=2000)
    roles: list[str] = Field(default_factory=list, max_length=40)
    features: list[str] = Field(default_factory=list, max_length=40)
    expectations: str = Field(min_length=20, max_length=4000)

    @field_validator('text', 'source', 'version', 'scope', 'expectations')
    @classmethod
    def text_only(cls, value):
        if len(value.encode('utf-8')) > 65536 or any(ord(c) < 32 and c not in '\n\r\t' for c in value):
            raise ValueError('Only bounded UTF-8 text is supported')
        return value

    @field_validator('roles', 'features')
    @classmethod
    def labels(cls, values):
        if any(not v.strip() or len(v) > 120 or not v.isprintable() for v in values):
            raise ValueError('Invalid owner label')
        return values


class Review(s.Input):
    id: uuid.UUID
    expected_revision: int = Field(ge=0)
    sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    decision: Literal['accepted', 'rejected']
    coverage: Literal['partial', 'full'] = 'partial'
    rationale: str = Field(min_length=40, max_length=4000)


def snapshot_hash(a):
    return s.digest({k: _thaw(getattr(a, k)) for k in
                     ('id', 'scope', 'identities', 'target_build', 'configuration', 'catalogue_checksum')})


async def events(session, assessment_id):
    return (await session.scalars(select(ASVSOwnerEvidence).where(
        ASVSOwnerEvidence.assessment_id == assessment_id).order_by(
        ASVSOwnerEvidence.created_at, ASVSOwnerEvidence.id))).all()


async def submission(session, a, reference_id, requirement_id=None):
    try:
        row = await session.get(ASVSOwnerEvidence, uuid.UUID(reference_id))
    except ValueError:
        s.reject('Invalid owner evidence ID')
    if (row is None or row.event != 'submission' or row.assessment_id != a.id
            or requirement_id is not None and row.requirement_id != requirement_id):
        s.reject('Owner evidence outside requirement/snapshot')
    return row


async def resolve(session, a, reference_id, requirement_id):
    row = await submission(session, a, reference_id, requirement_id)
    history = await events(session, a.id)
    if any(r.event == 'submission' and r.payload.get('supersedes') == str(row.id) for r in history):
        s.reject('Evidence superseded; inspect latest version', 409)
    reviews = sorted((r for r in history if r.event == 'review' and r.stream_id == row.id), key=lambda r: r.revision)
    if not reviews or reviews[-1].payload['decision'] != 'accepted':
        s.reject('Owner evidence requires current owner/admin acceptance')
    value = {'submission': s.serial(row), 'review': s.serial(reviews[-1]), 'untrusted': True}
    value = json.loads(json.dumps(value, default=str))
    return {'assessment_id': str(a.id), 'kind': 'owner', 'id': str(row.id),
            'sha256': s.digest(value), 'redaction_version': 1, 'content': value, 'coverage': 'partial'}


async def write(session, user, assessment_id, requirement_id, body, evidence_id=None):
    async with sqlite_write_lock(session):
        a, run = await s.assessment(session, user, assessment_id, write=evidence_id is not None)
        if requirement_id not in {r.id for r in get_catalogue(a.standard_version).select(a.selected_level)}:
            s.reject('Unknown or unselected requirement')
        request_hash = s.digest(body.model_dump(mode='json'))
        old = await session.get(ASVSOwnerEvidence, body.id)
        event = 'review' if evidence_id else 'submission'
        if old:
            if (old.assessment_id == a.id and old.requirement_id == requirement_id
                    and old.actor_id == user.id and old.event == event
                    and old.payload.get('evidence_id') == (str(evidence_id) if evidence_id else None)
                    and old.payload['request_sha256'] == request_hash):
                return s.serial(old)
            s.reject('Idempotency ID already used', 409)
        if any(_thaw(getattr(a, k)) != v for k, v in s.run_context(run, a.mode).items()):
            s.reject('Run context changed since snapshot', 409)
        payload = body.model_dump(mode='json', exclude={'id'})
        if evidence_id:
            row = await submission(session, a, str(evidence_id), requirement_id)
            if body.sha256 != row.payload['sha256']:
                s.reject('Evidence checksum changed', 409)
            if body.coverage == 'full' and (row.payload['coverage'] != 'full' or
                    row.payload['evidence_kind'] not in ('implementation', 'source', 'runtime')):
                s.reject('Partial observations and assertions cannot be reviewed as full proof')
            history = await events(session, a.id)
            revisions = [r for r in history if r.event == 'review' and r.payload['evidence_id'] == str(row.id)]
            if body.expected_revision != len(revisions):
                s.reject('Stale review revision', 409)
            payload.update(evidence_id=str(row.id), revision=len(revisions) + 1)
        else:
            if body.supersedes:
                prior = await submission(session, a, str(body.supersedes), requirement_id)
                if prior.payload['source'] != redaction.scrub(body.source):
                    s.reject('Version history must retain source')
                if any(r.event == 'submission' and r.payload.get('supersedes') == str(prior.id)
                       for r in await events(session, a.id)):
                    s.reject('Version already superseded', 409)
            payload = redaction.structured(payload)
            payload['text'] = redaction.body_text(body.text)
            payload.update(source_sha256=hashlib.sha256(body.text.encode('utf-8')).hexdigest(), redaction_version=1,
                           snapshot_sha256=snapshot_hash(a), untrusted=True)
            payload['sha256'] = s.digest(payload)
        payload = redaction.structured(payload)
        payload['request_sha256'] = request_hash
        row = ASVSOwnerEvidence(id=body.id, assessment_id=a.id, requirement_id=requirement_id,
                                event=event, payload=payload, actor_id=user.id,
                                stream_id=evidence_id or body.id,
                                revision=payload.get('revision', 0),
                                supersedes=body.supersedes if not evidence_id else None)
        session.add(row)
        await s.commit(session)
        return s.serial(row)


def verify_pass(a, requirement_id, body, refs, kind):
    att = body.attestation
    req = get_catalogue(a.standard_version).get(requirement_id)
    if (kind != 'determination' or att is None or att.full_requirement_text != req.text
            or att.snapshot_sha256 != snapshot_hash(a) or a.target_build['status'] != 'known'
            or any(sub.state != 'pass' or sub.scope != att.scope for sub in body.subresults)):
        s.reject('Full pass requires trusted full-clause/scope review on a known snapshot build')
    proof = [r for r in refs if r['kind'] == 'owner'
             and r['content']['review']['payload']['coverage'] == 'full'
             and r['content']['submission']['payload']['coverage'] == 'full'
             and r['content']['submission']['payload']['evidence_kind'] in ('implementation', 'source', 'runtime')
             and r['content']['submission']['payload']['build_commit_sha'] == a.target_build['value'].get('commit_sha')
             and r['content']['submission']['payload']['scope'] == att.scope
             and r['content']['submission']['payload']['snapshot_sha256'] == snapshot_hash(a)]
    if not proof or len(proof) != len(refs) or any(sub.method != 'manual_review' for sub in body.subresults):
        s.reject('Assertions, policies and partial reports/headers are not full implementation proof')
