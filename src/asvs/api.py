"""Authenticated opt-in ASVS APIs, shared by both run modes."""
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response, JSONResponse
from fastapi.encoders import jsonable_encoder
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.asvs import service, owner, reporting, inputs
from src.asvs.models import ASVSAssessment
from src.webapi.auth.deps import current_active_user
from src.webapi.db import get_async_session
from src.webapi.models import User

router = APIRouter(prefix='/asvs', tags=['asvs'])


@router.post('/assessments/{assessment_id}/input-boundaries')
async def input_boundaries(assessment_id: uuid.UUID, body: inputs.InventoryInput,
                           user: User = Depends(current_active_user),
                           session: AsyncSession = Depends(get_async_session)):
    return await inputs.inventory(session, user, assessment_id, body)


@router.post('/assessments/{assessment_id}/requirements/{requirement_id}/owner-evidence')
async def submit_owner_evidence(assessment_id: uuid.UUID, requirement_id: str, body: owner.Submission,
                                user: User = Depends(current_active_user),
                                session: AsyncSession = Depends(get_async_session)):
    return await owner.write(session, user, assessment_id, requirement_id, body)


@router.post('/assessments/{assessment_id}/requirements/{requirement_id}/owner-evidence/{evidence_id}/reviews')
async def review_owner_evidence(assessment_id: uuid.UUID, requirement_id: str, evidence_id: uuid.UUID,
                                body: owner.Review, user: User = Depends(current_active_user),
                                session: AsyncSession = Depends(get_async_session)):
    return await owner.write(session, user, assessment_id, requirement_id, body, evidence_id)


@router.get('/runs/{mode}/{run_id}/assessments')
async def list_assessments(mode: service.Mode, run_id: uuid.UUID,
                           user: User = Depends(current_active_user),
                           session: AsyncSession = Depends(get_async_session)):
    await service.parent(session, user, mode, run_id)
    column = ASVSAssessment.run_id if mode == 'whitebox' else ASVSAssessment.greybox_run_id
    rows = (await session.scalars(select(ASVSAssessment).where(column == run_id)
                                  .order_by(ASVSAssessment.created_at))).all()
    return [service.serial(row) for row in rows]


@router.post('/runs/{mode}/{run_id}/assessments')
async def create_assessment(mode: service.Mode, run_id: uuid.UUID, body: service.AssessmentInput,
                            user: User = Depends(current_active_user),
                            session: AsyncSession = Depends(get_async_session)):
    return await service.create_assessment(session, user, mode, run_id, body)


@router.get('/assessments/{assessment_id}')
async def read_assessment(assessment_id: uuid.UUID,
                          user: User = Depends(current_active_user),
                          session: AsyncSession = Depends(get_async_session)):
    row, _ = await service.assessment(session, user, assessment_id)
    return await reporting.state(session, user, row)


@router.get('/assessments/{assessment_id}/export/{format}')
async def export_assessment(assessment_id: uuid.UUID, format: str,
                            user: User = Depends(current_active_user),
                            session: AsyncSession = Depends(get_async_session)):
    row, _ = await service.assessment(session, user, assessment_id)
    if format not in ('json', 'csv', 'md'):
        service.reject('Supported exports: json, csv, md')
    value = await reporting.state(session, user, row)
    reporting.check_size(reporting.packed(value))
    headers = {'Content-Disposition': f'attachment; filename="asvs-{row.id}.{format}"',
               'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
    if format == 'json':
        return JSONResponse(jsonable_encoder(value), headers=headers)
    text = reporting.csv_export(value) if format == 'csv' else reporting.markdown(value)
    reporting.check_size(text)
    return Response(text, media_type='text/csv' if format == 'csv' else 'text/markdown', headers=headers)


@router.get('/assessments/{assessment_id}/candidates')
async def evidence_candidates(assessment_id: uuid.UUID, after: int = Query(0, ge=0, le=9223372036854775807),
                              kind: Literal['exchange', 'observation'] = 'exchange',
                              user: User = Depends(current_active_user),
                              session: AsyncSession = Depends(get_async_session)):
    a, run = await service.assessment(session, user, assessment_id)
    items = []
    next_after = None
    if a.mode == 'greybox' and kind == 'observation':
        from src.greybox_web.models import GreyboxGraphNode as Node, GreyboxWorkOrder as Work
        from src.greybox_web import redaction
        from src.asvs.verification import METHODS
        rows = (await session.scalars(select(Node).join(Work, Node.work_order_id == Work.id).where(
            Node.run_id == run.id, Node.kind == 'observation', Node.status == 'recorded',
            Work.run_id == run.id, Work.status == 'done',
            Work.tool.in_(METHODS)).order_by(Node.created_version, Node.id).offset(after).limit(101))).all()
        for row in rows[:100]:
            items.append(redaction.structured(dict(kind='observation', id=str(row.id),
                label=row.label, eligible=True, coverage='partial',
                inspect_url=f'/asvs/assessments/{a.id}/evidence/observation/{row.id}')))
        if len(rows) > 100:
            # A graph transaction may give hundreds of nodes the same version.
            # Page this candidate kind by offset in immutable creation order,
            # rather than skipping the rest of a shared-version batch.
            next_after = after + 100
    elif a.mode == 'greybox':
        from src.greybox_web.models import GreyboxHttpExchange as Exchange
        from src.greybox_web import redaction
        rows = (await session.scalars(select(Exchange).where(Exchange.run_id == run.id,
                 Exchange.id > after).order_by(Exchange.id).limit(101))).all()
        for row in rows[:100]:
            items.append(redaction.structured(dict(kind='exchange', id=str(row.id), url=redaction.url(row.url),
                              method=row.method, identity=row.identity,
                              eligible=not (row.blocked or row.error or row.status_code is None),
                              inspect_url=f'/asvs/assessments/{a.id}/evidence/exchange/{row.id}')))
        if len(rows) > 100:
            next_after = rows[99].id
    else:
        items.append(dict(kind='report', id='report', coverage='partial',
                          inspect_url=f'/asvs/assessments/{a.id}/evidence/report/report'))
    return dict(items=items, next_after=next_after, automatic_verdicts=False,
                findings_are_candidates_only=True,
                findings_url=f'/greybox/runs/{run.id}/findings' if a.mode == 'greybox' else None,
                finding_admission='Inspect run-local report/exchange observations; finding verification is not ASVS proof.',
                note='Inspection/admission checks current availability, context and checksum; not proof of a verdict.')


@router.get('/assessments/{assessment_id}/evidence/{kind}/{reference_id}')
async def read_evidence(assessment_id: uuid.UUID, kind: str, reference_id: str,
                        user: User = Depends(current_active_user),
                        session: AsyncSession = Depends(get_async_session)):
    row, run = await service.assessment(session, user, assessment_id)
    return await service.evidence(session, row, run, kind, reference_id)


@router.post('/assessments/{assessment_id}/requirements/{requirement_id}/{kind}')
async def add_result(assessment_id: uuid.UUID, requirement_id: str,
                     kind: str, body: service.ResultInput,
                     user: User = Depends(current_active_user),
                     session: AsyncSession = Depends(get_async_session)):
    if kind not in ('proposal', 'determination'):
        service.reject('Unknown result kind')
    return await service.add_result(session, user, assessment_id, requirement_id, kind, body)
