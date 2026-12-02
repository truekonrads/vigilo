"""Report + artifact access for a run."""
from __future__ import annotations

import asyncio
import uuid

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, StreamingResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from src.webapi.acl import require_run_access
from src.webapi.auth.deps import current_active_user
from src.webapi.db import get_async_session
from src.webapi.models import Run, User
from src.webapi.reports import (
    BUNDLE_KIND,
    PATCHES_KIND,
    PATCHES_ZIP_NAME,
    open_artifact,
    available_artifacts,
    build_bundle_zip,
    build_patches_zip,
    read_report,
)

router = APIRouter(tags=["reports"])


async def _run_or_404(run_id: uuid.UUID, session: AsyncSession, user: User) -> Run:
    run = await session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    await require_run_access(session, user, run)
    return run


@router.get("/runs/{run_id}/report")
async def get_report(
    run_id: uuid.UUID,
    assessment_id: uuid.UUID | None = None,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> dict:
    run = await _run_or_404(run_id, session, user)
    markdown = read_report(run.data_dir, run.session_id)
    from src.asvs.reporting import report_section, combine_report
    section, asvs = await report_section(session, user, 'whitebox', run.id, assessment_id)
    response = {"exists": markdown is not None, "markdown": markdown or ""}
    if asvs is not None:
        response.update(asvs=asvs, markdown=combine_report(markdown, section, asvs))
    return response


@router.get("/runs/{run_id}/artifacts")
async def list_artifacts(
    run_id: uuid.UUID,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> dict:
    run = await _run_or_404(run_id, session, user)
    return {"artifacts": available_artifacts(run.data_dir, run.session_id)}


@router.get("/runs/{run_id}/artifacts/{kind}", response_model=None)
async def download_artifact(
    run_id: uuid.UUID,
    kind: str,
    assessment_id: uuid.UUID | None = None,
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_async_session),
) -> FileResponse | StreamingResponse:
    run = await _run_or_404(run_id, session, user)
    if kind == 'report_md':
        from src.asvs.reporting import report_section, combine_report
        section, asvs = await report_section(session, user, 'whitebox', run.id, assessment_id)
        if asvs is not None:
            return Response(combine_report(read_report(run.data_dir, run.session_id), section, asvs),
                            media_type='text/markdown', headers={
                                'Content-Disposition': f'attachment; filename="report-{run.id}.md"',
                                'Cache-Control': 'no-store'})
    elif assessment_id is not None:
        raise HTTPException(status_code=422, detail='assessment_id is only supported for report_md')
    if kind in (PATCHES_KIND, BUNDLE_KIND):
        if kind == PATCHES_KIND:
            buf = await asyncio.to_thread(build_patches_zip, run.data_dir, run.session_id)
            zip_name = PATCHES_ZIP_NAME
        else:
            buf = await asyncio.to_thread(build_bundle_zip, run.data_dir, run.session_id)
            zip_name = f"vigilo-deliverables-{str(run.id)[:8]}.zip"
        if buf is None:
            raise HTTPException(status_code=404, detail="Artifact not found")

        def _chunks():
            try:
                while chunk := buf.read(64 * 1024):
                    yield chunk
            finally:
                buf.close()

        return StreamingResponse(
            _chunks(), media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )
    opened = open_artifact(run.data_dir, run.session_id, kind)
    if opened is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    fh, name, media_type = opened

    def _file_chunks():
        try:
            while chunk := fh.read(64 * 1024):
                yield chunk
        finally:
            fh.close()

    return StreamingResponse(
        _file_chunks(), media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )
