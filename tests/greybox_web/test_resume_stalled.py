"""A stalled run with unfinished frontier can be resumed after a worker update."""
from __future__ import annotations

import uuid

from src.greybox_web.models import GreyboxRun
from tests.greybox_web.conftest import h, start_run


async def test_stalled_run_is_resumable(client, user_token, session_maker,
                                       live_target):
    response = await start_run(client, user_token, live_target["id"])
    run_id = uuid.UUID(response.json()["id"])
    async with session_maker() as session:
        run = await session.get(GreyboxRun, run_id)
        run.status = "succeeded"
        run.end_reason = "stalled"
        run.coverage_verdict = {"outcome": "partial", "reasons": ["URLs remain"],
                                "limitations": []}
        await session.commit()

    response = await client.get(f"/greybox/runs/{run_id}",
                                headers=h(user_token))
    assert response.status_code == 200, response.text
    assert response.json()["resumable"] is True
    response = await client.post(f"/greybox/runs/{run_id}/resume",
                                 headers=h(user_token), json={})
    assert response.status_code == 202, response.text
    assert response.json()["status"] == "queued"
