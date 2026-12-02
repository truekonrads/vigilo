"""Behavioral contract on real SQLite FKs, plus PostgreSQL DDL compilation."""
import importlib
import io
import uuid
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateIndex, CreateTable

from src.asvs import get_catalogue
from src.asvs.models import ASVSAssessment, ASVSResult, ASVSOwnerEvidence, STATES
from src.greybox_web.models import GreyboxRun, GreyboxTarget
from src.webapi.db import Base
from src.webapi.models import Job, Repository, Run, User


def seed(session):
    user = User(email="asvs@example.test", hashed_password="hash")
    reviewer = User(email="reviewer@example.test", hashed_password="hash")
    session.add_all([user, reviewer])
    session.flush()
    # Existing parent user columns use sa.Uuid (hex on SQLite), but users.id is
    # fastapi-users GUID (hyphenated). Seed FK-valid parents with string literals;
    # ASVS user FKs deliberately use GUID to match the real users table.
    repo = Repository(created_by=sa.literal(str(user.id)), name="private", source_type="upload", is_private=True)
    target = GreyboxTarget(owner_id=sa.literal(str(user.id)), name="target", base_url="https://example.test",
                           scope={}, limits={})
    session.add_all([repo, target])
    session.flush()
    job = Job(created_by=sa.literal(str(user.id)), repository_id=repo.id, name="job", stage_preset="full")
    session.add(job)
    session.flush()
    white = Run(job_id=job.id, session_id="session", data_dir="", status="succeeded")
    grey = GreyboxRun(target_id=target.id, owner_id=sa.literal(str(user.id)), base_url=target.base_url,
                      scope={}, limits={}, checks=[], status="succeeded")
    session.add_all([white, grey])
    session.commit()
    return SimpleNamespace(user=user.id, reviewer=reviewer.id, white=white.id, grey=grey.id)


@pytest.fixture
def db(tmp_path):
    engine = sa.create_engine(f"sqlite:///{tmp_path}/asvs.db")

    @sa.event.listens_for(engine, "connect")
    def foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    with Session(engine) as session:
        ids = seed(session)
    yield engine, ids
    engine.dispose()


def assessment(ids, mode="whitebox", **changes):
    values = dict(mode=mode, run_id=ids.white if mode == "whitebox" else None,
                  greybox_run_id=ids.grey if mode == "greybox" else None,
                  standard_version="5.0.0", catalogue_checksum=get_catalogue().provenance.sha256,
                  selected_level=2, created_by=ids.user,
                  scope={"status": "known", "value": {"included": ["/app"], "excluded": ["/admin"]}},
                  identities={"status": "known", "value": ["anonymous", "user"]},
                  target_build={"status": "unknown", "reason": "deployment SHA unavailable"},
                  configuration={"status": "known", "value": {"tls": True}})
    values.update(changes)
    return ASVSAssessment(**values)


def result(snapshot, ids, **changes):
    values = dict(assessment_id=snapshot.id, requirement_id="V3.4.1", kind="proposal",
                  revision=1, state="inconclusive", rationale="Only part of the requirement tested",
                  actor_id=ids.user,
                  evidence_refs=[{"kind": "exchange", "id": "1", "sha256": "a" * 64}],
                  subresults=[{"state": "pass", "identity": "anonymous", "clause": "header present"},
                              {"state": "fail", "identity": "user", "clause": "max-age"},
                              {"state": "blocked", "identity": "admin", "reason": "no account"}])
    values.update(changes)
    return ASVSResult(**values)


@pytest.mark.parametrize("mode", ["whitebox", "greybox"])
def test_opt_in_snapshot_history_retest_and_mixed_results(db, mode):
    engine, ids = db
    with Session(engine) as session:
        assert session.scalar(sa.select(sa.func.count()).select_from(ASVSAssessment)) == 0
        first = assessment(ids, mode)
        session.add(first)
        session.flush()
        assert session.scalar(sa.select(sa.func.count()).select_from(ASVSResult)) == 0
        assert len(get_catalogue(first.standard_version).select(first.selected_level)) == 253
        proposal = result(first, ids)
        session.add(proposal)
        session.flush()
        assert session.scalar(sa.select(ASVSResult).where(ASVSResult.kind == "determination")) is None
        for revision, state in enumerate(STATES, 1):
            session.add(result(first, ids, kind="determination", revision=revision,
                               state=state, actor_id=ids.reviewer))
        second = assessment(ids, mode, target_build={"status": "known", "value": {"commit": "new"}})
        session.add(second)
        session.commit()
        assert first.id != second.id
        assert session.scalars(sa.select(ASVSResult).where(ASVSResult.assessment_id == second.id)).all() == []
        session.expire_all()
        rows = session.scalars(sa.select(ASVSResult).where(ASVSResult.assessment_id == first.id)).all()
        assert len(rows) == 7
        assert {r.state for r in rows if r.kind == "determination"} == set(STATES)
        assert {r.actor_id for r in rows if r.kind == "determination"} == {ids.reviewer}
        assert [s["state"] for s in rows[0].subresults] == ["pass", "fail", "blocked"]
        assert rows[0].evidence_refs[0]["sha256"] == "a" * 64
        assert first.target_build["status"] == "unknown"


@pytest.mark.parametrize("changes", [
    {"mode": "other"}, {"run_id": None}, {"greybox_run_id": "existing"},
    {"mode": "greybox", "run_id": "white", "greybox_run_id": None},
    {"run_id": "missing"}, {"created_by": "missing"},
    {"mode": "greybox", "run_id": None, "greybox_run_id": "missing"},
])
def test_invalid_parent_mode_and_creator_rejected_by_real_db(db, changes):
    engine, ids = db
    changes = {key: (ids.grey if value == "existing" else ids.white if value == "white"
                    else uuid.uuid4() if value == "missing" else value)
               for key, value in changes.items()}
    with Session(engine) as session:
        session.add(assessment(ids, **changes))
        with pytest.raises(IntegrityError):
            session.commit()


@pytest.mark.parametrize("changes", [
    {"catalogue_checksum": "0" * 64}, {"standard_version": "unknown"},
    {"selected_level": 4}, {"scope": {}}, {"identities": None},
    {"target_build": {"status": "unknown"}}, {"configuration": {"status": "known"}},
])
def test_invalid_snapshot_contract(db, changes):
    engine, ids = db
    with Session(engine) as session:
        session.add(assessment(ids, **changes))
        with pytest.raises(ValueError):
            session.flush()


@pytest.mark.parametrize("changes,error", [
    ({"state": "compliant"}, IntegrityError), ({"kind": "accepted"}, IntegrityError),
    ({"revision": 0}, IntegrityError), ({"actor_id": None}, IntegrityError),
    ({"actor_id": "missing"}, IntegrityError), ({"requirement_id": "V99.1.1"}, ValueError),
    ({"requirement_id": "V1.2.10"}, ValueError),  # L3, outside L2
    ({"rationale": " "}, ValueError), ({"evidence_refs": {}}, ValueError),
    ({"subresults": [{"state": "maybe"}]}, ValueError),
])
def test_invalid_result_contract(db, changes, error):
    engine, ids = db
    changes = {key: uuid.uuid4() if value == "missing" else value for key, value in changes.items()}
    with Session(engine) as session:
        snap = assessment(ids)
        session.add(snap)
        session.commit()
        session.add(result(snap, ids, **changes))
        with pytest.raises(error):
            session.flush()


def test_duplicate_revision_is_not_overwritten(db):
    engine, ids = db
    with Session(engine) as session:
        snap = assessment(ids)
        session.add(snap)
        session.flush()
        session.add(result(snap, ids))
        session.commit()
        session.add(result(snap, ids, state="pass"))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()
        assert session.scalar(sa.select(ASVSResult.state)) == "inconclusive"


@pytest.mark.parametrize("model", [ASVSAssessment, ASVSResult])
@pytest.mark.parametrize("operation", ["assign", "delete", "bulk_update", "bulk_delete", "table_update", "table_delete", "legacy_bulk_update", "connection_update"])
def test_immutable_normal_writes(db, model, operation):
    engine, ids = db
    with Session(engine) as session:
        snap = assessment(ids)
        session.add(snap)
        session.flush()
        row = result(snap, ids)
        session.add(row)
        session.commit()
        obj = snap if model is ASVSAssessment else row
        with pytest.raises(ValueError, match="immutable|append-only"):
            if operation == "assign":
                if model is ASVSAssessment:
                    obj.created_by = ids.reviewer
                else:
                    obj.state = "pass"
                session.flush()
            elif operation == "delete":
                session.delete(obj)
                session.flush()
            elif operation == "legacy_bulk_update":
                session.bulk_update_mappings(model, [{"id": obj.id, "created_at": obj.created_at}])
            elif operation == "connection_update":
                session.connection().execute(sa.update(model.__table__).values(id=uuid.uuid4()))
            else:
                target = model.__table__ if operation.startswith("table") else model
                statement = sa.update(target).values(id=uuid.uuid4()) if operation.endswith("update") else sa.delete(target)
                session.execute(statement)
        session.rollback()
        assert session.get(model, obj.id) is not None


def test_nested_json_immutable_on_flush_and_reload(db):
    engine, ids = db
    with Session(engine) as session:
        snap = assessment(ids)
        original = snap.scope
        session.add(snap)
        session.flush()
        row = result(snap, ids)
        session.add(row)
        session.commit()
        # Caller-held containers are detached from the persisted immutable value.
        original["value"]["included"].append("/changed")
        for reload in (False, True):
            if reload:
                session.expire_all()
            with pytest.raises(TypeError):
                snap.scope["value"]["included"][0] = "/changed"
            with pytest.raises(TypeError):
                row.subresults[1]["state"] = "pass"
            with pytest.raises(TypeError):
                row.evidence_refs[0]["id"] = "2"
            assert snap.scope["value"]["included"] == ("/app",)


@pytest.mark.parametrize("mode", ["whitebox", "greybox"])
def test_database_parent_cascade_deletes_all_history_not_other_mode(db, mode):
    engine, ids = db
    with Session(engine) as session:
        for parent_mode in ("whitebox", "greybox"):
            for _ in range(2):
                snap = assessment(ids, parent_mode)
                session.add(snap)
                session.flush()
                session.add(result(snap, ids))
        session.commit()
        parent = Run if mode == "whitebox" else GreyboxRun
        session.execute(sa.delete(parent).where(parent.id == getattr(ids, "white" if mode == "whitebox" else "grey")))
        session.commit()
        assert session.scalar(sa.select(sa.func.count()).select_from(ASVSAssessment)) == 2
        assert session.scalar(sa.select(sa.func.count()).select_from(ASVSResult)) == 2
        assert session.execute(sa.text("PRAGMA foreign_key_check")).all() == []


@pytest.mark.parametrize("mode", ["whitebox", "greybox"])
@pytest.mark.parametrize("fk_enabled", [False, True])
async def test_existing_cleanup_paths_remove_snapshot_history(tmp_path, mode, fk_enabled, monkeypatch):
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from src.greybox_web.service import purge_runs
    from src.webapi.deletion import delete_run

    url = f"sqlite:///{tmp_path}/cleanup.db"
    engine = sa.create_engine(url)
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        ids = seed(session)
        for parent_mode in ("whitebox", "greybox"):
            snap = assessment(ids, parent_mode)
            session.add(snap)
            session.flush()
            session.add(result(snap, ids))
            evidence_id = uuid.uuid4()
            session.add(ASVSOwnerEvidence(id=evidence_id, stream_id=evidence_id, revision=0,
                        assessment_id=snap.id, requirement_id='V3.4.1', event='submission',
                        payload={'text': 'Untrusted text'}, actor_id=ids.user))
        session.commit()
    engine.dispose()
    async_engine = create_async_engine(url.replace("sqlite:", "sqlite+aiosqlite:"))
    async with AsyncSession(async_engine) as session:
        await session.execute(sa.text(f"PRAGMA foreign_keys={'ON' if fk_enabled else 'OFF'}"))
        if mode == "greybox":
            await purge_runs(session, [ids.grey])
        else:
            monkeypatch.setattr("src.webapi.deletion.get_settings", lambda: SimpleNamespace(jobs_data_dir=str(tmp_path)))
            await delete_run(session, Mock(), await session.get(Run, ids.white))
        await session.commit()
        assert await session.scalar(sa.select(sa.func.count()).select_from(ASVSAssessment)) == 1
        assert await session.scalar(sa.select(sa.func.count()).select_from(ASVSResult)) == 1
        assert await session.scalar(sa.select(sa.func.count()).select_from(ASVSOwnerEvidence)) == 1
    await async_engine.dispose()


def migration():
    return importlib.import_module("src.webapi.alembic.versions.0026_asvs_assessments")


def test_actual_incremental_migration_upgrade_downgrade_and_existing_data(db, monkeypatch):
    engine, ids = db
    module = migration()
    with engine.begin() as connection:
        monkeypatch.setattr(module, "op", Operations(MigrationContext.configure(connection)))
        # Simulate the deployed 0025 schema, not baseline's current create_all.
        module.downgrade()
        module.upgrade()
        module.upgrade()  # tolerate create_all/reconcile
        inspector = sa.inspect(connection)
        for model in (ASVSAssessment, ASVSResult):
            table = model.__table__
            assert {c["name"] for c in inspector.get_columns(table.name)} == set(table.c.keys())
            assert {c["name"] for c in inspector.get_check_constraints(table.name)} == {
                c.name for c in table.constraints if isinstance(c, sa.CheckConstraint)}
            assert {(tuple(f["constrained_columns"]), f["referred_table"], f["options"].get("ondelete"))
                    for f in inspector.get_foreign_keys(table.name)} == {
                (tuple(c.name for c in fk.columns), fk.referred_table.name, fk.ondelete)
                for fk in table.foreign_key_constraints}
    with Session(engine) as session:
        snap = assessment(ids)
        session.add(snap)
        session.flush()
        session.add(result(snap, ids))
        session.commit()
        session.execute(sa.delete(Run).where(Run.id == ids.white))
        session.commit()
        assert session.scalar(sa.select(sa.func.count()).select_from(ASVSResult)) == 0
    with engine.begin() as connection:
        monkeypatch.setattr(module, "op", Operations(MigrationContext.configure(connection)))
        module.downgrade()
        assert "asvs_results" not in sa.inspect(connection).get_table_names()
        assert connection.scalar(sa.select(sa.func.count()).select_from(GreyboxRun)) == 1
        module.upgrade()
        assert connection.execute(sa.text("PRAGMA foreign_key_check")).all() == []


def test_postgresql_model_and_migration_sql_compilation(monkeypatch):
    dialect = postgresql.dialect()
    for model in (ASVSAssessment, ASVSResult):
        sql = str(CreateTable(model.__table__).compile(dialect=dialect))
        assert "UUID" in sql and "ON DELETE CASCADE" in sql
        assert "TIMESTAMP WITH TIME ZONE" in sql
        for index in model.__table__.indexes:
            assert "CREATE INDEX" in str(CreateIndex(index).compile(dialect=dialect))
    module = migration()
    buffer = io.StringIO()
    context = MigrationContext.configure(dialect_name="postgresql", opts={"as_sql": True, "output_buffer": buffer})
    monkeypatch.setattr(module, "op", Operations(context))
    monkeypatch.setattr(module.sa, "inspect", lambda bind: SimpleNamespace(get_table_names=lambda: []))
    module.upgrade()
    module.downgrade()
    sql = buffer.getvalue()
    assert "CREATE TABLE asvs_assessments" in sql and "CREATE TABLE asvs_results" in sql
    assert "ck_asvs_assessment_parent" in sql and "uq_asvs_result_revision" in sql
    assert sql.count("ON DELETE CASCADE") == 3
    assert "DROP TABLE asvs_results" in sql and "DROP TABLE asvs_assessments" in sql


def test_owner_evidence_migration_and_immutable_lifecycle(db, monkeypatch):
    engine, ids = db
    module = importlib.import_module('src.webapi.alembic.versions.0027_asvs_owner_evidence')
    with engine.begin() as connection:
        monkeypatch.setattr(module, 'op', Operations(MigrationContext.configure(connection)))
        module.downgrade()
        module.upgrade()
        module.upgrade()
        table = ASVSOwnerEvidence.__table__
        inspector = sa.inspect(connection)
        assert {c['name'] for c in inspector.get_columns(table.name)} == set(table.c.keys())
        assert {(tuple(f['constrained_columns']), f['referred_table']) for f in inspector.get_foreign_keys(table.name)} == {
            (('assessment_id',), 'asvs_assessments'), (('actor_id',), 'users')}
    with Session(engine) as session:
        snap = assessment(ids)
        session.add(snap)
        session.flush()
        eid = uuid.uuid4()
        row = ASVSOwnerEvidence(id=eid, stream_id=eid, revision=0, assessment_id=snap.id,
                                requirement_id='V3.4.1', event='submission',
                                payload={'text': 'Untrusted text'}, actor_id=ids.user)
        session.add(row)
        session.commit()
        with pytest.raises(TypeError):
            row.payload['text'] = 'Changed'
        with pytest.raises(ValueError, match='append-only'):
            session.execute(sa.update(ASVSOwnerEvidence).values(event='review'))
        session.rollback()
        row.event = 'review'
        with pytest.raises(ValueError, match='immutable'):
            session.flush()
        session.rollback()
        session.execute(sa.delete(Run).where(Run.id == ids.white))
        session.commit()
        assert session.scalar(sa.select(sa.func.count()).select_from(ASVSOwnerEvidence)) == 0
    with engine.begin() as connection:
        monkeypatch.setattr(module, 'op', Operations(MigrationContext.configure(connection)))
        module.downgrade()
        module.upgrade()
        assert connection.execute(sa.text('PRAGMA foreign_key_check')).all() == []
    buffer = io.StringIO()
    context = MigrationContext.configure(dialect_name='postgresql', opts={'as_sql': True, 'output_buffer': buffer})
    monkeypatch.setattr(module, 'op', Operations(context))
    monkeypatch.setattr(module.sa, 'inspect', lambda bind: SimpleNamespace(get_table_names=lambda: []))
    module.upgrade()
    module.downgrade()
    sql = buffer.getvalue()
    assert 'uq_asvs_owner_review_revision' in sql and 'ON DELETE CASCADE' in sql
    assert 'UUID' in sql and 'DROP TABLE asvs_owner_evidence' in sql
