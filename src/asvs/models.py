"""Optional run-owned ASVS snapshots and append-only result revisions.

Import explicitly for persistence; importing ``src.asvs`` remains stdlib-only.
See persistence.md for the contract and the boundary of immutability guarantees.
"""
from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from types import MappingProxyType

# Initialize the optional adapter via its public entry point before its GUID
# submodule (the adapter otherwise circularly imports fastapi_users.db).
import fastapi_users.db  # noqa: F401
from fastapi_users_db_sqlalchemy.generics import GUID
from sqlalchemy import (
    JSON, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text,
    UniqueConstraint, delete, event, inspect, select,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Mapped, Session, mapped_column
from sqlalchemy.sql.dml import Delete, Update
from sqlalchemy.types import TypeDecorator

from src.asvs import get_catalogue
from src.webapi.db import Base

STATES = ("not_tested", "blocked", "inconclusive", "pass", "fail", "not_applicable")


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    return value


def _thaw(value):
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(v) for v in value]
    return value


class FrozenJSON(TypeDecorator):
    """Deeply immutable after flush/load; JSON-portable on both supported DBs."""
    impl = JSON
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return _thaw(value)

    def process_result_value(self, value, dialect):
        return _freeze(value)


def _now():
    return datetime.now(timezone.utc)


class ASVSAssessment(Base):
    __tablename__ = "asvs_assessments"
    __table_args__ = (
        CheckConstraint(
            "(mode = 'whitebox' AND run_id IS NOT NULL AND greybox_run_id IS NULL) OR "
            "(mode = 'greybox' AND greybox_run_id IS NOT NULL AND run_id IS NULL)",
            name="ck_asvs_assessment_parent",
        ),
        CheckConstraint("selected_level IN (1, 2, 3)", name="ck_asvs_assessment_level"),
        CheckConstraint("length(catalogue_checksum) = 64", name="ck_asvs_assessment_checksum"),
        Index("ix_asvs_assessments_run", "run_id"),
        Index("ix_asvs_assessments_greybox_run", "greybox_run_id"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    mode: Mapped[str] = mapped_column(String(16), nullable=False)
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("runs.id", ondelete="CASCADE"), nullable=True)
    greybox_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("greybox_runs.id", ondelete="CASCADE"), nullable=True)
    standard_version: Mapped[str] = mapped_column(String(32), nullable=False)
    catalogue_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    selected_level: Mapped[int] = mapped_column(Integer, nullable=False)
    scope: Mapped[dict] = mapped_column(FrozenJSON, nullable=False)
    identities: Mapped[dict] = mapped_column(FrozenJSON, nullable=False)
    target_build: Mapped[dict] = mapped_column(FrozenJSON, nullable=False)
    configuration: Mapped[dict] = mapped_column(FrozenJSON, nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)


class ASVSResult(Base):
    """One proposal or accepted determination revision, never a mutable current row."""
    __tablename__ = "asvs_results"
    __table_args__ = (
        CheckConstraint("kind IN ('proposal', 'determination')", name="ck_asvs_result_kind"),
        CheckConstraint("revision > 0", name="ck_asvs_result_revision"),
        CheckConstraint("state IN ('not_tested', 'blocked', 'inconclusive', 'pass', 'fail', 'not_applicable')",
                        name="ck_asvs_result_state"),
        UniqueConstraint("assessment_id", "requirement_id", "kind", "revision",
                         name="uq_asvs_result_revision"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("asvs_assessments.id", ondelete="CASCADE"), nullable=False)
    requirement_id: Mapped[str] = mapped_column(String(32), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs: Mapped[list] = mapped_column(FrozenJSON, nullable=False)
    subresults: Mapped[list] = mapped_column(FrozenJSON, nullable=False)
    actor_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)


class ASVSOwnerEvidence(Base):
    """Immutable text submissions and attributable review events."""
    __tablename__ = "asvs_owner_evidence"
    __table_args__ = (UniqueConstraint('stream_id', 'revision', name='uq_asvs_owner_review_revision'),)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    stream_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    supersedes: Mapped[uuid.UUID | None] = mapped_column(nullable=True, unique=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("asvs_assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    requirement_id: Mapped[str] = mapped_column(String(32), nullable=False)
    event: Mapped[str] = mapped_column(String(16), nullable=False)
    payload: Mapped[dict] = mapped_column(FrozenJSON, nullable=False)
    actor_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)


_MODELS = (ASVSAssessment, ASVSResult, ASVSOwnerEvidence)
_TABLES = frozenset(model.__tablename__ for model in _MODELS)


def _context(value):
    if not isinstance(value, Mapping):
        raise ValueError("snapshot context must explicitly be known or unknown")
    if value.get("status") == "known" and "value" in value and value["value"] is not None:
        return
    if value.get("status") == "unknown" and value.get("reason"):
        return
    raise ValueError("snapshot context requires known value or unknown reason")


@event.listens_for(Session, "before_flush")
def _validate_append_only(session, flush_context, instances):
    for obj in session.deleted:
        if isinstance(obj, _MODELS):
            raise ValueError("ASVS records are immutable; delete their parent run instead")
    for obj in session.dirty:
        if isinstance(obj, _MODELS) and session.is_modified(obj):
            raise ValueError("ASVS records are immutable; append a new revision/snapshot")
    for obj in session.new:
        if isinstance(obj, ASVSAssessment):
            catalogue = get_catalogue(obj.standard_version)
            if obj.catalogue_checksum != catalogue.provenance.sha256:
                raise ValueError("catalogue checksum does not match version")
            catalogue.select(obj.selected_level)
            for name in ("scope", "identities", "target_build", "configuration"):
                _context(getattr(obj, name))
        elif isinstance(obj, ASVSResult):
            assessment = next((a for a in session.new if isinstance(a, ASVSAssessment)
                               and a.id == obj.assessment_id), None)
            if assessment is None:
                assessment = session.get(ASVSAssessment, obj.assessment_id)
            if assessment is None:
                raise ValueError("assessment does not exist")
            catalogue = get_catalogue(assessment.standard_version)
            if obj.requirement_id not in {r.id for r in catalogue.select(assessment.selected_level)}:
                raise ValueError("requirement is outside assessment selection")
            if not obj.rationale or not obj.rationale.strip():
                raise ValueError("result requires rationale")
            if not isinstance(obj.evidence_refs, (list, tuple)) or not isinstance(obj.subresults, (list, tuple)):
                raise ValueError("evidence_refs and subresults must be arrays")
            for subresult in obj.subresults:
                if not isinstance(subresult, Mapping) or subresult.get("state") not in STATES:
                    raise ValueError("each subresult requires an explicit state")
        elif isinstance(obj, ASVSOwnerEvidence):
            if obj.event not in ('submission', 'review') or not isinstance(obj.payload, Mapping):
                raise ValueError("invalid owner evidence event")
        else:
            continue
        for attr in inspect(type(obj)).column_attrs:
            if isinstance(attr.columns[0].type, FrozenJSON):
                setattr(obj, attr.key, _freeze(getattr(obj, attr.key)))


@event.listens_for(Engine, "before_execute")
def _block_bulk_changes(connection, statement, multiparams, params, execution_options):
    # Covers Session.execute, legacy bulk_update_mappings/bulk_save_objects,
    # and Core Connection DML, which bypass Session flush/ORM execute events.
    if isinstance(statement, (Update, Delete)):
        table = statement.table
        if table is not None and table.name in _TABLES:
            if not execution_options.get("_asvs_parent_cleanup"):
                raise ValueError("ASVS records are append-only")


async def delete_run_assessments(session, *, mode, run_ids):
    """Internal parent-deletion hook, including SQLite installations with FKs off.

    Caller must authorize deletion of these runs first. Never an assessment API.
    """
    if mode not in ("whitebox", "greybox"):
        raise ValueError("unknown run mode")
    parent = ASVSAssessment.run_id if mode == "whitebox" else ASVSAssessment.greybox_run_id
    ids = select(ASVSAssessment.id).where(parent.in_(run_ids))
    options = {"_asvs_parent_cleanup": True}
    await session.execute(delete(ASVSOwnerEvidence).where(ASVSOwnerEvidence.assessment_id.in_(ids)), execution_options=options)
    await session.execute(delete(ASVSResult).where(ASVSResult.assessment_id.in_(ids)), execution_options=options)
    await session.execute(delete(ASVSAssessment).where(parent.in_(run_ids)), execution_options=options)
