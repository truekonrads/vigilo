"""Opt-in shared ASVS snapshots and append-only result revisions."""
import sqlalchemy as sa
from alembic import op
import fastapi_users.db  # noqa: F401  initialize optional SQLAlchemy adapter first
from fastapi_users_db_sqlalchemy.generics import GUID

revision = "0026_asvs_assessments"
down_revision = "0025_greybox_correlation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Baseline/0003 and the create_all fallback may already create current tables.
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "asvs_assessments" not in tables:
        op.create_table(
            "asvs_assessments",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("mode", sa.String(16), nullable=False),
            sa.Column("run_id", sa.Uuid(), sa.ForeignKey("runs.id", ondelete="CASCADE")),
            sa.Column("greybox_run_id", sa.Uuid(), sa.ForeignKey("greybox_runs.id", ondelete="CASCADE")),
            sa.Column("standard_version", sa.String(32), nullable=False),
            sa.Column("catalogue_checksum", sa.String(64), nullable=False),
            sa.Column("selected_level", sa.Integer(), nullable=False),
            sa.Column("scope", sa.JSON(), nullable=False),
            sa.Column("identities", sa.JSON(), nullable=False),
            sa.Column("target_build", sa.JSON(), nullable=False),
            sa.Column("configuration", sa.JSON(), nullable=False),
            sa.Column("created_by", GUID(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "(mode = 'whitebox' AND run_id IS NOT NULL AND greybox_run_id IS NULL) OR "
                "(mode = 'greybox' AND greybox_run_id IS NOT NULL AND run_id IS NULL)",
                name="ck_asvs_assessment_parent"),
            sa.CheckConstraint("selected_level IN (1, 2, 3)", name="ck_asvs_assessment_level"),
            sa.CheckConstraint("length(catalogue_checksum) = 64", name="ck_asvs_assessment_checksum"),
        )
        op.create_index("ix_asvs_assessments_run", "asvs_assessments", ["run_id"])
        op.create_index("ix_asvs_assessments_greybox_run", "asvs_assessments", ["greybox_run_id"])
    if "asvs_results" not in tables:
        op.create_table(
            "asvs_results",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("assessment_id", sa.Uuid(), sa.ForeignKey("asvs_assessments.id", ondelete="CASCADE"), nullable=False),
            sa.Column("requirement_id", sa.String(32), nullable=False),
            sa.Column("kind", sa.String(16), nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("state", sa.String(16), nullable=False),
            sa.Column("rationale", sa.Text(), nullable=False),
            sa.Column("evidence_refs", sa.JSON(), nullable=False),
            sa.Column("subresults", sa.JSON(), nullable=False),
            sa.Column("actor_id", GUID(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint("kind IN ('proposal', 'determination')", name="ck_asvs_result_kind"),
            sa.CheckConstraint("revision > 0", name="ck_asvs_result_revision"),
            sa.CheckConstraint("state IN ('not_tested', 'blocked', 'inconclusive', 'pass', 'fail', 'not_applicable')",
                               name="ck_asvs_result_state"),
            sa.UniqueConstraint("assessment_id", "requirement_id", "kind", "revision", name="uq_asvs_result_revision"),
        )


def downgrade() -> None:
    op.drop_table("asvs_results")
    op.drop_table("asvs_assessments")
