"""Bounded immutable owner evidence and review history."""
import sqlalchemy as sa
from alembic import op
import fastapi_users.db  # noqa: F401
from fastapi_users_db_sqlalchemy.generics import GUID

revision = '0027_asvs_owner_evidence'
down_revision = '0026_asvs_assessments'
branch_labels = None
depends_on = None


def upgrade():
    if 'asvs_owner_evidence' not in sa.inspect(op.get_bind()).get_table_names():
        op.create_table(
            'asvs_owner_evidence',
            sa.Column('id', sa.Uuid(), primary_key=True),
            sa.Column('stream_id', sa.Uuid(), nullable=False),
            sa.Column('revision', sa.Integer(), nullable=False),
            sa.Column('supersedes', sa.Uuid(), unique=True),
            sa.Column('assessment_id', sa.Uuid(), sa.ForeignKey('asvs_assessments.id', ondelete='CASCADE'), nullable=False),
            sa.Column('requirement_id', sa.String(32), nullable=False),
            sa.Column('event', sa.String(16), nullable=False),
            sa.Column('payload', sa.JSON(), nullable=False),
            sa.Column('actor_id', GUID(), sa.ForeignKey('users.id'), nullable=False),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint('stream_id', 'revision', name='uq_asvs_owner_review_revision'),
        )
        op.create_index('ix_asvs_owner_evidence_assessment_id', 'asvs_owner_evidence', ['assessment_id'])


def downgrade():
    op.drop_table('asvs_owner_evidence')
