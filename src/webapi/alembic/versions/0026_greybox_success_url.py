"""Remember a validated post-login URL on the target and each run snapshot."""
import sqlalchemy as sa
from alembic import op

revision = "0026_greybox_success_url"
down_revision = "0025_greybox_correlation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("greybox_targets", "greybox_runs"):
        columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}
        if "success_url" not in columns:
            with op.batch_alter_table(table) as batch:
                batch.add_column(sa.Column("success_url", sa.String(500), nullable=True))
        if "success_text_regex" not in columns:
            with op.batch_alter_table(table) as batch:
                batch.add_column(sa.Column("success_text_regex", sa.String(200), nullable=True))


def downgrade() -> None:
    for table in ("greybox_runs", "greybox_targets"):
        columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}
        if "success_text_regex" in columns:
            with op.batch_alter_table(table) as batch:
                batch.drop_column("success_text_regex")
        if "success_url" in columns:
            with op.batch_alter_table(table) as batch:
                batch.drop_column("success_url")
