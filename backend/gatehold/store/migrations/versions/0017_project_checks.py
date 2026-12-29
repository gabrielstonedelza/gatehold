"""What ``gatehold scan`` found in whole projects."""

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "projectcheck",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("repo_id", sa.String(), sa.ForeignKey("repo.id"), nullable=False),
        sa.Column("files", sa.Integer(), nullable=False),
        sa.Column("binary", sa.Integer(), nullable=False),
        sa.Column("folders", sa.JSON(), nullable=False),
        sa.Column("unread", sa.JSON(), nullable=False),
        sa.Column("unread_count", sa.Integer(), nullable=False),
        sa.Column("serious", sa.Integer(), nullable=False),
        sa.Column("other", sa.Integer(), nullable=False),
        sa.Column("findings", sa.JSON(), nullable=False),
    )
    op.create_index("ix_projectcheck_ts", "projectcheck", ["ts"])
    op.create_index("ix_projectcheck_repo_id", "projectcheck", ["repo_id"])


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
