"""Code Guard: package checks, approvals and overrides (addendum 02, sections 4.2 and 5.3)."""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "packagecheck",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("checked_at", sa.DateTime(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_packagecheck_checked_at", "packagecheck", ["checked_at"])
    op.create_table(
        "override",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("change_id", sa.String(), nullable=False),
        sa.Column("scope", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("actor", sa.String(), nullable=False),
        sa.Column("rules", sa.JSON(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["change_id"], ["codechange.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_override_ts", "override", ["ts"])
    op.create_index("ix_override_change_id", "override", ["change_id"])
    with op.batch_alter_table("codechange") as batch_op:
        batch_op.add_column(sa.Column("content_digest", sa.String(), nullable=True))
        batch_op.add_column(
            sa.Column("approved_lines", sa.JSON(), nullable=False, server_default="[]")
        )
        batch_op.create_index("ix_codechange_content_digest", ["content_digest"])
    with op.batch_alter_table("codefinding") as batch_op:
        batch_op.add_column(sa.Column("item", sa.String(), nullable=True))


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
