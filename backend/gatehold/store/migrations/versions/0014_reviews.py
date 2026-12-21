"""Code Guard: the AI reviewer (addendum 02, section 6)."""

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "codereview",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("session_id", sa.String(), nullable=False),
        sa.Column("model", sa.String(), nullable=False),
        sa.Column("characters", sa.Integer(), nullable=False),
        sa.Column("in_scope", sa.Boolean(), nullable=True),
        sa.Column("confidence", sa.String(), nullable=True),
        sa.Column("discarded", sa.Integer(), nullable=False),
        sa.Column("problem", sa.String(), nullable=True),
        sa.ForeignKeyConstraint(["session_id"], ["codesession.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_codereview_ts", "codereview", ["ts"])
    op.create_index("ix_codereview_session_id", "codereview", ["session_id"])
    with op.batch_alter_table("codechange") as batch_op:
        batch_op.add_column(sa.Column("review_id", sa.String(), nullable=True))
        batch_op.create_foreign_key("fk_codechange_review_id", "codereview", ["review_id"], ["id"])
        batch_op.create_index("ix_codechange_review_id", ["review_id"])
    with op.batch_alter_table("codefinding") as batch_op:
        batch_op.add_column(sa.Column("ai_note", sa.String(), nullable=True))


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
