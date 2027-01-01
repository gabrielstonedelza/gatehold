"""What an approval covers, what the agent read before, and where each server reaches."""

import sqlalchemy as sa
from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("approvalrequest") as batch_op:
        batch_op.add_column(sa.Column("left_out", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("bound", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("sends_to", sa.JSON(), nullable=False, server_default="[]"))
        batch_op.add_column(sa.Column("earlier", sa.JSON(), nullable=False, server_default="[]"))
    with op.batch_alter_table("mcpserver") as batch_op:
        batch_op.add_column(sa.Column("reach", sa.String(), nullable=True))


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
