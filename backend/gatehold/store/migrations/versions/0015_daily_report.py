"""Which window of an agent a session belongs to, for the agent floor and the daily report."""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("session") as batch_op:
        batch_op.add_column(sa.Column("client", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("workspace", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("last_seen", sa.DateTime(), nullable=True))
        batch_op.create_index("ix_session_last_seen", ["last_seen"])


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
