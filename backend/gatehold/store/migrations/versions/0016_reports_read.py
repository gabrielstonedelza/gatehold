"""Up to which daily report each person has read."""

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("user") as batch_op:
        batch_op.add_column(sa.Column("reports_read_until", sa.DateTime(), nullable=True))


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
