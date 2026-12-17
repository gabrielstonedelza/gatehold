"""Settings that are changed in the console rather than in the configuration (addendum 01, A2).

Tool approval starts in monitor mode, so that an upgrade blocks nothing. Setup then sets it to the
mode chosen there.
"""

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "option",
        sa.Column("key", sa.String(), nullable=False),
        sa.Column("value", sa.String(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.PrimaryKeyConstraint("key"),
    )
    now = datetime.now(UTC).replace(tzinfo=None).isoformat(sep=" ", timespec="microseconds")
    op.get_bind().execute(
        sa.text(
            "INSERT INTO option (key, value, updated_at) "
            "VALUES ('tool_approval_mode', 'monitor', :now)"
        ),
        {"now": now},
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
