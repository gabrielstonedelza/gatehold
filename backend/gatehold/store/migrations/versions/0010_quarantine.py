"""Quarantine of tool results (addendum 01, A4).

New installs label instructions in tool results. Installs that already have people keep seeing
results as before: quarantine starts off for them, so that an upgrade changes nothing.
"""

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.execute(sa.text('SELECT 1 FROM "user" LIMIT 1')).first() is None:
        return
    now = datetime.now(UTC).replace(tzinfo=None).isoformat(sep=" ", timespec="microseconds")
    bind.execute(
        sa.text(
            "INSERT INTO option (key, value, updated_at) VALUES ('quarantine_action', 'off', :now) "
            "ON CONFLICT (key) DO NOTHING"
        ),
        {"now": now},
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
