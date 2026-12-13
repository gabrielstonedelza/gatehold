"""Accounts with passwords and passkeys, logins, and an audit log that cannot be edited."""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("user") as user:
        user.add_column(sa.Column("password_hash", sa.String(), nullable=True))
        user.add_column(sa.Column("active", sa.Boolean(), nullable=False, server_default="1"))
        user.add_column(
            sa.Column(
                "created_at", sa.DateTime(), nullable=False, server_default="2026-01-01 00:00:00"
            )
        )
        user.add_column(sa.Column("invite_hash", sa.String(), nullable=True))
        user.add_column(sa.Column("invite_expires", sa.DateTime(), nullable=True))
    op.create_table(
        "passkey",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("user_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sign_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_passkey_user_id", "passkey", ["user_id"])
    op.create_table(
        "loginsession",
        sa.Column("token_hash", sa.String(), nullable=False),
        sa.Column("user_id", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("token_hash"),
    )
    op.create_index("ix_loginsession_user_id", "loginsession", ["user_id"])
    with op.batch_alter_table("casenote") as note:
        note.alter_column("author", existing_type=sa.String(), nullable=True)
    with op.batch_alter_table("auditlog") as log:
        log.add_column(sa.Column("detail", sa.JSON(), nullable=False, server_default="{}"))
    op.create_index("ix_auditlog_target", "auditlog", ["target"])
    for change in ("UPDATE", "DELETE"):
        op.execute(
            f"CREATE TRIGGER auditlog_no_{change.lower()} BEFORE {change} ON auditlog "
            "BEGIN SELECT RAISE(ABORT, 'the audit log cannot be changed'); END"
        )


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
