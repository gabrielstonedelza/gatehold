"""Inventory: sessions by server, full tool definitions, approvals and tool use."""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Nothing wrote to these tables before this version, so they are simply replaced.
    for table in ("toolversion", "tool", "session"):
        op.drop_table(table)
    with op.batch_alter_table("mcpserver", recreate="always") as batch:
        batch.add_column(sa.Column("last_seen", sa.DateTime(), nullable=False))
    op.create_table(
        "session",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("server_id", sa.String(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("transport", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"]),
        sa.ForeignKeyConstraint(["server_id"], ["mcpserver.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_session_agent_id", "session", ["agent_id"])
    op.create_index("ix_session_server_id", "session", ["server_id"])
    op.create_table(
        "tool",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("server_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("description", sa.String(), nullable=False),
        sa.Column("input_schema", sa.JSON(), nullable=False),
        sa.Column("other", sa.JSON(), nullable=False),
        sa.Column("desc_hash", sa.String(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("approved_hash", sa.String(), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("changed_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["server_id"], ["mcpserver.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("server_id", "name"),
    )
    op.create_index("ix_tool_server_id", "tool", ["server_id"])
    op.create_table(
        "toolversion",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tool_id", sa.String(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("desc_hash", sa.String(), nullable=False),
        sa.Column("description", sa.String(), nullable=False),
        sa.Column("input_schema", sa.JSON(), nullable=False),
        sa.Column("other", sa.JSON(), nullable=False),
        sa.Column("seen_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["tool_id"], ["tool.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tool_id", "desc_hash"),
    )
    op.create_index("ix_toolversion_tool_id", "toolversion", ["tool_id"])
    op.create_table(
        "tooluse",
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("server_id", sa.String(), nullable=False),
        sa.Column("tool_name", sa.String(), nullable=False),
        sa.Column("first_used", sa.DateTime(), nullable=False),
        sa.Column("last_used", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"]),
        sa.ForeignKeyConstraint(["server_id"], ["mcpserver.id"]),
        sa.PrimaryKeyConstraint("agent_id", "server_id", "tool_name"),
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
