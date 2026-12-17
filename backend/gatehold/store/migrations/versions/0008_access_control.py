"""Access control: profiles, tool approvals, approval requests, caps, kill switches, pins, the agent
register and quarantine (addendum 01, sections 3 and 5).

Nothing that existed before is blocked afterwards: every agent gets a profile in learning mode, and
tools are only marked, not refused.
"""

from datetime import UTC, datetime
from uuid import uuid4

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agentprofile",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("mode", sa.String(), nullable=False),
        sa.Column("template_id", sa.String(), nullable=True),
        sa.Column("created_by", sa.String(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("agent_id"),
    )
    op.create_table(
        "profilerule",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("profile_id", sa.String(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("effect", sa.String(), nullable=False),
        sa.Column("server", sa.String(), nullable=False),
        sa.Column("tools", sa.JSON(), nullable=False),
        sa.Column("arg_constraints", sa.JSON(), nullable=False),
        sa.Column("data_scopes", sa.JSON(), nullable=False),
        sa.Column("destinations", sa.JSON(), nullable=False),
        sa.Column("approval_timeout_s", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["profile_id"], ["agentprofile.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_profilerule_profile_id", "profilerule", ["profile_id"])
    op.create_table(
        "toolapproval",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tool_id", sa.String(), nullable=False),
        sa.Column("tool_version_id", sa.String(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("decided_by", sa.String(), nullable=True),
        sa.Column("decided_at", sa.DateTime(), nullable=True),
        sa.Column("note", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(["tool_id"], ["tool.id"]),
        sa.ForeignKeyConstraint(["tool_version_id"], ["toolversion.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tool_id", "tool_version_id"),
    )
    op.create_index("ix_toolapproval_tool_id", "toolapproval", ["tool_id"])
    op.create_table(
        "approvalrequest",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("session_id", sa.String(), nullable=False),
        sa.Column("server_id", sa.String(), nullable=False),
        sa.Column("tool_name", sa.String(), nullable=False),
        sa.Column("args_redacted", sa.String(), nullable=False),
        sa.Column("args_digest", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("risk_summary", sa.String(), nullable=False),
        sa.Column("rule_id", sa.String(), nullable=True),
        sa.Column("policy", sa.String(), nullable=True),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("for_session", sa.Boolean(), nullable=False),
        sa.Column("decided_by", sa.String(), nullable=True),
        sa.Column("decided_at", sa.DateTime(), nullable=True),
        sa.Column("timeout_s", sa.Integer(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"]),
        sa.ForeignKeyConstraint(["server_id"], ["mcpserver.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_approvalrequest_ts", "approvalrequest", ["ts"])
    op.create_index("ix_approvalrequest_agent_id", "approvalrequest", ["agent_id"])
    op.create_index("ix_approvalrequest_args_digest", "approvalrequest", ["args_digest"])
    op.create_table(
        "usagecap",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("scope", sa.String(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=True),
        sa.Column("metric", sa.String(), nullable=False),
        sa.Column("window_s", sa.Integer(), nullable=False),
        sa.Column("limit", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_usagecap_agent_id", "usagecap", ["agent_id"])
    op.create_table(
        "killswitch",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("scope", sa.String(), nullable=False),
        sa.Column("target_id", sa.String(), nullable=True),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("engaged_by", sa.String(), nullable=False),
        sa.Column("engaged_at", sa.DateTime(), nullable=False),
        sa.Column("released_by", sa.String(), nullable=True),
        sa.Column("released_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_killswitch_released_at", "killswitch", ["released_at"])
    op.create_table(
        "serverpin",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("server_id", sa.String(), nullable=False),
        sa.Column("pin_type", sa.String(), nullable=False),
        sa.Column("pin_value", sa.String(), nullable=False),
        sa.Column("allowed_source", sa.JSON(), nullable=False),
        sa.Column("enforced", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("confirmed_by", sa.String(), nullable=True),
        sa.Column("confirmed_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["server_id"], ["mcpserver.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_serverpin_server_id", "serverpin", ["server_id"])
    op.create_table(
        "agentregister",
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("owner_user_id", sa.String(), nullable=True),
        sa.Column("purpose", sa.String(), nullable=False),
        sa.Column("business_unit", sa.String(), nullable=False),
        sa.Column("risk_level", sa.String(), nullable=True),
        sa.Column("data_categories", sa.JSON(), nullable=False),
        sa.Column("review_due_at", sa.DateTime(), nullable=True),
        sa.Column("last_reviewed_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"]),
        sa.ForeignKeyConstraint(["owner_user_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("agent_id"),
    )
    op.create_table(
        "quarantineevent",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("event_id", sa.String(), nullable=False),
        sa.Column("detection_id", sa.String(), nullable=True),
        sa.Column("server_id", sa.String(), nullable=False),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("original_hash", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(["detection_id"], ["detection.id"]),
        sa.ForeignKeyConstraint(["server_id"], ["mcpserver.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_quarantineevent_event_id", "quarantineevent", ["event_id"])
    with op.batch_alter_table("detection") as detection:
        detection.add_column(sa.Column("tool_approval_id", sa.String(), nullable=True))
        detection.create_foreign_key(
            "fk_detection_tool_approval_id_toolapproval",
            "toolapproval",
            ["tool_approval_id"],
            ["id"],
        )
    _carry_over()


def _carry_over() -> None:
    """Profiles, register entries and tool approvals for what already exists."""
    db = op.get_bind()
    # As SQLAlchemy writes times for SQLite: in UTC, without the zone.
    now = datetime.now(UTC).replace(tzinfo=None).isoformat(sep=" ", timespec="microseconds")
    agents = [agent_id for (agent_id,) in db.execute(sa.text("SELECT id FROM agent"))]
    for agent_id in agents:
        db.execute(
            sa.text(
                "INSERT INTO agentprofile (id, agent_id, mode, updated_at, version) "
                "VALUES (:id, :agent, 'learning', :now, 1)"
            ),
            {"id": uuid4().hex, "agent": agent_id, "now": now},
        )
        db.execute(
            sa.text(
                "INSERT INTO agentregister (agent_id, purpose, business_unit, data_categories) "
                "VALUES (:agent, '', '', '[]')"
            ),
            {"agent": agent_id},
        )
    # The current version of each tool: approved if a person accepted exactly that, otherwise
    # waiting for a decision. Earlier versions are history, not something to decide on.
    tools = db.execute(
        sa.text(
            "SELECT tool.id, toolversion.id, tool.approved_hash = tool.desc_hash "
            "FROM tool JOIN toolversion "
            "ON toolversion.tool_id = tool.id AND toolversion.desc_hash = tool.desc_hash"
        )
    )
    for tool_id, version_id, approved in tools.all():
        db.execute(
            sa.text(
                "INSERT INTO toolapproval "
                "(id, tool_id, tool_version_id, state, created_at, decided_by, decided_at, note) "
                "VALUES (:id, :tool, :version, :state, :now, :by, :at, '')"
            ),
            {
                "id": uuid4().hex,
                "tool": tool_id,
                "version": version_id,
                "state": "approved" if approved else "pending",
                "now": now,
                "by": "upgrade" if approved else None,
                "at": now if approved else None,
            },
        )


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
