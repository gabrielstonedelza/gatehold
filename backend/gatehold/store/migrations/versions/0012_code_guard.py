"""Code Guard: the code that agents write (addendum 02, section 8).

New tables, and links to them. Existing approvals and detections keep what they have: only calls to
MCP servers could wait until now, so the server becomes optional without a value being lost.
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "repo",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("host", sa.String(), nullable=False),
        sa.Column("root_path_hash", sa.String(), nullable=False),
        sa.Column("remote_url", sa.String(), nullable=True),
        sa.Column("mode", sa.String(), nullable=False),
        sa.Column("engines_available", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("root_path_hash"),
    )
    op.create_table(
        "codeguardconfig",
        sa.Column("repo_id", sa.String(), nullable=False),
        sa.Column("allow_domains", sa.JSON(), nullable=False),
        sa.Column("allow_packages", sa.JSON(), nullable=False),
        sa.Column("suppressions", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.ForeignKeyConstraint(["repo_id"], ["repo.id"]),
        sa.PrimaryKeyConstraint("repo_id"),
    )
    op.create_table(
        "codesession",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("client_session", sa.String(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("agent_id", "client_session"),
    )
    op.create_index("ix_codesession_agent_id", "codesession", ["agent_id"])

    op.create_table(
        "taskprompt",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("session_id", sa.String(), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("prompt_redacted", sa.String(), nullable=False),
        sa.Column("keywords", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["session_id"], ["codesession.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_taskprompt_session_id", "taskprompt", ["session_id"])
    op.create_index("ix_taskprompt_ts", "taskprompt", ["ts"])

    op.create_table(
        "codechange",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("reference", sa.String(), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("repo_id", sa.String(), nullable=False),
        sa.Column("agent_id", sa.String(), nullable=True),
        sa.Column("session_id", sa.String(), nullable=True),
        sa.Column("task_prompt_id", sa.String(), nullable=True),
        sa.Column("capture_point", sa.String(), nullable=False),
        sa.Column("branch", sa.String(), nullable=True),
        sa.Column("commit_sha", sa.String(), nullable=True),
        sa.Column("file_path", sa.String(), nullable=False),
        sa.Column("old_path", sa.String(), nullable=True),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("lines_added", sa.Integer(), nullable=False),
        sa.Column("lines_removed", sa.Integer(), nullable=False),
        sa.Column("hunk_hash", sa.String(), nullable=False),
        sa.Column("diff_redacted", sa.String(), nullable=False),
        sa.Column("zones", sa.JSON(), nullable=False),
        sa.Column("decision", sa.String(), nullable=False),
        sa.Column("approval_request_id", sa.String(), nullable=True),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"]),
        sa.ForeignKeyConstraint(["repo_id"], ["repo.id"]),
        sa.ForeignKeyConstraint(["session_id"], ["codesession.id"]),
        sa.ForeignKeyConstraint(["task_prompt_id"], ["taskprompt.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("reference"),
    )
    op.create_index("ix_codechange_agent_id", "codechange", ["agent_id"])
    op.create_index("ix_codechange_commit_sha", "codechange", ["commit_sha"])
    op.create_index("ix_codechange_decision", "codechange", ["decision"])
    op.create_index("ix_codechange_hunk_hash", "codechange", ["hunk_hash"])
    op.create_index("ix_codechange_repo_id", "codechange", ["repo_id"])
    op.create_index("ix_codechange_session_id", "codechange", ["session_id"])
    op.create_index("ix_codechange_ts", "codechange", ["ts"])

    op.create_table(
        "codefinding",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("change_id", sa.String(), nullable=False),
        sa.Column("class_code", sa.String(), nullable=False),
        sa.Column("rule_id", sa.String(), nullable=False),
        sa.Column("severity", sa.String(), nullable=False),
        sa.Column("confidence", sa.String(), nullable=False),
        sa.Column("line_start", sa.Integer(), nullable=True),
        sa.Column("line_end", sa.Integer(), nullable=True),
        sa.Column("explanation", sa.String(), nullable=False),
        sa.Column("fix_hint", sa.String(), nullable=False),
        sa.Column("cwe_ids", sa.JSON(), nullable=False),
        sa.Column("attack_ids", sa.JSON(), nullable=False),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(["change_id"], ["codechange.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_codefinding_change_id", "codefinding", ["change_id"])
    op.create_index("ix_codefinding_class_code", "codefinding", ["class_code"])

    with op.batch_alter_table("approvalrequest") as batch_op:
        batch_op.add_column(sa.Column("code_change_id", sa.String(), nullable=True))
        batch_op.alter_column("server_id", existing_type=sa.VARCHAR(), nullable=True)
        batch_op.create_foreign_key(
            "fk_approvalrequest_code_change_id", "codechange", ["code_change_id"], ["id"]
        )

    with op.batch_alter_table("detection") as batch_op:
        batch_op.add_column(sa.Column("code_finding_id", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("code_session_id", sa.String(), nullable=True))
        batch_op.create_index("ix_detection_code_session_id", ["code_session_id"])
        batch_op.create_foreign_key(
            "fk_detection_code_finding_id", "codefinding", ["code_finding_id"], ["id"]
        )
        batch_op.create_foreign_key(
            "fk_detection_code_session_id", "codesession", ["code_session_id"], ["id"]
        )


def downgrade() -> None:
    raise NotImplementedError("restore a backup instead")
