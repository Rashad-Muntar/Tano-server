"""Reserve and record simulated lab execution and its transactional effect."""

import sqlalchemy as sa
from alembic import op

revision = "0006_simulator_execution"
down_revision = "0005_lab_approvals"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "response_actions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("approval_id", sa.Uuid(), sa.ForeignKey("approvals.id"), unique=True, nullable=False),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), unique=True, nullable=False),
        sa.Column("executed_by", sa.String(64), nullable=False),
        sa.Column("correlation_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("verification_status", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "(status = 'running' AND finished_at IS NULL) OR "
            "(status = 'succeeded' AND finished_at IS NOT NULL AND finished_at >= created_at)",
            name="ck_response_actions_status",
        ),
        sa.CheckConstraint("verification_status = 'unavailable'", name="ck_response_actions_verification"),
    )
    op.create_table(
        "simulated_session_containments",
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), primary_key=True),
        sa.Column("execution_id", sa.Uuid(), sa.ForeignKey("response_actions.id"), unique=True, nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.CheckConstraint("state = 'contained'", name="ck_simulated_session_contained"),
    )
    op.execute(
        "GRANT SELECT, INSERT (id, approval_id, incident_id, executed_by, correlation_id, status, "
        "verification_status, created_at), UPDATE (status, finished_at) "
        "ON response_actions TO tano_incident_api"
    )
    op.execute("GRANT INSERT ON simulated_session_containments TO tano_incident_api")


def downgrade() -> None:
    op.drop_table("simulated_session_containments")
    op.drop_table("response_actions")
