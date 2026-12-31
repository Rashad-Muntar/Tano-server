"""Add incident assignment, closure, and mutation audit."""

import sqlalchemy as sa
from alembic import op

revision = "0003_incident_lifecycle"
down_revision = "0002_detection_incidents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("incidents", sa.Column("description", sa.String(4000)))
    op.add_column("incidents", sa.Column("assignee_id", sa.String(64)))
    op.add_column("incidents", sa.Column("closed_at", sa.DateTime(timezone=True)))
    op.create_check_constraint(
        "ck_incidents_lifecycle",
        "incidents",
        "(status = 'open' AND closed_at IS NULL) OR (status = 'closed' AND closed_at IS NOT NULL)",
    )
    op.create_table(
        "incident_mutations",
        sa.Column("correlation_id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("actor_id", sa.String(64), nullable=False),
        sa.Column("operation", sa.String(24), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), server_default=sa.func.clock_timestamp(), nullable=False),
    )
    op.execute(
        "GRANT SELECT (id, title, description, severity, status, assignee_id, created_at, updated_at, closed_at), "
        "UPDATE (title, description, severity, status, assignee_id, updated_at, closed_at) "
        "ON incidents TO tano_incident_api"
    )
    op.execute(
        "GRANT INSERT (correlation_id, incident_id, actor_id, operation) "
        "ON incident_mutations TO tano_incident_api"
    )
    op.execute("GRANT SELECT (status) ON incidents TO tano_worker")
    op.execute("REVOKE INSERT ON incidents FROM tano_worker")
    op.execute(
        "GRANT INSERT (id, source, asset_id, rule_id, window_start, title, severity) "
        "ON incidents TO tano_worker"
    )


def downgrade() -> None:
    op.execute(
        "REVOKE SELECT (id, title, description, severity, status, assignee_id, created_at, updated_at, closed_at), "
        "UPDATE (title, description, severity, status, assignee_id, updated_at, closed_at) "
        "ON incidents FROM tano_incident_api"
    )
    op.execute("REVOKE SELECT (status) ON incidents FROM tano_worker")
    op.execute(
        "REVOKE INSERT (id, source, asset_id, rule_id, window_start, title, severity) "
        "ON incidents FROM tano_worker"
    )
    op.execute("GRANT INSERT ON incidents TO tano_worker")
    op.drop_table("incident_mutations")
    op.drop_constraint("ck_incidents_lifecycle", "incidents", type_="check")
    op.drop_column("incidents", "closed_at")
    op.drop_column("incidents", "assignee_id")
    op.drop_column("incidents", "description")
