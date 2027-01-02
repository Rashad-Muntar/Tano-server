"""Add the append-only audit trail and durable ingestion correlation."""

import sqlalchemy as sa
from alembic import op

revision = "0008_audit_trail"
down_revision = "0007_simulator_verification"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), server_default=sa.func.clock_timestamp(), nullable=False),
        sa.Column("actor_type", sa.String(12), nullable=False),
        sa.Column("actor_id", sa.String(64), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("resource_type", sa.String(16), nullable=False),
        sa.Column("resource_id", sa.Uuid()),
        sa.Column("correlation_id", sa.Uuid(), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("http_status", sa.Integer()),
    )
    op.create_index("ix_audit_events_occurred_at", "audit_events", ["occurred_at", "id"])
    op.create_index("ix_audit_events_correlation_id", "audit_events", ["correlation_id"])
    op.execute("GRANT INSERT ON audit_events TO tano_ingest, tano_worker, tano_incident_api")
    op.execute("GRANT SELECT ON audit_events TO tano_incident_api")
    op.add_column("event_processing", sa.Column("correlation_id", sa.Uuid()))
    op.execute("GRANT INSERT (correlation_id) ON event_processing TO tano_ingest")
    op.execute("GRANT SELECT (correlation_id) ON investigations TO tano_worker")


def downgrade() -> None:
    op.execute("REVOKE SELECT (correlation_id) ON investigations FROM tano_worker")
    op.drop_column("event_processing", "correlation_id")
    op.drop_table("audit_events")
