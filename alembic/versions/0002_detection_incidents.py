"""Record Phase 3 processing outcomes and correlate incidents."""

import sqlalchemy as sa
from alembic import op

revision = "0002_detection_incidents"
down_revision = "0001_security_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "event_processing",
        sa.Column("event_id", sa.Uuid(), sa.ForeignKey("security_events.id"), primary_key=True),
        sa.Column("outcome", sa.String(16), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("outcome IN ('pending', 'ignored', 'matched')", name="ck_event_processing_outcome"),
    )
    op.execute("INSERT INTO event_processing (event_id) SELECT id FROM security_events")
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("asset_id", sa.String(16), nullable=False),
        sa.Column("rule_id", sa.String(32), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("title", sa.String(128), nullable=False),
        sa.Column("status", sa.String(16), server_default=sa.text("'open'"), nullable=False),
        sa.Column("severity", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint(
            "source", "asset_id", "rule_id", "window_start",
            name="uq_incidents_correlation_window",
        ),
    )
    op.create_table(
        "incident_events",
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), primary_key=True),
        sa.Column("event_id", sa.Uuid(), sa.ForeignKey("security_events.id"), primary_key=True),
    )
    op.execute("GRANT INSERT (event_id) ON event_processing TO tano_ingest")
    op.execute(
        "GRANT SELECT (id, source, asset_id, occurred_at, severity, normalized_fields) "
        "ON security_events TO tano_worker"
    )
    op.execute("GRANT SELECT, UPDATE (outcome, processed_at) ON event_processing TO tano_worker")
    op.execute(
        "GRANT INSERT, SELECT (id, source, asset_id, rule_id, window_start, severity), "
        "UPDATE (severity, updated_at) ON incidents TO tano_worker"
    )
    op.execute("GRANT INSERT ON incident_events TO tano_worker")


def downgrade() -> None:
    op.execute(
        "REVOKE SELECT (id, source, asset_id, occurred_at, severity, normalized_fields) "
        "ON security_events FROM tano_worker"
    )
    op.drop_table("incident_events")
    op.drop_table("incidents")
    op.drop_table("event_processing")
