"""Add the Wazuh security-event store."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0001_security_events"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("source_event_id", sa.String(128), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_alert_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("asset_id", sa.String(16), nullable=False),
        sa.Column("severity", sa.Integer(), nullable=False),
        sa.Column("schema_version", sa.Integer(), nullable=False),
        sa.Column("normalized_fields", JSONB(), nullable=False),
        sa.Column("raw_payload", sa.LargeBinary(), nullable=False),
        sa.UniqueConstraint("source", "source_event_id", name="uq_security_events_source_identity"),
    )


    op.execute("GRANT INSERT, SELECT (id, source, source_event_id) ON security_events TO tano_ingest")


def downgrade() -> None:
    op.drop_table("security_events")
