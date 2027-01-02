"""Grant the dashboard API read access to incident metadata and ingestion timing."""

from alembic import op

revision = "0009_dashboard_reads"
down_revision = "0008_audit_trail"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("GRANT SELECT (source, asset_id, rule_id, window_start) ON incidents TO tano_incident_api")
    op.execute("GRANT SELECT (ingested_at) ON security_events TO tano_incident_api")


def downgrade() -> None:
    op.execute("REVOKE SELECT (ingested_at) ON security_events FROM tano_incident_api")
    op.execute("REVOKE SELECT (source, asset_id, rule_id, window_start) ON incidents FROM tano_incident_api")
