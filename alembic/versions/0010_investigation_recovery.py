"""Persist the one permitted investigation recovery and its original failure."""

import sqlalchemy as sa
from alembic import op

revision = "0010_investigation_recovery"
down_revision = "0009_dashboard_reads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("investigations", sa.Column("prior_failure", sa.String(64)))
    op.execute(
        "GRANT UPDATE (status, started_at, finished_at, error, prior_failure) "
        "ON investigations TO tano_incident_api"
    )


def downgrade() -> None:
    op.execute(
        "REVOKE UPDATE (status, started_at, finished_at, error, prior_failure) "
        "ON investigations FROM tano_incident_api"
    )
    op.drop_column("investigations", "prior_failure")
