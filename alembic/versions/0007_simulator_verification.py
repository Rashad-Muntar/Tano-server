"""Record the outcome and time of simulator read-back verification."""

import sqlalchemy as sa
from alembic import op

revision = "0007_simulator_verification"
down_revision = "0006_simulator_execution"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("response_actions", sa.Column("verification_checked_at", sa.DateTime(timezone=True)))
    op.drop_constraint("ck_response_actions_verification", "response_actions", type_="check")
    op.create_check_constraint(
        "ck_response_actions_verification", "response_actions",
        "verification_status IN ('verified', 'failed', 'unavailable') AND "
        "((verification_status = 'unavailable' AND verification_checked_at IS NULL) OR "
        "(verification_checked_at IS NOT NULL AND status = 'succeeded' "
        "AND verification_checked_at >= finished_at))",
    )
    op.execute("GRANT SELECT ON simulated_session_containments TO tano_incident_api")
    op.execute(
        "GRANT UPDATE (verification_status, verification_checked_at) ON response_actions TO tano_incident_api"
    )


def downgrade() -> None:
    op.execute("REVOKE SELECT ON simulated_session_containments FROM tano_incident_api")
    op.execute(
        "REVOKE UPDATE (verification_status, verification_checked_at) ON response_actions FROM tano_incident_api"
    )
    op.drop_constraint("ck_response_actions_verification", "response_actions", type_="check")
    op.create_check_constraint(
        "ck_response_actions_verification", "response_actions", "verification_status = 'unavailable'",
    )
    op.drop_column("response_actions", "verification_checked_at")
