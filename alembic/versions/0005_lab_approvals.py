"""Persist exact simulated proposal bindings and human decisions."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0005_lab_approvals"
down_revision = "0004_triage_investigations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "approvals",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("binding", JSONB(), nullable=False),
        sa.Column("rationale", sa.String(160), nullable=False),
        sa.Column("expected_impact", sa.String(160), nullable=False),
        sa.Column("requested_by", sa.String(64), nullable=False),
        sa.Column("request_correlation_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decision", sa.String(8)),
        sa.Column("decided_by", sa.String(64)),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("decision_correlation_id", sa.Uuid()),
        sa.CheckConstraint("expires_at > created_at", name="ck_approvals_expiry"),
        sa.CheckConstraint(
            "(decision IS NULL AND decided_by IS NULL AND decided_at IS NULL "
            "AND decision_correlation_id IS NULL) OR "
            "(decision IS NOT NULL AND decision IN ('approved', 'rejected') "
            "AND decided_by IS NOT NULL AND decided_by <> requested_by "
            "AND decided_at IS NOT NULL AND decided_at >= created_at AND decided_at < expires_at "
            "AND decision_correlation_id IS NOT NULL)",
            name="ck_approvals_decision",
        ),
    )
    op.execute("GRANT SELECT ON approvals TO tano_incident_api")
    op.execute(
        "GRANT INSERT (id, incident_id, binding, rationale, expected_impact, requested_by, "
        "request_correlation_id, created_at, expires_at), "
        "UPDATE (decision, decided_by, decided_at, decision_correlation_id) "
        "ON approvals TO tano_incident_api"
    )


def downgrade() -> None:
    op.drop_table("approvals")
