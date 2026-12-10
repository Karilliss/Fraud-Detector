"""record changes to fraud scoring rules

Revision ID: 0012
Revises: 0011
"""
from alembic import op
import sqlalchemy as sa

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "fraud_score_config_history",
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("value_json", sa.JSON(), nullable=False),
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["changed_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_fraud_score_config_history_changed_by_user_id",
        "fraud_score_config_history",
        ["changed_by_user_id"],
    )


def downgrade():
    op.drop_index("ix_fraud_score_config_history_changed_by_user_id", table_name="fraud_score_config_history")
    op.drop_table("fraud_score_config_history")
