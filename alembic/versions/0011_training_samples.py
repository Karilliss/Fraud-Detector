"""add moderator-labelled training samples

Revision ID: 0011
Revises: 0010
"""
from alembic import op
import sqlalchemy as sa

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "training_samples",
        sa.Column("submission_id", sa.String(length=36), nullable=False),
        sa.Column("label", sa.String(length=10), nullable=False),
        sa.Column("labeled_by", sa.String(length=36), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("label IN ('fraud', 'legitimate')", name="ck_training_samples_label"),
        sa.ForeignKeyConstraint(["submission_id"], ["submissions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["labeled_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("submission_id", name="uq_training_samples_submission_id"),
    )
    op.create_index("ix_training_samples_label", "training_samples", ["label"])


def downgrade():
    op.drop_index("ix_training_samples_label", table_name="training_samples")
    op.drop_table("training_samples")