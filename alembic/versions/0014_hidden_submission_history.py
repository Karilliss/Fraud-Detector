"""hide submissions from an individual user's history"""

from alembic import op
import sqlalchemy as sa


revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "hidden_submission_history",
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("submission_id", sa.String(length=36), nullable=False),
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["submission_id"], ["submissions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "submission_id", name="uq_hidden_history_user_submission"),
    )
    op.create_index("ix_hidden_submission_history_user_id", "hidden_submission_history", ["user_id"])
    op.create_index("ix_hidden_submission_history_submission_id", "hidden_submission_history", ["submission_id"])


def downgrade():
    op.drop_index("ix_hidden_submission_history_submission_id", table_name="hidden_submission_history")
    op.drop_index("ix_hidden_submission_history_user_id", table_name="hidden_submission_history")
    op.drop_table("hidden_submission_history")