"""index exact media hashes for cross-submission duplicate checks

Revision ID: 0009
Revises: 0008
"""
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index("ix_submission_media_sha256", "submission_media", ["sha256"])


def downgrade():
    op.drop_index("ix_submission_media_sha256", table_name="submission_media")