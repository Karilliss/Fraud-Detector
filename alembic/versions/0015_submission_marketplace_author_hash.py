"""store privacy-preserving marketplace author identifiers"""

from alembic import op
import sqlalchemy as sa


revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("submissions", sa.Column("marketplace_author_hash", sa.String(length=64), nullable=True))
    op.create_index("ix_submissions_marketplace_author_hash", "submissions", ["marketplace_author_hash"])


def downgrade():
    op.drop_index("ix_submissions_marketplace_author_hash", table_name="submissions")
    op.drop_column("submissions", "marketplace_author_hash")