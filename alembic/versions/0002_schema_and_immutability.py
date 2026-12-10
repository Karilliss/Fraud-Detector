"""create application schema and protect completed results

Revision ID: 0002
Revises: 0001
"""
from alembic import op
from sqlalchemy import inspect

from app.db.base import Base
import app.db.models  # noqa: F401

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)

    if bind.dialect.name == "postgresql":
        foreign_keys = inspect(bind).get_foreign_keys("submissions")
        has_user_foreign_key = any(
            key.get("constrained_columns") == ["user_id"]
            and key.get("referred_table") == "users"
            for key in foreign_keys
        )
        if not has_user_foreign_key:
            op.create_foreign_key(
                "fk_submissions_user_id_users",
                "submissions",
                "users",
                ["user_id"],
                ["id"],
                ondelete="SET NULL",
            )

        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_completed_submission_result_update()
            RETURNS trigger AS $$
            BEGIN
                IF OLD.status = 'COMPLETED' AND (
                    NEW.status IS DISTINCT FROM OLD.status OR
                    NEW.verdict IS DISTINCT FROM OLD.verdict OR
                    NEW.result_summary IS DISTINCT FROM OLD.result_summary OR
                    NEW.metadata_json IS DISTINCT FROM OLD.metadata_json
                ) THEN
                    RAISE EXCEPTION 'completed submission results are immutable'
                        USING ERRCODE = 'integrity_constraint_violation';
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        op.execute(
            """
            CREATE TRIGGER submissions_completed_immutable
            BEFORE UPDATE ON submissions
            FOR EACH ROW
            EXECUTE FUNCTION prevent_completed_submission_result_update();
            """
        )


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS submissions_completed_immutable ON submissions")
        op.execute("DROP FUNCTION IF EXISTS prevent_completed_submission_result_update()")
    Base.metadata.drop_all(bind=bind, checkfirst=True)