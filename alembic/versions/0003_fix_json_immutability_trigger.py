"""fix JSON comparison in completed-submission immutability trigger

Revision ID: 0003
Revises: 0002
"""
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_completed_submission_result_update()
        RETURNS trigger AS $$
        BEGIN
            IF OLD.status = 'COMPLETED' AND (
                NEW.status IS DISTINCT FROM OLD.status OR
                NEW.verdict IS DISTINCT FROM OLD.verdict OR
                NEW.result_summary IS DISTINCT FROM OLD.result_summary OR
                NEW.metadata_json::jsonb IS DISTINCT FROM OLD.metadata_json::jsonb
            ) THEN
                RAISE EXCEPTION 'completed submission results are immutable'
                    USING ERRCODE = 'integrity_constraint_violation';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )


def downgrade():
    pass