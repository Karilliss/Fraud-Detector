"""store immutable analysis score and module results

Revision ID: 0006
Revises: 0005
"""
from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def _create_immutability_function(include_analysis_columns: bool) -> None:
    analysis_checks = ""
    if include_analysis_columns:
        analysis_checks = """
                NEW.fraud_score IS DISTINCT FROM OLD.fraud_score OR
                NEW.analysis_results::jsonb IS DISTINCT FROM OLD.analysis_results::jsonb OR
"""
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION prevent_completed_submission_result_update()
        RETURNS trigger AS $$
        BEGIN
            IF OLD.status = 'COMPLETED' AND (
                NEW.status IS DISTINCT FROM OLD.status OR
                NEW.verdict IS DISTINCT FROM OLD.verdict OR
                NEW.result_summary IS DISTINCT FROM OLD.result_summary OR
                NEW.metadata_json::jsonb IS DISTINCT FROM OLD.metadata_json::jsonb OR
{analysis_checks}                false
            ) THEN
                RAISE EXCEPTION 'completed submission results are immutable'
                    USING ERRCODE = 'integrity_constraint_violation';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )


def upgrade():
    op.add_column("submissions", sa.Column("fraud_score", sa.Float(), nullable=True))
    op.add_column("submissions", sa.Column("analysis_results", sa.JSON(), nullable=True))
    if op.get_bind().dialect.name == "postgresql":
        _create_immutability_function(include_analysis_columns=True)


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        _create_immutability_function(include_analysis_columns=False)
    op.drop_column("submissions", "analysis_results")
    op.drop_column("submissions", "fraud_score")