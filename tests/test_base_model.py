from app.db.base import BaseModel


def test_base_model_has_uuid_pk_and_audit_columns():
    # абстрактна модель: перевіряємо наявність полів через анотації
    assert {"id", "created_at", "updated_at"} <= set(BaseModel.__annotations__)
