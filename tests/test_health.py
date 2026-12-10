from fastapi.testclient import TestClient
from app.main import app


def test_health():
    r = TestClient(app).get("/health", headers={"Origin": "https://untrusted.example"})
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "access-control-allow-origin" not in r.headers
    sentinel_user_id = "00000000-0000-4000-8000-000000000001"
    TestClient(app).patch(f"/auth/admin/users/{sentinel_user_id}", json={"is_active": True})
    metrics = TestClient(app).get("/metrics")
    assert metrics.status_code == 200
    assert "http_requests_total" in metrics.text
    assert 'route="/health"' in metrics.text
    assert 'route="/auth/admin/users/{user_id}"' in metrics.text
    assert sentinel_user_id not in metrics.text
    assert "@example.com" not in metrics.text
