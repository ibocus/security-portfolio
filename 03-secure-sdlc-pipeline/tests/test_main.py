import pytest

from app.main import create_app


@pytest.fixture()
def client():
    return create_app(":memory:").test_client()


def get(client, case_id, key):
    return client.get(f"/cases/{case_id}", headers={"X-API-Key": key})


def test_owner_can_read_own_case(client):
    resp = get(client, "CASE-1001", "key-client-a")
    assert resp.status_code == 200
    assert resp.get_json() == {"id": "CASE-1001", "status": "under_review"}


def test_other_client_cannot_read_case_idor(client):
    # T7: client A must not see client B's case, and must not learn it exists.
    resp = get(client, "CASE-1002", "key-client-a")
    assert resp.status_code == 404


def test_missing_and_foreign_cases_look_the_same(client):
    assert get(client, "CASE-9999", "key-client-a").status_code == 404
    assert get(client, "CASE-1002", "key-client-a").status_code == 404


def test_requires_api_key(client):
    assert client.get("/cases/CASE-1001").status_code == 401
    assert get(client, "CASE-1001", "wrong-key").status_code == 401


def test_sql_injection_attempt_returns_nothing(client):
    # T13: classic injection payload is treated as a literal ID.
    resp = get(client, "CASE-1001' OR '1'='1", "key-client-a")
    assert resp.status_code == 404


def test_security_headers_present(client):
    resp = get(client, "CASE-1001", "key-client-a")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"
