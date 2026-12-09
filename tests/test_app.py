import base64
import json

from itsdangerous import TimestampSigner
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def mock_audit_database(monkeypatch):
    connection = MagicMock()
    monkeypatch.setattr(
        "app.audit.get_audit_connection",
        lambda: connection,
    )




def set_user_session(user):
    payload = base64.b64encode(
        json.dumps({"user": user}).encode()
    )
    signer = TimestampSigner(str(settings.SESSION_SECRET))
    cookie = signer.sign(payload).decode()
    client.cookies.set("session", cookie)


def clear_session():
    client.cookies.delete("session")


def test_home_is_public():
    response = client.get("/")
    assert response.status_code == 200


def test_health_is_public():
    response = client.get("/health")
    assert response.status_code == 200


def test_unauthenticated_user_is_rejected():
    clear_session()
    assert client.get("/me").status_code == 401
    assert client.get("/employee").status_code == 401
    assert client.get("/admin").status_code == 401


def test_employee_access():
    set_user_session({
        "username": "bob.employee",
        "roles": ["employee"],
    })

    assert client.get("/me").status_code == 200
    assert client.get("/employee").status_code == 200
    assert client.get("/admin").status_code == 403

    clear_session()


def test_admin_access():
    set_user_session({
        "username": "alice.admin",
        "roles": ["iam-admin"],
    })

    assert client.get("/employee").status_code == 200
    assert client.get("/admin").status_code == 200

    clear_session()


def test_unknown_role_is_denied():
    set_user_session({
        "username": "unknown.user",
        "roles": ["guest"],
    })

    assert client.get("/employee").status_code == 403
    assert client.get("/admin").status_code == 403

    clear_session()


def test_audit_events_record_authentication_and_authorization(caplog):
    caplog.set_level("INFO", logger="iam.audit")
    clear_session()

    assert client.get("/admin").status_code == 401

    set_user_session({
        "username": "bob.employee",
        "roles": ["employee"],
    })

    assert client.get("/employee").status_code == 200
    assert client.get("/admin").status_code == 403
    assert client.get("/auth/logout", follow_redirects=False).status_code == 303

    events = [
        json.loads(record.message)
        for record in caplog.records
        if record.name == "iam.audit"
    ]

    assert any(
        event["action"] == "authentication_required"
        and event["outcome"] == "denied"
        for event in events
    )
    assert any(
        event["action"] == "employee_area"
        and event["outcome"] == "success"
        for event in events
    )
    assert any(
        event["action"] == "role_check"
        and event["outcome"] == "denied"
        for event in events
    )
    assert any(
        event["action"] == "logout"
        and event["outcome"] == "success"
        for event in events
    )

    assert all("username" not in event for event in events)
    assert all("token" not in event for event in events)

    clear_session()
