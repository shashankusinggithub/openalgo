"""Tests for automatic TOTP resolution from BROKER_TOTP_SECRET."""

import sys
from pathlib import Path
from unittest.mock import patch

import pyotp
from flask import Flask

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from blueprints.auth import auth_bp
from blueprints.brlogin import brlogin_bp
from utils.totp import has_totp_secret, resolve_totp

TEST_SECRET = "JBSWY3DPEHPK3PXP"


def _make_test_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = "test-secret-key"
    app.config["TESTING"] = True
    app.broker_auth_functions = {}
    app.register_blueprint(auth_bp)
    app.register_blueprint(brlogin_bp)
    return app


def test_totp_helper_unset(monkeypatch):
    monkeypatch.delenv("BROKER_TOTP_SECRET", raising=False)
    assert has_totp_secret() is False
    assert resolve_totp("123456", min_remaining_seconds=0) == "123456"
    assert resolve_totp("   ", min_remaining_seconds=0) is None
    assert resolve_totp(None, min_remaining_seconds=0) is None


def test_totp_helper_configured_with_spaces(monkeypatch):
    monkeypatch.setenv("BROKER_TOTP_SECRET", " JBSW Y3DP EHPK 3PXP ")
    assert has_totp_secret() is True
    expected = pyotp.TOTP(TEST_SECRET).now()
    assert resolve_totp("", min_remaining_seconds=0) == expected
    assert resolve_totp("000000", min_remaining_seconds=0) == expected


def test_totp_helper_invalid_secret_falls_back(monkeypatch):
    monkeypatch.setenv("BROKER_TOTP_SECRET", "not-valid-base32!!!")
    assert has_totp_secret() is False
    assert resolve_totp("654321", min_remaining_seconds=0) == "654321"


def test_session_status_exposes_broker_totp_configured_only_when_authenticated(monkeypatch):
    monkeypatch.setenv("BROKER_TOTP_SECRET", TEST_SECRET)
    app = _make_test_app()
    client = app.test_client()

    anon = client.get("/auth/session-status").get_json()
    assert anon["authenticated"] is False
    assert "broker_totp_configured" not in anon

    with client.session_transaction() as sess:
        sess["user"] = "tester"
        sess["logged_in"] = False

    with patch("database.auth_db.get_active_sessions", return_value=[]):
        authed = client.get("/auth/session-status").get_json()
    assert authed["authenticated"] is True
    assert authed["broker_totp_configured"] is True


def test_kotak_callback_skips_form_totp_when_secret_configured(monkeypatch):
    monkeypatch.setenv("BROKER_TOTP_SECRET", TEST_SECRET)
    app = _make_test_app()

    captured = {}

    def fake_kotak_auth(mobile, totp, mpin):
        captured["mobile"] = mobile
        captured["totp"] = totp
        captured["mpin"] = mpin
        return "tok:::sid:::https://example.com:::acc:::E41", None

    app.broker_auth_functions = {"kotak_auth": fake_kotak_auth}
    client = app.test_client()

    with client.session_transaction() as sess:
        sess["user"] = "tester"
        sess["logged_in"] = False
        sess["csrf_token"] = "test-csrf"

    with (
        patch("blueprints.brlogin._form_csrf_ok", return_value=True),
        patch("blueprints.brlogin.has_pending_login", return_value=True),
        patch("blueprints.brlogin._claim_login"),
        patch("blueprints.brlogin._begin_login_request", return_value={}),
        patch("blueprints.brlogin._end_login_request"),
        patch(
            "blueprints.brlogin._complete_login",
            return_value=({"status": "success"}, 200),
        ),
    ):
        resp = client.post(
            "/kotak/callback",
            data={
                "mobile": "+919999999999",
                "mpin": "123456",
                "csrf_token": "test-csrf",
            },
        )

    assert resp.status_code == 200
    assert captured["mobile"] == "+919999999999"
    assert captured["mpin"] == "123456"
    assert pyotp.TOTP(TEST_SECRET).verify(captured["totp"], valid_window=1)
