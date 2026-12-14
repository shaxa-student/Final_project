"""Loopback web origin is accepted in both spellings; other origins are not."""

from apps.api.aegis import auth


def test_loopback_origin_accepted_as_localhost_and_127(monkeypatch):
    monkeypatch.setattr(auth, "settings", lambda: type("S", (), {"web_origin": "http://localhost:3000"})())
    allowed = auth.allowed_origins()
    assert {"http://localhost:3000", "http://127.0.0.1:3000"} <= allowed
    assert "http://evil.example:3000" not in allowed and "http://localhost:3001" not in allowed


def test_non_loopback_origin_is_not_widened(monkeypatch):
    monkeypatch.setattr(
        auth, "settings", lambda: type("S", (), {"web_origin": "https://droidlens.example"})()
    )
    assert auth.allowed_origins() == {"https://droidlens.example"}
