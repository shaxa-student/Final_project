import json

import httpx
import pytest

from apps.api.aegis.config import settings
from services.ai.ollama import Ollama
from services.threat_intel.providers import query


@pytest.mark.parametrize(
    "status,expected",
    [
        (401, "unauthorized"),
        (403, "unauthorized"),
        (404, "not_found"),
        (429, "quota_exhausted"),
        (503, "unavailable"),
    ],
)
def test_vt_status(monkeypatch, status, expected):
    monkeypatch.setattr(settings(), "offline_mode", False)
    monkeypatch.setattr(settings(), "vt_api_key", "fixture-only")

    def handler(request):
        assert request.url.host == "www.virustotal.com"
        assert request.headers["x-apikey"] == "fixture-only"
        assert request.method == "GET"
        return httpx.Response(status, json={})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert query("virustotal", "a" * 64, client)["status"] == expected


def test_vt_schema(monkeypatch):
    monkeypatch.setattr(settings(), "offline_mode", False)
    monkeypatch.setattr(settings(), "vt_api_key", "fixture-only")
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {"last_analysis_stats": {"malicious": 2}, "first_submission_date": 123}
                    }
                },
            )
        )
    ) as client:
        r = query("virustotal", "a" * 64, client)
        assert r["first_seen_by_provider"] == 123
        assert r["detections"]["malicious"] == 2


def test_bazaar_auth_and_schema(monkeypatch):
    monkeypatch.setattr(settings(), "offline_mode", False)
    monkeypatch.setattr(settings(), "malwarebazaar_api_key", "fixture-only")

    def handler(request):
        assert request.headers["Auth-Key"] == "fixture-only"
        assert b"query=get_info" in request.content
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [{"signature": "FIXTURE_FAMILY", "first_seen": "2020-01-01 00:00:00"}],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert query("malwarebazaar", "a" * 64, client)["family_label"] == "FIXTURE_FAMILY"


def test_offline_no_request():
    def fail(request):
        raise AssertionError("offline must not contact provider")

    with httpx.Client(transport=httpx.MockTransport(fail)) as client:
        assert query("virustotal", "a" * 64, client)["status"] == "offline"


def test_ollama_stream_contract():
    def handler(request):
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "fixture-model"}]})
        body = json.loads(request.content)
        assert body["stream"] is True
        assert body["format"]["type"] == "object"
        return httpx.Response(
            200,
            text="\n".join(
                json.dumps(p)
                for p in [
                    {"message": {"content": '{"ok":'}},
                    {"message": {"content": "true}"}, "done": True, "eval_count": 5},
                ]
            ),
        )

    c = Ollama(httpx.Client(base_url="http://ollama.test", transport=httpx.MockTransport(handler)))
    assert c.models()[0]["name"] == "fixture-model"
    assert c.structured([], {"type": "object"})[0] == {"ok": True}
    c.close()


@pytest.mark.parametrize("provider", ["circl", "malwarebazaar_feed"])
def test_public_reputation_without_keys(monkeypatch, provider):
    monkeypatch.setattr(settings(), "offline_mode", False)
    monkeypatch.setattr(settings(), "vt_api_key", "")
    monkeypatch.setattr(settings(), "malwarebazaar_api_key", "")

    def handler(request):
        if provider == "circl":
            assert request.url.host == "hashlookup.circl.lu"
            return httpx.Response(200, json={"SHA-256": "a" * 64, "FileName": "known.apk"})
        assert "a" * 64 not in str(request.url)
        return httpx.Response(
            200,
            text='# MalwareBazaar recent feed\n"2026-01-01","'
            + "a" * 64
            + '","md5","sha1","reporter","fixture.apk","apk","mime","TestFamily"',
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = query(provider, "a" * 64, client)
    assert result["status"] == "completed"
    if provider == "circl":
        assert "does not establish safety" in result["meaning"]
    else:
        assert result["hash_disclosed"] is False


def test_known_file_hash_mismatch_is_not_a_verdict(monkeypatch):
    monkeypatch.setattr(settings(), "offline_mode", False)
    with httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"SHA-256": "b" * 64}))
    ) as client:
        assert query("circl", "a" * 64, client)["status"] == "unavailable"
