"""Attacker-facing intelligence: secret extraction, noise filtering and the AI role review."""

from services.ai.intel_review import review
from services.analysis.extract import extract_indicators
from services.analysis.intel import counter_intel


def facts(*values):
    return extract_indicators([{"value": v, "offset": i} for i, v in enumerate(values)])


def test_embedded_secrets_are_extracted():
    found = {
        (f["type"], f["value"])
        for f in facts(
            'token = "123456789:AAH4kXj2Lq9vBm1N8sPz3tYw0cR7uE5dFgA"',
            "ftp://admin:hunter22@185.12.33.4/upload",
            'String password = "Sup3rS3cret!";',
            "https://panel-123.firebaseio.com",
            "-----BEGIN RSA PRIVATE KEY-----",
        )
    }
    assert ("telegram_bot_token", "123456789:AAH4kXj2Lq9vBm1N8sPz3tYw0cR7uE5dFgA") in found
    assert ("url_with_credentials", "ftp://admin:hunter22@185.12.33.4/upload") in found
    assert ("credential_assignment", "Sup3rS3cret!") in found
    assert ("firebase_database", "https://panel-123.firebaseio.com") in found
    assert ("private_key", "-----BEGIN RSA PRIVATE KEY-----") in found


def test_mechanical_noise_never_becomes_a_server():
    intel = counter_intel(
        facts(
            "http://schemas.android.com/apk/res/android",  # platform documentation
            "https://)?t\\.me/iv\\??(/.*|$",  # a regular expression in code
            "libc.so",
            "config.af",
            "os.name",
            "user.country",  # file and property names
            "1.3.101.110",  # object identifier (X25519)
            "224.0.0.251",  # multicast
            "com.vendor.market",  # Java package name
            "https://c2-panel.xyz/gate.php",
            "185.12.33.4",
            "evil-host.ru",
        )
    )
    values = {s["value"] for s in intel["servers"]}
    assert values == {"https://c2-panel.xyz/gate.php", "185.12.33.4", "evil-host.ru"}


def test_sandbox_contacts_are_marked_observed_and_ranked_first():
    intel = counter_intel(
        facts("https://a-server.xyz/x", "https://b-server.xyz/y"),
        {"network": {"dns": [{"request": "b-server.xyz"}], "connections": [{"destination": "224.0.0.251"}]}},
    )
    assert intel["servers"][0]["host"] == "b-server.xyz" and intel["servers"][0]["observed"]
    assert all(s["host"] != "224.0.0.251" for s in intel["servers"])


class FakeModel:
    def __init__(self, answer):
        self.answer, self.messages = answer, None

    def structured(self, messages, schema, cancelled=None):
        self.messages, self.schema = messages, schema
        return self.answer, {"model": "fake"}


def test_ai_roles_are_validated_against_the_candidates_it_received():
    from services.ai.intel_review import candidates

    intel = counter_intel(facts("https://c2-panel.xyz/gate.php", "https://api.mapbox.com/v1"))
    ids = {row["value"]: row["id"] for row in candidates(intel)}
    answer = {
        "items": [
            {"id": ids["https://c2-panel.xyz/gate.php"], "role": "attacker_server"},
            {"id": "s9", "role": "attacker_server"},  # an id it never received
            {"id": ids["https://api.mapbox.com/v1"], "role": "made_up"},  # a role outside the list
        ]
    }
    model = FakeModel(answer)
    result = review(model, intel, {"package": "x"})
    assert result["labels"] == {"https://c2-panel.xyz/gate.php": "attacker_server"}
    assert sorted(model.schema["properties"]["items"]["items"]["properties"]["id"]["enum"]) == ["s1", "s2"]
    assert "untrusted data" in model.messages[1]["content"]


def test_ai_failure_never_breaks_the_summary():
    class Broken:
        def structured(self, *a, **k):
            raise RuntimeError("gpu hang")

    assert review(Broken(), counter_intel(facts("https://c2-panel.xyz/a")), {})["status"] == "failed"
    assert review(Broken(), {"servers": [], "secrets": []}, {})["status"] == "skipped"
