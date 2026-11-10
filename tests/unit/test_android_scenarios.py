import http.client

import pytest

from services.sandbox.network_simulation import Simulator
from services.sandbox.scenarios import candidates, compare, verify_fresh


def test_fresh_guest_must_not_contain_previous_target_installation():
    def adb(*args, **kwargs):
        return "package:target.app" if "packages" in args else ""

    with pytest.raises(RuntimeError, match="unexpectedly"):
        verify_fresh(adb, "target.app", {})


def test_fresh_guest_rejects_missing_fixture():
    with pytest.raises(RuntimeError, match="integrity"):
        verify_fresh(lambda *a, **kw: "", "target.app", {"document.txt": "0" * 64})


def test_guided_ui_excludes_other_packages_passwords_and_offscreen_widgets():
    xml = '<hierarchy><node package="target.app" enabled="true" clickable="true" bounds="[0,20][100,80]" resource-id="button"/><node package="android" enabled="true" clickable="true" bounds="[0,20][100,80]"/><node package="target.app" enabled="true" clickable="true" password="true" bounds="[0,20][100,80]"/><node package="target.app" enabled="true" clickable="true" bounds="[0,20][9999,80]"/></hierarchy>'
    assert [x["resource_id"] for x in candidates(xml, "target.app")] == ["button"]
    assert not candidates("<!DOCTYPE x>" + xml, "target.app")


def test_fixture_comparison_keeps_missing_changed_and_new_separate():
    d = compare({"a": "1", "b": "2"}, {"b": "3", "a.enc": "4"})
    assert d["removed"] == ["a"] and d["changed"] == ["b"] and d["created"] == ["a.enc"]


def test_http_simulation_never_forwards_or_opens_tls_tunnel():
    server = Simulator(port=0)
    server.start()
    try:
        c = http.client.HTTPConnection("127.0.0.1", server.server.server_port, timeout=3)
        c.request("GET", "http://unresolvable-test.invalid/payload")
        response = c.getresponse()
        assert response.status == 200 and response.read() == b"{}\n"
        c.close()
        c = http.client.HTTPConnection("127.0.0.1", server.server.server_port, timeout=3)
        c.request("CONNECT", "unresolvable-test.invalid:443")
        response = c.getresponse()
        assert response.status == 501
        response.read()
        c.close()
        assert not server.result()["outbound_forwarding"]
        assert all(e["provenance"] == "synthetic_response" for e in server.events)
    finally:
        server.close()


def test_fresh_guest_checks_exact_fixture_hashes():
    def adb(*args, **kwargs):
        return (
            "package:android"
            if "packages" in args
            else "0" * 64 + "  /sdcard/Download/AegisFixtures/document.txt"
        )

    verify_fresh(adb, "target.app", {"document.txt": "0" * 64})
