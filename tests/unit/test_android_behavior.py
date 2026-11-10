from services.analysis.android_behavior import correlate
from services.analysis.extract import score


def flow(cls, method, source="Lorg/example/Worker; run ()V", confidence="100%"):
    return {
        "rule": "fixture.json",
        "crime": "Fixture API flow",
        "register": [{source: []}],
        "confidence": confidence,
        "native_api": [{"class": cls, "method": method}],
        "label": [],
    }


def test_sensitive_control_combination_requires_full_flows_and_receiver():
    rows = [
        flow("Landroid/telephony/SmsMessage;", "getMessageBody"),
        flow("Landroid/media/MediaRecorder;", "start"),
        flow("Landroid/telephony/SmsManager;", "sendTextMessage"),
        flow("Ljava/net/URL;", "openConnection"),
        flow("Landroid/content/Context;", "startService"),
    ]
    manifest = {"components": [{"type": "receiver", "enabled": True}]}
    findings, matched = correlate(rows, manifest)
    assert len(matched) == 5
    assert score({}, {}, {}, {"findings": findings})["heuristic_score"] == 70
    assert not correlate(rows[:-1], manifest)[0]
    assert not correlate(rows, {"components": []})[0]
    rows[-1]["confidence"] = "80%"
    assert not correlate(rows, manifest)[0]


def test_library_namespace_alone_does_not_score_or_hide_flow_evidence():
    for source in ["Landroidx/Widget; run ()V", "Lcom/google/Ads; run ()V"]:
        findings, matched = correlate([flow("Ljava/net/URL;", "openConnection", source)], {})
        assert findings == []
        assert len(matched) == 1
        assert matched[0]["library_namespace"] is True


def test_sensitive_sms_http_flow_requires_both_apis_in_full_match():
    row = flow("Landroid/telephony/SmsMessage;", "getMessageBody")
    row["native_api"].append({"class": "Ljava/net/HttpURLConnection;", "method": "getOutputStream"})
    findings, _ = correlate([row], {})
    assert findings[0]["id"] == "android.sms_to_http_flow"
    row["register"] = ({"Landroidx/disguised/Worker; run ()V": []},)
    assert correlate([row], {})[0][0]["id"] == "android.sms_to_http_flow"
    row["confidence"] = "60%"
    assert not correlate([row], {})[0]
