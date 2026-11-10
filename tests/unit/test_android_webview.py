import pytest

from services.analysis.android_paths import BehaviorPaths
from tests.unit.test_android_fields import put
from tests.unit.test_android_paths import Ins


def example(invalid=None, prefix="La;"):
    g = BehaviorPaths()
    field = prefix + "->browser Landroid/webkit/WebView;"
    code = [
        Ins("v0, v9, " + field, "iget-object"),
        Ins('v2, "NativeBridge"', "const-string"),
        Ins(
            "v0, v9, v2, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object; Ljava/lang/String;)V"
        ),
    ]
    code += [
        Ins(
            "v0, v9, " + (field.replace("browser", "other") if invalid == "other_webview" else field),
            "iget-object",
        ),
        Ins('v1, "file:///android_asset/page.html"', "const-string"),
        Ins("v0, v1, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"),
    ]
    put(g, prefix + "->show()V", code)
    put(
        g,
        prefix + "->read()Ljava/lang/String;",
        [
            Ins(
                "v1, Landroid/provider/MediaStore$Images$Media;->EXTERNAL_CONTENT_URI Landroid/net/Uri;",
                "sget-object",
            ),
            Ins(
                "v0 ... v5, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;"
            ),
        ]
        + (
            []
            if invalid == "count_only"
            else [Ins("v0, v1, Landroid/database/Cursor;->getString(I)Ljava/lang/String;")]
        ),
    )
    threat = "Your private photos will be published to everyone. You must pay $100 to stop this."
    if invalid == "backup":
        threat = "Your private photos are backed up securely. You must pay $10 for more storage."
    elif invalid == "article":
        threat = "<blockquote>" + threat + "</blockquote><p>This explains a ransomware message.</p>"
    elif invalid == "comment":
        threat = "<!--" + threat + "-->"
    elif invalid == "no_payment":
        threat = "Your private photos will be published to everyone."
    script = "function read() { return NativeBridge.read(); }"
    if invalid == "string_call":
        script = "var example = 'NativeBridge.read()';"
    elif invalid == "comment_call":
        script = "/* NativeBridge.read() */"
    elif invalid == "wrong_bridge":
        script = "function read() { return Unrelated.read(); }"
    documents = {"assets/page.html": threat + '<script src="read.js"></script>', "assets/read.js": script}
    if invalid == "unloaded":
        documents["assets/unloaded.html"] = documents.pop("assets/page.html")
    elif invalid == "unlinked":
        documents["assets/unused.js"] = documents.pop("assets/read.js")
    return g.analyze(documents)


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        "other_webview",
        "count_only",
        "backup",
        "article",
        "comment",
        "no_payment",
        "string_call",
        "comment_call",
        "wrong_bridge",
        "unloaded",
        "unlinked",
    ],
)
def test_extortion_requires_loaded_threat_demand_same_bridge_and_personal_data_path(invalid):
    result = example(invalid)
    matches = [f for f in result["findings"] if f["id"] == "android.webview_private_data_extortion"]
    assert bool(matches) == (invalid is None)
    if matches:
        assert matches[0]["evidence"][0]["collection_paths"]["media_images"]["sink_sites"]
        assert "not proof" in matches[0]["interpretation"]


def test_package_or_sdk_namespace_does_not_decide_the_result():
    for prefix in ["Landroid/support/Example;", "Lx/y/z;", "Lorg/normal/application;"]:
        assert example(prefix=prefix)["findings"][0]["points"] == 75
