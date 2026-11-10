import pytest

from services.analysis.android_paths import BehaviorPaths
from tests.unit.test_android_paths import Ins


def put(g, method, instructions, parent="Ljava/lang/Object;", static=False):
    g.inspect(
        {"method": method, "member": "classes.dex", "parameter_registers": ["v9"], "is_static": static},
        parent,
        list(enumerate(instructions)),
    )


URI = "Lu;->location Landroid/net/Uri;"
QUERY = Ins("v0 ... v5, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;")


@pytest.mark.parametrize(
    "invalid", [None, "overwrite", "other_writer", "wrong_class", "wrong_argument", "branch"]
)
def test_static_uri_requires_unique_initializer_and_live_query_argument(invalid):
    g = BehaviorPaths()
    code = [
        Ins('v0, "content://sms/sent"', "const-string"),
        Ins("v0, Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;", "invoke-static"),
        Ins("v0", "move-result-object"),
    ]
    if invalid == "branch":
        code.append(Ins("v7, +005h", "if-eqz"))
    code.append(Ins("v0, " + URI, "sput-object"))
    if invalid == "overwrite":
        code += [Ins("v0, 0", "const/4"), Ins("v0, " + URI, "sput-object")]
    put(g, ("Lv;" if invalid == "wrong_class" else "Lu;") + "-><clinit>()V", code, static=True)
    if invalid == "other_writer":
        put(g, "Lu;->change()V", [Ins("v1, " + URI, "sput-object")])
    put(
        g,
        "La;->collect()V",
        [Ins(("v2" if invalid == "wrong_argument" else "v1") + ", " + URI, "sget-object"), QUERY],
    )
    g.analyze()
    assert ("query_sms" in g.nodes["La;collect()V"]["tags"]) == (invalid is None)


def lifecycle(invalid=None):
    g = BehaviorPaths()
    parent = "Landroid/os/AsyncTask;" if invalid != "ordinary_class" else "Ljava/lang/Object;"
    field = "Lt;->cache Ljava/lang/String;"
    put(
        g,
        "Lt;->collect()Lorg/json/JSONObject;",
        [
            Ins(
                "v1, Landroid/provider/ContactsContract$Contacts;->CONTENT_URI Landroid/net/Uri;",
                "sget-object",
            ),
            QUERY,
            Ins("v0, v1, Landroid/database/Cursor;->getString(I)Ljava/lang/String;"),
        ],
        parent,
    )
    pre = [
        Ins("v9, Lt;->collect()Lorg/json/JSONObject;"),
        Ins("v0", "move-result-object"),
        Ins("v0, Lorg/json/JSONObject;->toString()Ljava/lang/String;"),
        Ins("v0", "move-result-object"),
    ]
    if invalid == "result_overwritten":
        pre.append(Ins('v0, "not collected"', "const-string"))
    pre.append(Ins("v0, " + ("v8" if invalid == "other_object" else "v9") + ", " + field, "iput-object"))
    if invalid == "field_overwritten":
        pre += [Ins('v0, "local"', "const-string"), Ins("v0, v9, " + field, "iput-object")]
    put(g, "Lt;->onPreExecute()V", pre, parent)
    read = "Lt;->different Ljava/lang/String;" if invalid == "different_field" else field
    put(
        g,
        "Lt;->doInBackground([Ljava/lang/Object;)Ljava/lang/Object;",
        [Ins("v9, v0, Lt;->doInBackground([Ljava/lang/Void;)Ljava/lang/Void;")]
        if invalid != "unrelated_overload"
        else [],
        parent,
    )
    put(
        g,
        "Lt;->doInBackground([Ljava/lang/Void;)Ljava/lang/Void;",
        [
            Ins("v0, v9, " + read, "iget-object"),
            Ins("v1, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;"),
        ],
        parent,
        static=invalid == "static_method",
    )
    if invalid != "unscheduled":
        put(g, "La;->start()V", [Ins("v0, Lt;->execute([Ljava/lang/Object;)Landroid/os/AsyncTask;")])
    return g


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        "ordinary_class",
        "result_overwritten",
        "field_overwritten",
        "other_object",
        "different_field",
        "unrelated_overload",
        "unscheduled",
        "static_method",
    ],
)
def test_lifecycle_shared_field_requires_scheduled_same_task_and_real_result_assignment(invalid):
    result = lifecycle(invalid).analyze()
    assert bool(result["lifecycle_field_contexts"]) == (invalid is None)
    # A contacts-sync task alone must never be called malware.
    assert result["findings"] == []


def test_loader_coverage_warning_does_not_inflate_risk():
    g = BehaviorPaths()
    put(
        g,
        "La;->run()V",
        [
            Ins(
                "v0, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object; [Ljava/lang/Object;)Ljava/lang/Object;"
            ),
            Ins("v0, Lb;->decode()V"),
        ],
    )
    put(g, "Lb;->decode()V", [Ins("v0, v1, Ljavax/crypto/Cipher;->doFinal([B)[B")])
    r = g.analyze()
    assert r["unresolved_code"]["reflection_to_decryption_paths"]
    assert any("remains unresolved" in w for w in r["coverage_warnings"])
    assert not r["findings"]
