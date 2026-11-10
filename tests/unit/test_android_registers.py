from services.analysis.android_registers import inspect


class Ins:
    def __init__(self, op, text):
        self.op, self.text = op, text

    def get_name(self):
        return self.op

    def get_output(self):
        return self.text


def run(rows, params=()):
    return inspect([(i, Ins(*r)) for i, r in enumerate(rows)], params)


JSON = [
    ("invoke-virtual", "v8, v9, Lorg/json/JSONObject;->getString(Ljava/lang/String;)Ljava/lang/String;"),
    ("move-result-object", "v1"),
    ("invoke-virtual", "v8, v7, Lorg/json/JSONObject;->getString(Ljava/lang/String;)Ljava/lang/String;"),
    ("move-result-object", "v3"),
]
SMS = (
    "invoke-virtual/range",
    "v0 ... v5, Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String; Ljava/lang/String; Ljava/lang/String; Landroid/app/PendingIntent; Landroid/app/PendingIntent;)V",
)


def test_json_to_sms_requires_two_distinct_live_register_sources():
    assert "structured_sms_dispatch" in run(JSON + [SMS])[0]
    for invalidation in [
        ("const-string", 'v1, "local"'),
        ("move-object", "v1, v3"),
        ("goto", "+002h"),
        ("if-eqz", "v7, +002h"),
        ("move", "v1, v7"),
        ("aget-object", "v1, v7, v8"),
    ]:
        assert "structured_sms_dispatch" not in run(JSON + [invalidation, SMS])[0]


def test_wrapper_records_argument_positions_without_claiming_json():
    tags, sites = run([("move-object", "v1, v7"), ("move-object", "v3, v8"), SMS], ["v6", "v7", "v8", "v9"])
    sink = next(s for s in sites if s["tag"] == "sms_parameter_sink")
    assert (sink["destination"], sink["body"]) == (1, 2)
    assert "structured_sms_dispatch" not in tags


def test_private_provider_uri_must_reach_actual_query_argument():
    uri = ("sget-object", "v1, Landroid/provider/CallLog$Calls;->CONTENT_URI Landroid/net/Uri;")
    query = (
        "invoke-virtual/range",
        "v0 ... v5, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;",
    )
    assert "query_call_logs" in run([uri, query])[0]
    assert "query_call_logs" not in run([uri, ("const/4", "v1, 0"), query])[0]


def test_incoming_jump_cannot_borrow_fallthrough_json_provenance():
    class Jump(Ins):
        def get_ref_off(self):
            return 3

    instructions = [(0, Jump("if-eqz", "v7, +003h"))]
    instructions += [(i + 1, Ins(*row)) for i, row in enumerate(JSON)]
    instructions += [(5, Ins("nop", "")), (6, Ins(*SMS))]
    assert "structured_sms_dispatch" not in inspect(instructions)[0]


def test_literal_provider_requires_exact_authority_and_live_uri_argument():
    query = (
        "invoke-virtual/range",
        "v0 ... v5, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;",
    )
    for value, expected in [
        ("content://sms/inbox", True),
        ("https://sms/inbox", False),
        ("content://sms.attacker.test/inbox", False),
    ]:
        rows = [
            ("const-string", 'v2, "' + value + '"'),
            ("invoke-static", "v2, Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;"),
            ("move-result-object", "v1"),
        ]
        assert ("query_sms" in run(rows + [query])[0]) == expected
        assert "query_sms" not in run(rows + [("const/4", "v1, 0"), query])[0]


def test_component_disable_does_not_use_wrong_register_or_cross_a_branch():
    sink = (
        "invoke-virtual",
        "v0, v1, v2, v3, Landroid/content/pm/PackageManager;->setComponentEnabledSetting(Landroid/content/ComponentName; I I)V",
    )
    assert "component_disable" in run([("const/4", "v2, 2"), sink])[0]
    for rows in [[("const/4", "v3, 2")], [("const/4", "v2, 1")], [("const/4", "v2, 2"), ("goto", "+002h")]]:
        assert "component_disable" not in run(rows + [sink])[0]
