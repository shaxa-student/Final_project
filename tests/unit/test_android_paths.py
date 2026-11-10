from services.analysis.android_paths import BehaviorPaths


class Ins:
    def __init__(self, text, opcode="invoke-virtual"):
        self.text, self.opcode = text, opcode

    def get_output(self):
        return self.text

    def get_name(self):
        return self.opcode


def put(graph, name, instructions, parent="Ljava/lang/Object;"):
    graph.inspect(
        {"member": "classes.dex", "method": name, "scope": "application"},
        parent,
        list(enumerate(instructions)),
    )


def graph(connected=True, password=True, push=True, clipboard=True, prefix="Lsample/"):
    g = BehaviorPaths()
    if clipboard:
        put(
            g,
            prefix + "Clip;->changed()V",
            [
                Ins("v0, Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;"),
                Ins("v0, " + prefix + "Task;->execute([Ljava/lang/Object;)Landroid/os/AsyncTask;"),
            ]
            if connected
            else [Ins("v0, Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;")],
        )
    put(
        g,
        prefix + "Login;->click()V",
        [
            Ins('v1, "password"' if password else 'v1, "search"', "const-string"),
            Ins("v0, Landroid/widget/EditText;->getText()Landroid/text/Editable;"),
            Ins("v1, Landroid/widget/EditText;->getText()Landroid/text/Editable;"),
            Ins("v0, " + prefix + "Task;->execute([Ljava/lang/Object;)Landroid/os/AsyncTask;"),
        ],
    )
    put(
        g,
        prefix + "Task;->doInBackground([Ljava/lang/Object;)Ljava/lang/Object;",
        [Ins("v0, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;")],
        "Landroid/os/AsyncTask;",
    )
    if push:
        put(
            g,
            prefix + "Push;->receive()V",
            [
                Ins("v0, Lcom/google/firebase/messaging/RemoteMessage;->b()Ljava/util/Map;"),
                Ins("v0, Lorg/json/JSONObject;->getString(Ljava/lang/String;)Ljava/lang/String;"),
            ],
        )
    return g


def test_connected_async_paths_are_recorded_without_hashes_or_family_names():
    for prefix in ["Lsample/", "Landroidx/disguised/", "La/b/"]:
        result = graph(prefix=prefix).analyze()
        assert len(result["findings"]) == 1
        assert result["paths"]["clipboard_read"][0]["edges"] == ["AsyncTask.execute callback"]
        assert "not proven" in result["findings"][0]["interpretation"]


def test_normal_login_push_clipboard_or_disconnected_features_do_not_score():
    for options in [{"connected": False}, {"password": False}, {"push": False}, {"clipboard": False}]:
        assert graph(**options).analyze()["findings"] == []


def test_separate_http_sinks_do_not_create_the_shared_collection_finding():
    g = graph()
    put(
        g,
        "Lsample/Clip;->changed()V",
        [
            Ins("v0, Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;"),
            Ins("v0, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;"),
        ],
    )
    assert not g.analyze()["findings"]


def test_unrelated_callback_name_does_not_invent_async_execution():
    g = graph()
    g.parents["Lsample/Task;"] = "Ljava/lang/Object;"
    assert not g.analyze()["findings"]


def test_socket_handler_requires_declared_path_to_control():
    for connected in [False, True]:
        g = BehaviorPaths()
        put(
            g,
            "Lrenamed/a;->read()V",
            [
                Ins("v0, Ljava/net/Socket;->getInputStream()Ljava/io/InputStream;"),
                Ins("v1, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;"),
            ]
            + ([Ins("v0, Lrenamed/b;->act()V")] if connected else []),
        )
        put(
            g,
            "Lrenamed/b;->act()V",
            [Ins("v0, v1, Landroid/accessibilityservice/AccessibilityService;->performGlobalAction(I)Z")],
        )
        findings = g.analyze()["findings"]
        assert bool(findings) == connected


def test_backup_capabilities_alone_do_not_trigger_surveillance():
    for record, screen in [(False, False), (True, False), (False, True), (True, True)]:
        g = BehaviorPaths()
        for name, provider in [("contacts", "ContactsContract$Contacts"), ("calls", "CallLog$Calls")]:
            put(
                g,
                "Lrenamed/a;->" + name + "()V",
                [
                    Ins(
                        "v1, Landroid/provider/" + provider + ";->CONTENT_URI Landroid/net/Uri;",
                        "sget-object",
                    ),
                    Ins(
                        "v0 ... v5, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;"
                    ),
                    Ins("v6, v7, Landroid/database/Cursor;->getString(I)Ljava/lang/String;"),
                    Ins(
                        "v0, v1, v2, Lio/socket/client/Socket;->emit(Ljava/lang/String; [Ljava/lang/Object;)Lio/socket/emitter/Emitter;"
                    ),
                ],
            )
        if record:
            put(g, "Lrenamed/b;->record()V", [Ins("v0, Landroid/media/MediaRecorder;->start()V")])
        if screen:
            put(
                g,
                "Lrenamed/c;->onAccessibilityEvent(Landroid/view/accessibility/AccessibilityEvent;)V",
                [Ins("v0, Landroid/view/accessibility/AccessibilityEvent;->getText()Ljava/util/List;")],
                "Landroid/accessibilityservice/AccessibilityService;",
            )
        assert bool(g.analyze()["findings"]) == (record and screen)


def test_json_helper_argument_positions_must_match_sms_parameters():
    for correct in [True, False]:
        g = BehaviorPaths()
        put(
            g,
            "La;->handler()V",
            [
                Ins("v8, v9, Lorg/json/JSONObject;->getString(Ljava/lang/String;)Ljava/lang/String;"),
                Ins("v1", "move-result-object"),
                Ins("v8, v7, Lorg/json/JSONObject;->getString(Ljava/lang/String;)Ljava/lang/String;"),
                Ins("v2", "move-result-object"),
                Ins(
                    "v0, v1, v2, Lb;->helper(Ljava/lang/String; Ljava/lang/String;)V"
                    if correct
                    else "v0, v2, v3, Lb;->helper(Ljava/lang/String; Ljava/lang/String;)V"
                ),
                Ins(
                    "v0, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;"
                ),
            ],
        )
        g.inspect(
            {
                "member": "classes.dex",
                "method": "Lb;->helper(Ljava/lang/String; Ljava/lang/String;)V",
                "parameter_registers": ["v6", "v7", "v8"],
            },
            "Ljava/lang/Object;",
            list(
                enumerate(
                    [
                        Ins("v1, v7", "move-object"),
                        Ins("v3, v8", "move-object"),
                        Ins(
                            "v0 ... v5, Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String; Ljava/lang/String; Ljava/lang/String; Landroid/app/PendingIntent; Landroid/app/PendingIntent;)V"
                        ),
                    ]
                )
            ),
        )
        put(
            g,
            "Lc;->act()V",
            [Ins("v0, v1, Landroid/accessibilityservice/AccessibilityService;->performGlobalAction(I)Z")],
        )
        assert bool(g.analyze()["findings"]) == correct


def test_irrelevant_deep_branches_do_not_exhaust_sensitive_path_search():
    for reaches_network in [False, True]:
        g = BehaviorPaths()
        for i in range(12):
            instructions = [Ins(f"v0, Lbranch;->f{i + 1}()V")] if i < 11 else []
            if i == 0:
                instructions.append(
                    Ins("v0, Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;")
                )
            if i == 11 and reaches_network:
                instructions.append(
                    Ins("v0, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;")
                )
            put(g, f"Lbranch;->f{i}()V", instructions)
        result = g.analyze()
        assert bool(result["coverage_warnings"]) == reaches_network
        assert not result["findings"]


def test_large_initializer_does_not_truncate_field_writes_at_128_sites():
    g = BehaviorPaths()
    put(g, "Lresource;-><clinit>()V", [Ins(f"v0, Lresource;->f{i} I", "sput") for i in range(250)])
    assert len(g.nodes["Lresource;<clinit>()V"]["sites"]) == 250
    assert not g.analyze()["coverage_warnings"]


def test_irrelevant_roots_do_not_hide_later_reachable_paths():
    g = BehaviorPaths()
    for i in range(50):
        put(g, f"Lhelpers;->reflect{i}()V", [])
        g.nodes[f"Lhelpers;reflect{i}()V"]["tags"] = ["reflective_execution"]
    assert not g.analyze()["coverage_warnings"]
    put(g, "Ldecrypt;->run()V", [])
    g.nodes["Ldecrypt;run()V"]["tags"] = ["payload_decryption"]
    g.nodes["Lhelpers;reflect49()V"]["calls"] = ["Ldecrypt;run()V"]
    result = g.analyze()
    assert len(result["unresolved_code"]["reflection_to_decryption_paths"]) == 1
    assert not any("budget" in w for w in result["coverage_warnings"])
    for i in range(50):
        g.nodes[f"Lhelpers;reflect{i}()V"]["calls"] = ["Ldecrypt;run()V"]
    assert any("budget" in w for w in g.analyze()["coverage_warnings"])


def test_initializer_above_retention_limit_remains_inconclusive():
    g = BehaviorPaths()
    put(g, "Lresource;-><clinit>()V", [Ins(f"v0, Lresource;->f{i} I", "sput") for i in range(4097)])
    assert "register_site_limit" in g.nodes["Lresource;<clinit>()V"]["tags"]
    assert g.analyze()["coverage_warnings"]
