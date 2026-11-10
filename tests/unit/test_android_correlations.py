from services.analysis.android_paths import BehaviorPaths
from tests.unit.test_android_paths import Ins, put


def ids(graph):
    return {f["id"] for f in graph.analyze()["findings"]}


def test_sms_lock_requires_connected_reset_and_lock_paths():
    for connected, reset in [(True, True), (False, True), (True, False)]:
        g = BehaviorPaths()
        put(
            g,
            "La;->receive()V",
            [Ins("v0, Landroid/telephony/SmsMessage;->getMessageBody()Ljava/lang/String;")]
            + ([Ins("v0, Lb;->control()V")] if connected else []),
        )
        put(
            g,
            "Lb;->control()V",
            [Ins("v0, Landroid/app/admin/DevicePolicyManager;->lockNow()V")]
            + (
                [
                    Ins(
                        "v0, v1, v2, Landroid/app/admin/DevicePolicyManager;->resetPassword(Ljava/lang/String; I)Z"
                    )
                ]
                if reset
                else []
            ),
        )
        assert ("android.sms_device_takeover" in ids(g)) == (connected and reset)


def test_accessibility_network_rule_requires_service_callback_and_connected_actions():
    for service, connected in [(True, True), (False, True), (True, False)]:
        g = BehaviorPaths()
        put(
            g,
            "La;->onAccessibilityEvent(Landroid/view/accessibility/AccessibilityEvent;)V",
            [
                Ins("v0, Landroid/view/accessibility/AccessibilityEvent;->getText()Ljava/util/List;"),
                Ins("v0, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;"),
            ]
            + ([Ins("v0, Lb;->act()V")] if connected else []),
            "Landroid/accessibilityservice/AccessibilityService;" if service else "Landroid/view/View;",
        )
        put(
            g,
            "Lb;->act()V",
            [Ins("v0, v1, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z")],
        )
        assert ("android.accessibility_network_control" in ids(g)) == (service and connected)


def test_concrete_runnable_scheduling_not_construction_creates_path():
    for scheduled, wrong_register in [(True, False), (False, False), (True, True)]:
        g = BehaviorPaths()
        put(
            g,
            "La;->receive()V",
            [
                Ins("v0, Landroid/telephony/SmsMessage;->getMessageBody()Ljava/lang/String;"),
                Ins("v1, Lb;", "new-instance"),
                Ins("v1, Lb;-><init>()V"),
            ]
            + (
                [
                    Ins(
                        "v0, "
                        + ("v2" if wrong_register else "v1")
                        + ", Landroid/os/Handler;->post(Ljava/lang/Runnable;)Z"
                    )
                ]
                if scheduled
                else []
            ),
        )
        put(
            g,
            "Lb;->run()V",
            [
                Ins("v0, Landroid/app/admin/DevicePolicyManager;->lockNow()V"),
                Ins(
                    "v0, v1, v2, Landroid/app/admin/DevicePolicyManager;->resetPassword(Ljava/lang/String; I)Z"
                ),
            ],
        )
        assert ("android.sms_device_takeover" in ids(g)) == (scheduled and not wrong_register)


def test_normal_backup_or_unrelated_network_does_not_become_concealed_collection():
    for connected, disable in [(True, True), (False, True), (True, False)]:
        g = BehaviorPaths()
        for provider in ["ContactsContract$Contacts", "CallLog$Calls"]:
            put(
                g,
                "La;->" + provider + "()V",
                [
                    Ins(
                        "v1, Landroid/provider/" + provider + ";->CONTENT_URI Landroid/net/Uri;",
                        "sget-object",
                    ),
                    Ins(
                        "v0 ... v5, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;"
                    ),
                    Ins("v0, v1, Landroid/database/Cursor;->getString(I)Ljava/lang/String;"),
                ]
                + ([Ins("v0, Lb;->network()V")] if connected else []),
            )
        put(
            g,
            "Lb;->network()V",
            [Ins("v0, Ljava/net/HttpURLConnection;->getInputStream()Ljava/io/InputStream;")],
        )
        put(
            g,
            "Lc;->configure()V",
            [
                Ins("v2, " + ("2" if disable else "1"), "const/4"),
                Ins(
                    "v0, v1, v2, v3, Landroid/content/pm/PackageManager;->setComponentEnabledSetting(Landroid/content/ComponentName; I I)V"
                ),
            ],
        )
        assert ("android.concealed_private_collection" in ids(g)) == (connected and disable)


def test_touch_injection_requires_press_release_dispatch_ads_and_disabling():
    for release, dispatch, ads, disable, scheduled in [
        (True, True, True, True, True),
        (False, True, True, True, True),
        (True, False, True, True, True),
        (True, True, False, True, True),
        (True, True, True, False, True),
        (True, True, True, True, False),
    ]:
        g = BehaviorPaths()
        instructions = [
            Ins("v4, 0", "const/4"),
            Ins("v0 ... v7, Landroid/view/MotionEvent;->obtain(J J I F F I)Landroid/view/MotionEvent;"),
        ]
        if release:
            instructions += [
                Ins("v4, 1", "const/4"),
                Ins("v0 ... v7, Landroid/view/MotionEvent;->obtain(J J I F F I)Landroid/view/MotionEvent;"),
            ]
        instructions += [Ins("v8, Lb;", "new-instance")]
        if scheduled:
            instructions += [Ins("v9, v8, Landroid/app/Activity;->runOnUiThread(Ljava/lang/Runnable;)V")]
        put(g, "La;->create()V", instructions)
        put(
            g,
            "Lb;->run()V",
            [Ins("v0, v1, Landroid/webkit/WebView;->dispatchTouchEvent(Landroid/view/MotionEvent;)Z")]
            if dispatch
            else [],
        )
        put(g, "Lc;->display()V", [Ins("v0, Lcom/facebook/ads/InterstitialAd;->show()Z")] if ads else [])
        put(
            g,
            "Ld;->configure()V",
            [
                Ins("v2, 2", "const/4"),
                Ins(
                    "v0, v1, v2, v3, Landroid/content/pm/PackageManager;->setComponentEnabledSetting(Landroid/content/ComponentName; I I)V"
                ),
            ]
            if disable
            else [],
        )
        assert ("android.concealed_ad_touch_injection" in ids(g)) == (
            release and dispatch and ads and disable and scheduled
        )


def test_background_collection_requires_three_sources_connected_to_disabling_and_service_recording():
    for all_sources, connected, service in [
        (True, True, True),
        (False, True, True),
        (True, False, True),
        (True, True, False),
    ]:
        g = BehaviorPaths()
        put(
            g,
            "La;->work()V",
            [Ins("v0, Lb;->contacts()V"), Ins("v0, Lb;->calls()V")]
            + ([Ins("v0, Lb;->sms()V")] if all_sources else [])
            + ([Ins("v0, LTask;->execute([Ljava/lang/Object;)Landroid/os/AsyncTask;")] if connected else []),
        )
        for name, uri in [
            ("contacts", "content://com.android.contacts/contacts"),
            ("calls", "content://call_log/calls"),
            ("sms", "content://sms/inbox"),
        ]:
            put(
                g,
                "Lb;->" + name + "()V",
                [
                    Ins('v2, "' + uri + '"', "const-string"),
                    Ins("v2, Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;"),
                    Ins("v1", "move-result-object"),
                    Ins(
                        "v0 ... v5, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;"
                    ),
                    Ins("v0, v1, Landroid/database/Cursor;->getString(I)Ljava/lang/String;"),
                ],
            )
        put(
            g,
            "LTask;->onPostExecute(Ljava/lang/Object;)V",
            [
                Ins("v2, 2", "const/4"),
                Ins(
                    "v0, v1, v2, v3, Landroid/content/pm/PackageManager;->setComponentEnabledSetting(Landroid/content/ComponentName; I I)V"
                ),
            ],
            "Landroid/os/AsyncTask;",
        )
        put(
            g,
            "LRecord;->start()V",
            [Ins("v0, Landroid/media/MediaRecorder;->start()V")],
            "Landroid/app/Service;" if service else "Landroid/app/Activity;",
        )
        assert ("android.concealed_background_surveillance" in ids(g)) == (
            all_sources and connected and service
        )
