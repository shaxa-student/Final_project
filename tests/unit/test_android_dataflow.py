import pytest

from services.analysis.android_dataflow import ObjectFlows
from services.analysis.android_paths import BehaviorPaths


class Ins:
    def __init__(self, op, text="", jump=0):
        self.op, self.text, self.jump = op, text, jump

    def get_name(self):
        return self.op

    def get_output(self):
        return self.text

    def get_ref_off(self):
        return self.jump


def invoke(text):
    return Ins("invoke-virtual", text)


def move(reg):
    return Ins("move-result-object", reg)


def put(g, name, instructions, parent="Ljava/lang/Object;", params=("v9",), **extra):
    g.inspect(
        {
            "method": name,
            "member": "classes.dex",
            "parameter_registers": params,
            "is_static": False,
            "is_public": True,
            **extra,
        },
        parent,
        [(i * 2, op) for i, op in enumerate(instructions)],
    )


def fixture(mode=None):
    g = BehaviorPaths()
    for field in ["First", "Second"]:
        put(
            g,
            f"Lm;->put{field}(Ljava/lang/String;)V",
            [Ins("iput-object", f"v10, v9, Lm;->{field} Ljava/lang/String;"), Ins("return-void")],
            params=("v9", "v10"),
        )
        put(
            g,
            f"Lm;->get{field}()Ljava/lang/String;",
            [Ins("iget-object", f"v0, v9, Lm;->{field} Ljava/lang/String;"), Ins("return-object", "v0")],
            is_public=mode != "private_getter",
        )
    notification = [
        invoke(
            "v10, Landroid/service/notification/StatusBarNotification;->getNotification()Landroid/app/Notification;"
        ),
        move("v0"),
        Ins("iget-object", "v0, v0, Landroid/app/Notification;->extras Landroid/os/Bundle;"),
        Ins("const-string", 'v1, "android.text"'),
        invoke("v0, v1, Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;"),
        move("v1"),
        Ins("new-instance", "v2, Lm;"),
        invoke("v2, v1, Lm;->putFirst(Ljava/lang/String;)V"),
        Ins("const/4", "v3, " + ("2" if mode == "audible" else "0")),
        invoke("v6, v3, Landroid/media/AudioManager;->setRingerMode(I)V"),
    ]
    if mode == "field_overwrite":
        notification += [
            Ins("const-string", 'v1, "local"'),
            invoke("v2, v1, Lm;->putFirst(Ljava/lang/String;)V"),
        ]
    if mode == "wrong_object":
        notification += [Ins("new-instance", "v2, Lm;")]
    if mode == "unknown_mutator":
        notification += [invoke("v2, Lm;->clear()V")]
    if mode == "branch_overwrite":
        notification += [
            Ins("if-eqz", "v8, +3h", 3),
            Ins("const-string", 'v1, "local"'),
            invoke("v2, v1, Lm;->putFirst(Ljava/lang/String;)V"),
        ]
    if mode == "dead_write":
        notification += [Ins("return-void")]
    notification += [
        invoke(
            "v7, v2, Lcom/google/firebase/database/DatabaseReference;->setValue(Ljava/lang/Object;)Lcom/google/android/gms/tasks/Task;"
        )
    ]
    if mode != "no_dismissal":
        notification += [
            invoke(("v8" if mode == "wrong_receiver" else "v9") + ", Ln;->cancelAllNotifications()V")
        ]
    notification += [Ins("return-void")]
    put(
        g,
        "Ln;->"
        + ("other" if mode == "wrong_callback" else "onNotificationPosted")
        + "(Landroid/service/notification/StatusBarNotification;)V",
        notification,
        "Ljava/lang/Object;"
        if mode == "ordinary_class"
        else "Landroid/service/notification/NotificationListenerService;",
        params=("v9", "v10"),
        is_static=mode == "static_callback",
    )
    form = [
        Ins("new-instance", "v2, Lm;"),
        invoke("v4, Landroid/widget/EditText;->getText()Landroid/text/Editable;"),
        move("v0"),
        invoke("v0, Ljava/lang/Object;->toString()Ljava/lang/String;"),
        move("v0"),
        invoke("v2, v0, Lm;->putFirst(Ljava/lang/String;)V"),
    ]
    if mode != "one_input":
        form += [
            invoke("v5, Landroid/widget/EditText;->getText()Landroid/text/Editable;"),
            move("v1"),
            invoke("v2, v1, Lm;->putSecond(Ljava/lang/String;)V"),
        ]
    form += [
        invoke(
            "v7, v2, Lcom/google/firebase/database/DatabaseReference;->setValue(Ljava/lang/Object;)Lcom/google/android/gms/tasks/Task;"
        ),
        Ins("return-void"),
    ]
    if mode != "no_form_upload":
        put(g, "La;->save()V", form)
    return g


@pytest.mark.parametrize(
    "mode",
    [
        None,
        "private_getter",
        "audible",
        "field_overwrite",
        "wrong_object",
        "unknown_mutator",
        "branch_overwrite",
        "dead_write",
        "no_dismissal",
        "wrong_receiver",
        "wrong_callback",
        "ordinary_class",
        "static_callback",
        "one_input",
        "no_form_upload",
    ],
)
def test_cloud_notification_detection_requires_connected_fields_and_suppression(mode):
    result = fixture(mode).analyze()
    found = [f for f in result["findings"] if f["id"] == "android.notification_cloud_suppression"]
    assert bool(found) == (mode is None)
    if found:
        evidence = found[0]["evidence"][0]
        assert (
            evidence["notification_flows"][0]["object_fields"][0]["field"] == "Lm;->First Ljava/lang/String;"
        )
        assert len(evidence["form_input_flows"][0]["input_sources"]) == 2


def test_trace_budget_abstains(monkeypatch):
    monkeypatch.setattr("services.analysis.android_dataflow.MAX_STEPS", 1)
    result = fixture().analyze()
    assert not any(f["id"] == "android.notification_cloud_suppression" for f in result["findings"])
    assert any("cloud/object" in x for x in result["coverage_warnings"])


def test_object_flow_candidates_are_bounded(monkeypatch):
    monkeypatch.setattr("services.analysis.android_dataflow.MAX_METHODS", 0)
    flow = ObjectFlows()
    flow.inspect(
        {"method": "La;->a()V"},
        [
            (
                0,
                invoke(
                    "v0, v1, Lcom/google/firebase/database/DatabaseReference;->setValue(Ljava/lang/Object;)Lcom/google/android/gms/tasks/Task;"
                ),
            )
        ],
    )
    assert flow.limited and not flow.candidates
