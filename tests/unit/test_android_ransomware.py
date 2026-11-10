import pytest

from services.analysis.android_paths import BehaviorPaths
from services.analysis.android_ransomware import payment_lock
from tests.unit.test_android_dataflow import Ins, invoke, put


def fixture(mode=None):
    g = BehaviorPaths()
    put(
        g,
        "La;->onCreate(Landroid/os/Bundle;)V",
        [Ins("const", "v0, 123"), invoke("v9, v0, La;->setContentView(I)V")],
        "Landroid/app/Activity;",
    )
    put(
        g,
        "Ls;->onCreate()V",
        [
            Ins("new-instance", "v0, Ljava/lang/Thread;"),
            Ins("new-instance", "v1, Lr;"),
            Ins("invoke-direct", "v0, v1, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;)V"),
        ]
        + ([] if mode == "unstarted_thread" else [invoke("v0, Ljava/lang/Thread;->start()V")]),
        "Ljava/lang/Object;" if mode == "ordinary_root" else "Landroid/app/Service;",
    )
    put(
        g,
        "Lr;->run()V",
        [invoke("v0, Lc;->crypt()V")]
        + ([] if mode == "no_delete" else [invoke("v1, Ljava/io/File;->delete()Z")])
        + ([] if mode == "no_enumeration" else [invoke("v1, Ljava/io/File;->listFiles()[Ljava/io/File;")])
        + [Ins("invoke-static", "Landroid/os/Environment;->getExternalStorageDirectory()Ljava/io/File;")],
    )
    put(
        g,
        "Lc;->crypt()V",
        [
            Ins("const/4", "v1, " + ("2" if mode == "decrypt_only" else "1")),
            invoke("v0, v1, v2, Ljavax/crypto/Cipher;->init(I Ljava/security/Key;)V"),
            invoke("v2, v3, Ljava/io/FileInputStream;->read([B)I"),
            invoke("v4, v3, Ljavax/crypto/CipherOutputStream;->write([B)V"),
        ],
    )
    layouts = {
        124 if mode == "unloaded_layout" else 123: [
            {
                "member": "res/layout/main.xml",
                "texts": [
                    {
                        "locale": "DEFAULT",
                        "string_ids": [500],
                        "text": "Your files are encrypted. To unlock your files, pay $50."
                        if mode != "ordinary_payment"
                        else "Pay $50 for premium backup.",
                    }
                ],
            }
        ]
    }
    return g.analyze(loaded_views=layouts)


@pytest.mark.parametrize(
    "mode",
    [
        None,
        "unstarted_thread",
        "ordinary_root",
        "no_delete",
        "no_enumeration",
        "decrypt_only",
        "unloaded_layout",
        "ordinary_payment",
    ],
)
def test_loaded_ransomware_requires_active_layout_and_background_file_paths(mode):
    result = fixture(mode)
    found = [f for f in result["findings"] if f["id"] == "android.loaded_ransom_file_encryption"]
    assert bool(found) == (mode is None)
    if found:
        assert (
            "concrete Runnable scheduling callback"
            in found[0]["evidence"][0]["background_file_paths"][0]["encryption"]["edges"]
        )


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Your files are encrypted. Pay $20 to decrypt them.", True),
        ("Ваш телефон блокирован! Для разблокировки телефона оплатите 300 руб.", True),
        ("Backup encrypts your files. Pay $20 for storage.", False),
        ("Device locked. Use your password to unlock.", False),
    ],
)
def test_payment_lock_language_requires_locking_and_pay_to_unlock(text, expected):
    assert bool(payment_lock(text)) == expected


def test_application_override_does_not_prove_layout_display():
    g = BehaviorPaths()
    put(
        g,
        "La;->onCreate(Landroid/os/Bundle;)V",
        [Ins("const", "v0, 123"), invoke("v9, v0, La;->setContentView(I)V")],
        "Landroid/app/Activity;",
    )
    put(g, "La;->setContentView(I)V", [Ins("return-void")], "Landroid/app/Activity;")
    # Even with file-path witnesses supplied, an overridden no-op UI loader is
    # not the Android setContentView implementation.
    from services.analysis.android_ransomware import correlate

    nodes = g.nodes
    nodes["Ls;onCreate()V"] = {
        "owner": "Ls;",
        "tags": [],
        "sites": [],
        "location": {"method": "Ls;->onCreate()V"},
    }
    nodes["Lc;crypt()V"] = {
        "owner": "Lc;",
        "tags": ["cipher_encrypt_init", "cipher_stream_write", "file_input_read"],
        "sites": [],
        "location": {"method": "Lc;->crypt()V"},
    }
    assert not correlate(
        nodes,
        {
            123: [
                {
                    "member": "res/layout/main.xml",
                    "texts": [
                        {"locale": "en", "string_ids": [], "text": "Files are encrypted. Pay $50 to decrypt."}
                    ],
                }
            ]
        },
        lambda *args: {"sink": "Lc;crypt()V"},
        lambda *args: True,
    )


def screens_fixture(texts, loader="La;", receiver="La;", own_override=False):
    """Lock claim and payment demand can live on separate screens of one Activity."""
    g = BehaviorPaths()
    put(
        g,
        "La;->onCreate(Landroid/os/Bundle;)V",
        [Ins("const", "v0, 1"), invoke("v9, v0, La;->setContentView(I)V")],
        "Landroid/app/Activity;",
    )
    # A click listener (not an Activity) swaps in the second screen on its outer Activity.
    put(
        g,
        "Lk;->onClick(Landroid/view/View;)V",
        [Ins("const", "v1, 2"), invoke(f"v0, v1, {receiver}->setContentView(I)V")],
        "Ljava/lang/Object;",
    )
    if own_override:
        put(g, "La;->setContentView(I)V", [Ins("return-void")], "Landroid/app/Activity;")
    put(g, "Ls;->onCreate()V", [invoke("v0, Lr;->run()V")], "Landroid/app/Service;")
    put(
        g,
        "Lr;->run()V",
        [
            invoke("v0, Lc;->crypt()V"),
            invoke("v1, Ljava/io/File;->delete()Z"),
            invoke("v1, Ljava/io/File;->listFiles()[Ljava/io/File;"),
            Ins("invoke-static", "Landroid/os/Environment;->getExternalStorageDirectory()Ljava/io/File;"),
        ],
    )
    put(
        g,
        "Lc;->crypt()V",
        [
            Ins("const/4", "v1, 1"),
            invoke("v0, v1, v2, Ljavax/crypto/Cipher;->init(I Ljava/security/Key;)V"),
            invoke("v2, v3, Ljava/io/FileInputStream;->read([B)I"),
            invoke("v4, v3, Ljavax/crypto/CipherOutputStream;->write([B)V"),
        ],
    )
    layouts = {
        i + 1: [
            {"member": f"res/layout/s{i}.xml", "texts": [{"locale": "DEFAULT", "string_ids": [], "text": t}]}
        ]
        for i, t in enumerate(texts)
    }
    found = [
        f
        for f in g.analyze(loaded_views=layouts)["findings"]
        if f["id"] == "android.loaded_ransom_file_encryption"
    ]
    return found


LOCK = "This device is locked due to the violation of federal law."
DEMAND = "Settle the fine with prepaid vouchers; your device will be unblocked. Amount of fine is: 300 USD."


def test_lock_and_payment_on_separate_screens_of_one_activity_are_combined():
    found = screens_fixture([LOCK, DEMAND])
    assert found
    view = found[0]["evidence"][0]["loaded_payment_screens"][0]
    assert view["combined_screens"] is True
    assert {s["layout"] for s in view["screens"]} == {"res/layout/s0.xml", "res/layout/s1.xml"}


def test_screens_of_unrelated_classes_are_not_combined():
    # The listener calls setContentView on a non-Activity receiver: not a screen of La.
    assert not screens_fixture([LOCK, DEMAND], receiver="Lk;")


def test_app_override_still_blocks_combined_screens():
    assert not screens_fixture([LOCK, DEMAND], own_override=True)


@pytest.mark.parametrize(
    "texts",
    [
        [LOCK, "Thanks! Everything works fine. Restore your settings anytime. Premium is $2.99."],
        [LOCK, "Unlock premium themes for $1.99."],
        ["Your photos are safe.", DEMAND],
    ],
)
def test_combined_screens_still_require_lock_payment_and_amount(texts):
    assert not screens_fixture(texts)


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Your device is locked. Settle the fine to have it unblocked: 300 USD.", True),
        ("Files are encrypted. Buy a voucher to decrypt them. $100.", True),
        ("Data is encrypted. Restore works fine and costs $5.", False),
    ],
)
def test_payment_vocabulary_extensions(text, expected):
    assert bool(payment_lock(text)) == expected
