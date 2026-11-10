"""Evidence of difficult-to-observe code; common crypto/timers alone are not malware."""

import math
from collections import Counter

API_GROUPS = {
    "dynamic_loading": (
        "Ldalvik/system/DexClassLoader;->",
        "Ldalvik/system/InMemoryDexClassLoader;->",
        "Ldalvik/system/DexFile;->loadDex",
    ),
    "decryption": ("Ljavax/crypto/Cipher;->doFinal",),
    "reflection": ("Ljava/lang/reflect/Method;->invoke",),
    "debugger_checks": ("Landroid/os/Debug;->isDebuggerConnected", "Landroid/os/Debug;->waitingForDebugger"),
    "delay": (
        "Ljava/lang/Thread;->sleep",
        "Landroid/os/Handler;->postDelayed",
        "Ljava/util/Timer;->schedule",
        "Landroid/app/AlarmManager;->set",
        "Landroid/app/job/JobScheduler;->schedule",
    ),
    "command_execution": ("Ljava/lang/Runtime;->exec", "Ljava/lang/ProcessBuilder;->start"),
    "network": (
        "Ljava/net/URL;->openConnection",
        "Ljava/net/HttpURLConnection;->",
        "Lokhttp3/",
        "Lorg/apache/http/client/HttpClient;->execute",
        "Lorg/apache/http/impl/client/DefaultHttpClient;->execute",
    ),
    "accessibility_control": (
        "Landroid/accessibilityservice/AccessibilityService;->performGlobalAction",
        "Landroid/view/accessibility/AccessibilityNodeInfo;->performAction",
    ),
    "sensitive_access": (
        "Landroid/content/ClipboardManager;->getPrimaryClip",
        "Landroid/content/ContentResolver;->query",
        "Landroid/telephony/TelephonyManager;->getDeviceId",
        "Landroid/telephony/TelephonyManager;->getSubscriberId",
        "Landroid/media/MediaRecorder;->start",
        "Landroid/media/AudioRecord;->startRecording",
        "Landroid/location/Location;->getLatitude",
    ),
    "sms_sending": ("Landroid/telephony/SmsManager;->send",),
    "remote_message": ("Lcom/google/firebase/messaging/RemoteMessage;->",),
    "credential_input": ("Landroid/widget/EditText;->getText",),
}


def method_signals(instructions, origin):
    groups: dict[str, list[dict]] = {}
    properties = []
    markers = []
    for offset, instruction in instructions:
        text = instruction.get_output()
        if instruction.get_name().startswith("sget") and "Landroid/os/Build;->" in text:
            properties.append({"offset": offset, "api": text[:400]})
        if instruction.get_name().startswith("const-string") and any(
            marker in text.lower() for marker in ("goldfish", "ranchu", "generic", "test-keys", "sdk_gphone")
        ):
            markers.append({"offset": offset, "literal": text[:400]})
        if not instruction.get_name().startswith("invoke"):
            continue
        text = instruction.get_output()
        for group, patterns in API_GROUPS.items():
            if any(pattern in text for pattern in patterns):
                groups.setdefault(group, []).append({"offset": offset, "api": text[:400]})
    if properties and markers:
        groups["emulator_checks"] = properties[:3] + markers[:3]
    return {"location": origin, "groups": {k: v[:4] for k, v in groups.items()}} if groups else None


def entropy(data):
    if not data:
        return 0.0
    return -sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values())


def review(methods, assets):
    from services.analysis.reverse import priority

    methods = sorted(methods, key=lambda row: -priority(row))
    groups = {key for method in methods for key in method["groups"]}
    signals, findings = [], []

    def signal(key, title, evidence):
        signals.append(
            {
                "id": key,
                "title": title,
                "evidence": evidence[:5],
                "interpretation": "Review/coverage signal; not proof of malicious intent or successful execution.",
            }
        )

    if "dynamic_loading" in groups:
        signal(
            "runtime_code",
            "Dynamically loaded code may be absent from static analysis",
            [m for m in methods if "dynamic_loading" in m["groups"]],
        )
    if "debugger_checks" in groups:
        signal(
            "analysis_detection",
            "App code checks for a debugger; runtime observations may differ",
            [m for m in methods if "debugger_checks" in m["groups"]],
        )
    if "emulator_checks" in groups:
        signal(
            "emulator_detection",
            "Device-property reads and emulator markers share a method; guest behavior may differ",
            [m for m in methods if "emulator_checks" in m["groups"]],
        )
    # Co-occurrence is explicitly weaker than data-flow or runtime proof.
    combinations = [
        m
        for m in methods
        if "decryption" in m["groups"]
        and {"dynamic_loading", "reflection", "command_execution"} & m["groups"].keys()
    ]
    if combinations:
        signal(
            "decrypted_execution", "Decryption and indirect execution occur in the same method", combinations
        )
        findings.append(
            {
                "id": "android.decrypted_execution",
                "title": "Decryption and indirect execution share a method",
                "points": 35,
                "origin": "Android method-level correlation",
                "evidence": combinations[:3],
                "interpretation": "Static co-occurrence, not proven decrypted-payload data flow; legitimate protected apps may match.",
            }
        )
    delayed = [
        m
        for m in methods
        if "delay" in m["groups"]
        and {"dynamic_loading", "command_execution", "decryption"} & m["groups"].keys()
    ]
    if delayed:
        signal("delayed_sensitive_code", "Scheduling/delay and sensitive execution share a method", delayed)
    opaque = [a for a in assets if a.get("entropy", 0) >= 7.5 and a.get("size", 0) >= 4096]
    if opaque and "dynamic_loading" in groups:
        signal(
            "opaque_loader_assets",
            "A dynamic loader coexists with opaque binary assets; payload contents are unresolved",
            opaque,
        )
    return {
        "review_signals": signals,
        "method_signals": methods[:100],
        "opaque_assets": opaque[:25],
    }, findings
