"""Remote-control capability stack declared in the Android manifest.

Modern Android banking trojans and RATs (SpyNote, Vultur, BtmobRAT, Hook, ...) pair an
Accessibility service with several device-control capabilities. This rule reads only the
declared manifest, so it shows capability, not behaviour, and is graded by how rarely benign
apps declare the same stack.

Validation (LAMDA / AndroZoo, 2020-2025, 284,749 benign apps; same feature definitions):
Accessibility + >=4 stack capabilities: 0.015-0.05 % of benign apps per year;
Accessibility + 3: 0.07-0.15 %. Hence >=4 scores as high risk and 3 asks for review.
Legitimate remote-support, parental-control and device-management apps can declare it too.
"""

ANDROID = "{http://schemas.android.com/apk/res/android}"
P = "android.permission."

STACK = {
    "install_apps": ("Install other apps", {P + "REQUEST_INSTALL_PACKAGES"}),
    "uninstall_apps": ("Uninstall other apps", {P + "REQUEST_DELETE_PACKAGES"}),
    "device_admin": ("Device administrator", set()),
    "screen_capture": ("Screen capture (media projection)", {P + "FOREGROUND_SERVICE_MEDIA_PROJECTION"}),
    "lock_screen": ("Disable the lock screen", {P + "DISABLE_KEYGUARD"}),
    "overlay": ("Draw over other apps", {P + "SYSTEM_ALERT_WINDOW"}),
    "sms": ("Read, receive or send SMS", {P + "READ_SMS", P + "RECEIVE_SMS", P + "SEND_SMS"}),
}
HIGH, REVIEW = 4, 3
VALIDATION = (
    "Benign rate on 284,749 LAMDA/AndroZoo apps (2020-2025): 0.015-0.05 % for 4+ capabilities, "
    "0.07-0.15 % for 3."
)


def _attr(node, name):
    return node.get(ANDROID + name, node.get(name, ""))


def _actions(node):
    return {_attr(a, "name") for a in node.findall("intent-filter/action")}


def profile(root):
    """Declared capabilities: {"accessibility": [...services], "stack": {key: evidence}}."""
    permissions = {
        _attr(p, "name") for p in root.findall("uses-permission") + root.findall("uses-permission-sdk-23")
    }
    app = root.find("application")
    services = app.findall("service") if app is not None else []
    receivers = app.findall("receiver") if app is not None else []
    accessibility = [
        _attr(s, "name")
        for s in services
        if _attr(s, "permission") == P + "BIND_ACCESSIBILITY_SERVICE"
        or "android.accessibilityservice.AccessibilityService" in _actions(s)
    ]
    stack = {}
    for key, (_label, wanted) in STACK.items():
        hit = sorted(wanted & permissions)
        if hit:
            stack[key] = hit
    admins = [
        _attr(r, "name")
        for r in receivers
        if _attr(r, "permission") == P + "BIND_DEVICE_ADMIN"
        or "android.app.action.DEVICE_ADMIN_ENABLED" in _actions(r)
    ]
    if admins:
        stack["device_admin"] = admins[:3]
    return {"accessibility": accessibility[:5], "stack": stack}


def findings(root):
    caps = profile(root)
    count = len(caps["stack"])
    if not caps["accessibility"] or count < REVIEW:
        return [], caps
    high = count >= HIGH
    labels = [STACK[k][0] for k in STACK if k in caps["stack"]]
    return [
        {
            "id": "android.remote_control_stack",
            "title": (
                "Accessibility control combined with "
                + str(count)
                + " device-control capabilities (banking-trojan/RAT pattern)"
            ),
            "points": 75 if high else 50,
            "origin": "Manifest capability correlation",
            "evidence": [
                {"capability": "Accessibility service", "components": caps["accessibility"]},
                *({"capability": STACK[k][0], "declared": v} for k, v in caps["stack"].items()),
            ],
            "interpretation": (
                "The app declares an Accessibility service (it can read the screen and act for the user) "
                "together with: " + ", ".join(labels) + ". This stack is typical of Android banking "
                "trojans and remote-access tools and rare in benign apps. " + VALIDATION + " It shows "
                "declared capability, not observed behaviour; remote-support, parental-control and "
                "device-management apps can declare it legitimately."
            ),
        }
    ], caps
