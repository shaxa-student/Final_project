"""Plain-language explanation of a result for ordinary users.

The technical evidence is turned into a short, connected explanation a non-specialist can act
on:

    headline  - the verdict in one sentence ("This app is dangerous. Do not install it.")
    reasons   - up to four "why" sentences, each about what the app can do *to you*
    meaning   - one sentence that ties the reasons together ("Together, this is how apps that
                steal money from bank cards work.")
    advice    - what to do now, fitted to the danger that was found

Every sentence is a fixed template filled with values, so it can be shown in Uzbek, Russian or
English without machine translation, and it never claims more than the evidence shows:
permissions and code are described as what the app *can* do, only sandbox results as what it
*did*. The local model chooses and orders the reasons (services/ai/automatic.py); it never
writes the wording itself. Templates avoid analyst vocabulary (APK, C2, DEX, heuristics,
static analysis, trojan, ...): tests/unit/test_explain.py enforces this.
"""

import re

from services.ai.automatic import items, part

DISGUISE = re.compile(r"\.(jpe?g|png|gif|pdf|docx?|xlsx?|mp4|mp3|txt|zip|rar)\.apk$", re.I)

HEADLINES = {
    "quarantine": "This app is dangerous. Do not install it.",
    "review": "This app shows suspicious signs. Install it only if you trust where it came from.",
    "inconclusive": "There is not enough information for a reliable conclusion.",
    "no_detection": "No serious danger signs were found, but this is not a full guarantee.",
}
# Reason heading shown above the list, so a calm result does not read like an accusation.
REASONS_TITLE = {
    "quarantine": "Why it is dangerous",
    "review": "What we found",
    "inconclusive": "What we found",
    "no_detection": "What we checked",
}
ADVICE = {
    "quarantine_money": "Delete the file and do not open it. If you already installed it: turn off the internet, uninstall the app, block your bank card through the bank and change your passwords.",
    "quarantine": "Delete the file and do not open it. If you already installed it, uninstall the app and change the passwords you used on this phone.",
    "review": "Install apps only from Google Play or the official website of the developer. If you are not sure, do not install this file.",
    "inconclusive": "Do not install the file until it has been checked again or you have confirmed its source.",
    "no_detection": "Still install apps only from trusted sources, and do not allow access to your SMS, contacts or screen unless the app really needs it.",
}

# (id, severity, template, permission names). Severity orders reasons when the model does not
# choose; higher is more dangerous for an ordinary user.
PERMISSION_FACTS = [
    (
        "reads_sms",
        80,
        "It can read your SMS messages, including confirmation codes sent by your bank.",
        {"READ_SMS", "RECEIVE_SMS"},
    ),
    ("sends_sms", 70, "It can send SMS messages from your number, including to paid numbers.", {"SEND_SMS"}),
    (
        "overlay",
        65,
        "It can show fake windows on top of other apps to ask for your login and password.",
        {"SYSTEM_ALERT_WINDOW"},
    ),
    (
        "installs_apps",
        60,
        "It can download and install other apps on your phone.",
        {"REQUEST_INSTALL_PACKAGES"},
    ),
]
# Personal data that is common in ordinary apps: merged into one sentence instead of a list of
# separate alarms. (id, list item, permission names)
PRIVACY_ITEMS = [
    ("contacts", "your contacts", {"READ_CONTACTS"}),
    ("call_log", "your call history", {"READ_CALL_LOG", "PROCESS_OUTGOING_CALLS"}),
    ("microphone", "the microphone", {"RECORD_AUDIO"}),
    ("camera", "the camera", {"CAMERA"}),
    ("location", "your location", {"ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"}),
]
# Permissions whose absence is worth telling the user about on a calm result.
SENSITIVE = {
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
    "READ_CONTACTS",
    "READ_CALL_LOG",
    "RECORD_AUDIO",
}
CHANNEL_SERVICE = {"telegram_bot_token": "Telegram", "discord_webhook": "Discord"}

# Behaviour rules found in the code (services/analysis/*) -> (reason id, severity, sentence).
# Several rules can map to one reason id; the first sentence wins. Rules not listed here are
# covered by one general sentence, so a high score is never left without a reason.
SURVEILLANCE = "It can collect your personal data in the background and hide parts of itself from you."
BEHAVIOUR = {
    "android.loaded_ransom_file_encryption": (
        "ransom_screen",
        93,
        "It contains a screen that demands payment to unlock the phone, together with code that encrypts and deletes files.",
    ),
    "android.webview_private_data_extortion": (
        "extortion",
        90,
        "It shows a page that threatens you and demands money, and it can collect your personal data.",
    ),
    "android.sms_device_takeover": (
        "sms_takeover",
        92,
        "A stranger can send it an SMS that makes it change your phone's password and lock the screen.",
    ),
    "android.push_clipboard_credential_upload": (
        "credential_theft",
        85,
        "It can collect your passwords and the text you copy, and send them to the internet.",
    ),
    "android.embedded_payload_risk": (
        "hidden_app",
        85,
        "It hides another app inside itself, and that hidden app also looks harmful.",
    ),
    "android.background_surveillance_controls": (
        "surveillance",
        82,
        "It can work secretly in the background: read your messages, record sound, send SMS and connect to the internet.",
    ),
    "android.concealed_background_surveillance": ("surveillance", 82, SURVEILLANCE),
    "android.concealed_private_collection": ("surveillance", 82, SURVEILLANCE),
    "android.background_multisource_collection": ("surveillance", 82, SURVEILLANCE),
    "android.concealed_ad_touch_injection": (
        "ad_fraud",
        70,
        "It can secretly press on advertisements for you and hide itself.",
    ),
    "android.decrypted_execution": (
        "hidden_code",
        62,
        "It hides part of its code and unpacks it only when it runs, a trick harmful apps use to avoid checks.",
    ),
    "script.download_execute": (
        "downloads_code",
        65,
        "It contains a script that downloads and runs code from the internet.",
    ),
    "script.decoded_eval": (
        "downloads_code",
        65,
        "It contains hidden script code that unpacks itself and runs.",
    ),
}
GENERAL_BEHAVIOUR = ("suspicious_code", 72, "Our checks found code that works the way harmful apps do.")
# Findings that already have their own sentence elsewhere in facts().
OWN_SENTENCE = {
    "android.malformed_archive",
    "android.remote_control_stack",
    "android.network_accessibility_control",
    "android.accessibility_network_control",
}

# Reasons that show the app is after money; they decide the advice and the "meaning" sentence.
MONEY = {
    "reads_sms",
    "notifications",
    "overlay",
    "remote_control",
    "accessibility",
    "nfc_card",
    "credential_theft",
    "sms_takeover",
}
SENDS_DATA = {"attacker_server", "exfil_channel", "contacted"}
# (required ids, any-of ids, sentence). The first matching pattern wins; only used for
# "quarantine" and "review", where the reasons describe danger.
MEANINGS = [
    (
        set(),
        {"ransomware", "ransom_screen", "extortion"},
        "Together, this is how ransom programs work: they lock or destroy your files and then demand money.",
    ),
    (
        {"reads_sms"},
        {"overlay", "remote_control", "accessibility", "notifications"},
        "Together, this is how apps that steal money from bank cards work: they get your bank codes and passwords and use them without you knowing.",
    ),
    (
        set(),
        {"remote_control"},
        "Together, this means a stranger could control your phone remotely, including your banking apps.",
    ),
    (
        set(),
        {"surveillance", "credential_theft"},
        "Together, this is how spy apps work: they collect your personal data and send it to someone else.",
    ),
    (
        {"privacy"},
        SENDS_DATA,
        "Together, this is how spy apps work: they collect your personal data and send it to someone else.",
    ),
    (
        set(),
        {"exfil_channel", "attacker_server"},
        "Together, this means the app is prepared to send information from your phone to the people who made it.",
    ),
    (
        {"sends_sms"},
        set(),
        "Apps like this can secretly send paid SMS messages and take money from your phone balance.",
    ),
    (
        {"installs_apps"},
        {"malformed", "ai_model", "disguised_name"},
        "Apps like this are often used to quietly install other harmful apps on the phone.",
    ),
    (
        set(),
        {"antivirus", "known_hash"},
        "This means the app is already known to security specialists as a harmful program.",
    ),
    (
        set(),
        {"disguised_name", "malformed"},
        "An honest app has no reason to hide what it is, so this is a strong warning sign.",
    ),
    (
        set(),
        {"hidden_app", "hidden_code", "downloads_code", "suspicious_code"},
        "Honest apps rarely hide their code like this, so this is a serious warning sign.",
    ),
]
GAPS = "Some of our checks could not be finished, so this result is less certain."
# For "review" (suspicious, not confirmed): the same abilities are also used by honest apps
# such as remote-help or parental-control tools, and the explanation says so.
REVIEW_MEANING = "Harmful apps use the same abilities, but some honest apps need them too. Check who made this app before you install it."


def _permissions(android):
    return {p.rsplit(".", 1)[-1] for p in (android.get("manifest") or {}).get("permissions", [])}


def _component_permissions(android):
    return {
        str(c.get("permission", "")).rsplit(".", 1)[-1]
        for c in (android.get("manifest") or {}).get("components", [])
    }


def facts(android, heuristics, antivirus, runtime, intel, filename, runtime_findings=None):
    """Candidate danger reasons: [{"id", "severity", "parts"}], strongest first."""
    out = []

    def add(fid, severity, template, **values):
        out.append({"id": fid, "severity": severity, "parts": [part(template, **values)]})

    android = android or {}
    if filename and DISGUISE.search(filename):
        add(
            "disguised_name",
            90,
            "The file name pretends to be a picture or document ({name}), but it is an Android app. Scammers use this trick in Telegram.",
            name=filename,
        )
    detections = (antivirus or {}).get("detections") or []
    if detections:
        # The engine's label (e.g. Andr.Malware.Agent-123) means nothing to ordinary users; it
        # stays in the technical details.
        add("antivirus", 95, "The antivirus recognised it as a known harmful program.")
    if (android.get("known_malware") or {}).get("match"):
        add("known_hash", 95, "This exact file is listed in an international database of harmful apps.")
    finding_ids = {f.get("id") for f in (heuristics or {}).get("findings", [])} | {
        f.get("id") for f in android.get("behavior_findings", [])
    }
    if "android.malformed_archive" in finding_ids:
        add(
            "malformed",
            85,
            "The app file was deliberately damaged so that antivirus and checking programs cannot read it.",
        )
    if (android.get("learned_classifier") or {}).get("detected"):
        add("ai_model", 75, "Our AI model found that the app's code is very similar to known harmful apps.")
    behaviour: dict[str, tuple[int, str]] = {}
    for rule in sorted(finding_ids - OWN_SENTENCE - {None}):
        fid, severity, template = BEHAVIOUR.get(rule, GENERAL_BEHAVIOUR)
        behaviour.setdefault(fid, (severity, template))
    for fid, (severity, template) in behaviour.items():
        add(fid, severity, template)
    components = _component_permissions(android)
    if (
        "android.remote_control_stack" in finding_ids
        or "android.network_accessibility_control" in finding_ids
        or "android.accessibility_network_control" in finding_ids
    ):
        add(
            "remote_control",
            92,
            "It can take control of your phone: see everything on the screen and press buttons for you. Thieves use this to move money out of bank accounts.",
        )
    elif "BIND_ACCESSIBILITY_SERVICE" in components:
        add("accessibility", 80, "It asks for special access that lets it see the screen and act for you.")
    if "BIND_NFC_SERVICE" in components:
        add(
            "nfc_card",
            70,
            "It can act as a contactless bank card on your phone, a method used to pass card data to criminals.",
        )
    if "BIND_DEVICE_ADMIN" in components:
        add("device_admin", 70, "It can make itself hard to remove from the phone.")
    permissions = _permissions(android)
    for fid, severity, template, names in PERMISSION_FACTS:
        if names & permissions:
            add(fid, severity, template)
    if "BIND_NOTIFICATION_LISTENER_SERVICE" in components:
        add("notifications", 55, "It can read all your notifications, including messages and bank alerts.")
    privacy = [label for _, label, names in PRIVACY_ITEMS if names & permissions]
    if privacy:
        add("privacy", 40, "It can access {things}.", things=items(privacy, ", "))
    if runtime_findings and runtime_findings.get("findings"):
        add("ransomware", 100, "During our test it encrypted and deleted files, as ransom programs do.")
    servers = (intel or {}).get("servers", [])
    hot = [s for s in servers if s.get("ai_role") in {"attacker_server", "data_exfiltration"}]
    if hot:
        add(
            "attacker_server",
            88,
            "It contains the address of a server used by the attackers: {host}.",
            host=hot[0].get("host") or hot[0].get("value"),
        )
    tokens = [s for s in (intel or {}).get("secrets", []) if s.get("type") in CHANNEL_SERVICE]
    if tokens:
        add(
            "exfil_channel",
            90,
            "It contains a hidden {service} channel that can send stolen data to the attacker.",
            service=CHANNEL_SERVICE[tokens[0]["type"]],
        )
    observed = [s for s in servers if s.get("observed")]
    if observed and not hot:
        add(
            "contacted",
            50,
            "During our test it tried to connect to {host} on the internet.",
            host=observed[0].get("host") or observed[0].get("value"),
        )
    out.sort(key=lambda f: -f["severity"])
    return out


def reassurances(android, antivirus, runtime, runtime_findings=None, gaps=None):
    """Calm, true statements for results without strong danger signs (shown after any danger)."""
    out = []
    android = android or {}
    if (antivirus or {}).get("status") == "no_detection" and not (antivirus or {}).get("detections"):
        out.append(part("The antivirus did not recognise it as a known harmful program."))
    if android.get("manifest") and not (_permissions(android) & SENSITIVE):
        out.append(
            part("It does not ask for access to your SMS messages, contacts, call history or microphone.")
        )
    if runtime and not (runtime_findings or {}).get("findings"):
        seconds = (runtime.get("info") or {}).get("duration_seconds") or 0
        if seconds:
            out.append(
                part(
                    "We ran it on a separate test phone for {minutes} min and it did not damage or delete files there.",
                    minutes=max(1, round(seconds / 60)),
                )
            )
    if gaps:
        out.append(part(GAPS))
    return out


def _meaning(decision, ids):
    if decision not in {"quarantine", "review"}:
        return []
    if decision == "review":
        return [part(REVIEW_MEANING)] if ids else []
    for required, any_of, sentence in MEANINGS:
        if required <= ids and (not any_of or any_of & ids):
            return [part(sentence)]
    return []


def explanation(decision, candidates, chosen=None, limit=4, calm=None):
    """Headline, up to `limit` reasons, one connecting sentence and advice.

    Decisive facts (severity >= 90: antivirus, known file, disguised name, theft channel,
    observed ransomware, remote control) always lead; then the model's choice; then the rest
    by severity. For a calm verdict the reassurances fill the remaining places.
    """
    decision = decision if decision in HEADLINES else "inconclusive"
    by_id = {f["id"]: f for f in candidates}
    order = [f["id"] for f in candidates if f["severity"] >= 90]
    # The model may repeat an id; each reason is said once.
    order += [fid for fid in dict.fromkeys(chosen or []) if fid in by_id and fid not in order]
    for f in candidates:
        if f["id"] not in order:
            order.append(f["id"])
    if decision == "no_detection":
        # Only the clearly dangerous capabilities are worth a line on a calm result.
        order = [fid for fid in order if by_id[fid]["severity"] >= 60]
    order = order[:limit]
    reasons = [by_id[fid]["parts"] for fid in order]
    calm = [piece for piece in (calm or []) if piece["t"] != GAPS]
    if decision == "inconclusive":
        # The missing checks are the reason for this verdict, so they are said first.
        reasons = [[part(GAPS)]] + reasons[: limit - 1]
    if decision in {"no_detection", "inconclusive"} or not reasons:
        reasons += [[piece] for piece in calm][: max(0, limit - len(reasons))]
    ids = set(order)
    advice = "quarantine_money" if decision == "quarantine" and ids & MONEY else decision
    return {
        "headline": [part(HEADLINES[decision])],
        "reasons_title": REASONS_TITLE[decision],
        "reasons": reasons,
        "reason_ids": order,
        "meaning": _meaning(decision, ids),
        "advice": [part(ADVICE[advice])],
        "chosen_by_model": bool(chosen),
    }
