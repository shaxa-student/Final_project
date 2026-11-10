"""Loaded payment-to-unlock resources plus background file encryption capabilities.

Resource text is untrusted data. It is never executed, fetched, or sent to a model.
"""

import re

from androguard.core.axml import AXMLPrinter

from services.analysis.apk_archive import read_member

ANDROID_TEXT = "{http://schemas.android.com/apk/res/android}text"


def loaded_layouts(resources, archive, nodes):
    result: dict[int, list] = {}
    warnings: list[str] = []
    ids = {s["resource_id"] for n in nodes.values() for s in n["sites"] if s.get("tag") == "layout_load"}
    if len(ids) > 128:
        warnings.append("Loaded layout resource inspection budget reached")
    if not ids or not resources:
        return result, warnings
    strings = resources.get_resolved_strings()
    inspected_bytes = 0
    inspected_layouts = 0
    for rid in sorted(ids)[:128]:
        try:
            configs = resources.get_resolved_res_configs(rid)
            if len(configs) > 16:
                warnings.append("Loaded layout configuration budget reached")
            for _, member in configs[:16]:
                if (
                    not isinstance(member, str)
                    or not member.startswith("res/layout")
                    or member not in archive.namelist()
                ):
                    continue
                info = archive.getinfo(member)
                if info.file_size > 262144:
                    warnings.append("Loaded layout XML byte budget reached")
                    continue
                inspected_bytes += info.file_size
                inspected_layouts += 1
                if inspected_bytes > 2 * 1024 * 1024 or inspected_layouts > 128:
                    warnings.append("Loaded layout aggregate byte/count budget reached")
                    return result, warnings
                root = AXMLPrinter(read_member(archive, info)).get_xml_obj()
                if root is None:
                    continue
                references, literal = [], []
                for node in root.iter():
                    value = node.get(ANDROID_TEXT, "")
                    if re.fullmatch(r"@[0-9a-fA-F]{8}", value):
                        references.append(int(value[1:], 16))
                    elif value and not value.startswith("@"):
                        literal.append(value)
                texts = []
                for locales in strings.values():
                    for locale, resolved in locales.items():
                        values = literal + [
                            resolved[x] for x in references if isinstance(resolved.get(x), str)
                        ]
                        joined = " ".join(values)
                        if len(joined) > 16000:
                            warnings.append("Loaded layout text byte budget reached")
                            continue
                        if joined:
                            texts.append({"locale": locale, "text": joined, "string_ids": references})
                if len(texts) > 64:
                    warnings.append("Loaded layout locale budget reached")
                result.setdefault(rid, []).append({"member": member, "texts": texts[:64]})
        except Exception as exc:
            warnings.append("Loaded layout inspection failed: " + type(exc).__name__)
    return result, warnings


def payment_lock(text):
    text = re.sub(r"\s+", " ", text)
    # Two explicit language subsets; no family names, payment accounts, exact
    # ransom wording, phone numbers or URLs participate.
    locked = re.search(
        r"(?:\b(?:device|phone|files?|data)\b.{0,55}\b(?:locked|encrypted)\b|\bтелефон\w*\s+блокирован\w*)",
        text,
        re.I,
    )
    # Payment demand near an unlock/decrypt promise. "fine" only counts as a noun
    # ("the fine", "fine of/is"), so ordinary adjective use ("works fine") cannot match.
    release = r"\b(?:unlock|unblock|decrypt|recover|restore)\w*"
    demand = r"\b(?:pay|payment|ransom|vouchers?)\b|\b(?:the|a|your)\s+fine\b|\bfine\s+(?:of|is|amount)\b"
    payment = re.search(
        rf"(?:{release}.{{0,100}}(?:{demand})|(?:{demand}).{{0,100}}{release}|\bразблокиров\w*.{{0,100}}\bоплат\w*)",
        text,
        re.I,
    )
    amount = re.search(r"(?:[$€£]\s*\d+|\d+\s*(?:руб\.?|USD|EUR|BTC|bitcoin|dollars?))", text, re.I)
    return (
        {"locked": locked[0], "payment": payment[0], "amount": amount[0]}
        if locked and payment and amount
        else None
    )


def activity_screens(nodes, layouts, inherits):
    """Layouts the framework loads into each Activity, from any method of the app.

    A screen counts when setContentView(int) is invoked on an Activity subclass
    (from onCreate, a click listener or another callback) and the app does not
    override setContentView. Screens are grouped per Activity so a lock claim and
    a payment demand shown on successive screens of the same Activity are
    evaluated together, as a user would see them.
    """
    screens: dict[str, list] = {}
    for node in nodes.values():
        for site in node["sites"]:
            if site.get("tag") != "layout_load":
                continue
            receiver = "L" + site["api"].split(", L")[-1].split(";", 1)[0] + ";"
            # Calling the inherited framework method from inside the Activity names
            # android.app.Activity as the receiver; the screen then belongs to the caller.
            activity = node["owner"] if receiver == "Landroid/app/Activity;" else receiver
            if not inherits(activity, "Landroid/app/Activity;"):
                continue
            if activity + "setContentView(I)V" in nodes:
                continue  # An app override is not necessarily the framework UI loader.
            for layout in layouts.get(site["resource_id"], []):
                screens.setdefault(activity, []).append((node["location"], site, layout))
    return screens


def correlate(nodes, layouts, path, inherits):
    views = []
    for activity, loaded in activity_screens(nodes, layouts, inherits).items():
        by_locale: dict[str, list] = {}
        for method, site, layout in loaded:
            for text in layout["texts"]:
                by_locale.setdefault(text["locale"], []).append((method, site, layout, text))
        for locale, parts in by_locale.items():
            # Single screens first (strongest attribution), then the Activity's screens combined.
            candidates = [[p] for p in parts] + ([parts] if len(parts) > 1 else [])
            for group in candidates:
                threat = payment_lock(" ".join(p[3]["text"] for p in group))
                if threat:
                    views.append(
                        {
                            "activity": activity,
                            "locale": locale,
                            "screens": [
                                {
                                    "method": p[0],
                                    "load_site": p[1],
                                    "layout": p[2]["member"],
                                    "string_ids": p[3]["string_ids"],
                                }
                                for p in group[:6]
                            ],
                            "combined_screens": len(group) > 1,
                            "threat_excerpt": threat,
                        }
                    )
                    break
    if not views:
        return []
    encryptors = {
        n
        for n, row in nodes.items()
        if {"cipher_encrypt_init", "cipher_stream_write", "file_input_read"} <= set(row["tags"])
    }
    roots = [
        n
        for n, row in nodes.items()
        if n.endswith(";onCreate()V") and inherits(row["owner"], "Landroid/app/Service;")
    ]
    paths = []
    for root in roots[:32]:
        encrypt = path(root, "cipher_encrypt_init")
        if not encrypt or encrypt["sink"] not in encryptors:
            continue
        delete, shared, listing = (
            path(root, tag) for tag in ["file_delete", "shared_storage_root", "file_enumeration"]
        )
        if delete and shared and listing:
            paths.append(
                {
                    "service": nodes[root]["location"],
                    "encryption": encrypt,
                    "file_deletion": delete,
                    "shared_storage": shared,
                    "file_enumeration": listing,
                }
            )
    if not paths:
        return []
    return [
        {
            "id": "android.loaded_ransom_file_encryption",
            "title": "A loaded payment-to-unlock screen accompanies background file encryption and deletion",
            "points": 75,
            "origin": "Android loaded-resource and scheduled file-operation correlation",
            "evidence": [{"loaded_payment_screens": views[:3], "background_file_paths": paths[:2]}],
            "interpretation": "An Activity loads one or more framework layouts (from onCreate or a later callback) whose resolved text in a recorded locale, alone or across that Activity's screens, claims locked/encrypted content and demands payment to unlock it. A Service onCreate call path, including concrete scheduled Runnables, reaches shared-storage enumeration, file reads, Cipher encryption mode, encrypted-stream writes and file deletion. This is a high-risk ransomware capability combination, not proof that the same file is encrypted and deleted, that the relevant locale is shown, or that any operation executed. Demonstration and legitimate encryption software need contextual review; ordinary encryption, dormant ransom text or a payment screen alone do not qualify.",
        }
    ]
