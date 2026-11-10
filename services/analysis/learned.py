"""Bounded, signature-independent Android classification with explicit abstention.

Features reproduce the selected LAMDA semantic vocabulary from parsed manifest/DEX.
No APK code is executed. The local model is text, never a pickle or Python object.
"""

import hashlib
import json
import math
import re
from functools import lru_cache
from pathlib import Path

from apps.api.aegis.config import settings

ANDROID = "{http://schemas.android.com/apk/res/android}"
API = re.compile(r"(Landroid[^;\s]*);->([^\s(]+)\(")
SPECIAL = {
    "getExternalStorageDirectory",
    "getSimCountryIso",
    "execHttpRequest",
    "sendTextMessage",
    "getSubscriberId",
    "getDeviceId",
    "getPackageInfo",
    "getSystemService",
    "getWifiState",
    "setWifiEnabled",
    "setWifiDisabled",
    "Cipher",
}
# Preserve the source corpus's case conventions, including HttpURLconnection.
OTHER = (
    "Ljava/net/HttpURLconnection;->setRequestMethod(Ljava/lang/String;)",
    "Ljava/net/HttpURLconnection",
    "Lorg/apache/http/client/methods/HttpPost",
    "Landroid/telephony/SmsMessage;->getMessageBody",
    "Ljava/io/IOException;->printStackTrace",
    "Ljava/lang/Runtime;->exec",
)
PREFIXES = (
    "RequestedPermissionList_",
    "HardwareComponentsList_",
    "IntentFilterList_",
    "UsedPermissionsList_",
    "RestrictedApiList_",
    "SuspiciousApiList_",
    "ActivityList_",
    "ServiceList_",
    "BroadcastReceiverList_",
    "URLDomainList_",
)
URL = re.compile(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?=[/:\s]|$)")


def attribute(node, name):
    # Recovered unqualified AXML attributes remain a coverage warning in the
    # Android stage, even when available to the statistical classifier.
    return node.get(ANDROID + name, node.get(name))


def read_bounded(path, limit):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("Missing, linked or oversized learned model artifact")
    return path.read_bytes()


@lru_cache(maxsize=2)
def load_bundle(folder: Path):
    import lightgbm

    manifest = json.loads(read_bounded(folder / "manifest.json", 512 * 1024))
    if manifest.get("schema") != "android-learned-model-1":
        raise ValueError("Unsupported learned model schema")
    features = manifest["features"]
    if (
        not isinstance(features, list)
        or not 1 <= len(features) <= 6000
        or len(set(features)) != len(features)
        or any(not isinstance(f, str) or not f.startswith(PREFIXES) for f in features)
        or not 0.01 <= manifest["threshold"] <= 0.999
    ):
        raise ValueError("Invalid learned model vocabulary or threshold")
    model_bytes = read_bounded(folder / "model.txt", 32 * 1024 * 1024)
    mapping_bytes = read_bounded(folder / "api-permissions.json", 5 * 1024 * 1024)
    for data, key in ((model_bytes, "model_sha256"), (mapping_bytes, "mapping_sha256")):
        if hashlib.sha256(data).hexdigest() != manifest[key]:
            raise ValueError("Learned model integrity check failed")
    mapping = json.loads(mapping_bytes)
    if (
        not isinstance(mapping, dict)
        or len(mapping) > 50000
        or any(not isinstance(k, str) or not isinstance(v, str) for k, v in mapping.items())
    ):
        raise ValueError("Invalid API permission mapping")
    model = lightgbm.Booster(model_str=model_bytes.decode("utf-8"))
    if model.num_feature() != len(features) or model.num_trees() > 2000:
        raise ValueError("Learned model dimensions exceed approved bounds")
    return manifest, mapping, model


class SemanticFeatures:
    def __init__(self, root, mapping):
        self.mapping = mapping
        self.features: set[str] = set()
        self.permissions = {
            attribute(node, "name") for node in root.iter("uses-permission") if attribute(node, "name")
        }
        self.features.update("RequestedPermissionList_" + p for p in self.permissions)
        for node in root.iter("uses-feature"):
            if name := attribute(node, "name"):
                self.features.add("HardwareComponentsList_" + name)
        for intent in root.iter("intent-filter"):
            for action in intent.iter("action"):
                if name := attribute(action, "name"):
                    self.features.add("IntentFilterList_" + name)
        for tag, prefix in (
            ("activity", "ActivityList_"),
            ("service", "ServiceList_"),
            ("receiver", "BroadcastReceiverList_"),
        ):
            for node in root.iter(tag):
                if name := attribute(node, "name"):
                    self.features.add(prefix + name)
        self.invocations = 0

    def literal(self, value):
        if not isinstance(value, str) or len(value) > 65536 or "http" not in value:
            return
        from services.analysis.extract import DOMAIN_SUFFIX

        # Reproduce the corpus's quoted Smali literal boundary convention.
        for match in URL.finditer('"' + value + '"'):
            domain = match[1]
            if DOMAIN_SUFFIX(domain).suffix and len(self.features) < 20000:
                self.features.add("URLDomainList_" + domain)

    def instruction(self, op, text):
        for literal in ("system/bin/su", "android/os/Exec"):
            if literal in text:
                self.features.add("SuspiciousApiList_" + literal)
        if not op.startswith("invoke-"):
            return
        self.invocations += 1
        for literal in OTHER:
            if literal in text:
                self.features.add("SuspiciousApiList_" + literal)
        for match in API.finditer(text):
            cls, method = match.groups()
            if method in SPECIAL:
                self.features.add(f"SuspiciousApiList_{cls}.{method}")
            normalized = cls.replace("/", ".").replace("Landroid", "android")
            permission = self.mapping.get((normalized + "." + method).lower())
            if permission:
                if permission in self.permissions:
                    self.features.add("UsedPermissionsList_" + permission)
                else:
                    self.features.add(f"RestrictedApiList_{normalized}.{method}")


def unavailable(reason):
    return {
        "status": "unavailable",
        "detected": False,
        "raw_score": None,
        "coverage_warnings": ["Learned Android classifier unavailable: " + reason],
        "interpretation": "No model verdict is available; this cannot clear an APK.",
    }


def status():
    try:
        manifest, _, _ = load_bundle(settings().android_model_root)
        return {
            "available": True,
            "version": manifest["version"],
            "model_sha256": manifest["model_sha256"],
            "training_end_year": manifest["training_end_year"],
            "product_accuracy_validated": False,
        }
    except Exception as exc:
        return {"available": False, "diagnostic": type(exc).__name__ + ": " + str(exc)[:180]}


def classify(features, dex_count, inspection_incomplete=False, folder=None):
    """Learned signal. With an explicit folder: that single model. Otherwise every configured
    model scores the same features and an alert from any of them raises the signal; the result
    reports the deciding model's score/threshold/explanations plus a per-model breakdown."""
    if folder is not None:
        return classify_one(features, dex_count, inspection_incomplete, folder)
    roots = [settings().android_model_root] + [
        root for root in settings().android_model_extra_roots if Path(root).is_dir()
    ]
    results = [classify_one(features, dex_count, inspection_incomplete, root) for root in roots]
    if len(results) == 1:
        return results[0]
    usable = [r for r in results if r["status"] in {"completed", "limited"}]
    if not usable:
        return results[0]
    alerting = [r for r in usable if r["detected"]]
    # Deciding model: the alerting one furthest above its threshold, else the primary/first usable.
    decider = max(alerting, key=lambda r: r["raw_score"] / r["threshold"]) if alerting else usable[0]
    combined = dict(decider)
    combined["detected"] = bool(alerting)
    combined["verdict"] = "elevated" if alerting else decider["verdict"]
    combined["decision_rule"] = "alert if any model alerts"
    combined["models"] = [
        {
            key: r.get(key)
            for key in (
                "model_version",
                "model_sha256",
                "training_end_year",
                "raw_score",
                "threshold",
                "detected",
                "status",
            )
        }
        for r in results
    ]
    combined["training_end_year"] = max(r.get("training_end_year") or 0 for r in usable)
    combined["coverage_warnings"] = list(
        dict.fromkeys(w for r in results for w in r.get("coverage_warnings", []))
    )
    return combined


def classify_one(features, dex_count, inspection_incomplete=False, folder=None):
    try:
        import numpy as np

        manifest, _, model = load_bundle(folder or settings().android_model_root)
        if not dex_count or not features.invocations:
            return unavailable("No usable DEX invocation features; model abstained")
        row = np.array([[float(f in features.features) for f in manifest["features"]]])
        active = int(row.sum())
        if active < 3:
            return unavailable("Too few recognized semantic features; model abstained")
        value = float(model.predict(row, num_threads=1)[0])
        if not math.isfinite(value) or not 0 <= value <= 1:
            raise ValueError("Invalid learned model output")
        detected = value >= manifest["threshold"]
        contributions = model.predict(row, pred_contrib=True, num_threads=1)[0][:-1]
        order = sorted(range(len(contributions)), key=lambda i: abs(contributions[i]), reverse=True)[:8]
        reasons = [
            {
                "feature": manifest["features"][i],
                "present": bool(row[0, i]),
                "effect": "increases" if contributions[i] > 0 else "decreases",
                "log_odds_contribution": round(float(contributions[i]), 5),
            }
            for i in order
        ]
        warnings = []
        if inspection_incomplete:
            warnings.append(
                "Learned classification used incomplete DEX inspection; hidden code remains unassessed"
            )
        return {
            "status": "limited" if warnings else "completed",
            "detected": detected,
            "raw_score": round(value, 6),
            "threshold": manifest["threshold"],
            "model_version": manifest["version"],
            "model_sha256": manifest["model_sha256"],
            "training_end_year": manifest["training_end_year"],
            "feature_count": len(manifest["features"]),
            "feature_profile": manifest.get("feature_profile", "semantic"),
            "active_features": active,
            "api_invocations_inspected": features.invocations,
            "verdict": "elevated" if detected else "inconclusive" if warnings else "below_threshold",
            "explanations": reasons,
            "coverage_warnings": warnings,
            "interpretation": (
                "Statistical similarity to malware-labelled APKs, independent of signatures and hashes. "
                f"Training ends in {manifest['training_end_year']}; recent-malware performance is not established. "
                "The uncalibrated model score is not a malware probability, observed behavior or safety certificate."
            ),
            "limitations": manifest["limitations"],
        }
    except Exception as exc:
        return unavailable(type(exc).__name__ + ": " + str(exc)[:180])
