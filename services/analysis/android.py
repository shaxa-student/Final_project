"""Bounded APK/DEX inspection. No installation, execution, DNS or endpoint requests."""

import base64
import binascii
import hashlib
import json
import re
import sys
import tempfile
import zipfile
from pathlib import Path

from loguru import logger

from apps.api.aegis.config import settings
from services.analysis.apk_archive import open_member, read_member
from services.analysis.concealment import entropy, method_signals, review
from services.analysis.extract import extract_indicators
from services.analysis.heuristics import analyze as inspect_patterns
from services.analysis.heuristics import text_value
from services.analysis.reverse import retain_window

logger.disable("androguard")
ANDROID = "{http://schemas.android.com/apk/res/android}"
MAX_MEMBER = 32 * 1024 * 1024
# Malware pads AndroidManifest.xml (tens of MB of junk) to break parsers; the real XML is small
# and parses quickly, so the manifest alone gets a larger bound (still within the total budget).
MAX_MANIFEST = 128 * 1024 * 1024
MAX_STRINGS = 300000
MAX_METHODS = 150000
MAX_INDICATORS = 5000


def asset_patterns(data, member):
    """Reuse the independent detector without executing or extracting archive paths."""
    with tempfile.TemporaryDirectory(prefix="aegis-apk-asset-") as folder:
        path = Path(folder) / "content"
        path.write_bytes(data)
        result = inspect_patterns(path, {})
    for row in result["findings"]:
        row["origin"] = row["origin"].replace("uploaded file", member, 1)
    result["coverage_warnings"] = [member + ": " + warning for warning in result["coverage_warnings"]]
    return result


def is_apk(path):
    """An installable Android app: an APK, or a split-APK bundle (.apks/.apkm/.xapk)."""
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                if "AndroidManifest.xml" in archive.namelist():
                    return True
            from services.analysis.apk_bundle import is_bundle

            return is_bundle(path)
    except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError):
        pass  # deliberately malformed archives: read names from the central directory instead
    from services.analysis.apk_repair import central_names

    return "AndroidManifest.xml" in central_names(path)


def network_layers(value):
    """Decode bounded literals, retaining transformations rather than claiming runtime values."""
    yield value, []
    normalized = re.sub(
        r"(?i)hxxps?://", lambda m: "https://" if m[0].lower().startswith("hxxps") else "http://", value
    )
    normalized = normalized.replace("[.]", ".").replace("(.)", ".").replace("\\/", "/")
    if normalized != value:
        yield normalized, ["defanged/escaped literal normalization"]
    current = value
    for depth in range(2):
        if not 16 <= len(current) <= 65536 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", current):
            break
        try:
            data = base64.b64decode(current, validate=True)
            encoding = "utf-16le" if len(data) > 4 and data[1::2].count(0) > len(data) // 6 else "utf-8"
            current = data.decode(encoding)
            if not current or sum(c.isprintable() or c.isspace() for c in current) / len(current) < 0.95:
                break
        except (ValueError, UnicodeError, binascii.Error):
            break
        yield current, [f"Base64 layer {depth + 1} → {encoding}"]


def manifest_details(root, resources=None):
    resolutions = []
    unqualified = set()

    def attr(node, key, default=None):
        if ANDROID + key in node.attrib:
            value = node.get(ANDROID + key)
        elif key in node.attrib:
            unqualified.add(key)
            value = node.get(key)
        else:
            return default
        if (
            resources is not None
            and key in {"exported", "enabled", "debuggable", "allowBackup", "usesCleartextTraffic"}
            and re.fullmatch(r"@[0-9a-fA-F]{8}", value or "")
        ):
            try:
                configs = resources.get_resolved_res_configs(int(value[1:], 16))
                values = {v for _, v in configs if isinstance(v, str)}
                # Every configuration must agree; never choose only the default
                # when a version/device-specific configuration changes exposure.
                if (
                    configs
                    and len(values) == 1
                    and len(configs) <= 128
                    and all(isinstance(v, str) for _, v in configs)
                    and values <= {"true", "false"}
                ):
                    resolved = next(iter(values))
                    record = {
                        "attribute": key,
                        "resource": value,
                        "value": resolved,
                        "configurations": len(configs),
                    }
                    if record not in resolutions:
                        resolutions.append(record)
                    return resolved
            except Exception:
                pass  # Preserve the original value and its unresolved warning.
        return value

    warnings, findings, components = [], [], []
    package = root.get("package", "")
    sdk = root.find("uses-sdk")
    target_raw = attr(sdk, "targetSdkVersion", attr(sdk, "minSdkVersion", "1")) if sdk is not None else "1"
    try:
        target = int(target_raw)
    except (ValueError, TypeError):
        target = None
        warnings.append("Unresolved target SDK; component defaults cannot be fully assessed")
    app = root.find("application")
    if app is None:
        raise ValueError("Android manifest has no application element")
    permissions = sorted(
        {
            attr(p, "name")
            for p in root.findall("uses-permission") + root.findall("uses-permission-sdk-23")
            if attr(p, "name")
        }
    )

    def finding(identifier, title, severity, location, detail):
        findings.append(
            {
                "id": identifier,
                "title": title,
                "severity": severity,
                "location": location,
                "detail": detail,
                "category": "security_configuration",
            }
        )

    debuggable = attr(app, "debuggable", "false")
    if debuggable == "true":
        finding(
            "android.debuggable",
            "Application is debuggable",
            "medium",
            "AndroidManifest.xml / application",
            "A production build should disable debugging. This is a security setting, not malware attribution.",
        )
    elif debuggable not in {"false", "true"}:
        warnings.append("Resource-valued debuggable attribute was not resolved")
    backup = attr(app, "allowBackup", "true")
    cleartext = attr(
        app,
        "usesCleartextTraffic",
        "true" if target is not None and target < 28 else "false" if target else "unresolved",
    )
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for node in app.findall(tag):
            name = attr(node, "name", "")
            if not name:
                warnings.append("Component name could not be resolved: " + tag)
                continue
            if name.startswith("."):
                name = package + name
            elif "." not in name:
                name = package + "." + name
            raw = attr(node, "exported")
            filters = bool(node.findall("intent-filter"))
            exported = (
                raw == "true"
                if raw in {"true", "false"}
                else (
                    target < 17
                    if tag == "provider" and target is not None
                    else filters
                    if tag != "provider"
                    else None
                )
            )
            if raw is not None and raw not in {"true", "false"}:
                exported = None
                warnings.append("Unresolved exported attribute: " + name)
            if raw is None and tag != "provider" and filters and target is not None and target >= 31:
                exported = None
                warnings.append("Missing required explicit exported attribute: " + name)
            permission = attr(node, "permission", attr(app, "permission", ""))
            launcher = any(
                attr(c, "name") == "android.intent.category.LAUNCHER"
                for c in node.findall("intent-filter/category")
            )
            enabled = attr(app, "enabled", "true") != "false" and attr(node, "enabled", "true") != "false"
            read_permission = attr(node, "readPermission", permission)
            write_permission = attr(node, "writePermission", permission)
            protected = bool(permission) if tag != "provider" else bool(read_permission and write_permission)
            component = {
                "type": tag,
                "name": name,
                "exported": exported,
                "exported_explicit": node.get(ANDROID + "exported", node.get("exported")),
                "enabled": enabled,
                "permission": permission,
                "read_permission": read_permission if tag == "provider" else None,
                "write_permission": write_permission if tag == "provider" else None,
                "launcher": launcher,
            }
            components.append(component)
            if enabled and exported and not protected and not launcher:
                finding(
                    "android.exported_unprotected",
                    "Exported component lacks a manifest permission",
                    "medium",
                    "AndroidManifest.xml / " + name,
                    "Other apps can address this component. Code-level authorization and exploitability require review; export alone does not prove a vulnerability.",
                )
    if unqualified:
        warnings.append(
            "Non-namespaced manifest attributes recovered; Android runtime interpretation requires verification: "
            + ", ".join(sorted(unqualified))
        )
    return (
        {
            "package": package,
            "resource_resolutions": resolutions,
            "version_name": attr(root, "versionName"),
            "version_code": attr(root, "versionCode"),
            "min_sdk": attr(sdk, "minSdkVersion") if sdk is not None else None,
            "target_sdk": target,
            "debuggable": debuggable,
            "allow_backup": backup,
            "cleartext_traffic": cleartext,
            "network_security_config": attr(app, "networkSecurityConfig"),
            "permissions": permissions,
            "components": components,
        },
        findings,
        warnings,
    )


CAPABILITIES = {
    "SMS sending": ("Landroid/telephony/SmsManager;->send",),
    "Dynamic code loading": ("Ldalvik/system/DexClassLoader;->", "Ldalvik/system/InMemoryDexClassLoader;->"),
    "Command execution": ("Ljava/lang/Runtime;->exec", "Ljava/lang/ProcessBuilder;->start"),
    "WebView JavaScript bridge": ("Landroid/webkit/WebView;->addJavascriptInterface",),
    "WebView URL loading": ("Landroid/webkit/WebView;->loadUrl",),
    "Location access": ("Landroid/location/LocationManager;->",),
    "Device identifier access": (
        "Landroid/telephony/TelephonyManager;->getDeviceId",
        "Landroid/telephony/TelephonyManager;->getSubscriberId",
    ),
    "Microphone recording": (
        "Landroid/media/MediaRecorder;->start",
        "Landroid/media/AudioRecord;->startRecording",
    ),
    "Native library loading": ("Ljava/lang/System;->loadLibrary", "Ljava/lang/System;->load("),
    "Network requests": (
        "Ljava/net/URL;->openConnection",
        "Ljava/net/HttpURLConnection;->",
        "Lorg/apache/http/client/HttpClient;->execute",
        "Lorg/apache/http/impl/client/DefaultHttpClient;->execute",
        "Lokhttp3/Call;->execute",
    ),
}


def code_findings(method, instructions, interfaces):
    """Narrow observable patterns; no permission/string-only malware verdicts."""
    names = [i.get_name() for _, i in instructions if i.get_name() != "nop"]
    findings = []
    if (
        method.get_name() == "checkServerTrusted"
        and "Ljavax/net/ssl/X509TrustManager;" in interfaces
        and names == ["return-void"]
    ):
        findings.append(
            (
                "android.empty_trust_manager",
                "Certificate trust check returns without validation",
                "high",
                "Empty X509TrustManager.checkServerTrusted implementation; use/reachability is not established.",
            )
        )
    calls = [i.get_output() for _, i in instructions if i.get_name().startswith("invoke")]
    literals = [i.get_output() for _, i in instructions if i.get_name().startswith("const-string")]
    if any("Ljavax/crypto/Cipher;->getInstance" in c for c in calls) and any(
        re.search(r'"(?:DES(?:ede)?(?:/[^\"]*)?|AES/ECB/[^\"]*)"', v) for v in literals
    ):
        findings.append(
            (
                "android.weak_cipher",
                "Method references a weak or ECB cipher configuration",
                "medium",
                "Cipher.getInstance and a DES/ECB algorithm literal occur in the same method. Argument data flow and runtime use require review.",
            )
        )
    return findings


def analyze(path: Path, *, _depth=0, _budget=None):
    from androguard.core.apk import APK
    from androguard.core.axml import AXMLPrinter
    from androguard.core.dex import DEX

    if _budget is None:
        _budget = {"bytes": 0, "packages": 0, "seen": set()}
    embedded_packages = []
    warnings: list[str] = []
    findings: list[dict] = []
    behavior_findings: list[dict] = []
    behavior_warnings: list[str] = []
    asset_bytes = 0
    asset_count = 0
    documents = {}
    loaded_views = {}
    concealment_methods: list[dict] = []
    reverse_windows: list[dict] = []
    from services.analysis.android_paths import BehaviorPaths

    behavior_paths = BehaviorPaths()
    asset_profiles = []
    capabilities: dict[str, list[dict]] = {}
    dex_records: list[dict] = []
    indicators: list[dict] = []
    retained: list[dict] = []
    seen: dict[tuple, dict] = {}
    counts = {"strings_inspected": 0, "methods_inspected": 0}
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if (
            len(members) > settings().max_apk_entries
            or sum(m.file_size for m in members) > settings().max_apk_expanded_bytes
        ):
            raise ValueError("APK entry/expansion budget exceeded")
        if len({m.filename for m in members}) != len(members):
            raise ValueError("Ambiguous duplicate APK members")
        for info in members:
            cap = MAX_MANIFEST if info.filename == "AndroidManifest.xml" else MAX_MEMBER
            if info.file_size > cap or info.file_size / max(1, info.compress_size) > 100:
                raise ValueError("APK member encryption/size/expansion budget exceeded: " + info.filename)
        false_encryption_members = []
        for info in members:
            if info.flag_bits & 1:
                read_member(archive, info)  # Full CRC verification before tolerating this metadata bit.
                false_encryption_members.append(info.filename)
        if "AndroidManifest.xml" not in archive.namelist():
            raise ValueError("Not an APK: missing AndroidManifest.xml")
        # APK uses the mature binary XML/resource parser; the member budgets above apply first.
        apk = APK(str(path))
        root = apk.get_android_manifest_xml()
        if root is None or root.tag != "manifest":
            raise ValueError("Invalid Android binary manifest")
        resources = None
        try:
            resources = apk.get_android_resources()
        except Exception as exc:
            warnings.append("Resource table inspection failed: " + type(exc).__name__)
        manifest, manifest_findings, manifest_warnings = manifest_details(root, resources)
        from services.analysis.android_capabilities import findings as capability_findings

        stack_findings, capability_profile = capability_findings(root)
        behavior_findings.extend(stack_findings)
        from services.analysis.learned import SemanticFeatures, classify, load_bundle

        try:
            _, permission_mapping, _ = load_bundle(settings().android_model_root)
        except Exception:
            permission_mapping = {}
        learned_features = SemanticFeatures(root, permission_mapping)
        findings.extend(manifest_findings)
        warnings.extend(manifest_warnings)
        package_prefix = "L" + manifest["package"].replace(".", "/") + "/"
        namespaces = {"android", "androidx", "java", "javax", "dalvik", "kotlin", manifest["package"]}

        def observe(value, member, offset=None, string_index=None, methods=None, transformations=None):
            counts["strings_inspected"] += 1
            if counts["strings_inspected"] > MAX_STRINGS:
                return
            if not isinstance(value, str) or len(value) > 65536:
                warnings.append("Oversized/non-text string omitted: " + member)
                return
            # Class descriptors and filenames are not network evidence. Domains must pass PSL validation.
            if value.startswith("L") and value.endswith(";"):
                return
            matches = []
            for text, transforms in network_layers(value):
                for item in extract_indicators([{"value": text, "offset": offset}]):
                    if item["type"] not in {"url", "domain", "ip", "ipv6", "email"}:
                        continue
                    if item["type"] == "domain" and "://" not in text and not text.startswith("//"):
                        literal = text.strip().lower()
                        if literal != item["value"] or any(
                            literal == n or literal.startswith(n + ".") for n in namespaces
                        ):
                            continue
                    key = (item["type"], item["value"])
                    location = {
                        "member": member,
                        "offset": offset,
                        "string_index": string_index,
                        "transformations": (transformations or []) + transforms,
                        "methods": (methods or [])[:3],
                    }
                    if key in seen:
                        if (
                            len(seen[key]["context"]["locations"]) < 5
                            and location not in seen[key]["context"]["locations"]
                        ):
                            seen[key]["context"]["locations"].append(location)
                        continue
                    if len(indicators) >= MAX_INDICATORS:
                        continue
                    item["context"].update(
                        {
                            "locations": [location],
                            "confirmed_c2": False,
                            "source": "Android structured content",
                        }
                    )
                    seen[key] = item
                    indicators.append(item)
                    matches.append(item)
            if matches and len(retained) < 10000:
                retained.append(
                    {
                        "value": value[:2048],
                        "offset": offset,
                        "encoding": "Android decoded text",
                        "member": member,
                        "string_index": string_index,
                    }
                )

        for node in root.iter():
            for value in node.attrib.values():
                if "://" in value:
                    observe(value, "AndroidManifest.xml")
        for info in members:
            name = info.filename
            magic = b""
            if not info.is_dir() and info.file_size >= 8:
                with open_member(archive, info) as stream:
                    magic = stream.read(8)
            # Loading does not depend on a .dex suffix. Sniff every bounded
            # member, including disguised assets, without executing its bytes.
            if name.endswith(".dex") or re.fullmatch(rb"dex\n\d{3}\x00", magic):
                if len(dex_records) >= 32:
                    warnings.append("DEX file count budget reached")
                    continue
                try:
                    data = read_member(archive, info)
                    dex = DEX(data)
                    dex_strings = dex.get_strings()
                    refs: dict[int, list[dict]] = {}
                    for cls in dex.get_classes():
                        parts = cls.get_name().strip("L;").replace("/", ".").split(".")
                        if len(parts) >= 3:
                            namespaces.add(".".join(parts[:2]).lower())
                    for cls in dex.get_classes():
                        interfaces = cls.get_interfaces()
                        for method in cls.get_methods():
                            counts["methods_inspected"] += 1
                            if counts["methods_inspected"] > MAX_METHODS:
                                break
                            if not method.get_code():
                                continue
                            origin = {
                                "member": name,
                                "method": method.get_class_name()
                                + "->"
                                + method.get_name()
                                + str(method.get_descriptor()),
                                "scope": "application"
                                if method.get_class_name().startswith(package_prefix)
                                else "dependency_or_other",
                                "is_static": bool(method.get_access_flags() & 8),
                                "is_public": bool(method.get_access_flags() & 1),
                            }
                            instructions = list(method.get_instructions_idx())
                            behavior_paths.inspect(
                                {
                                    **origin,
                                    "parameter_registers": [
                                        f"v{r}"
                                        for r in range(
                                            method.get_code().get_registers_size()
                                            - method.get_code().get_ins_size(),
                                            method.get_code().get_registers_size(),
                                        )
                                    ],
                                },
                                cls.get_superclassname(),
                                instructions,
                            )
                            signal = method_signals(instructions, origin)
                            if signal:
                                retain_window(reverse_windows, signal, instructions)
                                if len(concealment_methods) < 10000:
                                    concealment_methods.append(signal)
                                else:
                                    warnings.append("Concealment method inspection budget reached")
                            for offset, instruction in instructions:
                                op = instruction.get_name()
                                instruction_text = instruction.get_output()
                                learned_features.instruction(op, instruction_text)
                                if op.startswith("const-string"):
                                    index = instruction.get_ref_kind()
                                    if len(refs.setdefault(index, [])) < 3:
                                        refs[index].append({**origin, "instruction_offset": offset})
                                if op.startswith("invoke"):
                                    target = instruction_text
                                    for title, patterns in CAPABILITIES.items():
                                        if any(pattern in target for pattern in patterns):
                                            rows = capabilities.setdefault(title, [])
                                            if len(rows) < 15:
                                                rows.append(
                                                    {
                                                        **origin,
                                                        "instruction_offset": offset,
                                                        "api": target[:400],
                                                    }
                                                )
                            for identifier, title, severity, detail in code_findings(
                                method, instructions, interfaces
                            ):
                                if len(findings) < 250:
                                    findings.append(
                                        {
                                            "id": identifier,
                                            "title": title,
                                            "severity": severity,
                                            "location": origin,
                                            "detail": detail,
                                            "category": "code_security",
                                        }
                                    )
                    for index, value in enumerate(dex_strings):
                        if counts["strings_inspected"] >= MAX_STRINGS:
                            break
                        learned_features.literal(value)
                        observe(value, name, string_index=index, methods=refs.get(index))
                    dex_records.append(
                        {
                            "member": name,
                            "bytes": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                            "strings": len(dex_strings),
                            "classes": len(dex.get_classes()),
                            "recognized_by": "extension" if name.endswith(".dex") else "DEX header",
                        }
                    )
                except Exception as exc:
                    warnings.append(f"DEX inspection failed: {name}: {type(exc).__name__}: {str(exc)[:160]}")
            elif name.endswith(".so"):
                data = read_member(archive, info)
                for match in re.finditer(rb"[\x20-\x7e]{5,2048}", data):
                    observe(match[0].decode("ascii"), name, offset=match.start())
                for match in re.finditer(rb"(?:[\x20-\x7e]\x00){5,2048}", data):
                    observe(match[0].decode("utf-16le"), name, offset=match.start())
            elif name.startswith(("assets/", "res/raw/")) and not info.is_dir():
                if info.file_size > 2 * 1024 * 1024:
                    warnings.append("Asset text inspection size limit: " + name)
                    continue
                data = read_member(archive, info)
                asset_profiles.append(
                    {"member": name, "size": len(data), "entropy": round(entropy(data[:65536]), 3)}
                )
                decoded = text_value(data)
                if decoded:
                    for index, line in enumerate(decoded[0].splitlines()[:20000]):
                        observe(line, name, transformations=[decoded[1], f"text line {index + 1}"])
                    if asset_bytes + len(data) > 8 * 1024 * 1024 or asset_count >= 100:
                        behavior_warnings.append("Embedded script inspection byte/count budget reached")
                        continue
                    asset_bytes += len(data)
                    asset_count += 1
                    if name.lower().endswith((".html", ".htm", ".js")):
                        documents[name] = decoded[0]
                    patterns = asset_patterns(data, name)
                    behavior_warnings.extend(patterns["coverage_warnings"])
                    if len(behavior_findings) + len(patterns["findings"]) > 100:
                        behavior_warnings.append("Embedded script finding limit reached")
                    behavior_findings.extend(patterns["findings"][: 100 - len(behavior_findings)])
            elif name.startswith("res/xml/") and name.endswith(".xml"):
                try:
                    xml = AXMLPrinter(read_member(archive, info)).get_xml_obj()
                    if xml is None:
                        raise ValueError("Invalid binary XML")
                    for node in xml.iter():
                        for value in [node.text or "", *node.attrib.values()]:
                            observe(value, name)
                except Exception as exc:
                    warnings.append(f"Resource XML inspection failed: {name}: {type(exc).__name__}")
        try:
            if resources:
                from services.analysis.android_ransomware import loaded_layouts

                loaded_views, layout_warnings = loaded_layouts(resources, archive, behavior_paths.nodes)
                warnings.extend(layout_warnings)
                for locales in resources.get_resolved_strings().values():
                    for values in locales.values():
                        for resource_id, value in values.items():
                            if isinstance(value, str):
                                observe(value, "resources.arsc", offset=resource_id)
        except Exception as exc:
            warnings.append("Resource string inspection failed: " + type(exc).__name__)
        native = [m.filename for m in members if m.filename.endswith(".so")]
        if native:
            warnings.append(
                "Embedded native strings inspected; native code is not decompiled: " + str(len(native))
            )
        if not dex_records:
            warnings.append("No successfully parsed DEX code; behavior assessment is incomplete")
        if (
            counts["strings_inspected"] >= MAX_STRINGS
            or counts["methods_inspected"] >= MAX_METHODS
            or len(indicators) >= MAX_INDICATORS
        ):
            warnings.append("Android string/method/indicator inspection budget reached")
    # Security review priority is separate from malware risk. Repeated findings do not inflate it.
    from services.analysis.embedded_apk import inspect as inspect_embedded

    with zipfile.ZipFile(path) as archive:
        embedded_packages, embedded_findings, embedded_warnings = inspect_embedded(
            archive, archive.infolist(), _depth, _budget, analyze
        )
    behavior_findings.extend(embedded_findings)
    warnings.extend(embedded_warnings)
    weights = {
        "android.debuggable": 10,
        "android.exported_unprotected": 15,
        "android.weak_cipher": 20,
        "android.empty_trust_manager": 30,
    }
    security_score = min(100, sum(weights.get(identifier, 0) for identifier in {f["id"] for f in findings}))
    from services.analysis.protection import inspect as inspect_protection
    from services.threat_intel.local_catalog import lookup

    protection = inspect_protection(path)
    known_malware = lookup(hashlib.sha256(path.read_bytes()).hexdigest())
    if known_malware["status"] == "unavailable" or known_malware.get("stale"):
        warnings.append(
            "Offline Android reputation catalog is unavailable or stale; a missing match cannot clear the APK"
        )
    warnings.extend(protection["coverage_warnings"])
    concealment, concealed_findings = review(concealment_methods, asset_profiles)
    for match in protection["matches"]:
        concealment["review_signals"].append(
            {
                "id": "protection." + match["category"],
                "title": "App protection/analysis resistance: " + ", ".join(match["names"]),
                "evidence": [match],
                "interpretation": "Known protection fingerprint; not proof of malware.",
            }
        )
    behavior_findings.extend(concealed_findings)
    paths = behavior_paths.analyze(documents, loaded_views)
    behavior_findings.extend(paths["findings"])
    behavior_warnings.extend(paths["coverage_warnings"])
    warnings.extend(behavior_warnings)
    learned = classify(
        learned_features,
        len(dex_records),
        inspection_incomplete=any("DEX" in w or "method" in w or "manifest" in w.lower() for w in warnings),
    )
    warnings.extend(learned["coverage_warnings"])
    return {
        "embedded_packages": embedded_packages,
        "archive_anomalies": {
            "false_encryption_members": false_encryption_members,
            "original_bytes_preserved": True,
        },
        "schema_version": "android-static-3",
        "reverse_engineering": {
            "method_windows": reverse_windows,
            "call_paths": paths,
            "selection": "Up to 40 methods prioritized by sensitive API combinations across all namespaces.",
            "limitations": [
                "Bounded Dalvik disassembly excerpts, not complete source or interprocedural data flow.",
                "Native code, encrypted code and unexercised runtime paths may be absent.",
            ],
        },
        "concealment": concealment,
        "protection": protection,
        "known_malware": known_malware,
        "learned_classifier": learned,
        "manifest": manifest,
        "dex_files": dex_records,
        "native_libraries": native,
        "counts": counts,
        "indicators": indicators,
        "strings": retained,
        "security_findings": findings,
        "security_score": security_score,
        "behavior_findings": behavior_findings,
        "capability_profile": capability_profile,
        "behavior_coverage_warnings": sorted(set(behavior_warnings)),
        "text_assets_inspected": asset_count,
        "capabilities": [
            {
                "name": name,
                "locations": rows,
                "interpretation": "Referenced API capability; use and intent are not proven.",
            }
            for name, rows in capabilities.items()
        ],
        "coverage_warnings": sorted(set(warnings)),
        "limitations": [
            "Static APK inspection; no Android runtime execution or observed C2 connections.",
            "Encrypted/runtime-generated strings, downloaded code and full interprocedural data flow are not resolved.",
            "Security weaknesses and dual-use APIs do not establish that an app is malware.",
            "APK signing authenticity is not verified.",
        ],
    }


if __name__ == "__main__":
    print(json.dumps(analyze(Path(sys.argv[1]))))
