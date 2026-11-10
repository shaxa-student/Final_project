"""Bounded exact-call and Android AsyncTask callback paths, not a taint engine.

No hashes, family names, package allowlists, domains or model labels participate.
Single capabilities and disconnected methods never produce a finding.
"""

import re
from collections import deque

CALL = re.compile(r"(L[^;]+;)->([^\s(]+)(\([^)]*\)\S+)")
MAX_NODES = 150000
MAX_EDGES = 1500000


def key(text):
    match = CALL.search(text)
    return "".join(match.groups()).replace(" ", "") if match else None


class BehaviorPaths:
    def __init__(self):
        from services.analysis.android_dataflow import ObjectFlows

        self.object_flows = ObjectFlows()
        self.nodes = {}
        self.parents = {}
        self.edge_count = 0
        self.limited = False

    def inspect(self, origin, superclass, instructions):
        identity = key(origin["method"])
        if not identity or len(self.nodes) >= MAX_NODES:
            self.limited = True
            return
        self.object_flows.inspect(origin, instructions)
        owner = origin["method"].split("->")[0]
        self.parents[owner] = superclass
        calls, sites, tags = [], [], set()
        inputs = 0
        password_key = False
        structured = False
        for offset, instruction in instructions:
            op, text = instruction.get_name(), instruction.get_output()
            if op.startswith("const-string") and re.search(r'"(?:password|passwd|passcode)"', text, re.I):
                password_key = True
                sites.append({"offset": offset, "literal": text[:400], "tag": "password_field_key"})
            if not op.startswith("invoke"):
                continue
            target = key(text)
            if target:
                calls.append(target)
            if "Landroid/widget/EditText;->getText(" in text:
                inputs += 1
                sites.append({"offset": offset, "api": text[:400], "tag": "text_input"})
            if "Lorg/json/JSONObject;->get" in text:
                structured = True
            tag = None
            if "Landroid/content/ClipboardManager;->getPrimaryClip(" in text:
                tag = "clipboard_read"
            elif any(
                x in text
                for x in (
                    "Ldalvik/system/DexClassLoader;-><init>(",
                    "Ldalvik/system/InMemoryDexClassLoader;-><init>(",
                    "Ldalvik/system/DexFile;->loadDex(",
                )
            ):
                tag = "dynamic_loading"
            elif "Ljavax/crypto/Cipher;->doFinal(" in text:
                tag = "payload_decryption"
            elif any(
                x in text
                for x in (
                    "Ljava/lang/reflect/Method;->invoke(",
                    "Ljava/lang/reflect/Constructor;->newInstance(",
                )
            ):
                tag = "reflective_execution"
            elif "Lcom/google/firebase/messaging/RemoteMessage;->" in text and ")Ljava/util/Map;" in text:
                tag = "remote_message"
            elif any(
                x in text
                for x in (
                    "Lorg/apache/http/client/HttpClient;->execute(",
                    "Lorg/apache/http/impl/client/DefaultHttpClient;->execute(",
                    "Ljava/net/HttpURLConnection;->getOutputStream(",
                    "Ljava/net/HttpURLConnection;->getInputStream(",
                    "Ljavax/net/ssl/HttpsURLConnection;->getOutputStream(",
                    "Ljavax/net/ssl/HttpsURLConnection;->getInputStream(",
                    "Lokhttp3/Call;->execute(",
                    "Lokhttp3/Call;->enqueue(",
                    "Lio/socket/client/Socket;->emit(",
                    "Lio/socket/emitter/Emitter;->emit(",
                    "Lcom/android/volley/RequestQueue;->add(",
                )
            ):
                tag = "http_request"
            elif any(
                x in text
                for x in (
                    "Lcom/google/android/gms/ads/InterstitialAd;->show(",
                    "Lcom/google/android/gms/ads/doubleclick/PublisherInterstitialAd;->show(",
                    "Lcom/facebook/ads/InterstitialAd;->show(",
                )
            ):
                tag = "fullscreen_ad"
            if tag:
                tags.add(tag)
                sites.append({"offset": offset, "api": text[:400], "tag": tag})
        if inputs >= 2 and password_key:
            tags.add("credential_inputs")
        if "remote_message" in tags and structured:
            tags.add("structured_push")
        from services.analysis.android_registers import inspect

        extra_tags, extra_sites = inspect(
            instructions,
            origin.get("parameter_registers", ()),
            instance_method=not origin.get("is_static", False),
        )
        tags.update(extra_tags)
        sites.extend(extra_sites)
        calls = sorted(set(calls))
        if self.edge_count + len(calls) > MAX_EDGES:
            self.limited = True
            calls = []
        if len(sites) > 8192:
            self.limited = True
        self.edge_count += len(calls)
        self.nodes[identity] = {
            "location": origin,
            "owner": owner,
            "calls": calls,
            "tags": sorted(tags),
            "sites": sites[:8192],
        }

    def analyze(self, documents=None, loaded_views=None):
        from services.analysis.android_fields import lifecycle_contexts, resolve_static_providers

        self.limited = resolve_static_providers(self.nodes) or self.limited
        callbacks: dict[str, list[str]] = {}
        for identity, node in self.nodes.items():
            if identity[len(node["owner"]) :] in {
                "doInBackground([Ljava/lang/Object;)Ljava/lang/Object;",
                "onPreExecute()V",
                "onPostExecute(Ljava/lang/Object;)V",
            } and not node["location"].get("is_static", False):
                callbacks.setdefault(node["owner"], []).append(identity)

        def is_async(owner):
            for _ in range(8):
                if owner == "Landroid/os/AsyncTask;":
                    return True
                owner = self.parents.get(owner)
                if not owner:
                    break
            return False

        def inherits(owner, base):
            for _ in range(16):
                if owner == base:
                    return True
                owner = self.parents.get(owner)
                if not owner:
                    break
            return False

        def neighbors(identity):
            for call in self.nodes[identity]["calls"]:
                if call in self.nodes:
                    yield call, "direct_call"
                owner, rest = call.split(";", 1)
                owner += ";"
                if rest.startswith(("execute(", "executeOnExecutor(")) and is_async(owner):
                    for callback in callbacks.get(owner, []):
                        yield callback, "AsyncTask.execute callback"
            for site in self.nodes[identity]["sites"]:
                if site.get("tag") == "scheduled_callback":
                    callback = site["owner"] + site["method"]
                    if callback in self.nodes:
                        yield callback, "concrete Runnable scheduling callback"

        callers: dict[str, list[tuple[str, str]]] = {}
        for identity in self.nodes:
            for child, edge in neighbors(identity):
                callers.setdefault(child, []).append((identity, edge))

        reachable_by_tag = {}

        def reachable(target_tag):
            # Reverse closure over the same explicit edges. Irrelevant UI/library
            # branches must not consume a query's forward exploration budget.
            if target_tag not in reachable_by_tag:
                seen = {n for n, row in self.nodes.items() if target_tag in row["tags"]}
                pending = deque(sorted(seen))
                while pending:
                    for parent, _ in callers.get(pending.popleft(), []):
                        if parent not in seen:
                            seen.add(parent)
                            pending.append(parent)
                reachable_by_tag[target_tag] = seen
            return reachable_by_tag[target_tag]

        def path(start, target_tag="http_request"):
            relevant = reachable(target_tag)
            if start not in relevant:
                return None
            pending: deque[tuple[str, list[str], list[str]]] = deque([(start, [], [])])
            seen = {start}
            while pending and len(seen) <= 1500:
                current, chain, edges = pending.popleft()
                chain = chain + [current]
                if target_tag in self.nodes[current]["tags"]:
                    return {
                        "methods": [self.nodes[n]["location"] for n in chain],
                        "edges": edges,
                        "source_sites": self.nodes[start]["sites"],
                        "sink_sites": [s for s in self.nodes[current]["sites"] if s.get("tag") == target_tag],
                        "sink": current,
                    }
                if len(chain) >= 7:
                    if any(child in relevant for child, _ in neighbors(current)):
                        self.limited = True
                    continue
                for child, edge in neighbors(current):
                    if child not in seen and child in relevant:
                        seen.add(child)
                        pending.append((child, chain, edges + [edge]))
            if pending:
                self.limited = True
            return None

        def candidate_roots(roots, target_tag="http_request"):
            relevant = reachable(target_tag)
            candidates = [n for n in roots if n in relevant]
            if len(candidates) > 32:
                self.limited = True
            return candidates[:32]

        paths = {}
        for tag in ("clipboard_read", "credential_inputs"):
            roots = [n for n, row in self.nodes.items() if tag in row["tags"]]
            paths[tag] = [p for n in candidate_roots(roots) if (p := path(n))][:8]
        push = [n["location"] for n in self.nodes.values() if "structured_push" in n["tags"]]
        pairs = [
            (c, p)
            for c in paths["clipboard_read"]
            for p in paths["credential_inputs"]
            if c["sink"] == p["sink"] and c["methods"][0] != p["methods"][0]
        ]
        findings = []
        if pairs and push:
            clipboard, credentials = pairs[0]
            findings.append(
                {
                    "id": "android.push_clipboard_credential_upload",
                    "title": "Clipboard and credential collection reach a shared HTTP request in a push-enabled app",
                    "points": 75,
                    "origin": "Bounded Android call-path correlation",
                    "evidence": [
                        {"capability": "clipboard_to_http", **clipboard},
                        {"capability": "credential_inputs_to_http", **credentials},
                        {"capability": "structured_push_messages", "methods": push[:3]},
                    ],
                    "interpretation": "Distinct clipboard-read and password-input methods have static call paths to the same HTTP request, including explicit AsyncTask callbacks. Structured push handling also exists. High-risk surveillance/credential-collection combination; argument-level data flow, remote control, actual transmission and malicious intent are not proven. Legitimate remote-management tools require review too.",
                }
            )
        # A network-reading method must have an actual declared call path to
        # accessibility control. Unconnected permissions/APIs never satisfy it.
        remote_roots = [
            n for n, row in self.nodes.items() if {"socket_receive", "stream_read"} <= set(row["tags"])
        ]
        remote_paths = [
            p
            for n in candidate_roots(remote_roots, "accessibility_control")
            if (p := path(n, "accessibility_control"))
        ][:4]
        if remote_paths:
            findings.append(
                {
                    "id": "android.network_accessibility_control",
                    "title": "A network-input handler reaches Android accessibility control",
                    "points": 75,
                    "origin": "Bounded Android call-path correlation",
                    "evidence": remote_paths,
                    "interpretation": "A method obtaining and reading a socket input stream has a declared call path to accessibility actions. This exposes high-risk remote-interaction capability; command argument taint, successful execution and malicious intent are not established. Legitimate remote-support software requires review too.",
                }
            )
        # One exact helper boundary: JSON argument positions must match the
        # callee's observed parameter-to-SMS destination/body provenance.
        for row in self.nodes.values():
            for site in row["sites"]:
                if site.get("tag") != "structured_call":
                    continue
                callee = self.nodes.get(key(site["api"]), {})
                for sink in callee.get("sites", []):
                    if sink.get("tag") != "sms_parameter_sink":
                        continue
                    args = site["arguments"]
                    a, b = args.get(str(sink["destination"])), args.get(str(sink["body"]))
                    if a and b and a != b:
                        row["tags"] = sorted(set(row["tags"]) | {"structured_sms_dispatch"})
                        site["resolved_sms_sink"] = {"method": callee["location"], **sink}
        structured_sms = [
            row
            for row in self.nodes.values()
            if "structured_sms_dispatch" in row["tags"]
            and path(key(row["location"]["method"]), "database_read")
        ]
        accessibility = [
            row["location"] for row in self.nodes.values() if "accessibility_control" in row["tags"]
        ]
        if structured_sms and accessibility:
            findings.append(
                {
                    "id": "android.structured_sms_surveillance",
                    "title": "Structured data supplies SMS destination and body in a database-reading app with accessibility control",
                    "points": 75,
                    "origin": "Bounded Android register provenance",
                    "evidence": [
                        {"method": row["location"], "sites": row["sites"]} for row in structured_sms[:3]
                    ]
                    + [{"accessibility_actions": accessibility[:3]}],
                    "interpretation": "Distinct JSON string results supply SMS destination and body through short straight-line register moves. The handler has a bounded declared call path to a content-provider query, and accessibility action code exists. A single helper boundary is resolved only when parameter positions match the SMS sink. This high-risk automation/surveillance combination is not proof the JSON arrived over a network, that the provider contains private data, or that SMS was sent. Legitimate automation may require review.",
                }
            )
        collection = {}
        for category in ("contacts", "call_logs", "sms"):
            roots = [
                n for n, row in self.nodes.items() if {"query_" + category, "cursor_read"} <= set(row["tags"])
            ]
            collection[category] = [p for n in candidate_roots(roots) if (p := path(n))][:3]
        recording = [row["location"] for row in self.nodes.values() if "microphone_recording" in row["tags"]]
        # Widget accessibility helpers also read event text. Screen collection
        # requires a real AccessibilityService callback reaching the read.
        screen_roots = [
            n
            for n, row in self.nodes.items()
            if "->onAccessibilityEvent(" in row["location"]["method"]
            and inherits(row["owner"], "Landroid/accessibilityservice/AccessibilityService;")
            and path(n, "accessibility_text")
        ]
        screen_text = [self.nodes[n]["location"] for n in screen_roots]
        if sum(bool(v) for v in collection.values()) >= 2 and recording and screen_text:
            findings.append(
                {
                    "id": "android.multisource_surveillance_upload",
                    "title": "Multiple private-data collection paths reach network sends alongside microphone and screen-text capture",
                    "points": 75,
                    "origin": "Bounded Android API and call-path correlation",
                    "evidence": [
                        {"category": category, "paths": paths}
                        for category, paths in collection.items()
                        if paths
                    ]
                    + [{"microphone_recording": recording[:3], "accessibility_text": screen_text[:3]}],
                    "interpretation": "At least two Android private-provider URI arguments are resolved into queries in cursor-reading methods with declared paths to HTTP or Socket.IO sends. Microphone recording and accessibility text collection also exist. This is a high-risk surveillance capability combination, not proof of argument-level exfiltration, execution, lack of consent or malicious intent. Authorized management/backup tools require review.",
                }
            )
        from services.analysis.android_correlations import correlate

        lifecycle, lifecycle_limited = lifecycle_contexts(self.nodes, callbacks, callers, path, inherits)
        extra_findings, extra_limited = correlate(
            self.nodes, callers, path, inherits, screen_roots, lifecycle
        )
        findings.extend(extra_findings)
        self.limited = self.limited or extra_limited or lifecycle_limited
        from services.analysis.android_webview import inspect as inspect_webview

        web_findings, web_warnings = inspect_webview(self.nodes, path, documents or {})
        findings.extend(web_findings)
        from services.analysis.android_ransomware import correlate as correlate_ransomware

        findings.extend(correlate_ransomware(self.nodes, loaded_views or {}, path, inherits))
        object_result = self.object_flows.analyze(inherits)
        findings.extend(object_result["findings"])
        loading = [row["location"] for row in self.nodes.values() if "dynamic_loading" in row["tags"]]
        reflected = [n for n, row in self.nodes.items() if "reflective_execution" in row["tags"]]
        indirect = [
            p
            for n in candidate_roots(reflected, "payload_decryption")
            if (p := path(n, "payload_decryption"))
        ][:4]
        code_warnings = []
        if loading or indirect:
            code_warnings.append(
                "Runtime-loaded or decrypted/reflectively invoked code remains unresolved; static coverage cannot establish the executed payload or its absence."
            )
        return {
            "findings": findings,
            "paths": paths,
            "push_handlers": push[:8],
            "lifecycle_field_contexts": lifecycle,
            "object_data_flows": object_result["flows"],
            "unresolved_code": {"loader_methods": loading[:8], "reflection_to_decryption_paths": indirect},
            "coverage_warnings": (["Bounded Android call-path budget reached"] if self.limited else [])
            + object_result["coverage_warnings"]
            + web_warnings
            + code_warnings,
            "limitations": [
                "Exact declared calls, canonical AsyncTask callbacks and concrete scheduled Runnables, at most seven methods. Single-writer static provider fields and same-task lifecycle field correlations are supported. General virtual dispatch, reflection, shared-storage taint and native code are not resolved. Common-caller and lifecycle correlations are not argument taint."
            ],
        }
