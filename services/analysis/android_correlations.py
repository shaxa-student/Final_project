"""Evidence-bounded capability combinations; these are risk findings, not attribution.

No sample identity, family, package vocabulary or domain participates. Call-path
coexistence is explicitly weaker than argument taint or observed exfiltration.
"""


def correlate(nodes, callers, path, inherits, screen_roots, lifecycle=None):
    findings = []
    limited = False

    def bounded(values, limit):
        nonlocal limited
        if len(values) > limit:
            limited = True
        return values[:limit]

    def roots(tag):
        return [n for n, row in nodes.items() if tag in row["tags"]]

    def add(identifier, title, evidence, interpretation):
        findings.append(
            {
                "id": "android." + identifier,
                "title": title,
                "points": 75,
                "origin": "Bounded Android semantic call-path correlation",
                "evidence": evidence,
                "interpretation": interpretation
                + " Static capability evidence does not prove execution, argument-level data flow, lack of consent or malicious intent. Authorized management and automation apps may require review too.",
            }
        )

    lock = []
    for root in bounded(roots("incoming_sms"), 32):
        reset, locking = path(root, "device_password_reset"), path(root, "device_lock")
        if reset and locking:
            lock.append(
                {"sms_handler": nodes[root]["location"], "password_reset": reset, "device_lock": locking}
            )
    if lock:
        add(
            "sms_device_takeover",
            "An incoming SMS handler reaches device password reset and locking",
            lock[:3],
            "The SMS-reading method has declared call paths to both device administration operations; command content and authorization are unresolved.",
        )

    screen = []
    for root in bounded(screen_roots, 32):
        network, control = path(root), path(root, "accessibility_control")
        if network and control:
            screen.append(
                {
                    "screen_listener": nodes[root]["location"],
                    "network": network,
                    "interaction_control": control,
                }
            )
    if screen:
        add(
            "accessibility_network_control",
            "A screen-reading accessibility service reaches network requests and interaction control",
            screen[:3],
            "A real AccessibilityService event callback reaches screen-text reads, network requests and accessibility actions. Ordinary widget accessibility helpers do not meet this condition.",
        )

    # A helper can return collected values to its caller, which submits the
    # request. Keep this as an explicit common-caller correlation, never present
    # the reversed call edge as proven data flow.
    def network_context(root):
        direct = path(root)
        if direct:
            return {
                "collection_method": nodes[root]["location"],
                "network_path": direct,
                "relationship": "collection method calls network path",
            }
        for caller, edge in bounded(callers.get(root, []), 16):
            network = path(caller)
            if network:
                return {
                    "collection_method": nodes[root]["location"],
                    "network_path": network,
                    "collection_call_edge": edge,
                    "relationship": "common caller invokes collection and network paths; result flow unresolved",
                }
        for context in (lifecycle or {}).get(root, []):
            return context
        return None

    collections = {}
    for category in ("contacts", "call_logs", "sms", "browser_history"):
        matches = [n for n in roots("query_" + category) if "cursor_read" in nodes[n]["tags"]]
        contexts = [context for n in bounded(matches, 16) if (context := network_context(n))]
        if contexts:
            collections[category] = contexts[:2]
    disabling = roots("component_disable")
    if len(collections) >= 2 and disabling:
        add(
            "concealed_private_collection",
            "Multiple private-data collection paths reach networking in an app that disables components",
            [{"category": cat, "paths": paths} for cat, paths in collections.items()]
            + [
                {
                    "component_disabling": [
                        {
                            "method": nodes[n]["location"],
                            "sites": [s for s in nodes[n]["sites"] if s.get("tag") == "component_disable"],
                        }
                        for n in disabling[:3]
                    ]
                }
            ],
            "At least two private-provider categories have resolved URI query arguments, cursor reads and direct or common-caller network paths. A separate call explicitly supplies COMPONENT_ENABLED_STATE_DISABLED (2). The disabled component's role and user choice remain unresolved; component disabling alone is not malware.",
        )

    # Three distinct private sources plus background recording is narrower than
    # the ordinary contacts+recording+network feature set of a messenger.
    recording = [
        n
        for n in roots("microphone_recording")
        if inherits(nodes[n]["owner"], "Landroid/app/Service;")
        or inherits(nodes[n]["owner"], "Landroid/content/BroadcastReceiver;")
    ]
    concealed_collectors = []
    if recording:
        private_roots = [
            n
            for n, row in nodes.items()
            if "cursor_read" in row["tags"] and any(t.startswith("query_") for t in row["tags"])
        ]
        candidate_callers = {c for n in private_roots for c, _ in bounded(callers.get(n, []), 16)}
        for caller in bounded(sorted(candidate_callers), 64):
            disabling_path = path(caller, "component_disable")
            if not disabling_path:
                continue
            linked = {
                category: p
                for category in ("contacts", "call_logs", "sms", "browser_history")
                if (p := path(caller, "query_" + category))
            }
            if len(linked) >= 3:
                concealed_collectors.append(
                    {
                        "caller": nodes[caller]["location"],
                        "private_collection_paths": linked,
                        "disabling_path": disabling_path,
                    }
                )
    if concealed_collectors:
        add(
            "concealed_background_surveillance",
            "Bulk private-data collection reaches component disabling alongside background recording",
            concealed_collectors[:2]
            + [{"background_recording": [nodes[n]["location"] for n in recording[:3]]}],
            "A common caller reaches queries of three distinct private providers and an explicit component-disable operation, including scheduled lifecycle callbacks. Separate background microphone-start code exists. Persistence of collected data and network transmission are not established by this finding.",
        )

    injected = []
    if disabling and roots("fullscreen_ad"):
        for root in bounded(roots("touch_down_create"), 32):
            if "touch_up_create" in nodes[root]["tags"] and (dispatch := path(root, "touch_dispatch")):
                injected.append(dispatch)
    if injected:
        add(
            "concealed_ad_touch_injection",
            "Synthetic press-and-release events reach input injection alongside ads and component disabling",
            [
                {"synthetic_input_paths": injected[:3]},
                {
                    "fullscreen_ad_calls": [nodes[n]["location"] for n in roots("fullscreen_ad")[:3]],
                    "component_disabling": [nodes[n]["location"] for n in disabling[:3]],
                },
            ],
            "Code creates ACTION_DOWN (0) and ACTION_UP (1) MotionEvents and reaches Instrumentation or WebView touch dispatch, directly or through a concrete scheduled Runnable. Fullscreen-ad presentation and component disabling also exist. This combination suggests concealed interaction automation; the clicked target and fraudulent ad attribution are not proven.",
        )
    if len(collections) >= 3 and recording:
        add(
            "background_multisource_collection",
            "Background recording coexists with three private-data collection paths to networking",
            [{"category": cat, "paths": paths} for cat, paths in collections.items()]
            + [{"background_recording": [nodes[n]["location"] for n in recording[:3]]}],
            "Three distinct private provider categories reach network-capable callers, and a Service or BroadcastReceiver contains microphone-start code. Scheduling, transmitted arguments and consent are not established.",
        )

    return findings, limited
