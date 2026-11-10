"""API semantics and short straight-line register provenance, independent of app names."""

import re
from typing import Any
from urllib.parse import urlsplit

FIELD = re.compile(r"(L[^;]+;->[^\s]+) (\S+)$")


def private_provider(value):
    """Classify Android provider authorities, never substrings in arbitrary URLs."""
    try:
        uri = urlsplit(value)
    except ValueError:
        return None
    if uri.scheme != "content":
        return None
    return {
        "sms": "sms",
        "mms-sms": "sms",
        "mms": "sms",
        "call_log": "call_logs",
        "contacts": "contacts",
        "com.android.contacts": "contacts",
        "browser": "browser_history",
        "com.android.browser": "browser_history",
    }.get(uri.netloc)


def registers(text):
    head = text.split(", L", 1)[0]
    span = re.match(r"v(\d+) \.\.\. v(\d+)", head)
    if span:
        first, last = map(int, span.groups())
        return [f"v{i}" for i in range(first, min(last + 1, first + 256))]
    return re.findall(r"\bv\d+\b", head)


def inspect(instructions, parameter_registers=(), *, instance_method=True):
    tags, sites = set(), []
    values: dict[str, Any] = {}
    values.update({r: {"parameter": i} for i, r in enumerate(parameter_registers)})
    indexed = dict(instructions)
    # An unmodified receiver register remains `this` across branches. Preserve
    # only that invariant, never path-dependent locals or other arguments.
    stable = {}
    if instance_method and parameter_registers:
        receiver_register = parameter_registers[0]
        overwritten = False
        for _, ins in instructions:
            name, operands = ins.get_name(), registers(ins.get_output())
            if operands and not name.startswith(
                ("invoke", "iput", "sput", "aput", "if-", "return", "throw", "monitor", "check-cast")
            ):
                if operands[0] == receiver_register:
                    overwritten = True
                if ("wide" in name or "long" in name or "double" in name) and operands[0].startswith("v"):
                    overwritten |= f"v{int(operands[0][1:]) + 1}" == receiver_register
        if not overwritten:
            stable[receiver_register] = {"parameter": 0}
    joins: set[int] = set()
    for offset, instruction in instructions:
        op = instruction.get_name()
        if not op.startswith(("if-", "goto", "packed-switch", "sparse-switch")):
            continue
        if not hasattr(instruction, "get_ref_off"):
            continue
        target = offset + instruction.get_ref_off() * 2
        if op in {"packed-switch", "sparse-switch"}:
            payload = indexed.get(target)
            if payload is not None and hasattr(payload, "get_targets"):
                joins.update(offset + target * 2 for target in payload.get_targets())
        else:
            joins.add(target)
    pending = None
    for offset, instruction in instructions:
        op, text = instruction.get_name(), instruction.get_output()
        regs = registers(text)
        field = FIELD.search(text) if op.startswith(("iget", "iput", "sget", "sput")) else None
        if offset in joins or op == "move-exception":
            values.clear()
            values.update(stable)
            pending = None
        if op.startswith(("if-", "goto", "return", "throw", "packed-switch", "sparse-switch")):
            values.clear()
            values.update(stable)
            pending = None
        receiver = (values.get(regs[1]) or {}) if len(regs) > 1 else {}
        if op.startswith("move-result"):
            if regs:
                values[regs[0]] = pending
            pending = None
        elif op.startswith("move-object") and len(regs) >= 2:
            values[regs[0]] = values.get(regs[1])
        elif (
            op.startswith(
                (
                    "const",
                    "new-",
                    "iget",
                    "sget",
                    "aget",
                    "move",
                    "add-",
                    "sub-",
                    "mul-",
                    "div-",
                    "rem-",
                    "and-",
                    "or-",
                    "xor-",
                    "shl-",
                    "shr-",
                    "ushr-",
                    "neg-",
                    "not-",
                    "int-to-",
                    "long-to-",
                    "float-to-",
                    "double-to-",
                    "array-length",
                    "instance-of",
                    "cmp",
                )
            )
            and regs
        ):
            values.pop(regs[0], None)
        if op.startswith("const-string") and regs:
            literal = re.search(r', "(.*)"$', text, re.S)
            if literal:
                values[regs[0]] = {"literal": literal[1], "offset": offset}
        elif op.startswith("const") and regs:
            number = re.search(r", (-?\d+)$", text)
            if number:
                values[regs[0]] = {"integer": int(number[1])}
        elif op == "new-instance" and regs:
            cls = re.search(r", (L[^;]+;)$", text)
            if cls:
                values[regs[0]] = {"instance": cls[1], "allocation": offset}
        if op == "sget-object" and regs:
            if field:
                values[regs[0]] = {"static_field": field.group(0), "offset": offset}
            for api, category in (
                ("Landroid/provider/CallLog$Calls;->CONTENT_URI", "call_logs"),
                ("Landroid/provider/Telephony$Sms;->CONTENT_URI", "sms"),
                ("Landroid/provider/ContactsContract", "contacts"),
                ("Landroid/provider/Browser;->BOOKMARKS_URI", "browser_history"),
                ("Landroid/provider/MediaStore$Images$Media;->EXTERNAL_CONTENT_URI", "media_images"),
            ):
                if api in text and (category != "contacts" or "CONTENT_URI" in text):
                    values[regs[0]] = {"provider": category, "offset": offset, "api": text[:400]}
        if field and op.startswith("sput"):
            sites.append(
                {
                    "tag": "static_field_write",
                    "field": field.group(0),
                    "offset": offset,
                    "value": values.get(regs[0]) if regs else None,
                }
            )
        if field and op == "iput-object" and instance_method and receiver.get("parameter") == 0:
            value = values.get(regs[0]) or {}
            if value.get("call_result"):
                sites.append(
                    {
                        "tag": "this_field_result_write",
                        "field": field.group(0),
                        "offset": offset,
                        "source": value,
                    }
                )
        if field and op.startswith("iput"):
            sites.append({"tag": "instance_field_write", "field": field.group(0), "offset": offset})
        if field and op == "iget-object" and instance_method and receiver.get("parameter") == 0:
            sites.append({"tag": "this_field_read", "field": field.group(0), "offset": offset})
            values[regs[0]] = {"this_field": field.group(0), "offset": offset}
        if not op.startswith("invoke"):
            continue
        pending = None
        tag = None
        if "Landroid/net/Uri;->parse(Ljava/lang/String;)" in text and regs:
            source = values.get(regs[0]) or {}
            category = private_provider(source.get("literal", ""))
            if category:
                pending = {"provider": category, "offset": offset, "api": text[:400]}
        elif "Ljava/net/Socket;->getInputStream(" in text:
            tag = "socket_receive"
        elif "Ljava/net/HttpURLConnection;->getInputStream(" in text:
            tag = "http_receive"
        elif "Ljava/io/BufferedReader;->readLine(" in text or "Ljava/io/InputStream;->read(" in text:
            tag = "stream_read"
        elif any(
            x in text
            for x in (
                "Landroid/accessibilityservice/AccessibilityService;->performGlobalAction(",
                "Landroid/accessibilityservice/AccessibilityService;->dispatchGesture(",
                "Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(",
            )
        ):
            tag = "accessibility_control"
        elif "Landroid/content/ContentResolver;->query(" in text:
            tag = "database_read"
            uri = values.get(regs[1]) if len(regs) > 1 else None
            if uri and "provider" in uri:
                tags.add("query_" + uri["provider"])
                sites.append(
                    {
                        "tag": "query_" + uri["provider"],
                        "offset": offset,
                        "api": text[:400],
                        "uri_source": uri,
                    }
                )
            elif uri and "static_field" in uri:
                sites.append(
                    {
                        "tag": "query_static_field",
                        "offset": offset,
                        "api": text[:400],
                        "field": uri["static_field"],
                        "uri_source": uri,
                    }
                )
        elif "Lorg/json/JSONObject;->getString(" in text or "Lorg/json/JSONObject;->optString(" in text:
            pending = {"json": True, "offset": offset, "api": text[:400]}
        elif "Landroid/telephony/SmsManager;->sendTextMessage(" in text and len(regs) >= 4:
            destination, body = values.get(regs[1]), values.get(regs[3])
            if destination and body and "parameter" in destination and "parameter" in body:
                sites.append(
                    {
                        "tag": "sms_parameter_sink",
                        "destination": destination["parameter"],
                        "body": body["parameter"],
                        "offset": offset,
                        "api": text[:400],
                    }
                )
            if destination and body and destination.get("json") and body.get("json") and destination != body:
                tag = "structured_sms_dispatch"
                sites.extend(
                    [
                        {"tag": "structured_sms_destination", **destination},
                        {"tag": "structured_sms_body", **body},
                    ]
                )
        elif (
            "Landroid/media/MediaRecorder;->start(" in text
            or "Landroid/media/AudioRecord;->startRecording(" in text
        ):
            tag = "microphone_recording"
        elif "Landroid/view/accessibility/AccessibilityEvent;->getText(" in text:
            tag = "accessibility_text"
        elif "Landroid/database/Cursor;->getString(" in text:
            tag = "cursor_read"
        elif any(
            x in text
            for x in (
                "Landroid/telephony/SmsMessage;->getMessageBody(",
                "Landroid/telephony/SmsMessage;->getDisplayMessageBody(",
            )
        ):
            tag = "incoming_sms"
        elif "Landroid/app/admin/DevicePolicyManager;->resetPassword(" in text:
            tag = "device_password_reset"
        elif "Landroid/app/admin/DevicePolicyManager;->lockNow(" in text:
            tag = "device_lock"
        elif "Landroid/view/MotionEvent;->obtain(J J I " in text and len(regs) > 4:
            action = (values.get(regs[4]) or {}).get("integer")
            if action in (0, 1):
                tag = "touch_down_create" if action == 0 else "touch_up_create"
        elif any(
            x in text
            for x in (
                "Landroid/app/Instrumentation;->sendPointerSync(",
                "Landroid/webkit/WebView;->dispatchTouchEvent(",
            )
        ):
            tag = "touch_dispatch"
        elif "Landroid/content/pm/PackageManager;->setComponentEnabledSetting(" in text and len(regs) >= 3:
            if (values.get(regs[2]) or {}).get("integer") == 2:
                tag = "component_disable"
        elif "Landroid/webkit/WebView;->addJavascriptInterface(" in text and len(regs) >= 3:
            webview, interface, name = (values.get(r) or {} for r in regs[:3])
            if name.get("literal") and (
                interface.get("instance") or (instance_method and interface.get("parameter") == 0)
            ):
                sites.append(
                    {
                        "tag": "webview_bridge",
                        "offset": offset,
                        "api": text[:400],
                        "interface": interface,
                        "name": name["literal"],
                        "webview": webview,
                    }
                )
        elif "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)" in text and len(regs) >= 2:
            url = values.get(regs[1]) or {}
            if url.get("literal", "").startswith("file:///android_asset/"):
                sites.append(
                    {
                        "tag": "webview_asset",
                        "offset": offset,
                        "api": text[:400],
                        "url": url["literal"],
                        "webview": values.get(regs[0]) or {},
                    }
                )
        if "->setContentView(I)V" in text and len(regs) > 1:
            layout = values.get(regs[1]) or {}
            if "integer" in layout:
                sites.append(
                    {
                        "tag": "layout_load",
                        "resource_id": layout["integer"],
                        "offset": offset,
                        "api": text[:400],
                    }
                )
        if "Ljavax/crypto/Cipher;->init(" in text and len(regs) > 1:
            if (values.get(regs[1]) or {}).get("integer") == 1:
                tags.add("cipher_encrypt_init")
                sites.append({"tag": "cipher_encrypt_init", "offset": offset, "api": text[:400]})
        for signature, semantic in (
            ("Ljavax/crypto/CipherOutputStream;->write(", "cipher_stream_write"),
            ("Ljava/io/FileInputStream;->read(", "file_input_read"),
            ("Ljava/io/File;->delete()Z", "file_delete"),
            ("Ljava/io/File;->listFiles()", "file_enumeration"),
            ("Landroid/os/Environment;->getExternalStorageDirectory()", "shared_storage_root"),
        ):
            if signature in text:
                tags.add(semantic)
                sites.append({"tag": semantic, "offset": offset, "api": text[:400]})
        if "Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;)V" in text and len(regs) > 1:
            thread, runnable = values.get(regs[0]) or {}, values.get(regs[1]) or {}
            if thread.get("instance") == "Ljava/lang/Thread;" and runnable.get("instance"):
                thread["thread_callback"] = runnable["instance"]
        if "Ljava/lang/Thread;->start()V" in text and regs:
            thread = values.get(regs[0]) or {}
            if thread.get("thread_callback"):
                sites.append(
                    {
                        "tag": "scheduled_callback",
                        "owner": thread["thread_callback"],
                        "method": "run()V",
                        "offset": offset,
                        "api": text[:400],
                    }
                )
        # Resolve only a concrete object passed to a scheduling API. Merely
        # declaring/constructing a Runnable must never create a callback edge.
        callback = None
        if (
            any(
                x in text
                for x in (
                    "Landroid/os/Handler;->post(",
                    "Landroid/os/Handler;->postDelayed(",
                    "Ljava/util/concurrent/Executor;->execute(",
                    "Ljava/util/concurrent/ExecutorService;->submit(",
                    "Ljava/util/concurrent/ScheduledExecutorService;->scheduleAtFixedRate(",
                    "Ljava/util/concurrent/ScheduledExecutorService;->scheduleWithFixedDelay(",
                    "Landroid/app/Activity;->runOnUiThread(",
                )
            )
            and len(regs) > 1
        ):
            callback = values.get(regs[1])
        if callback and callback.get("instance"):
            sites.append(
                {
                    "tag": "scheduled_callback",
                    "owner": callback["instance"],
                    "method": "run()V",
                    "offset": offset,
                    "api": text[:400],
                }
            )
        json_args = {str(i): values[r] for i, r in enumerate(regs) if values.get(r) and values[r].get("json")}
        if len(json_args) >= 2:
            sites.append(
                {"tag": "structured_call", "offset": offset, "api": text[:400], "arguments": json_args}
            )
        if tag:
            tags.add(tag)
            sites.append({"tag": tag, "offset": offset, "api": text[:400]})
        # Preserve a direct call result through documented representation-only
        # conversions. Unknown methods are new origins, never assumed taint
        # propagators. This is used for lifecycle field correlation, not taint.
        if pending is None and not text.endswith(")V"):
            pending = {"call_result": text[:800], "offset": offset}
            if regs and any(
                api in text
                for api in (
                    "Lorg/json/JSONObject;->toString()Ljava/lang/String;",
                    "Ljava/lang/String;->toString()Ljava/lang/String;",
                )
            ):
                pending = values.get(regs[0])
    if len(sites) > 4096:
        tags.add("register_site_limit")
    return tags, sites[:4096]
