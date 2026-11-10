"""Bounded, conservative register/object flow into cloud database writes.

Only matching values survive CFG joins. Unknown calls invalidate passed object
fields. No execution, network access, app identities or presumed getter/setter names.
"""

import re
from collections import deque
from dataclasses import dataclass

from services.analysis.android_registers import FIELD, registers

CALL = re.compile(r"(L[^;]+;)->([^\s(]+)(\([^)]*\)\S+)")
NOTIFICATION = "Landroid/service/notification/NotificationListenerService;"
POSTED = "onNotificationPosted(Landroid/service/notification/StatusBarNotification;)V"
CLOUD = "Lcom/google/firebase/database/DatabaseReference;"
MAX_METHODS = 96
MAX_INSTRUCTIONS = 4096
MAX_STEPS = 30000


def target(text):
    m = CALL.search(text)
    return "".join(m.groups()).replace(" ", "") if m else ""


@dataclass(frozen=True)
class Value:
    kind: str
    data: str = ""
    sources: frozenset[tuple[str, int]] = frozenset()


def intersect(left, right):
    return {k: v for k, v in left.items() if right.get(k) == v}


def accessor(origin, instructions):
    """Resolve only literal field-store setters / field-load getters."""
    params = origin.get("parameter_registers", [])
    if origin.get("is_static") or not params or len(instructions) != 2:
        return None
    (_, first), (_, last) = instructions
    op, text = first.get_name(), first.get_output()
    regs, field = registers(text), FIELD.search(text)
    if not field or len(regs) < 2 or regs[1] != params[0]:
        return None
    if op == "iput-object" and last.get_name() == "return-void" and regs[0] in params[1:]:
        return {"kind": "setter", "field": field.group(0), "argument": params.index(regs[0])}
    if (
        op == "iget-object"
        and last.get_name() == "return-object"
        and registers(last.get_output()) == [regs[0]]
    ):
        return {"kind": "getter", "field": field.group(0)}
    return None


class ObjectFlows:
    def __init__(self):
        self.accessors = {}
        self.serialized_fields: set[str] = set()
        self.candidates = []
        self.limited = False

    def inspect(self, origin, instructions):
        name = target(origin["method"])
        summary = accessor(origin, instructions)
        if summary:
            if len(self.accessors) < 50000:
                self.accessors[name] = {**summary, "method": origin}
                # Firebase serializes public JavaBean getters. Arbitrary method
                # names and private getters do not establish serialization.
                method_name = origin["method"].split("->", 1)[1]
                if (
                    summary["kind"] == "getter"
                    and origin.get("is_public")
                    and re.match(r"get[A-Z][^(]*\(\)", method_name)
                ):
                    self.serialized_fields.add(summary["field"])
            else:
                self.limited = True
        if not any(
            i.get_name().startswith("invoke") and CLOUD + "->setValue(" in i.get_output()
            for _, i in instructions
        ):
            return
        if len(self.candidates) >= MAX_METHODS or len(instructions) > MAX_INSTRUCTIONS:
            self.limited = True
            return
        self.candidates.append((origin, instructions))

    def analyze(self, inherits):
        flows = []
        for origin, instructions in self.candidates:
            result, limited = self.trace(origin, instructions)
            self.limited |= limited
            owner = origin["method"].split("->")[0]
            callback = origin["method"].split("->")[1].replace(" ", "") == POSTED
            for flow in result:
                flow["notification_callback"] = callback and inherits(owner, NOTIFICATION)
                flows.append(flow)
        notifications = [
            f
            for f in flows
            if f["notification_callback"] and f["notification_sources"] and f["silenced"] and f["dismissed"]
        ]
        inputs = [f for f in flows if len(f["input_sources"]) >= 2]
        findings = []
        if notifications and inputs:
            findings.append(
                {
                    "id": "android.notification_cloud_suppression",
                    "title": "Notification content reaches cloud writes alongside alert suppression and uploaded form inputs",
                    "points": 75,
                    "origin": "Bounded Android control-flow and object-field provenance",
                    "evidence": [{"notification_flows": notifications[:2], "form_input_flows": inputs[:2]}],
                    "interpretation": "A real notification callback passes notification-derived content to Firebase setValue through resolved object fields or direct arguments. On the same modeled control-flow path, silent ringer mode and dismissal of all notifications also occur. A separate method submits at least two text-input values to the same cloud API. This supports review of notification interception plus form-data collection; field semantics, authentication, user consent, destination identity and successful remote delivery remain unproved. Authorized notification synchronization or management software can require review too. Only identical provenance survives branch joins; exceptions, general heap aliases and arbitrary helper effects are not modeled.",
                }
            )
        return {
            "findings": findings,
            "flows": flows[:32],
            "coverage_warnings": ["Bounded cloud/object data-flow inspection was incomplete"]
            if self.limited
            else [],
        }

    def trace(self, origin, instructions):
        if not instructions:
            return [], False
        by_offset = dict(instructions)
        offsets = list(by_offset)
        next_offset = dict(zip(offsets, offsets[1:]))
        owner = origin["method"].split("->")[0]
        callback = origin["method"].split("->")[1].replace(" ", "") == POSTED
        params = origin.get("parameter_registers", [])
        initial = {}
        if params and not origin.get("is_static"):
            initial[params[0]] = Value("this", owner)
            if callback and len(params) > 1:
                initial[params[1]] = Value("notification_event")
        states = {offsets[0]: initial}
        pending = deque([offsets[0]])
        steps = 0
        limited = False

        def transfer(offset, state):
            state = dict(state)
            ins = by_offset[offset]
            op, text = ins.get_name(), ins.get_output()
            regs = registers(text)
            values = [state.get(r) for r in regs]
            call = target(text) if op.startswith("invoke") else ""
            result = state.pop("$result", None)
            if regs and "wide" in op and op.startswith(("const", "move", "iget", "sget", "aget")):
                state.pop("v" + str(int(regs[0][1:]) + 1), None)
            field = FIELD.search(text)
            if op.startswith("move-result") and regs:
                state.pop(regs[0], None)
                if result:
                    state[regs[0]] = result
            elif op.startswith("move-object") and len(regs) >= 2:
                state.pop(regs[0], None)
                if values[1]:
                    state[regs[0]] = values[1]
            elif op.startswith("const-string") and regs:
                match = re.search(r', "(.*)"$', text, re.S)
                state[regs[0]] = Value("literal", match[1]) if match else Value("unknown")
            elif op.startswith("const") and regs:
                state[regs[0]] = Value("constant", text.rsplit(", ", 1)[-1])
            elif op == "new-instance" and regs:
                cls = text.rsplit(", ", 1)[-1]
                allocation = str(offset) + ":" + cls
                # A loop returning to an allocation creates a new object.
                for k in list(state):
                    if k.startswith("heap:" + allocation + ":"):
                        state.pop(k)
                state[regs[0]] = Value("object", allocation)
            elif op == "iget-object" and regs and field:
                state.pop(regs[0], None)
                receiver = values[1]
                if (
                    receiver
                    and receiver.kind == "notification"
                    and field.group(0) == "Landroid/app/Notification;->extras Landroid/os/Bundle;"
                ):
                    state[regs[0]] = Value("notification_bundle")
                elif (
                    receiver
                    and receiver.kind == "notification"
                    and field.group(0) == "Landroid/app/Notification;->tickerText Ljava/lang/CharSequence;"
                ):
                    state[regs[0]] = Value("text", sources=frozenset({("notification", offset)}))
                elif receiver and receiver.kind == "object":
                    value = state.get("heap:" + receiver.data + ":" + field.group(0))
                    if value:
                        state[regs[0]] = value
            elif op == "iput-object" and len(regs) >= 2 and field:
                receiver = values[1]
                if receiver and receiver.kind == "object":
                    k = "heap:" + receiver.data + ":" + field.group(0)
                    state.pop(k, None)
                    if values[0]:
                        state[k] = values[0]
            elif op.startswith("invoke"):
                ret = None
                receiver = values[0] if values else None
                summary = self.accessors.get(call)
                if (
                    summary
                    and receiver
                    and receiver.kind == "object"
                    and receiver.data.split(":", 1)[1] == call.split(";", 1)[0] + ";"
                ):
                    k = "heap:" + receiver.data + ":" + summary["field"]
                    if summary["kind"] == "setter":
                        state.pop(k, None)
                        arg = summary["argument"]
                        if arg < len(values) and values[arg]:
                            state[k] = values[arg]
                    else:
                        ret = state.get(k)
                elif (
                    call
                    == "Landroid/service/notification/StatusBarNotification;getNotification()Landroid/app/Notification;"
                    and receiver
                    and receiver.kind == "notification_event"
                ):
                    ret = Value("notification")
                elif (
                    call.startswith("Landroid/os/Bundle;get")
                    and receiver
                    and receiver.kind == "notification_bundle"
                    and len(values) > 1
                    and values[1]
                    and values[1].kind == "literal"
                    and values[1].data
                    in {"android.title", "android.text", "android.bigText", "android.textLines"}
                ):
                    ret = Value("text", sources=frozenset({("notification", offset)}))
                elif call == "Landroid/widget/EditText;getText()Landroid/text/Editable;":
                    ret = Value("text", sources=frozenset({("input", offset)}))
                elif (
                    call
                    in {
                        "Ljava/lang/Object;toString()Ljava/lang/String;",
                        "Ljava/lang/CharSequence;toString()Ljava/lang/String;",
                        "Ljava/lang/String;toString()Ljava/lang/String;",
                        "Ljava/lang/String;trim()Ljava/lang/String;",
                    }
                    and receiver
                    and receiver.kind == "text"
                ):
                    ret = receiver
                elif call.startswith(CLOUD + "setValue("):
                    pass  # Examined only after fixed point; no provisional findings.
                elif call == "Landroid/media/AudioManager;setRingerMode(I)V":
                    state.pop("$silent", None)
                    if len(values) > 1 and values[1] == Value("constant", "0"):
                        state["$silent"] = Value("site", str(offset))
                elif (
                    call == owner + "cancelAllNotifications()V"
                    or call == NOTIFICATION + "cancelAllNotifications()V"
                ):
                    if receiver == Value("this", owner):
                        state["$dismissed"] = Value("site", str(offset))
                else:
                    # Unmodeled callees can mutate/retain object arguments. Do
                    # not invent propagation or retain previously written fields.
                    for value in values:
                        if value and value.kind == "object":
                            for k in list(state):
                                if k.startswith("heap:" + value.data + ":"):
                                    state.pop(k)
                if ret:
                    state["$result"] = ret
            elif op not in {"nop", "check-cast", "monitor-enter", "monitor-exit"} and not op.startswith(
                ("if-", "goto", "return", "throw", "iput", "sput", "aput", "packed-switch", "sparse-switch")
            ):
                if regs:
                    state.pop(regs[0], None)
                    if "wide" in op or "long" in op or "double" in op:
                        state.pop("v" + str(int(regs[0][1:]) + 1), None)
            return state

        def successors(offset):
            nonlocal limited
            ins = by_offset[offset]
            op = ins.get_name()
            if op.startswith(("return", "throw")):
                return []
            following = [next_offset[offset]] if offset in next_offset else []
            if op.startswith(("if-", "goto", "packed-switch", "sparse-switch")):
                if not hasattr(ins, "get_ref_off"):
                    limited = True
                    return []
                dest = offset + ins.get_ref_off() * 2
                if op in {"packed-switch", "sparse-switch"}:
                    payload = by_offset.get(dest)
                    if payload is None or not hasattr(payload, "get_targets"):
                        limited = True
                        return []
                    destinations = [offset + d * 2 for d in payload.get_targets()] + following
                else:
                    destinations = [dest] + (following if op.startswith("if-") else [])
                if any(d not in by_offset for d in destinations):
                    limited = True
                return [d for d in destinations if d in by_offset]
            return following

        while pending and steps < MAX_STEPS:
            offset = pending.popleft()
            steps += 1
            after = transfer(offset, states[offset])
            for dest in successors(offset):
                merged = intersect(states[dest], after) if dest in states else after
                if dest not in states or merged != states[dest]:
                    states[dest] = merged
                    pending.append(dest)
        if pending or limited:
            return [], True
        flows = []
        for offset in offsets:
            ins = by_offset[offset]
            text, op = ins.get_output(), ins.get_name()
            if (
                offset not in states
                or not op.startswith("invoke")
                or not target(text).startswith(CLOUD + "setValue(")
            ):
                continue
            state = states[offset]
            regs = registers(text)
            value = state.get(regs[1]) if len(regs) > 1 else None
            if not value:
                continue
            fields = []
            sources = set(value.sources)
            if value.kind == "object":
                prefix = "heap:" + value.data + ":"
                for k, v in state.items():
                    field = k.removeprefix(prefix)
                    if k.startswith(prefix) and field in self.serialized_fields and v.sources:
                        fields.append({"field": field, "sources": sorted(v.sources)})
                        sources.update(v.sources)
            if not sources:
                continue
            # Dismissal can follow the write. Require it in the same straight
            # normal-flow continuation, with no branch or unrelated return.
            dismissed = state.get("$dismissed")
            cursor = next_offset.get(offset)
            for _ in range(12):
                if cursor is None:
                    break
                i = by_offset[cursor]
                if i.get_name().startswith(
                    ("if-", "goto", "return", "throw", "packed-switch", "sparse-switch")
                ):
                    break
                current = states.get(cursor, {})
                updated = transfer(cursor, current)
                dismissed = dismissed or updated.get("$dismissed")
                cursor = next_offset.get(cursor)
            flows.append(
                {
                    "method": origin,
                    "sink_offset": offset,
                    "sink_api": text,
                    "object_fields": fields[:12],
                    "notification_sources": sorted(s for s in sources if s[0] == "notification"),
                    "input_sources": sorted(s for s in sources if s[0] == "input"),
                    "silenced": silent.data if (silent := state.get("$silent")) else None,
                    "dismissed": dismissed.data if dismissed else None,
                }
            )
        return flows, False
