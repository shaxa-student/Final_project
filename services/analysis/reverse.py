"""Bounded disassembly context for analyst review, never execution or malware proof."""

MAX_WINDOWS = 40


def priority(signal):
    groups = set(signal["groups"])
    sensitive = groups & {
        "dynamic_loading",
        "command_execution",
        "accessibility_control",
        "sensitive_access",
        "sms_sending",
        "remote_message",
        "credential_input",
    }
    return (
        10 * len(sensitive)
        + 6 * bool(sensitive and groups & {"decryption", "delay", "network"})
        + 4 * bool(groups & {"debugger_checks", "emulator_checks"})
        + len(groups)
        + (12 if signal.get("location", {}).get("scope") == "application" else 0)
    )


def retain_window(windows, signal, instructions):
    """Keep the strongest methods across all namespaces, with byte offsets and gaps."""
    rank = priority(signal)
    if len(windows) >= MAX_WINDOWS and rank <= windows[-1]["priority"]:
        return
    targets = {item["offset"] for rows in signal["groups"].values() for item in rows}
    selected = set()
    # Include each API site before adding context; distant calls must not crowd one another out.
    sites = [i for i, (offset, _) in enumerate(instructions) if offset in targets][:12]
    selected.update(sites)
    for delta in (-2, -1, 1, 2):
        for i in sites:
            if 0 <= i + delta < len(instructions) and len(selected) < 28:
                selected.add(i + delta)
    lines = [
        {
            "offset": instructions[i][0],
            "opcode": instructions[i][1].get_name(),
            "operands": instructions[i][1].get_output()[:240],
        }
        for i in sorted(selected)
    ]
    windows.append(
        {
            **signal,
            "priority": rank,
            "instructions": lines,
            "instruction_count": len(instructions),
            "omitted_instructions": len(instructions) - len(lines),
            "interpretation": "Selected static instructions; gaps and branches remain. Co-occurrence is not data flow.",
        }
    )
    windows.sort(key=lambda row: -row["priority"])
    del windows[MAX_WINDOWS:]
