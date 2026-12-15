"""Describe runtime coverage from observed guest logs, without inventing malware verdicts."""

import re


def launch_ok(output):
    return any(line.strip() == "Events injected: 1" for line in output.splitlines())


def process_started(logs, package):
    """Use ActivityManager process creation, not arbitrary references to a package."""
    return bool(
        re.search(r"\bActivityManager\s*:\s+Start proc \d+:" + re.escape(package) + r"(?::[\w.]+)?/", logs)
    )


def coverage(logs, launch, processes, package):
    warnings = []
    if not launch_ok(launch):
        warnings.append(
            "The launcher activity did not start successfully; app behavior coverage is incomplete."
        )
    elif launch.startswith("[") and not process_started(logs, package):
        warnings.append("Android accepted the launch request but the app process start was not confirmed.")
    if not any(package in line for line in processes.splitlines()):
        warnings.append("No matching app process remained at the end of observation.")
    if any("Unable to start service" in line and package in line for line in logs.splitlines()):
        warnings.append("Android reported a service startup failure; background behavior may not have run.")
    if "Dex checksum does not match" in logs:
        warnings.append(
            "Android reported a runtime DEX checksum mismatch; protected code may not have loaded fully."
        )
    if "FATAL EXCEPTION" in logs:
        warnings.append("A fatal exception occurred in the captured guest logs; inspect event attribution.")
    return warnings
