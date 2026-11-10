"""Describe runtime coverage from observed guest logs, without inventing malware verdicts."""


def coverage(logs, launch, processes, package):
    warnings = []
    if "Events injected: 1" not in launch:
        warnings.append(
            "The launcher activity did not start successfully; app behavior coverage is incomplete."
        )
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
