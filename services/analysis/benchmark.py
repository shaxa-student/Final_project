"""Independent evaluation accounting. Unknowns and duplicates never improve a pass rate."""

import math


def wilson(successes, total):
    if not total:
        return [0.0, 1.0]
    z = 1.959963984540054
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def evaluate(rows, score_key="score"):
    hashes = [r["sha256"] for r in rows]
    if len(hashes) != len(set(hashes)):
        raise ValueError("Duplicate hashes invalidate the evaluation")
    if any(
        r["label"] not in {"malware", "benign"} or r.get("split") not in {"holdout", "regression"}
        for r in rows
    ):
        raise ValueError("Evaluation requires labelled holdout or regression records")
    invalid = [r for r in rows if r.get("input_valid") is False]
    rows = [r for r in rows if r.get("input_valid") is not False]
    positive = [r for r in rows if r["label"] == "malware"]
    negative = [r for r in rows if r["label"] == "benign"]

    def detected(r):
        return r.get(score_key) is not None and r[score_key] >= 70

    def abstained(r):
        return not detected(r) and (r.get(score_key) is None or not r.get("analysis_complete"))

    tp = sum(detected(r) for r in positive)
    fp = sum(detected(r) for r in negative)
    tn = sum(not detected(r) and not abstained(r) for r in negative)
    recall = wilson(tp, len(positive))
    specificity = wilson(tn, len(negative))
    reasons = []
    if any(r.get("split") == "regression" for r in rows):
        reasons.append("Previously used regression samples cannot establish independent reliability")
    if len(positive) < 100 or len(negative) < 100:
        reasons.append("Fewer than 100 independently labelled samples in either class")
    if len({r["family"] for r in positive}) < 10:
        reasons.append("Fewer than 10 malware families")
    if any(not r.get("independent_label_verified") for r in rows):
        reasons.append("Reference labels are not independently verified")
    if any(not r.get("representative_recent_sample") for r in rows):
        reasons.append("Corpus does not establish representative recent deployment coverage")
    if recall[0] < 0.90 or specificity[0] < 0.90:
        reasons.append("95% confidence lower bound is below 90% for detection sensitivity or specificity")
    return {
        "samples": len(rows),
        "invalid_inputs_rejected": len(invalid),
        "malware": len(positive),
        "benign": len(negative),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "missed_or_abstained_malware": len(positive) - tp,
        "abstentions": sum(abstained(r) for r in rows),
        "recall": tp / len(positive) if positive else None,
        "false_positive_rate": fp / len(negative) if negative else None,
        "specificity_including_abstentions": tn / len(negative) if negative else None,
        "recall_95ci": recall,
        "specificity_95ci": specificity,
        "target_90_percent_validated": not reasons,
        "gate_blockers": reasons,
        "threshold": 70,
        "score_key": score_key,
    }
