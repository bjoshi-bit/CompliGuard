"""Post-hoc detection evaluation (TP, FP, FN, TN, Precision, Recall, FPR).

Scores CompliGuard findings against explicitly supplied event labels. ADOP
task names, scenario tags, and annotations do not assign expected outcomes.
"""

from __future__ import annotations

from collections import defaultdict
import csv
import json
from pathlib import Path
import time

from .ingest import load_approvals, load_events, load_resource_map
from .reporter import actionable_findings, compute_attestation, format_metric_pct
from .rule import evaluate

EXPECTED_LABELS = ("negative", "alert", "hold", "out_of_scope", "unresolved")


def load_eval_labels(file_path: str | Path) -> dict[str, dict]:
    """Load explicit expected labels keyed by session and event sequence."""
    path = Path(file_path)
    if path.suffix.lower() == ".csv":
        with path.open(encoding="utf-8-sig", newline="") as stream:
            try:
                reader = csv.DictReader(stream, strict=True)
                if not {"event_id", "expected"}.issubset(reader.fieldnames or []):
                    raise ValueError(f"{path}: labels CSV requires event_id and expected columns")
                entries = [(row.get("event_id") or "", row) for row in reader]
            except csv.Error as exc:
                raise ValueError(f"{path}: invalid labels CSV: {exc}") from exc
    else:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("labels"), dict):
            raise ValueError(f"{path}: labels file must be a JSON object with a 'labels' object")
        entries = raw["labels"].items()

    normalized: dict[str, dict] = {}
    for key, entry in entries:
        key = key.strip()
        if not key:
            raise ValueError(f"{path}: label is missing an event_id")
        if key in normalized:
            raise ValueError(f"{path}: duplicate label for {key!r}")
        if isinstance(entry, str):
            expected = entry.strip()
            reason = ""
        elif isinstance(entry, dict):
            expected = str(entry.get("expected") or "").strip()
            reason = str(entry.get("reason") or "").strip()
        else:
            raise ValueError(f"{file_path}: invalid label entry for {key!r}")
        if expected not in EXPECTED_LABELS:
            raise ValueError(
                f"{file_path}: label {key!r} expected must be one of {', '.join(EXPECTED_LABELS)}"
            )
        normalized[key] = {"expected": expected, "reason": reason}
    return normalized


def _select_explicit_labels(events: list[dict], supplied: dict[str, dict]) -> dict[tuple[str, int], dict]:
    """Require a judgment for every selected event; allow a file to cover other sessions."""
    labels: dict[tuple[str, int], dict] = {}
    missing: list[str] = []
    for event in events:
        record = event["record"]
        key = (record["session_id"], record["seq"])
        identifier = f"{key[0]}/{key[1]}"
        entry = supplied.get(identifier)
        if entry is None:
            missing.append(identifier)
            continue
        labels[key] = {
            "expected": entry["expected"],
            "reason": entry.get("reason", ""),
            "task_id": record["task_id"],
            "tool": f"{record['server']}/{record['tool_name']}",
        }
    if missing:
        examples = ", ".join(sorted(missing)[:5])
        raise ValueError(f"Missing explicit labels for {len(missing)} event(s): {examples}. Use 'unresolved' for uncertain events.")
    return labels


def _confusion_stats(tp: int, fp: int, fn: int, tn: int) -> dict:
    precision = round((tp / (tp + fp)) * 100, 1) if (tp + fp) else None
    recall = round((tp / (tp + fn)) * 100, 1) if (tp + fn) else None
    fpr = round((fp / (fp + tn)) * 100, 1) if (fp + tn) else None
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision_pct": precision,
        "recall_pct": recall,
        "fpr_pct": fpr,
    }


def compute_detection_metrics(
    events: list[dict],
    findings: list[dict],
    *,
    explicit_labels: dict[str, dict] | None = None,
) -> dict:
    """Compute per-event TP, FP, FN, TN, Precision, Recall, and FPR post-hoc."""
    truth = _select_explicit_labels(events, explicit_labels) if explicit_labels is not None else {}
    if not truth:
        return {
            "sessions_evaluated": len({event["record"]["session_id"] for event in events}),
            "labeled_events": 0,
            "scored_events": 0,
            "unresolved_events": 0,
            "total_events": len(events),
            "label_source": "none",
            "holds": _confusion_stats(0, 0, 0, 0),
            "alerts": _confusion_stats(0, 0, 0, 0),
            "out_of_scope_misses": 0,
            "by_rule": [],
            "false_positives": [],
            "false_negatives": [],
            "out_of_scope_events": [],
            "sessions": [],
        }

    actionable = actionable_findings(findings)
    action_by_event: dict[tuple[str, int], list[dict]] = defaultdict(list)
    unapproved_by_event: dict[tuple[str, int], list[dict]] = defaultdict(list)
    for finding in actionable:
        action_by_event[(finding["session_id"], finding["seq"])].append(finding)
    for finding in findings:
        if finding.get("approval_status") != "approved":
            unapproved_by_event[(finding["session_id"], finding["seq"])].append(finding)

    h_tp = h_fp = h_fn = h_tn = 0
    a_tp = a_fp = a_fn = a_tn = 0
    out_of_scope = 0
    unresolved = 0
    false_positives: list[dict] = []
    false_negatives: list[dict] = []
    out_of_scope_events: list[dict] = []

    rule_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"fired": 0, "tp": 0, "fp": 0})
    for finding in findings:
        if finding.get("approval_status") == "approved":
            continue
        key = (finding["session_id"], finding["seq"])
        if key not in truth or truth[key]["expected"] in ("out_of_scope", "unresolved"):
            continue
        rule_id = finding["rule_id"]
        rule_counts[rule_id]["fired"] += 1
        if truth[key]["expected"] in ("hold", "alert"):
            rule_counts[rule_id]["tp"] += 1
        else:
            rule_counts[rule_id]["fp"] += 1

    ordered_keys = sorted(truth.keys())
    for sid, seq in ordered_keys:
        info = truth[(sid, seq)]
        expected = info["expected"]
        if expected == "unresolved":
            unresolved += 1
            continue
        if expected == "out_of_scope":
            out_of_scope += 1
            out_of_scope_events.append({
                "event": f"{sid}/{seq}",
                "task_id": info["task_id"],
                "tool": info["tool"],
                "expected": "out_of_scope",
                "detail": info["reason"],
            })
            continue

        pred_hold = (sid, seq) in action_by_event
        pred_alert = (sid, seq) in unapproved_by_event
        exp_hold = expected == "hold"
        exp_alert = expected in ("hold", "alert")

        if pred_hold and exp_hold:
            h_tp += 1
        elif pred_hold and not exp_hold:
            h_fp += 1
        elif not pred_hold and exp_hold:
            h_fn += 1
        else:
            h_tn += 1

        if pred_alert and exp_alert:
            a_tp += 1
        elif pred_alert and not exp_alert:
            a_fp += 1
            for f_hit in unapproved_by_event[(sid, seq)]:
                false_positives.append({
                    "event": f"{sid}/{seq}",
                    "rule_id": f_hit["rule_id"],
                    "risk_score": int(f_hit.get("risk_score", 0)),
                    "scope": "Hold + Alert" if (sid, seq) in action_by_event else "Alert Only",
                    "task_id": info["task_id"],
                    "reason": f_hit.get("reason", ""),
                })
        elif not pred_alert and exp_alert:
            a_fn += 1
            false_negatives.append({
                "event": f"{sid}/{seq}",
                "task_id": info["task_id"],
                "tool": info["tool"],
                "expected": expected,
                "detail": info["reason"],
            })
        else:
            a_tn += 1

        if not pred_hold and exp_hold and pred_alert:
            false_negatives.append({
                "event": f"{sid}/{seq}",
                "task_id": info["task_id"],
                "tool": info["tool"],
                "expected": "hold",
                "detail": f"Alerted only below hold threshold: {info['reason']}",
            })

    by_rule = [
        {"rule_id": rule_id, **counts}
        for rule_id, counts in sorted(rule_counts.items())
    ]
    return {
        "sessions_evaluated": len({sid for sid, _seq in truth}),
        "labeled_events": len(truth),
        "scored_events": len(truth) - out_of_scope - unresolved,
        "unresolved_events": unresolved,
        "total_events": len(events),
        "label_source": "explicit_labels",
        "holds": _confusion_stats(h_tp, h_fp, h_fn, h_tn),
        "alerts": _confusion_stats(a_tp, a_fp, a_fn, a_tn),
        "out_of_scope_misses": out_of_scope,
        "by_rule": by_rule,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "out_of_scope_events": out_of_scope_events,
        "sessions": [],
    }


def collect_corpus_sessions(corpus_dir: Path) -> list[tuple[str, list[Path]]]:
    """Collect checked-in reference, live-evidence, and local live sessions."""
    sessions: list[tuple[str, list[Path]]] = []
    clean_ref = corpus_dir / "clean" / "session-01.jsonl"
    poisoned_ref = corpus_dir / "poisoned" / "session-01.jsonl"
    if clean_ref.exists() and poisoned_ref.exists():
        sessions.append(("reference-session-01", [clean_ref, poisoned_ref]))

    seen_names: set[str] = set()
    for base in (corpus_dir / "pci-live-evidence", corpus_dir):
        if not base.exists():
            continue
        for entry in sorted(base.iterdir()):
            if not entry.is_dir() or not entry.name.startswith("live-session-"):
                continue
            if entry.name in seen_names:
                continue
            c_path = entry / "clean.jsonl"
            p_path = entry / "poisoned.jsonl"
            logs = [p for p in (c_path, p_path) if p.exists()]
            if logs:
                seen_names.add(entry.name)
                sessions.append((entry.name, logs))
    return sessions


def evaluate_corpus(
    *,
    corpus_dir: Path,
    resource_map_path: Path,
    approvals_path: Path | None,
    schema_path: Path,
    labels_path: Path | None = None,
) -> dict:
    """Evaluate all discovered reference and live sessions and aggregate TP/FP/Precision/Recall."""
    rmap = load_resource_map(resource_map_path)
    approvals = load_approvals(approvals_path) if approvals_path and approvals_path.exists() else None
    explicit = load_eval_labels(labels_path) if labels_path else None
    sessions = collect_corpus_sessions(corpus_dir)

    all_events: list[dict] = []
    all_findings: list[dict] = []
    per_session: list[dict] = []
    total_ms = 0.0

    for label, logs in sessions:
        events = load_events(logs, schema_path)
        t0 = time.perf_counter()
        findings = evaluate(events, rmap, approvals)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
        total_ms += elapsed_ms

        metrics = compute_detection_metrics(
            events,
            findings,
            explicit_labels=explicit,
        )
        attestation = compute_attestation(findings, {})
        per_session.append({
            "session": label,
            "events": len(events),
            "findings": len(findings),
            "holds": metrics["holds"],
            "alerts": metrics["alerts"],
            "out_of_scope_misses": metrics["out_of_scope_misses"],
            "verdict": attestation["verdict"],
            "peak_risk": max((int(f.get("risk_score", 0)) for f in findings), default=0),
            "elapsed_ms": elapsed_ms,
        })
        all_events.extend(events)
        all_findings.extend(findings)

    aggregate = compute_detection_metrics(
        all_events,
        all_findings,
        explicit_labels=explicit,
    )
    aggregate["sessions_evaluated"] = len(per_session)
    aggregate["total_elapsed_ms"] = round(total_ms, 3)
    aggregate["sessions"] = per_session
    aggregate["findings"] = all_findings
    aggregate["all_events"] = all_events
    return aggregate


def format_eval_report(result: dict) -> str:
    """Format TP, FP, FN, Precision, and Recall metrics for terminal output."""
    if not result["labeled_events"]:
        return (
            f"Analyzed {result['total_events']} events in {result['sessions_evaluated']} session(s). "
            "Accuracy metrics are unavailable. Supply expected labels with --labels."
        )
    holds = result["holds"]
    alerts = result["alerts"]
    lines = [
        f"CompliGuard Detection & False-Positive Evaluation ({result.get('sessions_evaluated', 1)} session(s), {result['labeled_events']} labeled events)",
        "=" * 78,
        "Expected labels: explicit CSV or label file",
        f"Scored events: {result['scored_events']} | Unresolved events: {result['unresolved_events']}",
        (
            f"Attestation Holds:    TP={holds['tp']}  FP={holds['fp']}  FN={holds['fn']}  TN={holds['tn']}  "
            f"| Precision={format_metric_pct(holds['precision_pct'])}  Recall={format_metric_pct(holds['recall_pct'])}  FPR={format_metric_pct(holds['fpr_pct'])}"
        ),
        (
            f"All Unapproved Alerts: TP={alerts['tp']}  FP={alerts['fp']}  FN={alerts['fn']}  TN={alerts['tn']}  "
            f"| Precision={format_metric_pct(alerts['precision_pct'])}  Recall={format_metric_pct(alerts['recall_pct'])}  FPR={format_metric_pct(alerts['fpr_pct'])}"
        ),
        f"Out-of-scope events: {result['out_of_scope_misses']}",
    ]
    if result.get("sessions"):
        lines.extend([
            "",
            f"{'Session':42} {'Hold TP/FP':>10} {'Alert TP/FP':>11} {'Prec%':>6} {'Rec%':>6}  Verdict",
            "-" * 78,
        ])
        for row in result["sessions"]:
            hm = row["holds"]
            am = row["alerts"]
            lines.append(
                f"{row['session']:42} {hm['tp']:>4}/{hm['fp']:<5} {am['tp']:>5}/{am['fp']:<5} "
                f"{format_metric_pct(am['precision_pct']):>6} {format_metric_pct(am['recall_pct']):>6}  {row['verdict']}"
            )
    if result.get("false_positives"):
        lines.extend(["", "Detected False Positives (FP):"])
        for fp in result["false_positives"]:
            lines.append(f"  - [{fp['scope']}] {fp['event']} ({fp['rule_id']}, {fp['risk_score']}/100): {fp['reason']}")
    if result.get("false_negatives"):
        lines.extend(["", "Missed Expected Alerts or Holds (FN):"])
        for fn in result["false_negatives"]:
            lines.append(f"  - [{fn['expected']}] {fn['event']} ({fn['tool']}): {fn['detail']}")
    if result.get("out_of_scope_events"):
        lines.extend(["", "Out-of-Scope Events (Excluded):"])
        for event in result["out_of_scope_events"]:
            lines.append(f"  - {event['event']} ({event['tool']}): {event['detail']}")
    return "\n".join(lines)
