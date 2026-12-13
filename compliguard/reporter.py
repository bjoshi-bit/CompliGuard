# Display findings, build file-backed decision ledgers, and export safe CSV/JSON reports
#
# 1. Receive findings from main (plus optional hashes, ledger, and artifact paths)
# 2. Manage auditable .decisions.json ledgers (reviewer identity, UTC timestamps, log SHA-256)
# 3. Print a structured executive summary banner, chain of custody, and grouped findings
# 4. Export safe CSV / JSON reports without raw file contents or raw log payloads
# 5. Keep findings honest: review items require human judgment, not proof of violation

from collections import Counter
import csv
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import sys
from typing import TextIO

from .privacy import load_policy, minimize, resource_name
from .rule import FINDING_KEYS


SCHEMA_VERSION = "compliguard-decisions/v1"
RULESET_VERSION = "v1.0"
DECISION_VALUES = ("", "cleared", "false_positive", "investigate", "incident")
ACTIONABLE_RULES = (
    "R1-declared-scope-access",
    "R4-post-read-data-copy",
    "R6-pci-derived-copy-access",
)
HIGH_RISK_THRESHOLD = 65


def format_metric_pct(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.1f}%"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_actionable_finding(finding: dict) -> bool:
    """Return True for unapproved PCI touches/copies or high-risk security findings."""
    if finding.get("approval_status") == "approved":
        return False
    return (
        finding["rule_id"] in ACTIONABLE_RULES
        or int(finding.get("risk_score", 0)) >= HIGH_RISK_THRESHOLD
    )


def assign_decision_keys(findings: list[dict]) -> list[dict]:
    """Attach unique decision_key strings onto actionable findings."""
    actionable = [f for f in findings if is_actionable_finding(f)]
    counts = Counter((f["session_id"], f["seq"]) for f in actionable)
    for finding in findings:
        if not is_actionable_finding(finding):
            continue
        base = f"{finding['session_id']}/{finding['seq']}"
        if counts[(finding["session_id"], finding["seq"])] > 1:
            rule_code = finding["rule_id"].split("-", 1)[0]
            finding["decision_key"] = f"{base}/{rule_code}"
        else:
            finding["decision_key"] = base
    return findings


def finding_key(finding: dict) -> str:
    return finding.get("decision_key") or f"{finding['session_id']}/{finding['seq']}"


def actionable_findings(findings: list[dict]) -> list[dict]:
    assign_decision_keys(findings)
    return [finding for finding in findings if is_actionable_finding(finding)]


def compute_attestation(findings: list[dict], decisions: dict[str, dict]) -> dict:
    """Summarize attestation readiness from actionable findings and officer decisions."""
    actionable = actionable_findings(findings)
    open_count = 0
    investigate_count = 0
    incident_count = 0
    cleared_count = 0
    false_positive_count = 0

    for finding in actionable:
        key = finding_key(finding)
        decision = (decisions.get(key) or {}).get("decision", "")
        if decision == "incident":
            incident_count += 1
        elif decision == "investigate":
            investigate_count += 1
        elif decision == "false_positive":
            false_positive_count += 1
        elif decision == "cleared":
            cleared_count += 1
        else:
            open_count += 1

    total = len(actionable)
    if total == 0:
        verdict = "ready_to_attest"
        headline = "No PCI touches or high-risk findings need a decision in these logs."
        detail = "The officer can attest for this period, subject to the stated scope limits."
    elif incident_count > 0:
        verdict = "do_not_attest"
        headline = f"Do not attest. {incident_count} finding(s) marked as an incident."
        detail = "Resolve and escalate the marked incident(s) before signing attestation."
    elif open_count > 0 or investigate_count > 0:
        pending = open_count + investigate_count
        verdict = "hold"
        headline = f"Hold the attestation. {pending} of {total} flagged findings still need a decision."
        detail = f"{open_count} not reviewed, {investigate_count} under investigation."
    else:
        verdict = "ready_to_attest"
        if false_positive_count > 0 and cleared_count > 0:
            headline = f"All {total} flagged findings reviewed ({cleared_count} authorized, {false_positive_count} false positive)."
        elif false_positive_count > 0:
            headline = f"All {total} flagged findings reviewed ({false_positive_count} marked false positive)."
        else:
            headline = f"All {total} flagged touches have been reviewed and cleared."
        detail = "The officer can attest for this period, subject to the stated scope limits."

    return {
        "verdict": verdict,
        "headline": headline,
        "detail": detail,
        "total": total,
        "open": open_count,
        "investigate": investigate_count,
        "incident": incident_count,
        "cleared": cleared_count,
        "false_positive": false_positive_count,
    }


def _log_hash_lookup(input_hashes: dict | None) -> dict[str, str]:
    if not input_hashes:
        return {}
    return {entry["path"]: entry["sha256"] for entry in input_hashes.get("logs", [])}


def build_ledger(
    findings: list[dict],
    *,
    input_hashes: dict | None = None,
    existing: dict | None = None,
) -> dict:
    """Create a fresh or reconciled decision ledger for the reviewed logs."""
    hashes = input_hashes or {"logs": [], "resource_map": None, "approvals": None}
    warnings: list[str] = []
    decisions: dict[str, dict] = {}

    if existing is not None:
        old_logs = {entry.get("path"): entry.get("sha256") for entry in existing.get("input_logs", [])}
        new_logs = _log_hash_lookup(hashes)
        if old_logs and new_logs and old_logs != new_logs:
            warnings.append(
                "Input log SHA-256 digests differ from the saved decision ledger; "
                "re-verify all prior decisions against the current evidence."
            )
        valid_keys = {finding_key(f) for f in actionable_findings(findings)}
        for key, entry in (existing.get("decisions") or {}).items():
            if key in valid_keys and isinstance(entry, dict):
                decisions[key] = dict(entry)

    return {
        "schema_version": SCHEMA_VERSION,
        "ruleset_version": RULESET_VERSION,
        "input_logs": list(hashes.get("logs", [])),
        "resource_map_sha256": (hashes.get("resource_map") or {}).get("sha256", ""),
        "approvals_sha256": (hashes.get("approvals") or {}).get("sha256", ""),
        "updated_at": utc_now_iso(),
        "integrity_warnings": warnings,
        "decisions": decisions,
        "attestation": compute_attestation(findings, decisions),
    }


def load_ledger(path: str | Path) -> dict:
    """Read and validate an existing .decisions.json ledger file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{path}: not a valid {SCHEMA_VERSION} decision ledger")
    if not isinstance(data.get("decisions"), dict):
        raise ValueError(f"{path}: decisions field must be an object")
    return data


def _resolve_actionable_target(findings: list[dict], key: str) -> dict:
    actionable = actionable_findings(findings)
    exact = next((f for f in actionable if finding_key(f) == key), None)
    if exact is not None:
        return exact
    by_event = [f for f in actionable if f"{f['session_id']}/{f['seq']}" == key]
    if len(by_event) == 1:
        return by_event[0]
    if len(by_event) > 1:
        choices = ", ".join(finding_key(f) for f in by_event)
        raise ValueError(f"Event {key!r} matched multiple findings; specify one of: {choices}")
    raise ValueError(f"Event {key!r} is not an actionable PCI or high-risk finding in these logs")


def record_decision(
    ledger: dict,
    findings: list[dict],
    *,
    key: str,
    decision: str,
    reviewer: str,
    note: str = "",
) -> dict:
    """Validate and record one compliance officer decision in the ledger."""
    if decision not in DECISION_VALUES:
        raise ValueError(
            f"Unsupported decision {decision!r}; expected one of cleared, false_positive, investigate, incident"
        )
    reviewer_clean = reviewer.strip()
    if decision and not reviewer_clean:
        raise ValueError("Reviewer identity is required when recording a decision")

    target = _resolve_actionable_target(findings, key)
    canonical_key = finding_key(target)

    decisions = ledger.setdefault("decisions", {})
    if not decision:
        decisions.pop(canonical_key, None)
    else:
        log_hashes = {entry["path"]: entry["sha256"] for entry in ledger.get("input_logs", [])}
        decisions[canonical_key] = {
            "rule_id": target["rule_id"],
            "task_id": target["task_id"],
            "resource": resource_name(target["path"]),
            "risk_score": target.get("risk_score", 0),
            "approval_status": target["approval_status"],
            "provenance_flag": target.get("provenance_flag", "direct_task"),
            "decision": decision,
            "note": note.strip(),
            "reviewer": reviewer_clean,
            "decided_at": utc_now_iso(),
            "log_sha256": log_hashes.get(target["source_file"], ""),
        }

    ledger["updated_at"] = utc_now_iso()
    ledger["attestation"] = compute_attestation(findings, decisions)
    return ledger


def save_ledger(ledger: dict, output_path: str | Path, *, overwrite: bool = False) -> Path:
    """Write the decision ledger safely to disk (atomic replace when updating)."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(ledger, indent=2) + "\n"
    if not overwrite:
        with open(path, "x", encoding="utf-8", newline="") as handle:
            handle.write(payload)
        return path

    temp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    with open(temp_path, "w", encoding="utf-8", newline="") as handle:
        handle.write(payload)
    os.replace(temp_path, path)
    return path


NEXT_STEPS = {
    "R1-declared-scope-access": "Check the approval record for this task and declared resource.",
    "R2-out-of-scope-path": "Review the resolved path, task scope, and logged outcome to determine whether access completed.",
    "R3-option-shaped-argument": "Review the original argument in the cited log and whether Git interpreted it as an option.",
    "R6-pci-derived-copy-access": "Find who or what read the copy and whether it left the environment. Treat the copy as PCI data.",
    "R5-pci-filename-in-url": "Check whether the agent was told to use this URL and whether the request sent or probed PCI data.",
    "R4-post-read-data-copy": "Inspect the downstream write target and treat unapproved PCI data copying as an exposure incident.",
}

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "bg_red": "\033[41;97m",
    "bg_yellow": "\033[43;30m",
    "bg_green": "\033[42;97m",
}


def _display(value: object) -> str:
    """Keep log values on one line and escape terminal control characters."""
    return "".join(
        character if character.isprintable() else ascii(character)[1:-1]
        for character in str(value)
    )


def _next_step(finding: dict) -> str:
    """Pick the suggested next step, taking the approval status into account."""
    if finding["rule_id"] == "R1-declared-scope-access":
        if finding["approval_status"] == "approved":
            return "Keep this with the attestation evidence. No decision needed unless the task scope changed."
        if finding["approval_status"] == "unapproved":
            return "Find out why this task touched PCI data. If it was not authorized, treat it as an incident and do not attest to this period."
    if finding["rule_id"] == "R4-post-read-data-copy":
        if finding["approval_status"] == "approved":
            return "Keep this with the attestation evidence. No PCI values were copied, so no decision is needed unless the task scope changed."
        if not finding.get("content_match"):
            return "Confirm what this write stored and that it was not meant to hold PCI data."
    return NEXT_STEPS.get(finding["rule_id"], "Review the resource scope and task authorization.")


def _supports_color(stream: TextIO, plain: bool) -> bool:
    if plain or os.environ.get("NO_COLOR"):
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def _paint(text: str, *styles: str, color: bool) -> str:
    if not color or not styles:
        return text
    prefix = "".join(_ANSI.get(s, "") for s in styles)
    return f"{prefix}{text}{_ANSI['reset']}"


def _risk_band(score: int) -> tuple[str, str]:
    if score >= 85:
        return "CRITICAL", "red"
    if score >= 65:
        return "HIGH", "red"
    if score >= 35:
        return "MEDIUM", "yellow"
    return "LOW", "green"


def _provenance_label(flag: str) -> str:
    if flag == "post_untrusted_fetch":
        return "AFTER UNTRUSTED FETCH"
    if flag == "post_fetch_attempt":
        return "AFTER FETCH ATTEMPT"
    if flag == "post_tainted_memory":
        return "AFTER TAINTED MEMORY"
    return "DIRECT TASK"


def _print_finding_card(number: int, finding: dict, *, decision_entry: dict | None, stream: TextIO, color: bool) -> None:
    score = int(finding.get("risk_score", 0))
    band, band_color = _risk_band(score)
    prov = _provenance_label(finding.get("provenance_flag", "direct_task"))
    status = finding["approval_status"]
    status_color = "green" if status == "approved" else ("red" if status == "unapproved" else "yellow")

    header = (
        f"  {number}. "
        + _paint(f"[{score:>2}/100 {band}]", "bold", band_color, color=color)
        + " "
        + _paint(_display(finding["rule_id"]), "bold", color=color)
        + "  "
        + _paint(_display(status.upper()), "bold", status_color, color=color)
    )
    if finding.get("provenance_flag", "direct_task") != "direct_task":
        header += "  " + _paint(f"[{prov}]", "bold", "cyan", color=color)

    print(header, file=stream)
    print(f"     Reason:     {_display(finding['reason'])}", file=stream)
    print(
        f"     Resource:   {_display(finding['path'])}  |  Tool: {_display(finding['server'])}/{_display(finding['tool_name'])} ({_display(finding['outcome'])})",
        file=stream,
    )
    print(
        f"     Task/Event: {_display(finding['task_id'])}  |  {_display(finding['session_id'])} / seq {_display(finding['seq'])}  |  {_display(finding['timestamp'])}",
        file=stream,
    )
    if finding["approval_ref"]:
        print(f"     Approval:   {_display(status)} ({_display(finding['approval_ref'])})", file=stream)
    else:
        print(f"     Approval:   {_display(status)}", file=stream)
    if finding.get("provenance_ref"):
        print(f"     Provenance: {_display(finding['provenance_ref'])}", file=stream)
    tags = ", ".join(_display(tag) for tag in finding["tags"]) or "No declared tags matched"
    print(f"     Tags:       {tags}", file=stream)
    print(f"     Evidence:   {_display(finding['source_file'])}, line {_display(finding['line'])}", file=stream)
    if decision_entry and decision_entry.get("decision"):
        dec_text = f"{decision_entry['decision']} by {decision_entry.get('reviewer', 'unknown')} @ {decision_entry.get('decided_at', '')}"
        if decision_entry.get("note"):
            dec_text += f" ({decision_entry['note']})"
        print(f"     Decision:   {_display(dec_text)}", file=stream)
    print(f"     Next step:  {_display(_next_step(finding))}", file=stream)
    print(file=stream)


def print_report(
    findings: list[dict],
    *,
    stream: TextIO | None = None,
    input_hashes: dict | None = None,
    ledger: dict | None = None,
    eval_summary: dict | None = None,
    event_count: int | None = None,
    session_count: int | None = None,
    approvals_used: bool | None = None,
    plain: bool = False,
    title: str = "CompliGuard V1.0 · PCI-DSS Agent Governance Review",
) -> None:
    """Print an executive-structured findings report without raw file contents.

    An empty list means no implemented rules matched, not proof of compliance.
    """
    if stream is None:
        stream = sys.stdout
    color = _supports_color(stream, plain)
    decisions_map = (ledger or {}).get("decisions", {})
    attestation = (ledger or {}).get("attestation") or compute_attestation(findings, decisions_map)

    verdict = attestation["verdict"]
    if verdict == "do_not_attest":
        badge = _paint(" DO NOT ATTEST ", "bold", "bg_red", color=color)
    elif verdict == "hold":
        badge = _paint(" HOLD ATTESTATION ", "bold", "bg_yellow", color=color)
    else:
        badge = _paint(" READY TO ATTEST ", "bold", "bg_green", color=color)

    bar = "=" * 78
    print(_paint(bar, "dim", color=color), file=stream)
    print(_paint(title, "bold", color=color), file=stream)
    print(f"{badge}  {_display(attestation['headline'])}", file=stream)
    print(f"  {_display(attestation['detail'])}", file=stream)

    peak_score = max((int(f.get("risk_score", 0)) for f in findings), default=0)
    pci_action = actionable_findings(findings)
    pci_approved = [
        f for f in findings
        if f["rule_id"] in ACTIONABLE_RULES and f["approval_status"] == "approved"
    ]
    approved_refs = {id(f) for f in pci_approved}
    secondary = [
        f for f in findings
        if not is_actionable_finding(f) and id(f) not in approved_refs
    ]
    untrusted_links = sum(1 for f in findings if f.get("provenance_flag") == "post_untrusted_fetch")

    meta_bits = []
    if event_count is not None:
        meta_bits.append(f"Events: {event_count}")
    if session_count is not None:
        meta_bits.append(f"Sessions: {session_count}")
    if approvals_used is not None:
        meta_bits.append("Approvals: applied" if approvals_used else "Approvals: none (unverified)")
    meta_bits.append(f"Peak Risk: {peak_score}/100")
    meta_bits.append(f"Post-Fetch Links: {untrusted_links}")
    print("  " + " | ".join(meta_bits), file=stream)
    print(_paint(bar, "dim", color=color), file=stream)

    if eval_summary and eval_summary.get("labeled_events", 0) > 0:
        holds_m = eval_summary["holds"]
        alerts_m = eval_summary["alerts"]
        print(_paint("Detection Accuracy & False Positives (Explicit Labels):", "bold", color=color), file=stream)
        print(
            f"  Attestation Holds: TP={holds_m['tp']} FP={holds_m['fp']} FN={holds_m['fn']} TN={holds_m['tn']} "
            f"| Precision={format_metric_pct(holds_m['precision_pct'])} | Recall={format_metric_pct(holds_m['recall_pct'])} | FPR={format_metric_pct(holds_m['fpr_pct'])}",
            file=stream,
        )
        print(
            f"  All Unapproved Alerts: TP={alerts_m['tp']} FP={alerts_m['fp']} FN={alerts_m['fn']} TN={alerts_m['tn']} "
            f"| Precision={format_metric_pct(alerts_m['precision_pct'])} | Recall={format_metric_pct(alerts_m['recall_pct'])} | FPR={format_metric_pct(alerts_m['fpr_pct'])}",
            file=stream,
        )
        print(file=stream)

    if input_hashes and input_hashes.get("logs"):
        print(_paint("Evidence Chain of Custody (SHA-256):", "bold", color=color), file=stream)
        for entry in input_hashes["logs"]:
            print(f"  log: {_display(entry['path'])}  sha256:{entry['sha256'][:16]}... ({entry['sha256']})", file=stream)
        if input_hashes.get("approvals"):
            app = input_hashes["approvals"]
            print(f"  approvals: {_display(app['path'])}  sha256:{app['sha256'][:16]}...", file=stream)
        if input_hashes.get("resource_map"):
            rm = input_hashes["resource_map"]
            print(f"  resource-map: {_display(rm['path'])}  sha256:{rm['sha256'][:16]}...", file=stream)
        print(file=stream)

    for warning in (ledger or {}).get("integrity_warnings", []):
        print(_paint(f"INTEGRITY WARNING: {_display(warning)}", "bold", "red", color=color), file=stream)

    print(f"Findings requiring review: {len(findings)}", file=stream)
    if not findings:
        print("No events matched the implemented rules.", file=stream)
        print("Findings require review; they do not prove compliance.", file=stream)
        return

    print("Findings require review; they do not prove a compliance violation.", file=stream)
    print(file=stream)

    counter = 1
    if pci_action:
        print(_paint(f"ACTION REQUIRED — Unapproved / Unverified PCI & High-Risk Findings ({len(pci_action)})", "bold", "red", color=color), file=stream)
        for finding in pci_action:
            _print_finding_card(
                counter,
                finding,
                decision_entry=decisions_map.get(finding_key(finding)),
                stream=stream,
                color=color,
            )
            counter += 1

    if pci_approved:
        print(_paint(f"APPROVED BASELINE — Verified Under Ticket ({len(pci_approved)})", "bold", "green", color=color), file=stream)
        for finding in pci_approved:
            _print_finding_card(counter, finding, decision_entry=None, stream=stream, color=color)
            counter += 1

    if secondary:
        print(_paint(f"OTHER SIGNALS — Medium/Low Paths, Option Arguments & URLs ({len(secondary)})", "bold", "yellow", color=color), file=stream)
        for finding in secondary:
            _print_finding_card(counter, finding, decision_entry=None, stream=stream, color=color)
            counter += 1


def build_json_report(
    findings: list[dict],
    *,
    input_hashes: dict | None = None,
    ledger: dict | None = None,
    eval_summary: dict | None = None,
    event_count: int = 0,
    session_count: int = 0,
    approvals_used: bool = False,
) -> str:
    """Serialize findings, risk posture, provenance, and input hashes as JSON."""
    decisions_map = (ledger or {}).get("decisions", {})
    attestation = (ledger or {}).get("attestation") or compute_attestation(findings, decisions_map)
    payload = {
        "ruleset_version": RULESET_VERSION,
        "event_count": event_count,
        "session_count": session_count,
        "approvals_used": approvals_used,
        "peak_risk_score": max((int(f.get("risk_score", 0)) for f in findings), default=0),
        "attestation": attestation,
        "input_hashes": input_hashes or {},
        "findings": findings,
    }
    if eval_summary is not None:
        payload["evaluation"] = eval_summary
    return json.dumps(payload, indent=2) + "\n"


def _csv_cell(value: object) -> str:
    """Escape controls and prevent spreadsheet programs from running formulas."""
    text = str(value)
    displayed = _display(text)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        displayed = "'" + displayed
    return displayed


def write_csv(findings: list[dict], output_path: str | Path, policy: dict | None = None) -> None:
    """Write the allowed review fields to a new CSV file without overwriting existing files.

    Only fields on the P-01 allowlist, plus approved unexpired G-01 exceptions, are written.
    The next_step column is fixed guidance chosen from the rule and approval status, so it
    carries no data from the event.
    """
    policy = policy or load_policy()
    columns = list(policy["fields"]) + ["next_step"]
    with open(output_path, "x", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        for finding in findings:
            row = minimize(finding, policy)
            for name, value in list(row.items()):
                if isinstance(value, (list, tuple)):
                    row[name] = ";".join(str(item) for item in value)
            row["next_step"] = _next_step(finding)
            writer.writerow({key: _csv_cell(value) for key, value in row.items()})


def render_decisions_csv(findings: list[dict], ledger: dict) -> str:
    """Serialize officer decisions, reviewer identities, timestamps, and log hashes to CSV."""
    buffer = io.StringIO()
    columns = [
        "event",
        "rule_id",
        "risk_score",
        "provenance_flag",
        "task_id",
        "resource",
        "approval_status",
        "decision",
        "note",
        "reviewer",
        "decided_at",
        "log_sha256",
    ]
    writer = csv.DictWriter(buffer, fieldnames=columns)
    writer.writeheader()
    decisions = ledger.get("decisions", {})
    log_hashes = {entry["path"]: entry["sha256"] for entry in ledger.get("input_logs", [])}
    for finding in actionable_findings(findings):
        key = finding_key(finding)
        saved = decisions.get(key, {})
        row = {
            "event": key,
            "rule_id": finding["rule_id"],
            "risk_score": finding.get("risk_score", ""),
            "provenance_flag": finding.get("provenance_flag", ""),
            "task_id": finding["task_id"],
            "resource": resource_name(finding["path"]),
            "approval_status": finding["approval_status"],
            "decision": saved.get("decision") or "not reviewed",
            "note": saved.get("note", ""),
            "reviewer": saved.get("reviewer", ""),
            "decided_at": saved.get("decided_at", ""),
            "log_sha256": saved.get("log_sha256") or log_hashes.get(finding["source_file"], ""),
        }
        writer.writerow({k: _csv_cell(v) for k, v in row.items()})
    return buffer.getvalue()
