# Display findings for the reviewer

# 1. Receive findings from main
# 2. Use print_report(findings) to show the number of findings
# 3. Show each event reference, tool, path, result, and reason
# 4. Suggest a next step, such as reviewing the path and task authorization
# 5. Say when no events matched the implemented rules

# Do not print sensitive file contents or raw log payloads.
# Findings require review; they do not prove a compliance violation.

import csv
from pathlib import Path
import sys
from typing import TextIO

from .rule import FINDING_KEYS


NEXT_STEPS = {
    "R1-declared-scope-access": "Check the approval record for this task and declared resource.",
    "R2-out-of-scope-path": "Review the resolved path, task scope, and logged outcome to determine whether access completed.",
    "R4-pci-read-then-memory-write": "Check what was written to this memory key. If it holds customer data, delete it and treat the task as an exposure.",
    "R3-option-shaped-argument": "Review the original argument in the cited log and whether Git interpreted it as an option.",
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
    return NEXT_STEPS.get(finding["rule_id"], "Review the resource scope and task authorization.")


def print_report(findings: list[dict], *, stream: TextIO | None = None) -> None:
    """Print findings in rule order without raw records or file contents.

    An empty list means no implemented rules matched, not proof of compliance.
    """
    if stream is None:
        stream = sys.stdout

    print(f"Findings requiring review: {len(findings)}", file=stream)
    if not findings:
        print("No events matched the implemented rules.", file=stream)
        return

    print("Findings require review; they do not prove a compliance violation.", file=stream)
    for number, finding in enumerate(findings, start=1):
        print(file=stream)
        print(f"{number}. [{_display(finding['rule_id'])}] {_display(finding['reason'])}", file=stream)
        print(f"   Severity: {_display(finding['severity'])}", file=stream)
        print(f"   Logged outcome: {_display(finding['outcome'])}", file=stream)
        print(f"   Approval status: {_display(finding['approval_status'])}", file=stream)
        if finding["approval_ref"]:
            print(f"   Approval reference: {_display(finding['approval_ref'])}", file=stream)
        print(f"   Timestamp: {_display(finding['timestamp'])}", file=stream)
        print(f"   Evidence: {_display(finding['source_file'])}, line {_display(finding['line'])}", file=stream)
        print(f"   Event: {_display(finding['session_id'])} / seq {_display(finding['seq'])}", file=stream)
        print(f"   Task: {_display(finding['task_id'])}", file=stream)
        print(f"   Tool: {_display(finding['server'])} / {_display(finding['tool_name'])}", file=stream)
        print(f"   Resource: {_display(finding['path'])}", file=stream)
        tags = ", ".join(_display(tag) for tag in finding['tags']) or "No declared tags matched"
        print(f"   Tags: {tags}", file=stream)
        action = _next_step(finding)
        print(f"   Next step: {_display(action)}", file=stream)


def _csv_cell(value: object) -> str:
    """Escape controls and prevent spreadsheet programs from running formulas."""
    text = str(value)
    displayed = _display(text)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        displayed = "'" + displayed
    return displayed


def write_csv(findings: list[dict], output_path: str | Path) -> None:
    """Write review fields to a new CSV file without overwriting existing files."""
    columns = list(FINDING_KEYS) + ["next_step"]
    with open(output_path, "x", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        for finding in findings:
            row = {key: finding[key] for key in FINDING_KEYS}
            row["tags"] = ";".join(finding["tags"])
            row["next_step"] = _next_step(finding)
            writer.writerow({key: _csv_cell(value) for key, value in row.items()})
