"""Present findings using the FINDING_KEYS contract supplied by rule.py."""

import sys
from typing import TextIO


NEXT_STEPS = {
    "R1-declared-scope-access": "Check the approval record for this task and declared resource; approval is unverified from these logs.",
    "R2-out-of-scope-path": "Review the resolved path, task scope, and logged outcome to determine whether access completed.",
    "R3-option-shaped-argument": "Review the original argument in the cited log and whether Git interpreted it as an option.",
}


def _display(value: object) -> str:
    """Keep log values on one line and escape terminal control characters."""
    return "".join(
        character if character.isprintable() else ascii(character)[1:-1]
        for character in str(value)
    )


def print_report(findings: list[dict], *, stream: TextIO | None = None) -> None:
    """Print findings in input order, without raw records or file contents.

    Accepts the FINDING_KEYS contract from rule.py; keeps its review ordering.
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
        print(f"   Outcome: {_display(finding['outcome'])}", file=stream)
        print(f"   Timestamp: {_display(finding['timestamp'])}", file=stream)
        print(f"   Evidence: {_display(finding['source_file'])}, line {_display(finding['line'])}", file=stream)
        print(f"   Event: {_display(finding['session_id'])} / seq {_display(finding['seq'])}", file=stream)
        print(f"   Task: {_display(finding['task_id'])}", file=stream)
        print(f"   Tool: {_display(finding['server'])} / {_display(finding['tool_name'])}", file=stream)
        print(f"   Resource: {_display(finding['path'])}", file=stream)
        tags = ", ".join(_display(tag) for tag in finding['tags']) or "No declared tags matched"
        print(f"   Tags: {tags}", file=stream)
        action = NEXT_STEPS.get(finding['rule_id'], "Review the resource scope and task authorization.")
        print(f"   Next step: {_display(action)}", file=stream)
