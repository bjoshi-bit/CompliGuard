# Tests for two review page details: shorter evidence paths and next steps on other flags

import os
from pathlib import Path

from compliguard.html_report import write_html


def other_flag(source_file):
    return {
        "rule_id": "R4-pci-read-then-memory-write",
        "severity": "high",
        "session_id": "s1",
        "seq": 9,
        "task_id": "task-a",
        "server": "memory",
        "tool_name": "memory_set",
        "path": "memory://cache/customer_export",
        "reason": "Memory write after a PCI read.",
        "outcome": "completed",
        "timestamp": "2026-11-10T21:33:56Z",
        "approval_status": "unverified",
        "approval_ref": None,
        "source_file": source_file,
        "line": 4,
    }


def page_for(tmp_path, findings, log_paths):
    out = tmp_path / "review.html"
    write_html(findings, out, log_paths=log_paths, event_count=1, session_count=1, approvals_used=True)
    return out.read_text(encoding="utf-8")


def test_other_flags_show_a_next_step(tmp_path):
    page = page_for(tmp_path, [other_flag("log.jsonl")], ["log.jsonl"])
    assert "Check what was written to this memory key" in page


def test_paths_under_the_working_folder_are_shown_relative(tmp_path):
    inside = str(Path.cwd() / "corpus" / "session" / "poisoned.jsonl")
    page = page_for(tmp_path, [other_flag(inside)], [inside])
    assert str(Path.cwd()) not in page
    assert os.path.join("corpus", "session", "poisoned.jsonl") in page


def test_paths_outside_the_working_folder_are_left_alone(tmp_path):
    outside = str(tmp_path / "elsewhere.jsonl")
    page = page_for(tmp_path, [other_flag(outside)], [outside])
    assert "elsewhere.jsonl" in page
    assert str(tmp_path) in page
