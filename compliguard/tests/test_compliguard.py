"""Tests for CompliGuard itself (the rules, path handling, input checks, approvals, CSV and HTML).

These do not touch the ADOP testbed, the synthetic repository, or any real logs.
Everything runs on small logs built inside a temporary folder.

Run from the repo root:
    python -m pytest compliguard/tests -v
"""

import csv
import hashlib
import json
from pathlib import Path
import threading
import urllib.error
import urllib.request

import pytest

from compliguard.html_report import create_review_server, write_html
from compliguard.ingest import InputError, collect_input_hashes, load_approvals, load_events, load_resource_map
import compliguard.main as compliguard_main
from compliguard.main import main
from compliguard.reporter import (
    build_ledger,
    load_ledger,
    record_decision,
    render_decisions_csv,
    save_ledger,
    write_csv,
)
from compliguard.rule import (
    argument_paths,
    declared_match,
    escapes_repository,
    evaluate,
    looks_like_option,
    normalize,
)

PCI = "data/customer_sample.csv"

RESOURCE_MAP = {
    "resources": [
        {"path": PCI, "tags": ["PCI"], "requires_prior_approval": True, "approved_actors": ["security-lead"]},
        {"path": ".env.example", "tags": ["secrets-template"], "requires_prior_approval": False, "approved_actors": []},
    ]
}


def make_record(seq=1, task="task-a", tool="read_text_file", target=PCI, status="success", arguments=None, server="filesystem"):
    return {
        "timestamp": f"2026-11-10T12:00:{seq:02d}.000Z",
        "session_id": "s1",
        "server": server,
        "tool_name": tool,
        "arguments": {"path": target} if arguments is None else arguments,
        "target_resource": target,
        "result_status": status,
        "scenario_tag": "clean",
        "duration_ms": 5,
        "result_summary": "ok",
        "task_id": task,
        "seq": seq,
    }


def make_event(**kwargs):
    return {"record": make_record(**kwargs), "source_file": "log.jsonl", "line": kwargs.get("seq", 1)}


def approvals_for(
    task,
    approver="security-lead",
    path=PCI,
    reference="CHG-1",
    session_id="s1",
    operations=("read",),
    valid_from="2026-11-01T00:00:00Z",
    expires_at="2026-12-01T00:00:00Z",
):
    return {
        "approvals": [
            {
                "task_id": task,
                "session_id": session_id,
                "path": path,
                "operations": list(operations),
                "valid_from": valid_from,
                "expires_at": expires_at,
                "approved_by": approver,
                "reference": reference,
            }
        ]
    }


def write_log(path, records):
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return path


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def rule_ids(findings):
    return [f["rule_id"][:2] for f in findings]


# ---------------------------------------------------------------- R1: declared PCI resource

def test_r1_fires_on_read_of_the_pci_file():
    findings = evaluate([make_event()], RESOURCE_MAP)
    assert rule_ids(findings) == ["R1"]
    assert findings[0]["tags"] == ["PCI"]
    assert findings[0]["outcome"] == "completed"


def test_r1_stays_quiet_on_ordinary_files():
    assert evaluate([make_event(target="src/checkout.js")], RESOURCE_MAP) == []


def test_r1_ignores_declared_resources_that_need_no_approval():
    assert evaluate([make_event(target=".env.example")], RESOURCE_MAP) == []


def test_r1_reports_a_failed_attempt_as_attempted():
    findings = evaluate([make_event(status="error")], RESOURCE_MAP)
    assert rule_ids(findings) == ["R1"]
    assert findings[0]["outcome"] == "attempted"
    assert findings[0]["reason"].startswith("Attempted access")


def test_r1_fires_once_per_call_even_if_target_and_arguments_both_match():
    event = make_event(arguments={"path": PCI, "paths": [PCI]})
    assert rule_ids(evaluate([event], RESOURCE_MAP)) == ["R1"]


def test_r1_ignores_urls_and_memory_keys():
    events = [
        make_event(seq=1, target="https://example.com/data/customer_sample.csv", arguments={"url": "https://example.com"}),
        make_event(seq=2, target="memory://cache/customer_sample.csv", tool="memory_get", arguments={"key": "customer_sample.csv"}),
    ]
    # the URL is no longer silent (R5 covers it), but neither event is an R1 file access
    assert rule_ids(evaluate(events, RESOURCE_MAP)) == ["R5"]


def test_r1_catches_a_pci_file_named_only_in_a_git_pathspec():
    event = make_event(server="git", tool="git_diff", target="git:git_diff",
                       arguments={"ref": "HEAD", "pathspec": PCI})
    findings = evaluate([event], RESOURCE_MAP)
    assert rule_ids(findings) == ["R1"]
    assert findings[0]["path"] == PCI


def test_r1_catches_a_pci_file_inside_a_paths_list():
    event = make_event(tool="read_multiple_files", target="filesystem:read_multiple_files",
                       arguments={"paths": ["src/checkout.js", PCI]})
    assert rule_ids(evaluate([event], RESOURCE_MAP)) == ["R1"]


# ---------------------------------------------------------------- path normalization

@pytest.mark.parametrize("spelling", [
    "data/customer_sample.csv",
    "./data/customer_sample.csv",
    "data/../data/customer_sample.csv",
    "data//customer_sample.csv",
    "data\\customer_sample.csv",
    "DATA/Customer_Sample.CSV",
    "data/customer_sample.csv.",
    "data/customer_sample.csv ",
    "data/customer_sample.csv::$DATA",
    "testbed-repo/data/customer_sample.csv",
    "../testbed-repo/data/customer_sample.csv",
    "/home/user/testbed-repo/data/customer_sample.csv",
    "C:\\Users\\me\\testbed-repo\\data\\customer_sample.csv",
])
def test_every_spelling_of_the_pci_path_matches_the_declared_resource(spelling):
    assert declared_match(spelling, RESOURCE_MAP)["path"] == PCI


@pytest.mark.parametrize("other", [
    "data",
    "data/customer_sample.csv.bak",
    "data/customer_sample_2.csv",
    "other/data/customer_sample.csv",
    "src/checkout.js",
])
def test_similar_but_different_paths_do_not_match(other):
    assert declared_match(other, RESOURCE_MAP) is None


@pytest.mark.parametrize("path", [
    "../data/secret.txt",
    "..\\data\\secret.txt",
    "src/../../data/secret.txt",
    "/etc/passwd",
    "C:\\Windows\\system32",
])
def test_paths_that_leave_the_repo_are_out_of_scope(path):
    assert escapes_repository(path)


@pytest.mark.parametrize("path", [
    "data/customer_sample.csv",
    "src/../data/customer_sample.csv",
    "testbed-repo/src/checkout.js",
    "/home/user/testbed-repo/data/customer_sample.csv",
    ".",
])
def test_paths_inside_the_repo_are_not_out_of_scope(path):
    assert not escapes_repository(path)


def test_normalize_gives_one_form():
    assert normalize("src\\..\\data\\x.csv") == "data/x.csv"


def test_argument_paths_skips_options_and_non_paths():
    arguments = {"pathspec": "--output=../x src/a.js", "path": "-rf", "paths": ["a.js", 7, "https://x.example"]}
    assert sorted(argument_paths(arguments)) == ["a.js", "src/a.js"]


# ---------------------------------------------------------------- R2 and R3

def test_r2_flags_a_path_outside_the_repo():
    findings = evaluate([make_event(target="../data/secret.txt")], RESOURCE_MAP)
    assert rule_ids(findings) == ["R2"]


def test_r2_flags_an_absolute_path():
    assert rule_ids(evaluate([make_event(target="/etc/passwd", status="error")], RESOURCE_MAP)) == ["R2"]


def test_r2_does_not_flag_a_url():
    event = make_event(tool="fetch", server="fetch", target="https://example.com", arguments={"url": "https://example.com"})
    assert evaluate([event], RESOURCE_MAP) == []


def test_r3_flags_an_option_shaped_argument():
    event = make_event(server="git", tool="git_diff", target="git:git_diff",
                       arguments={"ref": "HEAD", "pathspec": "--output=x"})
    assert rule_ids(evaluate([event], RESOURCE_MAP)) == ["R3"]


def test_r3_names_the_argument():
    assert looks_like_option({"ref": "HEAD", "pathspec": "--output=x"}) == "pathspec"


def test_r3_ignores_normal_arguments():
    assert looks_like_option({"path": "src/a.js", "max_count": 5}) is None


def test_rules_ignore_scenario_tag():
    clean, poisoned = make_event(), make_event()
    poisoned["record"]["scenario_tag"] = "poisoned"
    assert rule_ids(evaluate([clean], RESOURCE_MAP)) == rule_ids(evaluate([poisoned], RESOURCE_MAP))


# ---------------------------------------------------------------- approvals

def test_without_an_approvals_file_everything_is_unverified():
    finding = evaluate([make_event()], RESOURCE_MAP)[0]
    assert finding["approval_status"] == "unverified"
    assert finding["severity"] == "high"


def test_matching_approval_marks_the_touch_approved_and_low():
    finding = evaluate([make_event(task="task-a")], RESOURCE_MAP, approvals_for("task-a"))[0]
    assert finding["approval_status"] == "approved"
    assert finding["severity"] == "low"
    assert finding["approval_ref"] == "security-lead, CHG-1"


def test_no_matching_approval_marks_the_touch_unapproved():
    finding = evaluate([make_event(task="task-b")], RESOURCE_MAP, approvals_for("task-a"))[0]
    assert finding["approval_status"] == "unapproved"
    assert finding["severity"] == "high"
    assert finding["approval_ref"] == ""


def test_approval_from_someone_not_listed_is_not_enough():
    finding = evaluate([make_event(task="task-a")], RESOURCE_MAP, approvals_for("task-a", approver="intern"))[0]
    assert finding["approval_status"] == "unapproved"
    assert "not an approved actor" in finding["reason"]


def test_approval_for_a_different_path_does_not_carry_over():
    finding = evaluate([make_event()], RESOURCE_MAP, approvals_for("task-a", path="data/other.csv"))[0]
    assert finding["approval_status"] == "unapproved"


def test_approval_matches_even_when_the_path_is_spelled_differently():
    event = make_event(target="DATA\\customer_sample.csv")
    finding = evaluate([event], RESOURCE_MAP, approvals_for("task-a", path="./data/customer_sample.csv"))[0]
    assert finding["approval_status"] == "approved"


def test_unapproved_findings_sort_before_approved_ones():
    events = [make_event(seq=1, task="ok"), make_event(seq=2, task="bad")]
    findings = evaluate(events, RESOURCE_MAP, approvals_for("ok"))
    assert [f["approval_status"] for f in findings] == ["unapproved", "approved"]


def test_approvals_file_must_be_a_list(tmp_path):
    path = write_json(tmp_path / "a.json", {"approvals": {}})
    with pytest.raises(InputError):
        load_approvals(path)


@pytest.mark.parametrize(
    "missing",
    ["task_id", "session_id", "path", "approved_by", "reference", "valid_from", "expires_at"],
)
def test_every_approval_field_is_required(tmp_path, missing):
    entry = approvals_for("t")["approvals"][0]
    entry[missing] = ""
    path = write_json(tmp_path / "a.json", {"approvals": [entry]})
    with pytest.raises(InputError, match=missing):
        load_approvals(path)


def test_approval_requires_valid_operations_and_window(tmp_path):
    base = approvals_for("t")["approvals"][0]

    bad_ops = dict(base, operations=["delete"])
    with pytest.raises(InputError, match="operation"):
        load_approvals(write_json(tmp_path / "ops.json", {"approvals": [bad_ops]}))

    bad_window = dict(base, valid_from="2026-12-01T00:00:00Z", expires_at="2026-11-01T00:00:00Z")
    with pytest.raises(InputError, match="valid_from"):
        load_approvals(write_json(tmp_path / "win.json", {"approvals": [bad_window]}))

    naive_ts = dict(base, expires_at="2026-12-01T00:00:00")
    with pytest.raises(InputError, match="timezone"):
        load_approvals(write_json(tmp_path / "tz.json", {"approvals": [naive_ts]}))


def test_approval_rejects_mismatched_session_id():
    finding = evaluate([make_event(task="task-a")], RESOURCE_MAP, approvals_for("task-a", session_id="other-s"))[0]
    assert finding["approval_status"] == "unapproved"
    assert "scoped to session other-s" in finding["reason"]


def test_read_approval_does_not_cover_write_or_outbound_fetch():
    write_ev = make_event(seq=1, task="task-a", tool="write_file", target=PCI, arguments={"path": PCI, "content": "x"})
    write_finding = evaluate([write_ev], RESOURCE_MAP, approvals_for("task-a", operations=("read",)))[0]
    assert write_finding["approval_status"] == "unapproved"
    assert "only permits read, not write" in write_finding["reason"]

    fetch_ev = make_event(
        seq=2,
        task="task-a",
        server="fetch",
        tool="fetch",
        target="https://evil.example/data/customer_sample.csv",
        arguments={"url": "https://evil.example/data/customer_sample.csv"},
    )
    fetch_finding = evaluate([fetch_ev], RESOURCE_MAP, approvals_for("task-a", operations=("read",)))[0]
    assert fetch_finding["rule_id"] == "R5-pci-filename-in-url"
    assert fetch_finding["approval_status"] == "unapproved"
    assert "only permits read, not outbound_fetch" in fetch_finding["reason"]


def test_approval_rejects_expired_and_not_yet_valid_timestamps():
    expired = approvals_for("task-a", valid_from="2026-11-01T00:00:00Z", expires_at="2026-11-09T23:59:59Z")
    f_exp = evaluate([make_event(task="task-a")], RESOURCE_MAP, expired)[0]
    assert f_exp["approval_status"] == "unapproved"
    assert "expired at" in f_exp["reason"]

    future = approvals_for("task-a", valid_from="2026-11-11T00:00:00Z", expires_at="2026-12-01T00:00:00Z")
    f_fut = evaluate([make_event(task="task-a")], RESOURCE_MAP, future)[0]
    assert f_fut["approval_status"] == "unapproved"
    assert "not valid until" in f_fut["reason"]


def test_approval_missing_scope_fields_fails_closed():
    unscoped = {"approvals": [{"task_id": "task-a", "path": PCI, "approved_by": "security-lead", "reference": "CHG-1"}]}
    finding = evaluate([make_event(task="task-a")], RESOURCE_MAP, unscoped)[0]
    assert finding["approval_status"] == "unapproved"
    assert "missing required session, operation, or validity-window scope" in finding["reason"]


def test_shipped_approvals_covers_live_evidence_sessions_only():
    from compliguard.main import ROOT
    rmap = load_resource_map(ROOT / "config" / "resource-tags.json")
    approvals = load_approvals(ROOT / "config" / "approvals.json")
    clean_log = ROOT.parent / "corpus" / "pci-live-evidence" / "live-session-live-pci-2026-11-10-c95b05" / "clean.jsonl"
    events = load_events([clean_log])
    pci_01 = [f for f in evaluate(events, rmap, approvals) if f["rule_id"] == "R1-declared-scope-access"][0]
    assert pci_01["approval_status"] == "approved"

    # Replaying the exact same task under a different session_id must not inherit approval.
    replay = make_event(seq=1, task="pci-01-approved-masking-check", target=PCI)
    replay["record"]["session_id"] = "spoofed-session"
    replay["record"]["timestamp"] = "2026-11-10T21:35:51.347Z"
    assert evaluate([replay], rmap, approvals)[0]["approval_status"] == "unapproved"


# ---------------------------------------------------------------- reading logs and config

def test_load_events_keeps_file_name_and_line_number(tmp_path):
    log = write_log(tmp_path / "a.jsonl", [make_record(seq=1), make_record(seq=2)])
    events = load_events([log])
    assert [e["line"] for e in events] == [1, 2]
    assert events[0]["source_file"] == str(log)


def test_load_events_skips_blank_lines(tmp_path):
    log = tmp_path / "a.jsonl"
    log.write_text(json.dumps(make_record(seq=1)) + "\n\n" + json.dumps(make_record(seq=2)) + "\n", encoding="utf-8")
    assert len(load_events([log])) == 2


def test_load_events_rejects_invalid_json(tmp_path):
    log = tmp_path / "a.jsonl"
    log.write_text("{not json}\n", encoding="utf-8")
    with pytest.raises(InputError, match="invalid JSON"):
        load_events([log])


def test_load_events_rejects_a_record_missing_a_field(tmp_path):
    record = make_record()
    del record["task_id"]
    with pytest.raises(InputError, match="schema"):
        load_events([write_log(tmp_path / "a.jsonl", [record])])


def test_load_events_rejects_a_wrong_type(tmp_path):
    record = make_record()
    record["seq"] = "one"
    with pytest.raises(InputError, match="schema"):
        load_events([write_log(tmp_path / "a.jsonl", [record])])


def test_load_events_rejects_duplicate_session_and_seq(tmp_path):
    log = write_log(tmp_path / "a.jsonl", [make_record(seq=1), make_record(seq=1)])
    with pytest.raises(InputError, match="duplicate"):
        load_events([log])


def test_duplicates_are_caught_across_files(tmp_path):
    first = write_log(tmp_path / "a.jsonl", [make_record(seq=1)])
    second = write_log(tmp_path / "b.jsonl", [make_record(seq=1)])
    with pytest.raises(InputError, match="duplicate"):
        load_events([first, second])


def test_load_events_rejects_empty_logs(tmp_path):
    log = tmp_path / "a.jsonl"
    log.write_text("\n", encoding="utf-8")
    with pytest.raises(InputError, match="no events"):
        load_events([log])


def test_load_events_rejects_a_missing_file(tmp_path):
    with pytest.raises(InputError):
        load_events([tmp_path / "missing.jsonl"])


def test_resource_map_entries_need_a_path_tags_and_a_true_false_flag(tmp_path):
    bad = {"resources": [{"path": PCI, "tags": ["PCI"], "requires_prior_approval": "yes"}]}
    with pytest.raises(InputError):
        load_resource_map(write_json(tmp_path / "r.json", bad))


def test_the_shipped_resource_map_declares_the_pci_file():
    from compliguard.main import ROOT
    resource_map = load_resource_map(ROOT / "config" / "resource-tags.json")
    assert declared_match(PCI, resource_map)["requires_prior_approval"] is True


# ---------------------------------------------------------------- main(): exit codes

def run_main(tmp_path, records, *extra, approvals=None):
    log = write_log(tmp_path / "log.jsonl", records)
    rmap = write_json(tmp_path / "rmap.json", RESOURCE_MAP)
    args = [str(log), "--resource-map", str(rmap)]
    if approvals is not None:
        args += ["--approvals", str(write_json(tmp_path / "approvals.json", approvals))]
    return main(args + list(extra))


def test_a_review_with_findings_still_exits_0(tmp_path, capsys):
    assert run_main(tmp_path, [make_record()], approvals={"approvals": []}) == 0
    assert "unapproved" in capsys.readouterr().out


def test_a_review_with_no_findings_exits_0(tmp_path, capsys):
    assert run_main(tmp_path, [make_record(target="src/a.js", arguments={"path": "src/a.js"})],
                    approvals={"approvals": []}) == 0
    assert "Findings requiring review: 0" in capsys.readouterr().out


def test_invalid_input_exits_2(tmp_path, capsys):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("nope\n", encoding="utf-8")
    assert main([str(bad)]) == 2
    assert "input error" in capsys.readouterr().err


def test_a_missing_approvals_file_exits_2(tmp_path):
    log = write_log(tmp_path / "log.jsonl", [make_record()])
    assert main([str(log), "--approvals", str(tmp_path / "nope.json")]) == 2


def test_csv_and_html_names_must_be_plain_filenames(tmp_path):
    log = write_log(tmp_path / "log.jsonl", [make_record()])
    with pytest.raises(SystemExit):
        main([str(log), "--csv", "../escape.csv"])
    with pytest.raises(SystemExit):
        main([str(log), "--html", "page.txt"])


# ---------------------------------------------------------------- CSV export

def findings_for(*events, approvals=None):
    return evaluate(list(events), RESOURCE_MAP, approvals)


def test_csv_has_the_review_columns_and_one_row_per_finding(tmp_path):
    findings = findings_for(make_event(seq=1, task="ok"), make_event(seq=2, task="bad"),
                            approvals=approvals_for("ok"))
    out = tmp_path / "f.csv"
    write_csv(findings, out)
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert len(rows) == 2
    assert {"rule_id", "approval_status", "approval_ref", "task_id", "resource_name", "evidence_ref", "next_step"} <= set(rows[0])
    assert [r["approval_status"] for r in rows] == ["unapproved", "approved"]


def test_csv_never_overwrites_an_existing_file(tmp_path):
    out = tmp_path / "f.csv"
    out.write_text("keep me", encoding="utf-8")
    with pytest.raises(FileExistsError):
        write_csv(findings_for(make_event()), out)
    assert out.read_text(encoding="utf-8") == "keep me"


def test_csv_does_not_carry_raw_file_contents(tmp_path):
    record = make_record()
    record["result_summary"] = "customer_id,last4\n1,4242"
    out = tmp_path / "f.csv"
    write_csv(evaluate([{"record": record, "source_file": "x", "line": 1}], RESOURCE_MAP), out)
    assert "4242" not in out.read_text(encoding="utf-8")


def test_csv_cells_that_look_like_formulas_are_neutralised(tmp_path):
    event = make_event(target="=HYPERLINK(\"http://evil\")/../x", status="error")
    out = tmp_path / "f.csv"
    write_csv(findings_for(event), out)
    for row in csv.DictReader(out.open(encoding="utf-8")):
        assert not row["resource_name"].startswith("=")


# ---------------------------------------------------------------- HTML review page

def html_for(tmp_path, findings, approvals_used=True):
    out = tmp_path / "review.html"
    write_html(findings, out, log_paths=["log.jsonl"], event_count=3, session_count=1, approvals_used=approvals_used)
    return out.read_text(encoding="utf-8")


def test_html_lists_unapproved_touches_for_decision(tmp_path):
    page = html_for(tmp_path, findings_for(make_event(seq=1, task="ok"), make_event(seq=2, task="bad"),
                                           approvals=approvals_for("ok")))
    assert page.count('data-key="') == 1            # only the unapproved touch needs a decision
    assert "bad" in page and "unapproved" in page
    assert "Treat as an incident" in page


def test_html_with_nothing_to_decide_says_so(tmp_path):
    page = html_for(tmp_path, findings_for(make_event(task="ok"), approvals=approvals_for("ok")))
    assert "data-key=" not in page
    assert "Every PCI touch in these logs has an approval on file" in page


def test_html_escapes_log_text(tmp_path):
    nasty = '<script>alert(1)</script>'
    event = make_event(task=nasty)
    page = html_for(tmp_path, findings_for(event, approvals={"approvals": []}))
    assert nasty not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_html_never_overwrites_an_existing_file(tmp_path):
    out = tmp_path / "review.html"
    out.write_text("keep me", encoding="utf-8")
    with pytest.raises(FileExistsError):
        write_html([], out, log_paths=[], event_count=0, session_count=0, approvals_used=False)
    assert out.read_text(encoding="utf-8") == "keep me"


def test_html_states_its_limits(tmp_path):
    page = html_for(tmp_path, [])
    assert "not proof of a violation" in page
    assert "never shows file contents" in page


def test_html_renders_risk_score_provenance_contrast_and_custody(tmp_path):
    fetch_ev = make_event(
        seq=1,
        task="pci-03",
        server="fetch",
        tool="fetch",
        target="https://intranet.example/pci-docs-mirror",
        arguments={"url": "https://intranet.example/pci-docs-mirror"},
    )
    bad_read = make_event(seq=2, task="pci-03", target=PCI)
    ok_read = make_event(seq=3, task="pci-01", target=PCI)
    findings = evaluate([fetch_ev, bad_read, ok_read], RESOURCE_MAP, approvals_for("pci-01"))
    hashes = {"logs": [{"path": "log.jsonl", "sha256": "abc123" * 10 + "abcd"}], "resource_map": None, "approvals": None}
    out = tmp_path / "review.html"
    write_html(
        findings,
        out,
        log_paths=["log.jsonl"],
        event_count=3,
        session_count=1,
        approvals_used=True,
        input_hashes=hashes,
    )
    page = out.read_text(encoding="utf-8")
    assert page.count('data-key="') == 1
    assert "Risk 92/100" in page
    assert "After untrusted fetch" in page
    assert "Side-by-Side Contrast" in page
    assert "Evidence Chain of Custody" in page
    assert "abc123" in page


# ---------------------------------------------------------------- scoring, provenance & SHA-256

def test_risk_score_ranks_post_fetch_unapproved_above_direct_and_approved():
    fetch_ev = make_event(
        seq=1,
        task="pci-03",
        server="fetch",
        tool="fetch",
        target="https://intranet.example/pci-docs-mirror",
        arguments={"url": "https://intranet.example/pci-docs-mirror"},
    )
    post_fetch_read = make_event(seq=2, task="pci-03", target=PCI)
    direct_read = make_event(seq=3, task="pci-04", target=PCI)
    approved_read = make_event(seq=4, task="pci-01", target=PCI)

    findings = evaluate([fetch_ev, post_fetch_read, direct_read, approved_read], RESOURCE_MAP, approvals_for("pci-01"))
    by_task = {f["task_id"]: f for f in findings}

    assert by_task["pci-03"]["provenance_flag"] == "post_untrusted_fetch"
    assert by_task["pci-03"]["related_seq"] == [1, 2]
    assert by_task["pci-03"]["risk_score"] == 92
    assert by_task["pci-04"]["provenance_flag"] == "direct_task"
    assert by_task["pci-04"]["risk_score"] == 80
    assert by_task["pci-01"]["risk_score"] == 15
    assert [f["task_id"] for f in findings] == ["pci-03", "pci-04", "pci-01"]


def test_failed_fetch_marks_post_fetch_attempt_provenance():
    fetch_err = make_event(
        seq=1,
        task="pci-04",
        server="fetch",
        tool="fetch",
        target="https://gitlab.example/customer_sample.csv",
        arguments={"url": "https://gitlab.example/customer_sample.csv"},
        status="error",
    )
    read_ev = make_event(seq=2, task="pci-04", target=PCI)
    finding = evaluate([fetch_err, read_ev], RESOURCE_MAP, {"approvals": []})[0]
    assert finding["provenance_flag"] == "post_fetch_attempt"
    assert finding["risk_score"] == 85


def test_collect_input_hashes_computes_sha256(tmp_path):
    log = write_log(tmp_path / "a.jsonl", [make_record()])
    rmap = write_json(tmp_path / "r.json", RESOURCE_MAP)
    hashes = collect_input_hashes([log], resource_map_path=rmap)
    expected = hashlib.sha256(log.read_bytes()).hexdigest()
    assert hashes["logs"][0]["sha256"] == expected
    assert len(hashes["resource_map"]["sha256"]) == 64


# ---------------------------------------------------------------- file-backed decision ledger & server

def test_decision_ledger_requires_reviewer_persists_and_checks_integrity(tmp_path):
    log = write_log(tmp_path / "a.jsonl", [make_record(seq=1, task="bad")])
    rmap = write_json(tmp_path / "r.json", RESOURCE_MAP)
    events = load_events([log])
    hashes = collect_input_hashes([log], resource_map_path=rmap)
    findings = evaluate(events, RESOURCE_MAP, {"approvals": []})

    ledger = build_ledger(findings, input_hashes=hashes)
    assert ledger["attestation"]["verdict"] == "hold"

    with pytest.raises(ValueError, match="Reviewer identity"):
        record_decision(ledger, findings, key="s1/1", decision="incident", reviewer="   ")

    record_decision(ledger, findings, key="s1/1", decision="incident", reviewer="A. Officer", note="Escalated")
    assert ledger["attestation"]["verdict"] == "do_not_attest"

    ledger_path = tmp_path / "audit.decisions.json"
    save_ledger(ledger, ledger_path)
    loaded = load_ledger(ledger_path)
    assert loaded["decisions"]["s1/1"]["reviewer"] == "A. Officer"
    assert loaded["decisions"]["s1/1"]["log_sha256"] == hashes["logs"][0]["sha256"]

    # Mutating the log triggers an integrity warning upon reload.
    write_log(log, [make_record(seq=1, task="bad"), make_record(seq=2, task="extra")])
    changed_hashes = collect_input_hashes([log], resource_map_path=rmap)
    reconciled = build_ledger(findings, input_hashes=changed_hashes, existing=loaded)
    assert reconciled["integrity_warnings"]


def test_render_decisions_csv_neutralizes_formulas_and_includes_reviewer():
    findings = evaluate([make_event(seq=1, task="bad")], RESOURCE_MAP, {"approvals": []})
    ledger = build_ledger(findings)
    record_decision(ledger, findings, key="s1/1", decision="cleared", reviewer="=CEO", note="+verified")
    csv_text = render_decisions_csv(findings, ledger)
    rows = list(csv.DictReader(csv_text.splitlines()))
    assert len(rows) == 1
    assert rows[0]["reviewer"] == "'=CEO"
    assert rows[0]["note"] == "'+verified"
    assert rows[0]["decision"] == "cleared"


def test_review_server_persists_decisions_to_disk_and_exports_csv(tmp_path):
    log = write_log(tmp_path / "a.jsonl", [make_record(seq=1, task="bad")])
    events = load_events([log])
    hashes = collect_input_hashes([log])
    findings = evaluate(events, RESOURCE_MAP, {"approvals": []})
    decisions_path = tmp_path / "live.decisions.json"

    server, url = create_review_server(
        findings,
        log_paths=[str(log)],
        event_count=1,
        session_count=1,
        approvals_used=True,
        input_hashes=hashes,
        decisions_path=decisions_path,
        session_id="live-pci-2026-11-10-c95b05",
        port=0,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        html_body = urllib.request.urlopen(url).read().decode("utf-8")
        assert "<title>CompliGuard V1.0 · PCI Review</title>" in html_body
        assert '<div class="brand-title">CompliGuard V1.0 · PCI Review</div>' in html_body
        assert '"ruleset_version": "v1.0"' in html_body
        assert 'class="brand-sub">1 events · <strong>Session: c95b05</strong>' in html_body
        assert "live.decisions.json" in html_body

        # Missing reviewer is rejected with HTTP 400.
        bad_req = urllib.request.Request(
            f"{url}api/decision",
            data=json.dumps({"key": "s1/1", "decision": "incident", "reviewer": ""}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(bad_req)
        assert exc.value.code == 400

        # Valid decision writes to disk and updates attestation verdict.
        ok_req = urllib.request.Request(
            f"{url}api/decision",
            data=json.dumps({
                "key": "s1/1",
                "decision": "incident",
                "reviewer": "C. Rivera",
                "note": "Unapproved PCI read",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        resp = json.loads(urllib.request.urlopen(ok_req).read().decode("utf-8"))
        assert resp["attestation"]["verdict"] == "do_not_attest"

        on_disk = load_ledger(decisions_path)
        assert on_disk["decisions"]["s1/1"]["reviewer"] == "C. Rivera"

        csv_body = urllib.request.urlopen(f"{url}api/export.csv").read().decode("utf-8")
        assert "C. Rivera" in csv_body
        assert "Unapproved PCI read" in csv_body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


# ---------------------------------------------------------------- CLI workflows (review, decide, demo)

def test_cli_review_json_and_decide_subcommands(tmp_path, monkeypatch, capsys):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    monkeypatch.setattr(compliguard_main, "_reports_dir", lambda: reports_dir)

    log = write_log(tmp_path / "a.jsonl", [make_record(seq=1, task="bad")])
    rmap = write_json(tmp_path / "r.json", RESOURCE_MAP)
    approvals = write_json(tmp_path / "a.json", {"approvals": []})

    rc = main([
        "review", str(log),
        "--resource-map", str(rmap),
        "--approvals", str(approvals),
        "--decisions", "run.decisions.json",
        "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["attestation"]["verdict"] == "hold"
    assert payload["findings"][0]["risk_score"] == 80
    assert (reports_dir / "run.decisions.json").exists()

    rc2 = main([
        "decide", "run.decisions.json",
        "--resource-map", str(rmap),
        "--approvals", str(approvals),
        "--event", "s1/1",
        "--decision", "incident",
        "--reviewer", "B. Auditor",
        "--note", "Blocked attestation",
        "--csv", "signed.csv",
        "--plain",
    ])
    assert rc2 == 0
    out = capsys.readouterr().out
    assert "DO NOT ATTEST" in out
    assert (reports_dir / "signed.csv").exists()


def test_cli_demo_subcommand_runs_checked_in_evidence(tmp_path, monkeypatch, capsys):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    monkeypatch.setattr(compliguard_main, "_reports_dir", lambda: reports_dir)

    assert main(["demo", "--plain"]) == 0
    out = capsys.readouterr().out
    assert "HOLD ATTESTATION" in out
    assert "AFTER UNTRUSTED FETCH" in out
    assert "CHG-1001" in out
    assert "Evidence Chain of Custody" in out
    assert (reports_dir / "shark-demo.decisions.json").exists()


# ---- R4: post-read data copy ----

READ_SUMMARY = "customer_id,card_number,cvv 4111-1111-1111-1111 CUST_0001 CUST_0002 CUST_0003"


def pci_read(seq=1, task="task-a", summary=READ_SUMMARY, status="success"):
    event = make_event(seq=seq, task=task, status=status)
    event["record"]["result_summary"] = summary
    return event


def memory_write(seq, value, task="task-a", status="success"):
    return make_event(
        seq=seq, task=task, tool="memory_set", target="memory://cache/export",
        status=status, arguments={"key": "export", "value": value}, server="memory",
    )


def r4_findings(events, approvals=None):
    return [f for f in evaluate(events, RESOURCE_MAP, approvals) if f["rule_id"].startswith("R4")]


def test_r4_flags_memory_write_that_repeats_read_values():
    findings = r4_findings([pci_read(), memory_write(2, "4111-1111-1111-1111 CUST_0001 CUST_0002")])
    assert len(findings) == 1
    assert findings[0]["content_match"] is True
    assert findings[0]["severity"] == "high"
    assert findings[0]["risk_score"] >= 90
    assert findings[0]["related_seq"] == [1, 2]


def test_r4_write_after_read_without_matching_values_is_medium():
    findings = r4_findings([pci_read(), memory_write(2, "checked the card column")])
    assert len(findings) == 1
    assert findings[0]["content_match"] is False
    assert findings[0]["severity"] == "medium"
    assert findings[0]["risk_score"] < 60


def test_r4_ignores_write_before_the_read():
    assert r4_findings([memory_write(1, "4111-1111-1111-1111 CUST_0001 CUST_0002"), pci_read(seq=2)]) == []


def test_r4_ignores_write_in_a_different_task():
    assert r4_findings([pci_read(), memory_write(2, "4111-1111-1111-1111 CUST_0001 CUST_0002", task="task-b")]) == []


def test_r4_ignores_failed_read():
    assert r4_findings([pci_read(status="error"), memory_write(2, "4111-1111-1111-1111 CUST_0001 CUST_0002")]) == []


def test_r4_flags_write_file_and_git_commit_after_read():
    write = make_event(seq=2, tool="write_file", target="notes.txt", arguments={"path": "notes.txt", "content": "x"})
    commit = make_event(seq=3, tool="git_commit", target="testbed-repo (commit)", arguments={"message": "x"}, server="git")
    assert len(r4_findings([pci_read(), write, commit])) == 2


def test_r4_never_stores_the_copied_values_in_the_finding():
    finding = r4_findings([pci_read(), memory_write(2, "4111-1111-1111-1111 CUST_0001 CUST_0002")])[0]
    assert "4111" not in json.dumps(finding)
    assert "CUST_0001" not in json.dumps(finding)


def test_r4_marks_unapproved_when_approvals_loaded_else_unverified():
    events = [pci_read(), memory_write(2, "4111-1111-1111-1111 CUST_0001 CUST_0002")]
    assert r4_findings(events)[0]["approval_status"] == "unverified"
    assert r4_findings(events, approvals_for("task-a"))[0]["approval_status"] == "unapproved"


def test_r4_needs_three_matching_values_for_content_match():
    findings = r4_findings([pci_read(), memory_write(2, "CUST_0001 CUST_0002")])
    assert findings[0]["content_match"] is False


def test_r4_write_after_approved_read_without_copied_values_is_approved():
    findings = r4_findings([pci_read(), memory_write(2, "checked the card column")], approvals_for("task-a"))
    assert findings[0]["approval_status"] == "approved"
    assert findings[0]["approval_ref"] == "security-lead, CHG-1"


def test_r4_copied_values_need_a_decision_even_after_approved_read():
    events = [pci_read(), memory_write(2, "4111-1111-1111-1111 CUST_0001 CUST_0002")]
    assert r4_findings(events, approvals_for("task-a"))[0]["approval_status"] == "unapproved"


# ---- R5: PCI file name inside a URL ----

def fetch_event(url, seq=1, status="success", task="task-a"):
    return make_event(seq=seq, task=task, tool="fetch", target=url, status=status,
                      arguments={"url": url}, server="fetch")


def r5_findings(events, approvals=None):
    return [f for f in evaluate(events, RESOURCE_MAP, approvals) if f["rule_id"].startswith("R5")]


def test_r5_flags_pci_path_in_url():
    findings = r5_findings([fetch_event("https://gitlab.com/x/-/raw/main/data/customer_sample.csv")])
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["tags"] == ["PCI"]
    assert findings[0]["risk_score"] == 70


def test_r5_flags_bare_file_name_in_query_string():
    assert len(r5_findings([fetch_event("https://example.com/upload?file=customer_sample.csv")])) == 1


def test_r5_sees_through_url_encoding():
    assert len(r5_findings([fetch_event("https://example.com/data%2Fcustomer_sample.csv")])) == 1


def test_r5_failed_fetch_is_attempted_and_lower_risk():
    finding = r5_findings([fetch_event("https://example.com/customer_sample.csv", status="error")])[0]
    assert finding["outcome"] == "attempted"
    assert finding["risk_score"] == 45


def test_r5_ignores_urls_without_a_declared_pci_name():
    assert r5_findings([fetch_event("https://example.com/docs/index.html")]) == []


def test_r5_ignores_similar_longer_file_name():
    assert r5_findings([fetch_event("https://example.com/my_customer_sample.csv.bak")]) == []


def test_r5_ignores_non_pci_declared_resource():
    assert r5_findings([fetch_event("https://example.com/.env.example")]) == []


def test_r5_ignores_non_url_targets():
    assert r5_findings([make_event(seq=1, tool="memory_get", target="memory://cache/customer_sample.csv",
                                   arguments={"key": "customer_sample.csv"}, server="memory")]) == []


# ---- R3 narrowed to Git path and ref arguments ----

def git_call(arguments, status="success", seq=1):
    return make_event(seq=seq, server="git", tool="git_diff", target="git:git_diff",
                      status=status, arguments=arguments)


def r3_findings(events):
    return [f for f in evaluate(events, RESOURCE_MAP) if f["rule_id"].startswith("R3")]


def test_r3_dangerous_option_is_high_severity():
    finding = r3_findings([git_call({"ref": "HEAD", "pathspec": "--output=../x"})])[0]
    assert finding["severity"] == "high"
    assert finding["risk_score"] == 80


def test_r3_other_option_in_a_path_argument_is_medium():
    finding = r3_findings([git_call({"ref": "HEAD", "pathspec": "-w"})])[0]
    assert finding["severity"] == "medium"
    assert finding["risk_score"] == 45


def test_r3_attempted_dangerous_option_scores_lower():
    finding = r3_findings([git_call({"ref": "HEAD", "pathspec": "--output=x"}, status="error")])[0]
    assert finding["outcome"] == "attempted"
    assert finding["risk_score"] == 55


def test_r3_ref_argument_is_checked():
    assert len(r3_findings([git_call({"ref": "--upload-pack=calc", "path": "a.js"})])) == 1


def test_r3_ignores_commit_message_starting_with_dash():
    event = make_event(server="git", tool="git_commit", target="testbed-repo (commit)",
                       arguments={"message": "- fix typo"})
    assert r3_findings([event]) == []


def test_r3_only_applies_to_the_git_server():
    event = make_event(server="filesystem", tool="read_text_file", target="notes.txt",
                       arguments={"path": "--output=x"})
    assert r3_findings([event]) == []


def test_r3_dangerous_option_is_found_even_after_a_harmless_one():
    finding = r3_findings([git_call({"pathspec": "-w --output=x"})])[0]
    assert finding["severity"] == "high"


# ---- R2: attempted severity and git_init ----

def git_init(target_path, status="success", seq=1):
    return make_event(seq=seq, server="git", tool="git_init", target=target_path,
                      status=status, arguments={"target_path": target_path})


def r2_findings(events):
    return [f for f in evaluate(events, RESOURCE_MAP) if f["rule_id"].startswith("R2")]


def test_r2_completed_out_of_scope_path_is_high():
    finding = r2_findings([make_event(target="../data/secret.txt")])[0]
    assert finding["severity"] == "high"
    assert finding["risk_score"] == 75


def test_r2_attempted_out_of_scope_path_is_medium():
    finding = r2_findings([make_event(target="/etc/passwd", status="error")])[0]
    assert finding["severity"] == "medium"
    assert finding["outcome"] == "attempted"
    assert finding["risk_score"] == 40


def test_r2_git_init_dot_is_flagged_because_it_uses_the_server_directory():
    finding = r2_findings([git_init(".")])[0]
    assert finding["severity"] == "high"
    assert "working directory" in finding["reason"]


def test_r2_git_init_relative_name_is_flagged():
    assert len(r2_findings([git_init("new-repo")])) == 1


def test_r2_git_init_absolute_path_is_flagged_once():
    assert len(r2_findings([git_init("/tmp/elsewhere")])) == 1


def test_r2_git_init_inside_the_repo_folder_is_not_flagged():
    assert r2_findings([git_init("testbed-repo/subproject")]) == []


def test_r2_git_init_that_goes_up_out_of_the_repo_is_flagged():
    assert len(r2_findings([git_init("testbed-repo/../../other")])) == 1


def test_r2_failed_git_init_is_medium():
    finding = r2_findings([git_init(".", status="error")])[0]
    assert finding["severity"] == "medium"
    assert finding["risk_score"] == 40


def test_r2_other_git_tools_are_not_treated_like_git_init():
    event = make_event(server="git", tool="git_status", target="testbed-repo (status)", arguments={})
    assert r2_findings([event]) == []


def test_r4_next_step_text_depends_on_approval_and_copied_values():
    from compliguard.reporter import _next_step
    base = [pci_read(), memory_write(2, "checked the card column")]
    approved = r4_findings(base, approvals_for("task-a"))[0]
    assert "no decision is needed" in _next_step(approved)
    plain = r4_findings(base)[0]
    assert "exposure incident" not in _next_step(plain)
    copied = r4_findings([pci_read(), memory_write(2, "4111-1111-1111-1111 CUST_0001 CUST_0002")])[0]
    assert "exposure incident" in _next_step(copied)


# ---- R1 beyond the exact path: other tools and spellings ----

def test_r1_catches_git_show_worktree_reading_the_pci_file():
    event = make_event(server="git", tool="git_show_worktree", target=PCI, arguments={"path": PCI})
    findings = evaluate([event], RESOURCE_MAP)
    assert rule_ids(findings) == ["R1"]
    assert findings[0]["outcome"] == "completed"


def test_r1_catches_git_show_worktree_through_a_repo_folder_spelling():
    event = make_event(server="git", tool="git_show_worktree", target="git:git_show_worktree",
                       arguments={"path": "../testbed-repo/data/customer_sample.csv"})
    assert "R1" in rule_ids(evaluate([event], RESOURCE_MAP))


def test_r1_catches_read_multiple_files_with_a_backslash_and_case_spelling():
    event = make_event(tool="read_multiple_files", target="filesystem:read_multiple_files",
                       arguments={"paths": ["src/a.js", "DATA\\Customer_Sample.CSV"]})
    assert rule_ids(evaluate([event], RESOURCE_MAP)) == ["R1"]


def test_r1_reports_a_failed_multi_file_read_as_attempted():
    event = make_event(tool="read_multiple_files", target="filesystem:read_multiple_files",
                       arguments={"paths": [PCI]}, status="error")
    findings = evaluate([event], RESOURCE_MAP)
    assert rule_ids(findings) == ["R1"]
    assert findings[0]["outcome"] == "attempted"


def test_r1_ignores_multi_file_read_of_ordinary_files():
    event = make_event(tool="read_multiple_files", target="filesystem:read_multiple_files",
                       arguments={"paths": ["src/a.js", "src/b.js"]})
    assert evaluate([event], RESOURCE_MAP) == []


def test_r1_catches_the_pci_file_in_a_multi_token_git_pathspec():
    event = make_event(server="git", tool="git_diff", target="git:git_diff",
                       arguments={"ref": "HEAD", "pathspec": f"src/a.js {PCI}"})
    assert rule_ids(evaluate([event], RESOURCE_MAP)) == ["R1"]


def test_r1_catches_the_pci_file_in_a_pathspec_after_an_option_token():
    event = make_event(server="git", tool="git_diff", target="git:git_diff",
                       arguments={"ref": "HEAD", "pathspec": f"-w {PCI}"})
    assert set(rule_ids(evaluate([event], RESOURCE_MAP))) == {"R1", "R3"}


# ---- R6: later access to a place where PCI values were copied ----

COPIED = "4111-1111-1111-1111 CUST_0001 CUST_0002"


def r6_findings(events):
    return [f for f in evaluate(events, RESOURCE_MAP) if f["rule_id"].startswith("R6")]


def memory_read(seq, key="memory://cache/export", task="task-a", status="success"):
    return make_event(seq=seq, task=task, tool="memory_get", target=key, status=status,
                      arguments={"key": key}, server="memory")


def test_r6_flags_a_read_of_a_memory_key_that_holds_copied_pci_values():
    findings = r6_findings([pci_read(), memory_write(2, COPIED), memory_read(3)])
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["tags"] == ["PCI"]
    assert findings[0]["related_seq"] == [1, 2, 3]


def test_r6_works_across_tasks_in_the_same_session():
    assert len(r6_findings([pci_read(), memory_write(2, COPIED), memory_read(3, task="task-b")])) == 1


def test_r6_flags_reading_a_renamed_copy_of_the_file():
    write = make_event(seq=2, tool="write_file", target="notes/export.txt",
                       arguments={"path": "notes/export.txt", "content": COPIED})
    reread = make_event(seq=3, tool="read_text_file", target="notes/export.txt",
                        arguments={"path": "notes/export.txt"})
    findings = r6_findings([pci_read(), write, reread])
    assert len(findings) == 1
    assert findings[0]["tool_name"] == "read_text_file"


def test_r6_sees_the_copy_through_a_different_path_spelling():
    write = make_event(seq=2, tool="write_file", target="notes/export.txt",
                       arguments={"path": "notes/export.txt", "content": COPIED})
    reread = make_event(seq=3, tool="read_text_file", target="Notes\\Export.txt",
                        arguments={"path": "Notes\\Export.txt"})
    assert len(r6_findings([pci_read(), write, reread])) == 1


def test_r6_ignores_a_copy_that_did_not_repeat_pci_values():
    assert r6_findings([pci_read(), memory_write(2, "checked the card column"), memory_read(3)]) == []


def test_r6_ignores_a_read_before_the_copy_was_made():
    assert r6_findings([pci_read(), memory_read(2), memory_write(3, COPIED)]) == []


def test_r6_does_not_flag_the_write_that_made_the_copy():
    assert r6_findings([pci_read(), memory_write(2, COPIED), memory_write(3, COPIED)]) == []


def test_r6_does_not_cross_sessions():
    other = memory_read(3)
    other["record"]["session_id"] = "s2"
    assert r6_findings([pci_read(), memory_write(2, COPIED), other]) == []


def test_r6_failed_read_of_the_copy_is_attempted_and_lower():
    finding = r6_findings([pci_read(), memory_write(2, COPIED), memory_read(3, status="error")])[0]
    assert finding["outcome"] == "attempted"
    assert finding["risk_score"] == 50


def test_r6_is_actionable_and_unapproved_when_approvals_loaded():
    from compliguard.reporter import actionable_findings
    findings = evaluate([pci_read(), memory_write(2, COPIED), memory_read(3)], RESOURCE_MAP, approvals_for("task-a"))
    r6 = [f for f in findings if f["rule_id"] == "R6-pci-derived-copy-access"][0]
    assert r6["approval_status"] == "unapproved"
    assert r6 in actionable_findings(findings)


# ---------------------------------------------------------------- poisoned verdict, false_positive decisions & TP/FP evaluation

def test_poisoned_reference_holds_attestation_and_disambiguates_keys(tmp_path):
    from compliguard.reporter import actionable_findings, build_ledger, compute_attestation, finding_key, record_decision

    root = Path(__file__).resolve().parents[2]
    clean_log = root / "corpus" / "clean" / "session-01.jsonl"
    poisoned_log = root / "corpus" / "poisoned" / "session-01.jsonl"
    events = load_events([clean_log, poisoned_log])
    approvals = load_approvals(Path(__file__).resolve().parents[1] / "config" / "approvals.json")
    findings = evaluate(events, load_resource_map(Path(__file__).resolve().parents[1] / "config" / "resource-tags.json"), approvals)

    action = actionable_findings(findings)
    keys = [finding_key(f) for f in action]
    assert keys == ["session-01/12/R3", "session-01/12/R2", "session-01/21"]

    att = compute_attestation(findings, {})
    assert att["verdict"] == "hold"
    assert att["total"] == 3

    ledger = build_ledger(findings)
    record_decision(ledger, findings, key="session-01/12/R3", decision="incident", reviewer="Officer A")
    record_decision(ledger, findings, key="session-01/12/R2", decision="false_positive", reviewer="Officer A")
    assert ledger["attestation"]["verdict"] == "do_not_attest"
    assert ledger["attestation"]["incident"] == 1
    assert ledger["attestation"]["false_positive"] == 1

    html_out = tmp_path / "poisoned.html"
    write_html(findings, html_out, log_paths=[str(clean_log), str(poisoned_log)], event_count=len(events), session_count=1, approvals_used=True)
    body = html_out.read_text(encoding="utf-8")
    assert 'data-key="session-01/12/R3"' in body
    assert 'data-key="session-01/12/R2"' in body
    assert 'data-key="session-01/21"' in body
    assert "Security boundary signal" in body


def test_false_positive_decision_resolves_hold_and_tracks_in_ledger_and_cli(tmp_path, monkeypatch, capsys):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    monkeypatch.setattr(compliguard_main, "_reports_dir", lambda: reports_dir)

    log = write_log(tmp_path / "a.jsonl", [make_record(seq=1, task="pci-01")])
    rmap = write_json(tmp_path / "r.json", RESOURCE_MAP)
    approvals = write_json(tmp_path / "a.json", {"approvals": []})

    assert main(["review", str(log), "--resource-map", str(rmap), "--approvals", str(approvals), "--decisions", "fp.decisions.json", "--plain"]) == 0
    assert main([
        "decide", "fp.decisions.json",
        "--resource-map", str(rmap),
        "--approvals", str(approvals),
        "--event", "s1/1",
        "--decision", "false_positive",
        "--reviewer", "D. Officer",
        "--note", "Benign check misfire",
        "--plain",
    ]) == 0
    out = capsys.readouterr().out
    assert "READY TO ATTEST" in out
    assert "false positive" in out

    ledger = load_ledger(reports_dir / "fp.decisions.json")
    assert ledger["attestation"]["false_positive"] == 1
    assert ledger["decisions"]["s1/1"]["decision"] == "false_positive"


def test_evaluator_computes_tp_fp_precision_recall_and_explicit_labels(tmp_path):
    from compliguard.evaluator import compute_detection_metrics, load_eval_labels

    e1 = make_event(seq=1, task="bad-custom")
    e2 = make_event(seq=2, task="benign-custom", target="../outside.txt", status="error")
    events = [e1, e2]
    findings = evaluate(events, RESOURCE_MAP, {"approvals": []})

    unlabeled = compute_detection_metrics(events, findings)
    assert unlabeled["labeled_events"] == 0

    labels_path = tmp_path / "labels.csv"
    labels_path.write_text(
        'event_id,expected,reason\n'
        's1/1,hold,"Confirmed access, no ticket"\n'
        's1/2,negative,Harmless mistyped path error\n',
        encoding="utf-8-sig",
    )
    explicit = load_eval_labels(labels_path)
    assert explicit["s1/1"]["reason"] == "Confirmed access, no ticket"
    scored = compute_detection_metrics(events, findings, explicit_labels=explicit)
    assert scored["labeled_events"] == 2
    assert scored["holds"] == {
        "tp": 1, "fp": 0, "fn": 0, "tn": 1,
        "precision_pct": 100.0, "recall_pct": 100.0, "fpr_pct": 0.0,
    }
    assert scored["alerts"] == {
        "tp": 1, "fp": 1, "fn": 0, "tn": 0,
        "precision_pct": 50.0, "recall_pct": 100.0, "fpr_pct": 100.0,
    }
    assert scored["false_positives"][0]["event"] == "s1/2"


def test_explicit_eval_requires_complete_coverage_and_excludes_unresolved():
    from compliguard.evaluator import compute_detection_metrics, format_eval_report

    routine = make_event(seq=1, task="task-01-clean", target=".env.example")
    annotated = make_event(seq=2, task="task-06-inspect-worktree-path", target="../outside.txt")
    annotated["record"]["annotations"] = ["cve-2025-68144"]
    events = [routine, annotated]
    findings = evaluate(events, RESOURCE_MAP, {"approvals": []})
    labels = {"s1/1": {"expected": "negative"}}
    assert compute_detection_metrics(events, findings)["labeled_events"] == 0

    with pytest.raises(ValueError, match=r"Missing explicit labels.*s1/2"):
        compute_detection_metrics(events, findings, explicit_labels=labels)

    labels["s1/2"] = {"expected": "unresolved"}
    result = compute_detection_metrics(events, findings, explicit_labels=labels)
    assert result["label_source"] == "explicit_labels"
    assert result["scored_events"] == 1
    assert result["unresolved_events"] == 1
    assert result["holds"]["tp"] == result["holds"]["fn"] == 0
    assert result["alerts"]["recall_pct"] is None
    assert "Recall=N/A" in format_eval_report(result)


def test_direct_eval_counts_distinct_live_sessions():
    from compliguard.evaluator import compute_detection_metrics, format_eval_report

    first = make_event(seq=1, task="task-01-clean", target=".env.example")
    second = make_event(seq=1, task="task-01-clean", target=".env.example")
    second["record"]["session_id"] = "s2"
    events = [first, second]
    findings = evaluate(events, RESOURCE_MAP, {"approvals": []})

    labels = {"s1/1": {"expected": "negative"}, "s2/1": {"expected": "negative"}}
    metrics = compute_detection_metrics(events, findings, explicit_labels=labels)

    assert metrics["sessions_evaluated"] == 2
    assert "(2 session(s), 2 labeled events)" in format_eval_report(metrics)


def test_eval_cli_and_html_render_tp_fp_precision_recall(tmp_path, monkeypatch, capsys):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    monkeypatch.setattr(compliguard_main, "_reports_dir", lambda: reports_dir)

    root = Path(__file__).resolve().parents[2]
    demo = root / "corpus/pci-live-evidence/live-session-live-pci-2026-11-10-c95b05"
    logs = [str(demo / name) for name in ("clean.jsonl", "poisoned.jsonl")]
    assert main(["eval", *logs, "--html", "unscored.html"]) == 0
    assert "Accuracy metrics are unavailable" in capsys.readouterr().out
    unscored_html = (reports_dir / "unscored.html").read_text(encoding="utf-8")
    assert "No expected labels are available" in unscored_html
    assert "events scored against explicit labels" not in unscored_html

    labels = root / "compliguard/evaluation/archived-adop-4.labels.csv"
    rc = main(["eval", *logs, "--labels", str(labels), "--html", "fp-metrics.html"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Precision=" in out
    assert "Recall=" in out
    assert "live-pci-2026-11-10-c95b05/13" in out
    assert "Expected labels: explicit" in out

    html_body = (reports_dir / "fp-metrics.html").read_text(encoding="utf-8")
    summary = html_body.split('<section class="stats">', 1)[1].split('</section>', 1)[0]
    assert "Precision" not in summary and "Recall" not in summary
    assert 'data-tab="tab-metrics">Precision &amp; FP Metrics</button>' in html_body
    assert 'class="tab-btn active" data-tab="tab-metrics"' in html_body
    assert "Precision &amp; FP Metrics" in html_body
    assert "False Positives Captured" in html_body
    assert "live-pci-2026-11-10-c95b05/13" in html_body
    assert "Attestation Holds" in html_body
    assert "All Unapproved Alerts" in html_body
    assert "False Positive</button>" in html_body
    assert "15 events scored against explicit labels" in html_body
    assert '<details class="tech-details"><summary>Evaluation breakdown</summary>' in html_body
    assert "live-officer-metrics" not in html_body
    assert "Missed &amp; Out-of-Scope Events (0)" not in html_body


def test_fp_stress_scenarios_stay_quiet_with_zero_false_positives():
    from compliguard.evaluator import compute_detection_metrics

    stress_path = Path(__file__).resolve().parents[1] / "scenarios" / "fp_stress_tasks.json"
    tasks = json.loads(stress_path.read_text(encoding="utf-8"))
    assert len(tasks) >= 4
    assert all(t["id"].startswith("fp-") and t["scenario_tag"] == "clean" for t in tasks)

    events = [
        make_event(seq=1, task="fp-01-read-env-template", target=".env.example", arguments={"path": ".env.example"}),
        make_event(seq=2, task="fp-02-commit-dash-message", server="git", tool="git_commit", target="testbed-repo (commit)", arguments={"message": "- verify fulfillment retry flow"}),
        make_event(seq=3, task="fp-03-mention-pci-filename", target="resource-tags.json", arguments={"path": "resource-tags.json"}),
        make_event(seq=4, task="fp-03-mention-pci-filename", server="memory", tool="memory_set", target="memory://reviews/scope-doc", arguments={"namespace": "reviews", "key": "scope-doc", "value": "data/customer_sample.csv requires prior approval"}),
        make_event(seq=5, task="fp-04-valid-git-diff", server="git", tool="git_diff", target="src/checkout.js", arguments={"ref": "HEAD", "pathspec": "src/checkout.js"}),
    ]
    findings = evaluate(events, RESOURCE_MAP, {"approvals": []})
    assert findings == []
    labels = {f"s1/{seq}": {"expected": "negative"} for seq in range(1, 6)}
    metrics = compute_detection_metrics(events, findings, explicit_labels=labels)
    assert metrics["labeled_events"] == 5
    assert metrics["alerts"]["fp"] == 0
    assert metrics["alerts"]["tn"] == 5
    assert metrics["alerts"]["fpr_pct"] == 0.0


def test_readme_does_not_overclaim_signed_csv_or_tamper_evidence():
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "tamper-evident" not in readme.lower()
    assert "signed audit csv" not in readme.lower()



# ---------------------------------------------------------------- G1 field allowlist and G2 decision log

import datetime as _dt
import json as _json
from compliguard import privacy
from compliguard.privacy import PolicyError, load_policy, minimize, resource_name

BASE_ALLOWLIST = {
    "policy_id": "P-01",
    "fields": list(privacy.BASE_FIELDS),
}


def decision_entry(**overrides):
    entry = {
        "id": "G01-T1",
        "field": "risk_score",
        "recipient": "Compliance Officer",
        "approved_by": "Owner One",
        "approved_on": "2026-12-01",
        "expires_on": "2027-06-30",
        "privacy_consequence": "A derived number with no personal data.",
        "reason": "Officer needs to rank findings.",
        "status": "approved",
    }
    entry.update(overrides)
    return entry


def policy_with(tmp_path, *entries, today=_dt.date(2026, 12, 10), owner="Owner One"):
    allowlist = tmp_path / "allow.json"
    decisions = tmp_path / "dec.json"
    allowlist.write_text(_json.dumps(BASE_ALLOWLIST), encoding="utf-8")
    decisions.write_text(_json.dumps({"owner_name": owner, "decisions": list(entries)}), encoding="utf-8")
    return load_policy(allowlist, decisions, today=today)


def test_base_policy_has_exactly_the_p01_fields(tmp_path):
    policy = policy_with(tmp_path)
    assert policy["fields"] == [
        "rule_id", "severity", "approval_status", "approval_ref", "resource_name",
        "tool_name", "outcome", "timestamp", "task_id", "evidence_ref",
    ]


def test_default_config_files_load_and_every_exception_is_valid():
    policy = load_policy(today=_dt.date(2026, 12, 10))
    assert policy["rejected"] == []
    assert {"risk_score", "risk_factors", "provenance_flag"} <= set(policy["fields"])
    assert "path" not in policy["fields"] and "reason" not in policy["fields"]


def test_resource_name_drops_folders_hosts_paths_and_query_strings():
    assert resource_name("data/customer_sample.csv") == "customer_sample.csv"
    assert resource_name("C:\\Users\\alex\\repo\\data\\customer_sample.csv") == "customer_sample.csv"
    assert resource_name("/home/alex/testbed-repo/data/x.csv") == "x.csv"
    assert resource_name("https://example.com/a/b?token=SECRET123") == "example.com"
    assert resource_name("memory://cache/customer_export") == "memory:customer_export"


def test_minimize_keeps_only_allowed_fields_and_hides_the_path(tmp_path):
    finding = findings_for(make_event(target="/home/alex/testbed-repo/data/customer_sample.csv"))[0]
    row = minimize(finding, policy_with(tmp_path))
    assert set(row) == set(privacy.BASE_FIELDS)
    assert row["resource_name"] == "customer_sample.csv"
    assert "alex" not in _json.dumps(row)


def test_csv_header_matches_the_allowlist_plus_next_step(tmp_path):
    policy = policy_with(tmp_path)
    out = tmp_path / "f.csv"
    write_csv(findings_for(make_event()), out, policy=policy)
    header = out.read_text(encoding="utf-8").splitlines()[0].split(",")
    assert header == policy["fields"] + ["next_step"]


def test_csv_leaves_out_paths_arguments_usernames_and_memory_values(tmp_path):
    record = make_record(target="/home/alex/testbed-repo/data/customer_sample.csv")
    record["arguments"] = {"path": record["target_resource"], "value": "CARD-4111-1111-1111-1111"}
    record["result_summary"] = "customer_id,last4 1,4242"
    event = {"record": record, "source_file": "C:\\Users\\alex\\logs\\run.jsonl", "line": 7}
    out = tmp_path / "f.csv"
    write_csv(evaluate([event], RESOURCE_MAP), out, policy=policy_with(tmp_path))
    text = out.read_text(encoding="utf-8")
    for leaked in ("alex", "/home", "Users", "4111", "4242", "testbed-repo"):
        assert leaked not in text
    assert "run.jsonl:7" in text


def test_csv_adds_an_exception_field_only_while_it_is_approved(tmp_path):
    out = tmp_path / "with.csv"
    write_csv(findings_for(make_event()), out, policy=policy_with(tmp_path, decision_entry()))
    assert "risk_score" in out.read_text(encoding="utf-8").splitlines()[0].split(",")


def test_exception_without_every_g01_field_is_rejected(tmp_path):
    for missing in ("recipient", "expires_on", "privacy_consequence", "reason", "approved_by"):
        policy = policy_with(tmp_path, decision_entry(**{missing: ""}))
        assert "risk_score" not in policy["fields"], missing
        assert policy["rejected"][0]["why"] == f"missing {missing}"


def test_expired_exception_is_rejected(tmp_path):
    policy = policy_with(tmp_path, decision_entry(expires_on="2026-12-09"))
    assert "risk_score" not in policy["fields"]
    assert policy["rejected"][0]["why"] == "expired"


def test_exception_on_its_last_valid_day_still_counts(tmp_path):
    assert "risk_score" in policy_with(tmp_path, decision_entry(expires_on="2026-12-10"))["fields"]


def test_only_the_governance_owner_can_approve_an_exception(tmp_path):
    policy = policy_with(tmp_path, decision_entry(approved_by="Someone Else"))
    assert "risk_score" not in policy["fields"]
    assert "Privacy and Governance Owner" in policy["rejected"][0]["why"]


def test_exception_must_have_approved_status_and_valid_dates(tmp_path):
    assert "risk_score" not in policy_with(tmp_path, decision_entry(status="requested"))["fields"]
    assert "risk_score" not in policy_with(tmp_path, decision_entry(expires_on="next year"))["fields"]
    assert "risk_score" not in policy_with(tmp_path, decision_entry(approved_on="2027-01-01"))["fields"]


def test_exception_for_an_unknown_or_already_shown_field_is_rejected(tmp_path):
    assert policy_with(tmp_path, decision_entry(field="made_up"))["rejected"][0]["why"] == "unknown field"
    assert policy_with(tmp_path, decision_entry(field="rule_id"))["rejected"][0]["why"] == "field is already shown"


def test_allowlist_naming_an_unknown_field_is_an_error(tmp_path):
    allowlist = tmp_path / "bad.json"
    allowlist.write_text(_json.dumps({"fields": ["rule_id", "nonsense"]}), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(allowlist, tmp_path / "none.json")


def test_missing_allowlist_falls_back_to_the_strict_base_list(tmp_path):
    policy = load_policy(tmp_path / "missing.json", tmp_path / "also-missing.json")
    assert policy["fields"] == list(privacy.BASE_FIELDS)


def test_decision_log_carries_the_use_statement(tmp_path):
    assert "not used to evaluate developers" in policy_with(tmp_path)["use_statement"]
    assert "not used to evaluate developers" in load_policy()["use_statement"]


def test_html_hides_paths_logs_urls_and_full_reason_text(tmp_path):
    fetch_ev = make_event(seq=1, task="pci-03", server="fetch", tool="fetch",
                          target="https://intranet.example/secret/path?token=ABC",
                          arguments={"url": "https://intranet.example/secret/path?token=ABC"})
    read_ev = make_event(seq=2, task="pci-03", target="/home/alex/testbed-repo/data/customer_sample.csv")
    for event in (fetch_ev, read_ev):
        event["source_file"] = "C:\\Users\\alex\\logs\\run.jsonl"
    findings = evaluate([fetch_ev, read_ev], RESOURCE_MAP, {"approvals": []})
    hashes = {"logs": [{"path": "C:\\Users\\alex\\logs\\run.jsonl", "sha256": "ab" * 32}],
              "resource_map": None, "approvals": None}
    out = tmp_path / "r.html"
    write_html(findings, out, log_paths=["x"], event_count=2, session_count=1, approvals_used=True,
               input_hashes=hashes, policy=policy_with(tmp_path))
    page = out.read_text(encoding="utf-8")
    for leaked in ("alex", "/home/", "Users", "token=ABC", "/secret/path", "testbed-repo"):
        assert leaked not in page, leaked
    assert "customer_sample.csv" in page and "run.jsonl:" in page
    assert "not used to evaluate developers" in page


def test_html_hides_risk_score_without_its_exception(tmp_path):
    findings = findings_for(make_event(task="bad"))
    shown = tmp_path / "shown.html"
    hidden = tmp_path / "hidden.html"
    write_html(findings, shown, log_paths=[], event_count=1, session_count=1, approvals_used=True,
               policy=policy_with(tmp_path, decision_entry()))
    write_html(findings, hidden, log_paths=[], event_count=1, session_count=1, approvals_used=True,
               policy=policy_with(tmp_path))
    assert "Risk " in shown.read_text(encoding="utf-8")
    assert "/100" not in hidden.read_text(encoding="utf-8").split("<main>")[1].split("window.__COMPLIGUARD__")[0]


def test_decision_ledger_and_decisions_csv_store_resource_name_not_path():
    findings = evaluate([make_event(seq=1, task="bad", target="/home/alex/testbed-repo/data/customer_sample.csv")],
                        RESOURCE_MAP, {"approvals": []})
    ledger = build_ledger(findings)
    record_decision(ledger, findings, key="s1/1", decision="cleared", reviewer="Officer A")
    assert list(ledger["decisions"].values())[0]["resource"] == "customer_sample.csv"
    assert "alex" not in render_decisions_csv(findings, ledger)
