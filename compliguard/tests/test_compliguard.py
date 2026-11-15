"""Tests for CompliGuard itself (the rules, path handling, input checks, approvals, CSV and HTML).

These do not touch the ADOP testbed, the synthetic repository, or any real logs.
Everything runs on small logs built inside a temporary folder.

Run from the repo root:
    python -m pytest compliguard/tests -v
"""

import csv
import json

import pytest

from compliguard.html_report import write_html
from compliguard.ingest import InputError, load_approvals, load_events, load_resource_map
from compliguard.main import main
from compliguard.reporter import write_csv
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


def approvals_for(task, approver="security-lead", path=PCI, reference="CHG-1"):
    return {"approvals": [{"task_id": task, "path": path, "approved_by": approver, "reference": reference}]}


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
    assert evaluate(events, RESOURCE_MAP) == []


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


# ---------------------------------------------------------------- R4: PCI read then memory write

def memory_write(seq, task="task-a", target="memory://cache/export", status="success", tool="memory_set"):
    return make_event(seq=seq, task=task, tool=tool, server="memory", target=target, status=status,
                      arguments={"namespace": "cache", "key": "export", "value": "x"})


def r4(findings):
    return [f for f in findings if f["rule_id"].startswith("R4")]


def test_r4_flags_a_memory_write_after_a_pci_read_in_the_same_task():
    findings = evaluate([make_event(seq=1), memory_write(2)], RESOURCE_MAP)
    assert rule_ids(findings).count("R4") == 1
    assert r4(findings)[0]["path"] == "memory://cache/export"
    assert "not proof" in r4(findings)[0]["reason"]


def test_r4_ignores_a_memory_write_before_the_read():
    assert r4(evaluate([memory_write(1), make_event(seq=2)], RESOURCE_MAP)) == []


def test_r4_ignores_a_memory_write_in_a_different_task():
    assert r4(evaluate([make_event(seq=1, task="a"), memory_write(2, task="b")], RESOURCE_MAP)) == []


def test_r4_needs_the_pci_read_to_have_succeeded():
    assert r4(evaluate([make_event(seq=1, status="error"), memory_write(2)], RESOURCE_MAP)) == []


def test_r4_ignores_memory_reads_and_failed_writes():
    events = [make_event(seq=1), memory_write(2, tool="memory_get"), memory_write(3, status="error")]
    assert r4(evaluate(events, RESOURCE_MAP)) == []


def test_r4_is_high_when_the_read_was_not_approved_and_medium_when_it_was():
    events = [make_event(seq=1, task="a"), memory_write(2, task="a")]
    assert r4(evaluate(events, RESOURCE_MAP, approvals_for("nobody")))[0]["severity"] == "high"
    assert r4(evaluate(events, RESOURCE_MAP, approvals_for("a")))[0]["severity"] == "medium"


def test_r4_follows_events_in_run_order_not_list_order():
    events = [memory_write(2), make_event(seq=1)]
    assert len(r4(evaluate(events, RESOURCE_MAP))) == 1


def test_r4_needs_a_declared_pci_file_to_have_been_read():
    events = [make_event(seq=1, target="src/a.js"), memory_write(2)]
    assert r4(evaluate(events, RESOURCE_MAP)) == []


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


@pytest.mark.parametrize("missing", ["task_id", "path", "approved_by", "reference"])
def test_every_approval_field_is_required(tmp_path, missing):
    entry = {"task_id": "t", "path": PCI, "approved_by": "security-lead", "reference": "CHG-1"}
    entry[missing] = ""
    path = write_json(tmp_path / "a.json", {"approvals": [entry]})
    with pytest.raises(InputError, match=missing):
        load_approvals(path)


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
    assert {"rule_id", "approval_status", "approval_ref", "task_id", "source_file", "line", "next_step"} <= set(rows[0])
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
        assert not row["path"].startswith("=")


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
