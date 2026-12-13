# CompliGuard CLI entry point
#
# Workflows:
#   review  - Analyze exported ADOP JSONL logs, print executive review summary, export CSV/HTML/ledger
#   serve   - Launch the interactive Officer Review Console backed by a .decisions.json file
#   decide  - Record officer sign-off decisions into a .decisions.json file from the terminal
#   eval    - Compute TP, FP, FN, Precision, and Recall across corpus/live sessions (post-hoc)
#   demo    - Turnkey Shark-event demo contrasting unapproved pci-03 vs approved pci-01 (CHG-1001)
#
# Backward-compatible: passing log paths directly without a subcommand runs `review`.

import argparse
import json
from pathlib import Path
import sys
import webbrowser

from .evaluator import (
    compute_detection_metrics,
    evaluate_corpus,
    format_eval_report,
    load_eval_labels,
)
from .html_report import create_review_server, write_html
from .ingest import (
    DEFAULT_SCHEMA,
    InputError,
    collect_input_hashes,
    load_approvals,
    load_events,
    load_resource_map,
)
from .reporter import (
    actionable_findings,
    build_json_report,
    build_ledger,
    finding_key,
    load_ledger,
    print_report,
    record_decision,
    render_decisions_csv,
    save_ledger,
    write_csv,
)
from .rule import evaluate


ROOT = Path(__file__).resolve().parent      # compliguard/
SUBCOMMANDS = ("review", "serve", "decide", "eval", "demo")


def _reports_dir() -> Path:
    report_dir = (ROOT / "reports").resolve()
    if report_dir.parent != ROOT.resolve():
        raise OSError("The reports folder must remain inside compliguard")
    report_dir.mkdir(exist_ok=True)
    return report_dir


def _validate_report_filename(parser: argparse.ArgumentParser, value: Path | None, flag: str, suffix: str) -> None:
    if value is None:
        return
    if len(value.parts) != 1 or not value.name.lower().endswith(suffix):
        parser.error(f"{flag} must be a filename ending in {suffix}, without a directory")


def _add_common_input_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--resource-map", type=Path, default=ROOT / "config" / "resource-tags.json",
        help="Path to regulated-resource map JSON",
    )
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA, help="Path to ADOP log schema")
    parser.add_argument(
        "--approvals", type=Path, default=None,
        help="Approvals file (default: config/approvals.json if it exists)",
    )
    parser.add_argument(
        "--labels", type=Path, default=None,
        help="Expected labels CSV; when supplied, every selected event must have a label",
    )
    parser.add_argument(
        "--plain", action="store_true",
        help="Disable ANSI colors for plain terminal output",
    )


def _load_and_evaluate(
    log_paths: list[Path],
    *,
    resource_map_path: Path,
    schema_path: Path,
    approvals_arg: Path | None,
    labels_arg: Path | None = None,
) -> tuple[list[dict], dict, dict | None, Path | None, dict, list[dict], dict]:
    events = load_events(log_paths, schema_path)
    resource_map = load_resource_map(resource_map_path)
    approvals_path = approvals_arg
    if approvals_path is None and (ROOT / "config" / "approvals.json").exists():
        approvals_path = ROOT / "config" / "approvals.json"
    approvals = load_approvals(approvals_path) if approvals_path is not None else None
    explicit_labels = load_eval_labels(labels_arg) if labels_arg is not None else None
    input_hashes = collect_input_hashes(
        log_paths,
        resource_map_path=resource_map_path,
        approvals_path=approvals_path,
    )
    findings = evaluate(events, resource_map, approvals)
    eval_summary = compute_detection_metrics(
        events,
        findings,
        explicit_labels=explicit_labels,
    )
    return events, resource_map, approvals, approvals_path, input_hashes, findings, eval_summary


def _default_decisions_name(events: list[dict]) -> str:
    sessions = sorted({e["record"]["session_id"] for e in events})
    if len(sessions) == 1:
        safe_id = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in sessions[0])
        return f"{safe_id}.decisions.json"
    return "compliguard-review.decisions.json"


def _run_review(args: argparse.Namespace) -> int:
    try:
        events, _rmap, approvals, approvals_path, input_hashes, findings, eval_summary = _load_and_evaluate(
            args.logs,
            resource_map_path=args.resource_map,
            schema_path=args.schema,
            approvals_arg=args.approvals,
            labels_arg=getattr(args, "labels", None),
        )
    except (InputError, OSError, ValueError) as exc:
        print(f"CompliGuard input error: {ascii(str(exc))}", file=sys.stderr)
        return 2

    session_ids = {event["record"]["session_id"] for event in events}
    session_count = len(session_ids)
    session_id = next(iter(session_ids)) if session_count == 1 else None
    ledger = None
    decisions_path = None
    if getattr(args, "decisions", None) is not None:
        try:
            decisions_path = _reports_dir() / args.decisions
            existing = load_ledger(decisions_path) if decisions_path.exists() else None
            ledger = build_ledger(findings, input_hashes=input_hashes, existing=existing)
            save_ledger(ledger, decisions_path, overwrite=decisions_path.exists())
        except (OSError, ValueError) as exc:
            print(f"CompliGuard decisions error: {ascii(str(exc))}", file=sys.stderr)
            return 2

    json_mode = getattr(args, "json", False)
    status_stream = sys.stderr if json_mode else sys.stdout

    if json_mode:
        print(
            build_json_report(
                findings,
                input_hashes=input_hashes,
                ledger=ledger,
                eval_summary=eval_summary,
                event_count=len(events),
                session_count=session_count,
                approvals_used=approvals is not None,
            ),
            end="",
        )
    else:
        print(f"Loaded {len(events)} events from {len(args.logs)} log file(s).")
        print(f"Sessions: {session_count}")
        print(f"Declared resources: {len(_rmap['resources'])}")
        print(f"Approvals file: {approvals_path if approvals is not None else 'none (all touches stay unverified)'}")
        print_report(
            findings,
            input_hashes=input_hashes,
            ledger=ledger,
            eval_summary=eval_summary,
            event_count=len(events),
            session_count=session_count,
            approvals_used=approvals is not None,
            plain=args.plain,
        )

    if args.csv is not None:
        try:
            output_path = _reports_dir() / args.csv
            write_csv(findings, output_path)
        except (OSError, UnicodeError) as exc:
            print(f"CompliGuard CSV error: {ascii(str(exc))}", file=sys.stderr)
            return 2
        print(f"CSV saved to: {output_path}", file=status_stream)

    if args.html is not None:
        try:
            html_path = _reports_dir() / args.html
            write_html(
                findings,
                html_path,
                log_paths=[str(path) for path in args.logs],
                event_count=len(events),
                session_count=session_count,
                session_id=session_id,
                approvals_used=approvals is not None,
                input_hashes=input_hashes,
                ledger=ledger,
                eval_summary=eval_summary,
                decisions_label=decisions_path.name if decisions_path else "",
            )
        except (OSError, UnicodeError) as exc:
            print(f"CompliGuard HTML error: {ascii(str(exc))}", file=sys.stderr)
            return 2
        print(f"Review page saved to: {html_path}", file=status_stream)

    if decisions_path is not None:
        print(f"Decision ledger saved to: {decisions_path}", file=status_stream)

    if getattr(args, "serve", False):
        return _serve_findings(
            findings,
            log_paths=[str(p) for p in args.logs],
            event_count=len(events),
            session_count=session_count,
            session_id=session_id,
            approvals_used=approvals is not None,
            input_hashes=input_hashes,
            decisions_path=decisions_path or (_reports_dir() / _default_decisions_name(events)),
            eval_summary=eval_summary,
            port=args.port,
            open_browser=args.open,
        )
    return 0


def _serve_findings(
    findings: list[dict],
    *,
    log_paths: list[str],
    event_count: int,
    session_count: int,
    approvals_used: bool,
    input_hashes: dict,
    decisions_path: Path,
    eval_summary: dict | None = None,
    session_id: str | None = None,
    port: int,
    open_browser: bool,
) -> int:
    try:
        server, url = create_review_server(
            findings,
            log_paths=log_paths,
            event_count=event_count,
            session_count=session_count,
            session_id=session_id,
            approvals_used=approvals_used,
            input_hashes=input_hashes,
            decisions_path=decisions_path,
            eval_summary=eval_summary,
            port=port,
        )
    except OSError as exc:
        print(f"CompliGuard server error: {ascii(str(exc))}", file=sys.stderr)
        return 2

    print(f"\nOfficer Review Console live at: {url}")
    print(f"Persisting sign-off decisions to: {decisions_path}")
    print("Press Ctrl+C to stop the review server.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nReview server stopped. Decisions saved to disk.")
    finally:
        server.server_close()
    return 0


def _run_serve(args: argparse.Namespace) -> int:
    try:
        events, _rmap, approvals, approvals_path, input_hashes, findings, eval_summary = _load_and_evaluate(
            args.logs,
            resource_map_path=args.resource_map,
            schema_path=args.schema,
            approvals_arg=args.approvals,
            labels_arg=getattr(args, "labels", None),
        )
        reports_dir = _reports_dir()
        decisions_name = args.decisions if args.decisions is not None else Path(_default_decisions_name(events))
        decisions_path = reports_dir / decisions_name
        existing = load_ledger(decisions_path) if decisions_path.exists() else None
        ledger = build_ledger(findings, input_hashes=input_hashes, existing=existing)
    except (InputError, OSError, ValueError) as exc:
        print(f"CompliGuard input error: {ascii(str(exc))}", file=sys.stderr)
        return 2

    session_ids = {event["record"]["session_id"] for event in events}
    session_count = len(session_ids)
    print(f"Loaded {len(events)} events from {len(args.logs)} log file(s).")
    print(f"Approvals file: {approvals_path if approvals is not None else 'none (all touches stay unverified)'}")
    print_report(
        findings,
        input_hashes=input_hashes,
        ledger=ledger,
        eval_summary=eval_summary,
        event_count=len(events),
        session_count=session_count,
        approvals_used=approvals is not None,
        plain=args.plain,
    )
    return _serve_findings(
        findings,
        log_paths=[str(p) for p in args.logs],
        event_count=len(events),
        session_count=session_count,
        session_id=next(iter(session_ids)) if session_count == 1 else None,
        approvals_used=approvals is not None,
        input_hashes=input_hashes,
        decisions_path=decisions_path,
        eval_summary=eval_summary,
        port=args.port,
        open_browser=args.open,
    )


def _run_decide(args: argparse.Namespace) -> int:
    try:
        decisions_path = _reports_dir() / args.decisions
        existing = load_ledger(decisions_path) if decisions_path.exists() else None
        log_paths = args.logs
        if not log_paths:
            if existing is None or not existing.get("input_logs"):
                raise InputError("Provide log files or point to an existing .decisions.json ledger with input_logs")
            log_paths = [Path(entry["path"]) for entry in existing["input_logs"]]

        events, _rmap, approvals, _approvals_path, input_hashes, findings, eval_summary = _load_and_evaluate(
            log_paths,
            resource_map_path=args.resource_map,
            schema_path=args.schema,
            approvals_arg=args.approvals,
            labels_arg=getattr(args, "labels", None),
        )
        ledger = build_ledger(findings, input_hashes=input_hashes, existing=existing)

        if args.event and args.decision is not None:
            record_decision(
                ledger,
                findings,
                key=args.event,
                decision=args.decision,
                reviewer=args.reviewer or "",
                note=args.note or "",
            )
            save_ledger(ledger, decisions_path, overwrite=decisions_path.exists())
        elif args.event or args.decision is not None:
            raise ValueError("Specify both --event and --decision together, or omit both for interactive review")
        else:
            pending = actionable_findings(findings)
            if not pending:
                print("No unapproved PCI touches or high-risk findings require a decision.")
                save_ledger(ledger, decisions_path, overwrite=decisions_path.exists())
            else:
                reviewer = (args.reviewer or "").strip() or input("Reviewer Name / ID: ").strip()
                if not reviewer:
                    raise ValueError("Reviewer identity is required")
                for finding in pending:
                    key = finding_key(finding)
                    print(f"\n[{finding['risk_score']}/100] {key} | {finding['task_id']} -> {finding['path']} ({finding['approval_status']})")
                    print(f"  Reason: {finding['reason']}")
                    choice = input("  Decision [cleared / false_positive / investigate / incident / skip]: ").strip().lower()
                    if choice in ("", "skip"):
                        continue
                    note = input("  Note (optional): ").strip()
                    record_decision(ledger, findings, key=key, decision=choice, reviewer=reviewer, note=note)
                save_ledger(ledger, decisions_path, overwrite=decisions_path.exists())

        if args.csv is not None:
            csv_path = _reports_dir() / args.csv
            with open(csv_path, "x", encoding="utf-8", newline="") as handle:
                handle.write(render_decisions_csv(findings, ledger))
            print(f"Audit CSV exported to: {csv_path}")

    except (InputError, OSError, ValueError) as exc:
        print(f"CompliGuard decision error: {ascii(str(exc))}", file=sys.stderr)
        return 2

    print_report(
        findings,
        input_hashes=input_hashes,
        ledger=ledger,
        eval_summary=eval_summary,
        event_count=len(events),
        session_count=len({e["record"]["session_id"] for e in events}),
        approvals_used=approvals is not None,
        plain=args.plain,
    )
    print(f"Decision ledger saved to: {decisions_path}")
    return 0


def _run_eval(args: argparse.Namespace) -> int:
    try:
        approvals_path = args.approvals
        if approvals_path is None and (ROOT / "config" / "approvals.json").exists():
            approvals_path = ROOT / "config" / "approvals.json"

        if args.logs:
            events, _rmap, approvals, approvals_path, input_hashes, findings, result = _load_and_evaluate(
                args.logs,
                resource_map_path=args.resource_map,
                schema_path=args.schema,
                approvals_arg=approvals_path,
                labels_arg=args.labels,
            )
            log_paths = [str(p) for p in args.logs]
            event_count = len(events)
            session_count = len({e["record"]["session_id"] for e in events})
        else:
            corpus_dir = args.corpus_dir or (ROOT.parent / "corpus")
            result = evaluate_corpus(
                corpus_dir=corpus_dir,
                resource_map_path=args.resource_map,
                approvals_path=approvals_path,
                schema_path=args.schema,
                labels_path=args.labels,
            )
            findings = result.pop("findings", [])
            all_events = result.pop("all_events", [])
            log_paths = [str(corpus_dir)]
            event_count = len(all_events)
            session_count = result.get("sessions_evaluated", 0)
            input_hashes = None
            approvals = approvals_path is not None
    except (InputError, OSError, ValueError) as exc:
        print(f"CompliGuard evaluation error: {ascii(str(exc))}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(format_eval_report(result))

    if args.html is not None:
        try:
            html_path = _reports_dir() / args.html
            write_html(
                findings,
                html_path,
                log_paths=log_paths,
                event_count=event_count,
                session_count=session_count,
                approvals_used=bool(approvals),
                input_hashes=input_hashes,
                eval_summary=result,
                default_tab="metrics",
            )
        except (OSError, UnicodeError) as exc:
            print(f"CompliGuard HTML error: {ascii(str(exc))}", file=sys.stderr)
            return 2
        print(f"Evaluation HTML saved to: {html_path}", file=sys.stderr if args.json else sys.stdout)
    return 0


def _run_demo(args: argparse.Namespace) -> int:
    demo_dir = ROOT.parent / "corpus" / "pci-live-evidence" / "live-session-live-pci-2026-11-10-c95b05"
    clean_log = demo_dir / "clean.jsonl"
    poisoned_log = demo_dir / "poisoned.jsonl"
    demo_args = argparse.Namespace(
        logs=[clean_log, poisoned_log],
        resource_map=args.resource_map,
        schema=args.schema,
        approvals=args.approvals,
        labels=args.labels or ROOT / "evaluation" / "archived-adop-4.labels.csv",
        csv=None,
        html=None,
        decisions=Path("shark-demo.decisions.json"),
        serve=args.serve,
        port=args.port,
        open=args.open,
        plain=args.plain,
        json=False,
    )
    return _run_review(demo_args)


def _build_review_parser(prog: str = "compliguard review") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Review exported ADOP logs, score risk, and render executive/officer reports.",
    )
    parser.add_argument("logs", nargs="+", type=Path, help="Exported ADOP JSONL files")
    _add_common_input_flags(parser)
    parser.add_argument(
        "--csv", type=Path, metavar="FILENAME",
        help="Save a new CSV in compliguard/reports/ (filename only, e.g. findings.csv)",
    )
    parser.add_argument(
        "--html", type=Path, metavar="FILENAME",
        help="Save a new officer review page in compliguard/reports/ (filename only, e.g. review.html)",
    )
    parser.add_argument(
        "--decisions", type=Path, metavar="FILENAME",
        help="Create/update a file-backed .decisions.json ledger in compliguard/reports/",
    )
    parser.add_argument("--json", action="store_true", help="Print structured JSON report to stdout")
    parser.add_argument("--serve", action="store_true", help="Launch interactive local Review Console after printing summary")
    parser.add_argument("--port", type=int, default=8765, help="Port for --serve (default: 8765)")
    parser.add_argument("--open", action="store_true", help="Open default browser when --serve starts")
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    if not raw_argv or raw_argv[0] in ("-h", "--help"):
        print(
            "CompliGuard V1.0 — PCI-DSS AI Agent Governance & Attestation\n\n"
            "Subcommands:\n"
            "  review <logs...>    Analyze ADOP JSONL logs, print executive summary, and export CSV/HTML/ledger\n"
            "  serve  <logs...>    Start interactive Officer Review Console with file-backed .decisions.json\n"
            "  decide <ledger>     Record officer sign-off decisions from CLI into .decisions.json\n"
            "  eval   [logs...]    Compute TP, FP, FN, Precision, Recall, and FPR across corpus/live sessions\n"
            "  demo                Launch turnkey Shark-event walkthrough (pci-03 vs approved pci-01)\n\n"
            "Backward-compatible usage:\n"
            "  python -m compliguard.main <logs...> [--csv FILENAME] [--html FILENAME] [--decisions FILENAME]\n"
            "Run `python -m compliguard.main <subcommand> --help` for subcommand options."
        )
        return 0

    cmd = raw_argv[0]
    if cmd == "review":
        parser = _build_review_parser("compliguard review")
        args = parser.parse_args(raw_argv[1:])
        _validate_report_filename(parser, args.html, "--html", ".html")
        _validate_report_filename(parser, args.csv, "--csv", ".csv")
        _validate_report_filename(parser, args.decisions, "--decisions", ".json")
        return _run_review(args)

    if cmd == "serve":
        parser = argparse.ArgumentParser(
            prog="compliguard serve",
            description="Launch the local Officer Review Console with live file-backed decision persistence.",
        )
        parser.add_argument("logs", nargs="+", type=Path, help="Exported ADOP JSONL files")
        _add_common_input_flags(parser)
        parser.add_argument("--decisions", type=Path, default=None, metavar="FILENAME", help="Ledger filename in compliguard/reports/ (.json)")
        parser.add_argument("--port", type=int, default=8765, help="Port on 127.0.0.1 (default: 8765)")
        parser.add_argument("--open", action="store_true", help="Open browser automatically")
        args = parser.parse_args(raw_argv[1:])
        _validate_report_filename(parser, args.decisions, "--decisions", ".json")
        return _run_serve(args)

    if cmd == "decide":
        parser = argparse.ArgumentParser(
            prog="compliguard decide",
            description="Record officer decisions into a compliguard/reports/*.decisions.json ledger.",
        )
        parser.add_argument("decisions", type=Path, metavar="FILENAME", help="Ledger filename in compliguard/reports/ (.json)")
        parser.add_argument("--logs", nargs="+", type=Path, default=None, help="ADOP JSONL logs (optional if ledger already exists)")
        _add_common_input_flags(parser)
        parser.add_argument("--event", help="Event key <session_id>/<seq> or <session_id>/<seq>/<RULE>")
        parser.add_argument("--decision", choices=["cleared", "false_positive", "investigate", "incident"], help="Decision value")
        parser.add_argument("--reviewer", help="Reviewer name or identity (required for recording)")
        parser.add_argument("--note", default="", help="Evidence note")
        parser.add_argument("--csv", type=Path, default=None, metavar="FILENAME", help="Export reviewer-attributed decisions CSV in compliguard/reports/")
        args = parser.parse_args(raw_argv[1:])
        _validate_report_filename(parser, args.decisions, "decisions", ".json")
        _validate_report_filename(parser, args.csv, "--csv", ".csv")
        return _run_decide(args)

    if cmd == "eval":
        parser = argparse.ArgumentParser(
            prog="compliguard eval",
            description="Evaluate TP, FP, FN, Precision, Recall, and FPR against expected event labels.",
        )
        parser.add_argument("logs", nargs="*", type=Path, help="Optional JSONL logs (defaults to all corpus sessions)")
        _add_common_input_flags(parser)
        parser.add_argument("--corpus-dir", type=Path, default=None, help="Override corpus directory when no log files are passed")
        parser.add_argument("--html", type=Path, default=None, metavar="FILENAME", help="Save an HTML evaluation + metrics console in compliguard/reports/")
        parser.add_argument("--json", action="store_true", help="Print structured JSON evaluation metrics")
        args = parser.parse_args(raw_argv[1:])
        _validate_report_filename(parser, args.html, "--html", ".html")
        return _run_eval(args)

    if cmd == "demo":
        parser = argparse.ArgumentParser(
            prog="compliguard demo",
            description="Run the Shark-event turnkey demo on checked-in live PCI evidence (c95b05).",
        )
        _add_common_input_flags(parser)
        parser.add_argument("--serve", action="store_true", help="Start interactive Review Console on 127.0.0.1")
        parser.add_argument("--port", type=int, default=8765, help="Port for --serve (default: 8765)")
        parser.add_argument("--open", action="store_true", help="Open browser automatically when serving")
        args = parser.parse_args(raw_argv[1:])
        return _run_demo(args)

    parser = _build_review_parser("compliguard")
    args = parser.parse_args(raw_argv)
    _validate_report_filename(parser, args.html, "--html", ".html")
    _validate_report_filename(parser, args.csv, "--csv", ".csv")
    _validate_report_filename(parser, args.decisions, "--decisions", ".json")
    return _run_review(args)


if __name__ == "__main__":
    raise SystemExit(main())
