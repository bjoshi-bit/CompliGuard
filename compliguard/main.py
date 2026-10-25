# CompliGuard entry point

# 1. Accept log file paths from command-line arguments
# 2. Call ingest to "load_events" on log_paths
# 3. Pass the parsed events to rule to evaluate the events
# 4. Pass the findings to reporter.print_report(findings)
# 5. Optionally save the findings as CSV
# 6. Report input and output errors clearly

# Keep parsing, rule evaluation, and reporting in their own modules.
# Read exported logs only and do not modify the ADOP testbed.

import argparse
from pathlib import Path
import sys

# calling ingest.py to set up the default schema, load events and load resource map.
from .ingest import (
    DEFAULT_SCHEMA,
    InputError,
    load_events,
    load_resource_map,
)
from .rule import evaluate
from .reporter import print_report, write_csv


ROOT = Path(__file__).resolve().parent      # compliguard/


def main(argv: list[str] | None = None) -> int:     # we will set the output to either 0 or 2 depending on the success of the program.
    parser = argparse.ArgumentParser(
        description="Review exported ADOP logs and print findings for human review."
    )
    parser.add_argument(        # lets add logs as a command line argument to the program
        "logs", nargs="+", type=Path, help="Exported ADOP JSONL files"
    )
    parser.add_argument(        # select the resource map as a command line argument to the program
        "--resource-map", type=Path, default=ROOT / "config" / "resource-tags.json"
    )
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    parser.add_argument(
        "--csv", type=Path, metavar="FILENAME",
        help="Save a new CSV in compliguard/reports/ (filename only, e.g. findings.csv)",
    )
    args = parser.parse_args(argv)
    if args.csv is not None and (len(args.csv.parts) != 1 or args.csv.suffix.lower() != ".csv"):
        parser.error("--csv must be a filename ending in .csv, without a directory")

    # error handling for the input files for checking validity of logs and resource map
    try:
        events = load_events(args.logs, args.schema)
        resource_map = load_resource_map(args.resource_map)
    except InputError as exc:
        # Escape control characters and avoid printing raw input records.
        print(f"CompliGuard input error: {ascii(str(exc))}", file=sys.stderr)
        return 2

    print(f"Loaded {len(events)} events from {len(args.logs)} log file(s).")
    print(f"Sessions: {len({event['record']['session_id'] for event in events})}")
    print(f"Declared resources: {len(resource_map['resources'])}")

    findings = evaluate(events, resource_map)
    print_report(findings)

    if args.csv is not None:
        try:
            # Only write reports inside CompliGuard's own folder.
            report_dir = (ROOT / "reports").resolve()
            if report_dir.parent != ROOT.resolve():
                raise OSError("The reports folder must remain inside compliguard")
            report_dir.mkdir(exist_ok=True)
            output_path = report_dir / args.csv
            write_csv(findings, output_path)
        except (OSError, UnicodeError) as exc:
            print(f"CompliGuard CSV error: {ascii(str(exc))}", file=sys.stderr)
            return 2
        print(f"CSV saved to: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main()) 
