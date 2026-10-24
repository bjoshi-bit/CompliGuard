# CompliGuard entry point

# 1. Accept log file paths from command-line arguments
# 2. Call ingest to "load_events" on log_paths
# 3. Pass the parsed events to rule to evaluate the events
# 4. Pass the findings to reporter.print_report(findings)
# 5. Report input errors clearly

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

ROOT = Path(__file__).resolve().parent      # compliguard/


def main(argv: list[str] | None = None) -> int:     # we will set the output to either 0 or 2 depending on the success of the program.
    parser = argparse.ArgumentParser(
        description="Load and validate ADOP logs and CompliGuard configuration."
    )
    parser.add_argument(        # lets add logs as a command line argument to the program
        "logs", nargs="+", type=Path, help="Exported ADOP JSONL files"
    )
    parser.add_argument(        # select the resource map as a command line argument to the program
        "--resource-map", type=Path, default=ROOT / "config" / "resource-tags.json"
    )
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    args = parser.parse_args(argv)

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
    print(f"Findings for review: {len(findings)}")

    # Next step: pass the findings to reporter.print_report(findings).
    return 0


if __name__ == "__main__":
    raise SystemExit(main()) 
