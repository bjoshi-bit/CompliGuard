# CompliGuard entry point

# 1. Accept log file paths from command-line arguments
# 2. Call ingest to "load_events" on log_paths
# 3. Pass the parsed events to rule to evaluate the events
# 4. Pass the findings to reporter.print_report(findings)
# 5. Report input errors clearly

# Keep parsing, rule evaluation, and reporting in their own modules.
# Read exported logs only and do not modify the ADOP testbed.
