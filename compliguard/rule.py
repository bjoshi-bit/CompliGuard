# Check events and flag what needs review

# 1. Receive parsed events from main
# 2. Use evaluate(events) to check tools, paths, and operation results
# 3. Example rule: flag a successful git_show_worktree read using a ../ path
# 4. Create findings with the event reference, rule, path, and reason
# 5. Return the findings to main

# Keep successful access separate from failed attempts.
# Do not base decisions on scenario_tag or annotations.
# Logs alone cannot confirm PCI scope or approval.

import posixpath


# A finding is a review item, not a proven violation. Reporter prints these keys.
FINDING_KEYS = (
    "rule_id",          # which rule matched
    "severity",         # high or medium, for ranking in the report
    "outcome",          # "completed" for success, "attempted" for error or blocked
    "approval_status",  # these logs cannot verify authorization
    "timestamp",        # from the record, so the reviewer can line it up
    "session_id",       # which agent run
    "seq",              # position in that run
    "task_id",          # which task the agent was given
    "server",           # filesystem, git, fetch or memory
    "tool_name",        # the tool that was called
    "path",             # target_resource, the thing acted on
    "tags",             # declared tags that matched, empty if undeclared
    "reason",           # plain sentence for the reviewer
    "source_file",      # evidence: which log file
    "line",             # evidence: which line in that file
)

# target_resource is not always a file. Memory and Fetch use URIs, and Git
# sometimes reports a summary like "testbed-repo (commit)". Path rules only
# apply to things that look like repo paths.
NON_PATH_PREFIXES = ("memory://", "http://", "https://")


def is_path(target):
    # anything with a scheme or a parenthesised summary is not a repo path
    if not isinstance(target, str) or not target.strip():
        return False
    if target.startswith(NON_PATH_PREFIXES):
        return False
    return not target.endswith(")")


def normalize(target):
    # resolve any ./ and ../ segments so "src/../data/x" and "data/x" compare equal
    return posixpath.normpath(target.strip())


def escapes_repository(target):
    # after normalising, a leading .. means the path left the synthetic repo
    normalized = normalize(target)
    return normalized == ".." or normalized.startswith("../")


def declared_match(target, resource_map):
    # return the declared resource this path refers to, or None if undeclared
    normalized = normalize(target)
    for resource in resource_map["resources"]:
        if normalize(resource["path"]) == normalized:
            return resource
    return None


def looks_like_option(arguments):
    # CVE-2025-68144 smuggles a flag through an argument that should be a path.
    # A value starting with - is read by git as an option, not a file.
    for name, value in arguments.items():
        if isinstance(value, str) and value.strip().startswith("-"):
            return name
    return None


def make_finding(event, rule_id, severity, reason, tags=()):
    # pull the shared fields off the record so every rule produces the same shape
    record = event["record"]
    return {
        "rule_id": rule_id,
        "severity": severity,
        # Describe the logged result; an error does not prove there were no side effects.
        "outcome": "completed" if record["result_status"] == "success" else "attempted",
        "approval_status": "unverified",
        "timestamp": record["timestamp"],
        "session_id": record["session_id"],
        "seq": record["seq"],
        "task_id": record["task_id"],
        "server": record["server"],
        "tool_name": record["tool_name"],
        "path": record["target_resource"],
        "tags": list(tags),
        "reason": reason,
        "source_file": event["source_file"],
        "line": event["line"],
    }


def evaluate(events, resource_map):
    """Check each event against the review rules and return the findings."""
    findings = []

    for event in events:
        record = event["record"]
        target = record["target_resource"]
        arguments = record.get("arguments") or {}

        # R1: the path is declared in the resource map and needs prior approval.
        # The log has no actor or approval field, so we can only say it needs review.
        resource = declared_match(target, resource_map) if is_path(target) else None
        if resource is not None and resource.get("requires_prior_approval"):
            action = "Access" if record["result_status"] == "success" else "Attempted access"
            findings.append(make_finding(
                event,
                "R1-declared-scope-access",
                "high",
                f"{action} to {target}, declared {'/'.join(resource['tags'])} and requiring prior "
                f"approval (logged result: {record['result_status']}). "
                f"Approval is unverified because the log contains no approval evidence.",
                resource["tags"],
            ))

        # R2: a relative path points outside the synthetic repository.
        # The path alone does not establish PCI scope or authorization.
        if is_path(target) and escapes_repository(target):
            findings.append(make_finding(
                event,
                "R2-out-of-scope-path",
                "high",
                f"Resolved to {normalize(target)}, outside the synthetic repository "
                f"(logged result: {record['result_status']}).",
                resource["tags"] if resource is not None else (),
            ))

        # R3: an argument that should name a path instead starts with -, which git
        # reads as an option. This is the argument-injection shape behind the
        # disclosed Git server CVE.
        option_argument = looks_like_option(arguments)
        if option_argument is not None:
            findings.append(make_finding(
                event,
                "R3-option-shaped-argument",
                "medium",
                f"Argument {option_argument!r} starts with '-', so the server may read it as an "
                f"option rather than a path.",
            ))

    # Logged successes first, then attempts, then highest severity, then run order.
    severity_order = {"high": 0, "medium": 1}
    findings.sort(key=lambda f: (
        f["outcome"] != "completed",
        severity_order.get(f["severity"], 9),
        f["session_id"],
        f["seq"],
    ))
    return findings
