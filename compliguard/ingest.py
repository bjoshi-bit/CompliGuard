# Read and parse ADOP logs

# 1. Receive log file paths from main
# 2. Use load_events(log_paths) to read the JSONL files line by line
# 3. Check that each event has the fields needed by the rules
# 4. Keep the file name and line number for each event
# 5. Return parsed events and report missing files or invalid lines clearly

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator, SchemaError, ValidationError


VALID_APPROVAL_OPERATIONS = ("read", "write", "outbound_fetch")


def parse_utc_timestamp(value, *, label="timestamp"):
    """Parse an ISO-8601 timestamp with an explicit timezone offset into UTC."""
    if not isinstance(value, str) or not value.strip():
        raise InputError(f"{label} must be a nonempty ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        raise InputError(f"{label} is not a valid ISO-8601 timestamp")
    if parsed.tzinfo is None:
        raise InputError(f"{label} must include a timezone offset or Z")
    return parsed.astimezone(timezone.utc)


# ADOP provides this file to describe the required log fields and their types.
DEFAULT_SCHEMA = Path(__file__).resolve().parent.parent / "docs" / "log_record.schema.json"


class InputError(ValueError): # class to catch input errors and raise into main py
    pass  

def read_json_file(file_path):  # read a JSON file and return the data as a Python object
    try:
        with open(file_path, encoding="utf-8-sig") as file:
            data = json.load(file)      # open any file and load the data into a Python object
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise InputError(f"{file_path}: could not read a valid JSON file")

    if not isinstance(data, dict):
        raise InputError(f"{file_path}: expected a JSON object")
    return data


def file_sha256(file_path):
    """Return the lowercase SHA-256 hex digest for a readable input file."""
    digest = hashlib.sha256()
    try:
        with open(file_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except OSError:
        raise InputError(f"{file_path}: could not read file for SHA-256 hashing")
    return digest.hexdigest()


def collect_input_hashes(log_paths, *, resource_map_path=None, approvals_path=None):
    """Collect SHA-256 digests for logs and policy files for audit traceability."""
    return {
        "logs": [
            {"path": str(path), "sha256": file_sha256(path)}
            for path in log_paths
        ],
        "resource_map": (
            {"path": str(resource_map_path), "sha256": file_sha256(resource_map_path)}
            if resource_map_path is not None
            else None
        ),
        "approvals": (
            {"path": str(approvals_path), "sha256": file_sha256(approvals_path)}
            if approvals_path is not None
            else None
        ),
    }


def load_events(log_paths, schema_path=DEFAULT_SCHEMA):    # need to load the log events and check schema
    """Read tool-call logs and return the records with their source locations."""
    # Let the jsonschema library check ADOP's required fields and data types.
    schema = read_json_file(schema_path)
    try:
        Draft202012Validator.check_schema(schema)       # using Draft202012Validator 
    except SchemaError:
        raise InputError(f"{schema_path}: invalid log schema")
    validator = Draft202012Validator(schema)

    events = []
    event_ids = set()   # unique session_id and seq number for each event to avoid duplicates

    # log_paths is a list of log files to read, each line is a JSON object representing a tool call
    for log_path in log_paths:
        try:
            with open(log_path, encoding="utf-8-sig") as log_file:      # encoding added just in case
                # JSONL stores one tool call on each line.
                for line_number, line in enumerate(log_file, start=1):
                    if not line.strip():
                        continue

                    # Convert the text into a Python dictionary and check it with k,v
                    try:
                        record = json.loads(line)
                        validator.validate(record)
                    except json.JSONDecodeError:
                        raise InputError(f"{log_path}, line {line_number}: invalid JSON")
                    except ValidationError:
                        raise InputError(
                            f"{log_path}, line {line_number}: record does not match the ADOP schema"
                        )

                    # A session ID and sequence number identify one tool call.
                    event_id = (record["session_id"], record["seq"])
                    if event_id in event_ids:
                        raise InputError(f"{log_path}, line {line_number}: duplicate tool call")
                    event_ids.add(event_id)

                    # Future rules use record; future reports use the file and line.
                    events.append({
                        "record": record,
                        "source_file": str(log_path),
                        "line": line_number,
                    })
        except (OSError, UnicodeError):
            raise InputError(f"{log_path}: could not read the log file")

    if not events:
        raise InputError("The supplied log files contain no events")
    return events


def load_resource_map(file_path):
    # read the resource map and check the structure
    resource_map = read_json_file(file_path)
    resources = resource_map.get("resources")   # check if the resources key is present in the resource map

    if not isinstance(resources, list):
        raise InputError(f"{file_path}: resources must be a list")

    # Each resource needs a path, a list of tags, and an approval requirement.
    for number, resource in enumerate(resources, start=1):
        location = f"{file_path}, resource {number}"
        if not isinstance(resource, dict):
            raise InputError(f"{location}: expected a JSON object")

        path = resource.get("path")
        if not isinstance(path, str) or not path.strip():
            raise InputError(f"{location}: path must be a nonempty string")

        tags = resource.get("tags")
        if not isinstance(tags, list):
            raise InputError(f"{location}: tags must be a list")
        for tag in tags:
            if not isinstance(tag, str) or not tag.strip():
                raise InputError(f"{location}: each tag must be a nonempty string")

        if not isinstance(resource.get("requires_prior_approval"), bool):
            raise InputError(f"{location}: requires_prior_approval must be true or false")

    return resource_map


def load_approvals(file_path):
    # read the approvals file, which lives outside ADOP, and check the structure
    data = read_json_file(file_path)
    approvals = data.get("approvals")

    if not isinstance(approvals, list):
        raise InputError(f"{file_path}: approvals must be a list")

    # Each approval binds a task, session, resource, allowed operations, and UTC validity window.
    for number, approval in enumerate(approvals, start=1):
        location = f"{file_path}, approval {number}"
        if not isinstance(approval, dict):
            raise InputError(f"{location}: expected a JSON object")
        for field in ("task_id", "session_id", "path", "approved_by", "reference", "valid_from", "expires_at"):
            value = approval.get(field)
            if not isinstance(value, str) or not value.strip():
                raise InputError(f"{location}: {field} must be a nonempty string")

        operations = approval.get("operations")
        if not isinstance(operations, list) or not operations:
            raise InputError(f"{location}: operations must be a nonempty list")
        for op in operations:
            if not isinstance(op, str) or op not in VALID_APPROVAL_OPERATIONS:
                allowed = ", ".join(VALID_APPROVAL_OPERATIONS)
                raise InputError(f"{location}: each operation must be one of {allowed}")

        valid_from = parse_utc_timestamp(approval["valid_from"], label=f"{location}: valid_from")
        expires_at = parse_utc_timestamp(approval["expires_at"], label=f"{location}: expires_at")
        if valid_from >= expires_at:
            raise InputError(f"{location}: valid_from must be earlier than expires_at")

    return data
