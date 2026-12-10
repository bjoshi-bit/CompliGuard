"""Privacy controls for what CompliGuard shows the Compliance Officer.

P-01 is the field allowlist. The CSV export and the review page show only the
fields on the list, plus any field added through an approved, unexpired entry in
the G-01 governance decision log.

G-01 is the decision log. Only the Privacy and Governance Owner can approve a
change to the allowlist, and every approved change records the field, the
recipient, the expiry date, the privacy consequence and the reason.

The full ADOP log stays the evidence of record. This module only shapes the
reviewer's view of it.
"""

from __future__ import annotations

import json
import posixpath
import re
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from .rule import FINDING_KEYS

CONFIG_DIR = Path(__file__).resolve().parent / "config"
DEFAULT_ALLOWLIST = CONFIG_DIR / "field-allowlist.json"
DEFAULT_DECISIONS = CONFIG_DIR / "governance-decisions.json"

# Used if the allowlist file is missing, so the tool fails closed to the strict list.
BASE_FIELDS = (
    "rule_id",
    "severity",
    "approval_status",
    "approval_ref",
    "resource_name",
    "tool_name",
    "outcome",
    "timestamp",
    "task_id",
    "evidence_ref",
)

# Two allowed fields are derived from raw finding fields that are not allowed.
DERIVED_FIELDS = ("resource_name", "evidence_ref")
KNOWN_FIELDS = set(FINDING_KEYS) | set(DERIVED_FIELDS)

DECISION_REQUIRED = (
    "id",
    "field",
    "recipient",
    "approved_by",
    "approved_on",
    "expires_on",
    "privacy_consequence",
    "reason",
    "status",
)

DEFAULT_USE_STATEMENT = (
    "Findings are used for attestation decisions only. They are not used to evaluate developers."
)

# Fixed sentences, one per rule. They hold no event data, so they are safe to show.
RULE_SUMMARIES = {
    "R1": "A task accessed a declared PCI file.",
    "R2": "A path outside the synthetic repository was used.",
    "R3": "A Git path or ref argument started with a dash and may be read as an option.",
    "R4": "A write happened after a PCI read in the same task.",
    "R5": "A URL contained the name of a declared PCI file.",
    "R6": "A place that holds copied PCI values was read again.",
}
R4_MATCHED_SUMMARY = "A write after a PCI read repeated identifier-like values from that read."


class PolicyError(ValueError):
    """Raised when the allowlist file cannot be understood."""


def _parse_day(value: object) -> date | None:
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def load_policy(
    allowlist_path: str | Path | None = None,
    decisions_path: str | Path | None = None,
    today: date | None = None,
) -> dict:
    """Return the active field policy: base fields, accepted exceptions and rejected ones."""
    today = today or date.today()
    allowlist_file = Path(allowlist_path) if allowlist_path else DEFAULT_ALLOWLIST
    decisions_file = Path(decisions_path) if decisions_path else DEFAULT_DECISIONS

    base = list(BASE_FIELDS)
    policy_id = "P-01"
    if allowlist_file.exists():
        try:
            allowlist = json.loads(allowlist_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PolicyError(f"Cannot read allowlist {allowlist_file.name}: {exc}") from exc
        base = list(allowlist.get("fields", []))
        policy_id = allowlist.get("policy_id", policy_id)
        unknown = [name for name in base if name not in KNOWN_FIELDS]
        if unknown:
            raise PolicyError(f"Allowlist names unknown fields: {', '.join(unknown)}")

    owner_role = "Privacy and Governance Owner"
    owner_name = ""
    use_statement = DEFAULT_USE_STATEMENT
    decisions: list = []
    if decisions_file.exists():
        try:
            log = json.loads(decisions_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PolicyError(f"Cannot read decision log {decisions_file.name}: {exc}") from exc
        owner_role = log.get("owner_role", owner_role)
        owner_name = str(log.get("owner_name", "")).strip()
        use_statement = log.get("use_statement") or use_statement
        decisions = log.get("decisions", [])

    fields = list(base)
    accepted: list[dict] = []
    rejected: list[dict] = []
    for entry in decisions:
        entry_id = str(entry.get("id", "(no id)"))
        problem = _check_decision(entry, base, fields, owner_name, today)
        if problem:
            rejected.append({"id": entry_id, "why": problem})
            continue
        fields.append(entry["field"])
        accepted.append(entry)

    return {
        "policy_id": policy_id,
        "base_fields": base,
        "fields": fields,
        "exceptions": accepted,
        "rejected": rejected,
        "owner_role": owner_role,
        "owner_name": owner_name,
        "use_statement": use_statement,
    }


def _check_decision(entry: dict, base: list, fields: list, owner_name: str, today: date) -> str:
    """Return why a decision log entry does not count, or an empty string if it does."""
    for key in DECISION_REQUIRED:
        if not str(entry.get(key, "")).strip():
            return f"missing {key}"
    if entry["status"] != "approved":
        return "status is not approved"
    if not owner_name or entry["approved_by"].strip() != owner_name:
        return "not approved by the Privacy and Governance Owner"
    if entry["field"] not in KNOWN_FIELDS:
        return "unknown field"
    if entry["field"] in fields:
        return "field is already shown"
    expires = _parse_day(entry["expires_on"])
    approved = _parse_day(entry["approved_on"])
    if expires is None or approved is None:
        return "dates must look like 2026-12-31"
    if approved > today:
        return "approval date is in the future"
    if expires < today:
        return "expired"
    return ""


# ---------------------------------------------------------------- display helpers

def resource_name(path: object) -> str:
    """The thing acted on, without its folder, host path, query string or user directory."""
    text = str(path or "").strip()
    lowered = text.lower()
    if lowered.startswith(("http://", "https://")):
        try:
            return urlsplit(text).hostname or "external URL"
        except ValueError:
            return "external URL"
    if lowered.startswith("memory://"):
        parts = [part for part in text[len("memory://"):].replace("\\", "/").split("/") if part]
        return "memory:" + (parts[-1] if parts else "")
    cleaned = text.replace("\\", "/").rstrip("/")
    return posixpath.basename(cleaned) or cleaned or "unknown"


def base_name(path: object) -> str:
    """File name only. Works for Windows and Linux paths."""
    return posixpath.basename(str(path or "").replace("\\", "/").rstrip("/")) or "unknown"


def evidence_ref(finding: dict) -> str:
    """Log file name and line number, enough to find the event in the evidence of record."""
    return f"{base_name(finding.get('source_file'))}:{finding.get('line', '')}"


_URL = re.compile(r"https?://[^\s)\"',;]+")


def _url_host(match: re.Match) -> str:
    try:
        return urlsplit(match.group(0)).hostname or "external URL"
    except ValueError:
        return "external URL"


def safe_provenance_ref(ref: object) -> str:
    """Keep the shape of a provenance note but drop URL paths and query strings."""
    return _URL.sub(_url_host, str(ref or ""))


def scrub_text(text: object) -> str:
    """Remove URL paths and folder names from free text that must stay on a page."""
    cleaned = _URL.sub(_url_host, str(text or ""))
    words = []
    for word in cleaned.split(" "):
        if "/" in word or "\\" in word:
            stripped = word.rstrip(".,;:)")
            tail = word[len(stripped):]
            words.append(base_name(stripped) + tail)
        else:
            words.append(word)
    return " ".join(words)


def rule_summary(finding: dict) -> str:
    """Fixed sentence for a rule, with no data from the event."""
    code = str(finding.get("rule_id", "")).split("-", 1)[0]
    if code == "R4" and finding.get("content_match"):
        return R4_MATCHED_SUMMARY
    return RULE_SUMMARIES.get(code, "A rule matched this event.")


def minimize(finding: dict, policy: dict) -> dict:
    """Return only the allowed fields of a finding, in the policy's order."""
    derived = {"resource_name": resource_name(finding.get("path")), "evidence_ref": evidence_ref(finding)}
    return {
        name: derived[name] if name in derived else finding.get(name, "")
        for name in policy["fields"]
    }
