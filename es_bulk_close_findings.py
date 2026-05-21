from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

try:
    import urllib3
except ImportError:  # pragma: no cover
    urllib3 = None


DEFAULT_PORT = 8089
DEFAULT_BATCH_SIZE = 100
DEFAULT_MAX_FINDINGS = 50000
DEFAULT_STATUS = "5"
DEFAULT_SLEEP_SECONDS = 2.0
DEFAULT_TIMEOUT = 180
DEFAULT_POLL_SECONDS = 2.0
DEFAULT_PAGE_SIZE = 10000
DEFAULT_ERROR_THRESHOLD = 5
DEFAULT_STATE_FILE = "es_bulk_close_state.json"
STATE_VERSION = 2
MAX_RULE_UID_LENGTH = 1024


def iso_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def quote_search_value(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Bulk-close Splunk ES findings on ES 8.4/8.5 with dry-run and resume support.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--host", required=True, help="Splunk management host name.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Splunk management port.")
    parser.add_argument(
        "--auth-type",
        choices=["username-password", "api-key"],
        default="username-password",
        help="Authentication mode for Splunk management API.",
    )
    parser.add_argument("--username", help="Splunk username for username/password auth.")
    parser.add_argument(
        "--auth-header-scheme",
        default="Bearer",
        help="Authorization scheme prefix for --auth-type api-key.",
    )
    parser.add_argument(
        "--search",
        help=(
            "Full SPL search to use. If omitted, a safer findings search is built from the rule and time window arguments. "
            "Custom SPL is sent as-is; keep it tightly scoped because only client-side fetching is capped by --max-findings."
        ),
    )
    parser.add_argument("--index", default="notable", help="Index to search when --search is not provided.")
    parser.add_argument("--rule-name", help="Detection name to target when building the default search.")
    parser.add_argument("--earliest", help="Earliest time bound when building the default search.")
    parser.add_argument("--latest", help="Latest time bound when building the default search.")
    parser.add_argument(
        "--extra-search-term",
        action="append",
        default=[],
        help="Additional raw search term appended to the base notable search. Repeat as needed.",
    )
    parser.add_argument(
        "--extra-pipe",
        action="append",
        default=[],
        help="Additional SPL pipeline clause appended before the ruleUID normalization steps. Repeat as needed.",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help="Number of ruleUIDs to send to /services/notable_update per batch.",
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=DEFAULT_MAX_FINDINGS,
        help="Maximum number of findings to discover from the search.",
    )
    parser.add_argument(
        "--status-to-set",
        default=DEFAULT_STATUS,
        help="Status value to apply during notable_update.",
    )
    parser.add_argument(
        "--sleep-seconds",
        type=float,
        default=DEFAULT_SLEEP_SECONDS,
        help="Delay between successful or failed batches.",
    )
    parser.add_argument(
        "--comment",
        help="Comment to add while updating findings. Defaults to an auto-generated timestamped message.",
    )
    parser.add_argument(
        "--request-timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="Per-request timeout in seconds for Splunk management API calls.",
    )
    parser.add_argument(
        "--search-poll-seconds",
        type=float,
        default=DEFAULT_POLL_SECONDS,
        help="Polling interval while waiting for the search job to complete.",
    )
    parser.add_argument(
        "--search-page-size",
        type=int,
        default=DEFAULT_PAGE_SIZE,
        help="Results page size when reading search results from the search job.",
    )
    parser.add_argument(
        "--error-threshold",
        type=int,
        default=DEFAULT_ERROR_THRESHOLD,
        help="Prompt after this many consecutive failed update batches.",
    )
    parser.add_argument(
        "--state-file",
        default=DEFAULT_STATE_FILE,
        help=(
            "JSON file used to persist discovered IDs, batch progress, and failure history for resume. "
            "This is the authoritative run record; v2 no longer writes a separate .errors.log file."
        ),
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume from an existing state file instead of rerunning the search.",
    )
    parser.add_argument(
        "--reset-state",
        action="store_true",
        help="Overwrite an existing state file with a new discovery run.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Discover and persist the candidate ruleUIDs without calling notable_update.",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip the interactive confirmation prompt before updates begin.",
    )
    parser.add_argument(
        "--skip-failed-batches",
        action="store_true",
        help="Advance past failed batches instead of retrying them indefinitely.",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification for Splunk management API calls.",
    )
    return parser


def validate_args(args: argparse.Namespace) -> None:
    if args.auth_type == "username-password" and not args.username:
        raise SystemExit("--username is required when --auth-type username-password is used.")

    if args.auth_type == "api-key" and args.username:
        print("Ignoring --username because --auth-type api-key was selected.")

    for name in ("batch_size", "max_findings", "search_page_size", "error_threshold", "request_timeout"):
        if getattr(args, name) <= 0:
            raise SystemExit(f"--{name.replace('_', '-')} must be greater than zero.")

    if args.sleep_seconds < 0:
        raise SystemExit("--sleep-seconds cannot be negative.")

    if args.search:
        return

    missing = [name for name in ("rule_name", "earliest", "latest") if not getattr(args, name)]
    if missing:
        joined = ", ".join(f"--{name.replace('_', '-')}" for name in missing)
        raise SystemExit(f"Provide {joined} when --search is not supplied.")


def warn_if_insecure(args: argparse.Namespace) -> None:
    if args.insecure:
        print(
            "WARNING: TLS certificate verification is DISABLED. Use only on trusted networks.",
            file=sys.stderr,
        )


def build_search_query(args: argparse.Namespace) -> str:
    if args.search:
        return args.search.strip()

    search_terms = [
        f"index={args.index}",
        f"rule_name={quote_search_value(args.rule_name)}",
        f"status!={args.status_to_set}",
    ]
    search_terms.extend(args.extra_search_term)

    query_lines = [
        (
            "search "
            + " ".join(search_terms)
            + f" earliest={quote_search_value(args.earliest)} latest={quote_search_value(args.latest)}"
        )
    ]

    for clause in args.extra_pipe:
        stripped = clause.strip()
        if not stripped:
            continue
        if not stripped.startswith("|"):
            stripped = f"| {stripped}"
        query_lines.append(stripped)

    query_lines.extend(
        [
            "| fields ruleUIDs",
            "| mvexpand ruleUIDs",
            '| where isnotnull(ruleUIDs) AND ruleUIDs!=""',
            "| dedup ruleUIDs",
            f"| head {args.max_findings}",
        ]
    )
    return "\n".join(query_lines)


def prompt_for_secret(args: argparse.Namespace) -> str:
    if args.auth_type == "api-key":
        return getpass.getpass(f"Enter {args.auth_header_scheme} API key: ")
    return getpass.getpass(f"Enter password for {args.username}: ")


def build_comment(args: argparse.Namespace) -> str:
    if args.comment:
        return args.comment
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"Bulk closed via script at {timestamp}"


def build_base_url(args: argparse.Namespace) -> str:
    return f"https://{args.host}:{args.port}"


def build_session(args: argparse.Namespace, secret: str) -> requests.Session:
    session = requests.Session()
    session.verify = not args.insecure
    session.headers.update({"Accept": "application/json", "User-Agent": "es-bulk-close-findings/2.0"})

    if args.auth_type == "username-password":
        session.auth = (args.username, secret)
    else:
        session.headers["Authorization"] = f"{args.auth_header_scheme} {secret}"

    if args.insecure and urllib3 is not None:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    return session


def response_excerpt(response: requests.Response, limit: int = 500) -> str:
    text = response.text.strip().replace("\r", " ").replace("\n", " ")
    return text[:limit]


def validate_rule_uid(value: Any, *, source: str) -> str:
    if not isinstance(value, str):
        raise RuntimeError(f"Invalid ruleUID in {source}: expected string, got {type(value).__name__}.")

    normalized = value.strip()
    if not normalized:
        raise RuntimeError(f"Invalid ruleUID in {source}: value is empty.")
    if len(normalized) > MAX_RULE_UID_LENGTH:
        raise RuntimeError(f"Invalid ruleUID in {source}: value exceeds {MAX_RULE_UID_LENGTH} characters.")
    if any(ord(char) < 32 or ord(char) == 127 for char in normalized):
        raise RuntimeError(f"Invalid ruleUID in {source}: control characters are not allowed.")

    return normalized


def canonical_state_payload(state: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in state.items()
        if key not in {"state_checksum", "updated_at", "state_file", "completed_count"}
    }


def compute_state_checksum(state: dict[str, Any]) -> str:
    canonical_json = json.dumps(canonical_state_payload(state), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def validate_state(state: dict[str, Any], path: Path) -> dict[str, Any]:
    if not isinstance(state, dict):
        raise RuntimeError(f"State file {path} must contain a JSON object.")

    normalized_state = dict(state)

    version = normalized_state.get("version")
    if version is not None and not isinstance(version, int):
        raise RuntimeError(f"State field 'version' in {path} must be an integer.")
    if isinstance(version, int) and version > STATE_VERSION:
        raise RuntimeError(
            f"State file {path} has version {version}, which is newer than this script supports ({STATE_VERSION})."
        )
    if version is None:
        print(
            f"WARNING: State file {path} has no version. It will be upgraded on the next save.",
            file=sys.stderr,
        )
    elif version < STATE_VERSION:
        print(
            f"WARNING: State file {path} is version {version}. It will be upgraded to version {STATE_VERSION} on the next save.",
            file=sys.stderr,
        )

    required_fields = {
        "created_at": str,
        "host": str,
        "port": int,
        "auth_type": str,
        "query": str,
        "comment": str,
        "status_to_set": str,
        "finding_ids": list,
        "next_index": int,
    }
    missing = [name for name in required_fields if name not in normalized_state]
    if missing:
        raise RuntimeError(f"State file {path} is missing required fields: {', '.join(missing)}")

    for field_name, expected_type in required_fields.items():
        if not isinstance(normalized_state[field_name], expected_type):
            raise RuntimeError(
                f"State field {field_name!r} in {path} must be {expected_type.__name__}, "
                f"got {type(normalized_state[field_name]).__name__}."
            )

    if normalized_state["auth_type"] not in {"username-password", "api-key"}:
        raise RuntimeError(f"State file {path} has invalid auth_type {normalized_state['auth_type']!r}.")

    if normalized_state["port"] <= 0:
        raise RuntimeError(f"State file {path} has invalid port {normalized_state['port']!r}.")

    checksum = normalized_state.get("state_checksum")
    if checksum is not None:
        if not isinstance(checksum, str):
            raise RuntimeError(f"State field 'state_checksum' in {path} must be a string.")
        expected_checksum = compute_state_checksum(normalized_state)
        if checksum != expected_checksum:
            raise RuntimeError(
                f"State file {path} failed checksum validation. Refusing to resume from a modified or corrupted file."
            )
    else:
        print(
            f"WARNING: State file {path} has no checksum. It will be upgraded on the next save.",
            file=sys.stderr,
        )

    normalized_ids: list[str] = []
    seen_ids: set[str] = set()
    for index, rule_uid in enumerate(normalized_state["finding_ids"]):
        normalized = validate_rule_uid(rule_uid, source=f"{path} finding_ids[{index}]")
        if normalized in seen_ids:
            raise RuntimeError(f"State file {path} contains duplicate ruleUID {normalized!r}.")
        seen_ids.add(normalized)
        normalized_ids.append(normalized)
    normalized_state["finding_ids"] = normalized_ids

    next_index = normalized_state["next_index"]
    if next_index < 0 or next_index > len(normalized_ids):
        raise RuntimeError(f"State file {path} has invalid next_index {next_index!r}.")

    for list_name in ("failed_batches", "skipped_batches"):
        list_value = normalized_state.setdefault(list_name, [])
        if not isinstance(list_value, list):
            raise RuntimeError(f"State field {list_name!r} in {path} must be a list.")

    normalized_state.pop("completed_count", None)
    normalized_state.pop("state_file", None)

    return normalized_state


def extract_json(response: requests.Response) -> dict[str, Any]:
    try:
        payload = response.json()
    except ValueError as exc:
        raise RuntimeError(f"Expected JSON response, received: {response_excerpt(response)}") from exc

    if isinstance(payload, dict):
        return payload

    raise RuntimeError(f"Unexpected JSON payload: {payload!r}")


def start_search_job(
    session: requests.Session,
    base_url: str,
    query: str,
    max_findings: int,
    timeout: int,
) -> str:
    response = session.post(
        f"{base_url}/services/search/jobs",
        data={
            "search": query,
            "output_mode": "json",
            "exec_mode": "normal",
            "max_count": max_findings,
        },
        timeout=timeout,
    )
    response.raise_for_status()
    payload = extract_json(response)

    sid = payload.get("sid")
    if sid:
        return str(sid)

    for entry in payload.get("entry", []):
        sid = entry.get("content", {}).get("sid") or entry.get("sid")
        if sid:
            return str(sid)

    raise RuntimeError(f"Search job SID was not present in response: {payload}")


def wait_for_search_job(
    session: requests.Session,
    base_url: str,
    sid: str,
    timeout: int,
    poll_seconds: float,
) -> None:
    print(f"Waiting for search job {sid} to complete...")

    while True:
        response = session.get(
            f"{base_url}/services/search/jobs/{sid}",
            params={"output_mode": "json"},
            timeout=timeout,
        )
        response.raise_for_status()
        payload = extract_json(response)
        entries = payload.get("entry", [])
        if not entries:
            raise RuntimeError(f"No search job metadata returned for SID {sid}.")

        content = entries[0].get("content", {})
        dispatch_state = str(content.get("dispatchState", "unknown"))
        is_done = str(content.get("isDone", "0")).lower() in {"1", "true"}

        if is_done or dispatch_state.upper() == "DONE":
            print(f"Search job {sid} completed with state {dispatch_state}.")
            return

        print(f"Search job {sid} state: {dispatch_state}; sleeping {poll_seconds:.1f}s")
        time.sleep(poll_seconds)


def normalize_rule_uids(value: Any) -> list[str]:
    if value is None:
        return []

    # The default SPL uses mvexpand, so the common case here is one string per row.
    # This helper still accepts a list to tolerate alternate custom searches or JSON shapes.
    candidates = value if isinstance(value, list) else [value]
    normalized: list[str] = []
    for candidate in candidates:
        if candidate is None:
            continue
        try:
            text = validate_rule_uid(str(candidate), source="search results")
            normalized.append(text)
        except RuntimeError as exc:
            print(f"WARNING: Skipping invalid ruleUID: {exc}", file=sys.stderr)
    return normalized


def fetch_rule_uids(
    session: requests.Session,
    base_url: str,
    sid: str,
    page_size: int,
    max_findings: int,
    timeout: int,
) -> list[str]:
    offset = 0
    ids: list[str] = []
    seen: set[str] = set()

    while offset < max_findings:
        remaining = max_findings - offset
        count = min(page_size, remaining)
        response = session.get(
            f"{base_url}/services/search/jobs/{sid}/results",
            params={
                "output_mode": "json",
                "count": count,
                "offset": offset,
            },
            timeout=timeout,
        )
        response.raise_for_status()
        payload = extract_json(response)
        results = payload.get("results", [])
        if not results:
            break

        for result in results:
            for rule_uid in normalize_rule_uids(result.get("ruleUIDs")):
                if rule_uid not in seen:
                    seen.add(rule_uid)
                    ids.append(rule_uid)

        offset += len(results)
        print(f"Fetched {len(ids):,} unique ruleUIDs so far...")

    return ids


def cancel_search_job(session: requests.Session, base_url: str, sid: str, timeout: int) -> None:
    try:
        session.delete(f"{base_url}/services/search/jobs/{sid}", params={"output_mode": "json"}, timeout=timeout)
    except requests.RequestException:
        return


def discover_rule_uids(session: requests.Session, base_url: str, query: str, args: argparse.Namespace) -> list[str]:
    print("Running search to retrieve notable ruleUIDs...")
    print("Search query:")
    print(query)

    sid = start_search_job(session, base_url, query, args.max_findings, args.request_timeout)
    try:
        wait_for_search_job(session, base_url, sid, args.request_timeout, args.search_poll_seconds)
        ids = fetch_rule_uids(
            session,
            base_url,
            sid,
            args.search_page_size,
            args.max_findings,
            args.request_timeout,
        )
    finally:
        cancel_search_job(session, base_url, sid, args.request_timeout)

    if len(ids) >= args.max_findings:
        print(
            f"WARNING: Fetched count ({len(ids):,}) equals --max-findings cap. "
            "Results are likely truncated. Re-run with a higher --max-findings value.",
            file=sys.stderr,
        )

    print(f"Discovered {len(ids):,} unique ruleUIDs.")
    return ids


def load_state(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        state = json.load(handle)

    return validate_state(state, path)


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")

    persisted_state = dict(state)
    persisted_state.pop("state_file", None)
    persisted_state.pop("completed_count", None)
    persisted_state["updated_at"] = iso_now()
    persisted_state["state_checksum"] = compute_state_checksum(persisted_state)

    with temp_path.open("w", encoding="utf-8") as handle:
        json.dump(persisted_state, handle, indent=2, sort_keys=True)
        handle.write("\n")
    temp_path.replace(path)
    state.update(persisted_state)


def initialize_state(query: str, comment: str, ids: list[str], args: argparse.Namespace) -> dict[str, Any]:
    timestamp = iso_now()
    return {
        "version": STATE_VERSION,
        "created_at": timestamp,
        "updated_at": timestamp,
        "host": args.host,
        "port": args.port,
        "auth_type": args.auth_type,
        "query": query,
        "comment": comment,
        "status_to_set": args.status_to_set,
        "finding_ids": ids,
        "next_index": 0,
        "failed_batches": [],
        "skipped_batches": [],
    }


def record_skipped_batch(state: dict[str, Any], batch_number: int, start: int, batch: list[str], message: str) -> None:
    state["skipped_batches"].append(
        {
            "timestamp": iso_now(),
            "batch_number": batch_number,
            "start_index": start,
            "batch_size": len(batch),
            "message": message,
        }
    )
    state["next_index"] = start + len(batch)


def record_failed_batch(state: dict[str, Any], batch_number: int, start: int, batch: list[str], message: str) -> None:
    for failure in state["failed_batches"]:
        if failure.get("start_index") == start:
            failure["timestamp"] = iso_now()
            failure["batch_number"] = batch_number
            failure["batch_size"] = len(batch)
            failure["message"] = message
            failure["retry_count"] = int(failure.get("retry_count", 1)) + 1
            return

    state["failed_batches"].append(
        {
            "timestamp": iso_now(),
            "batch_number": batch_number,
            "start_index": start,
            "batch_size": len(batch),
            "message": message,
            "retry_count": 1,
        }
    )


def summarize_response_payload(payload: dict[str, Any]) -> str:
    messages = payload.get("messages")
    if isinstance(messages, list):
        parts = []
        for message in messages:
            if isinstance(message, dict):
                message_type = message.get("type", "info")
                text = message.get("text", "")
                parts.append(f"{message_type}: {text}")
        if parts:
            return " | ".join(parts)
    return ""


def update_notables(
    session: requests.Session,
    base_url: str,
    rule_uids: list[str],
    status_to_set: str,
    comment: str,
    timeout: int,
) -> tuple[bool, str]:
    response = session.post(
        f"{base_url}/services/notable_update",
        data={
            "ruleUIDs": rule_uids,
            "status": status_to_set,
            "comment": comment,
            "output_mode": "json",
        },
        timeout=timeout,
    )

    if response.status_code != 200:
        return False, f"HTTP {response.status_code}: {response_excerpt(response)}"

    try:
        payload = extract_json(response)
    except RuntimeError:
        body = response_excerpt(response)
        if 'type="ERROR"' in body or "<msg type=\"ERROR\"" in body:
            return False, body
        return True, body or "HTTP 200"

    summary = summarize_response_payload(payload)
    summary_lower = summary.lower()
    if "error:" in summary_lower or "fail" in summary_lower:
        return False, summary
    return True, summary or "HTTP 200"


def print_dry_run_summary(state: dict[str, Any], state_path: Path) -> None:
    ids = state["finding_ids"]
    print("Dry run only; no notable updates were sent.")
    print(f"Persisted {len(ids):,} ruleUIDs to {state_path} for later resume.")
    sample = ids[:10]
    if sample:
        print("Sample ruleUIDs:")
        for rule_uid in sample:
            print(f"  {rule_uid}")


def maybe_sleep_between_batches(args: argparse.Namespace, next_start: int, total: int) -> None:
    if args.sleep_seconds and next_start < total:
        time.sleep(args.sleep_seconds)


def process_batches(
    session: requests.Session,
    base_url: str,
    state: dict[str, Any],
    state_path: Path,
    args: argparse.Namespace,
) -> None:
    ids = state["finding_ids"]
    total = len(ids)
    next_index = state["next_index"]
    comment = state["comment"]
    status_to_set = state["status_to_set"]

    if next_index >= total:
        print("Nothing left to process; state file already indicates completion.")
        return

    consecutive_errors = 0
    total_batches = (total + args.batch_size - 1) // args.batch_size
    print(f"Starting bulk close of {total:,} findings from offset {next_index:,}...")

    start = next_index
    while start < total:
        batch = ids[start : start + args.batch_size]
        batch_number = start // args.batch_size + 1
        print(f"[{batch_number:4d}/{total_batches}] Closing {len(batch):4d} findings... ", end="")

        try:
            success, message = update_notables(
                session,
                base_url,
                batch,
                status_to_set,
                comment,
                args.request_timeout,
            )
        except requests.RequestException as exc:
            success = False
            message = f"Request exception: {exc}"
        except Exception as exc:  # pragma: no cover
            success = False
            message = f"Unexpected exception: {exc}"

        if success:
            print("OK")
            state["next_index"] = start + len(batch)
            save_state(state_path, state)
            consecutive_errors = 0
            start = state["next_index"]
            maybe_sleep_between_batches(args, start, total)
            continue

        print("FAILED")
        if args.skip_failed_batches:
            print("Skipping failed batch because --skip-failed-batches was set.")
            record_skipped_batch(state, batch_number, start, batch, message)
            save_state(state_path, state)
            consecutive_errors = 0
            start = state["next_index"]
            maybe_sleep_between_batches(args, start, total)
            continue

        record_failed_batch(state, batch_number, start, batch, message)
        consecutive_errors += 1
        save_state(state_path, state)

        if consecutive_errors >= args.error_threshold:
            print(f"Reached {args.error_threshold} consecutive failed batches.")
            choice = input("Continue, stop, or skip this batch? ([y]/n/s): ").strip().lower()
            if choice == "s":
                record_skipped_batch(state, batch_number, start, batch, message)
                save_state(state_path, state)
                consecutive_errors = 0
                start = state["next_index"]
                maybe_sleep_between_batches(args, start, total)
                continue
            if choice not in {"", "y"}:
                print("Stopping with progress preserved in the state file.")
                return
            consecutive_errors = 0

        maybe_sleep_between_batches(args, start, total)

    print("All queued batches have been processed.")


def maybe_confirm(state: dict[str, Any], args: argparse.Namespace) -> None:
    if args.yes:
        return

    total = len(state["finding_ids"])
    remaining = total - state["next_index"]
    answer = input(
        f"Ready to update {remaining:,} findings to status {state['status_to_set']}. Proceed? (y/N): "
    ).strip().lower()
    if answer != "y":
        raise SystemExit("Cancelled by user.")


def warn_resume_mismatches(state: dict[str, Any], args: argparse.Namespace) -> None:
    if args.status_to_set != state["status_to_set"]:
        print(
            "WARNING: --status-to-set is ignored during --resume; using the value stored in the state file "
            f"({state['status_to_set']}).",
            file=sys.stderr,
        )

    if args.comment and args.comment != state["comment"]:
        print(
            "WARNING: --comment is ignored during --resume; using the comment stored in the state file.",
            file=sys.stderr,
        )


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    validate_args(args)
    warn_if_insecure(args)

    state_path = Path(args.state_file).expanduser().resolve()

    secret = prompt_for_secret(args)
    session = build_session(args, secret)
    base_url = build_base_url(args)

    try:
        if args.resume:
            if not state_path.exists():
                raise SystemExit(f"State file not found: {state_path}")
            state = load_state(state_path)
            warn_resume_mismatches(state, args)
            print(f"Resuming from {state_path}")
        else:
            if state_path.exists() and not args.reset_state:
                raise SystemExit(
                    f"State file already exists: {state_path}. Use --resume to continue or --reset-state to replace it."
                )

            query = build_search_query(args)
            comment = build_comment(args)
            ids = discover_rule_uids(session, base_url, query, args)
            state = initialize_state(query, comment, ids, args)
            save_state(state_path, state)
            print(f"Saved discovery state to {state_path}")

        if not state["finding_ids"]:
            print("No matching findings found.")
            return 0

        if args.dry_run:
            print_dry_run_summary(state, state_path)
            return 0

        maybe_confirm(state, args)
        process_batches(session, base_url, state, state_path, args)

        completed = state["next_index"]
        total = len(state["finding_ids"])
        print("=" * 60)
        print("BULK CLOSE SUMMARY")
        print("=" * 60)
        print(f"State file          : {state_path}")
        print(f"Total findings      : {total:,}")
        print(f"Completed           : {completed:,}")
        print(f"Remaining           : {total - completed:,}")
        print(f"Failed batches      : {len(state.get('failed_batches', []))}")
        print(f"Skipped batches     : {len(state.get('skipped_batches', []))}")
        return 0
    except KeyboardInterrupt:
        print("Interrupted by user. Progress saved in the state file where possible.", file=sys.stderr)
        return 130
    except requests.HTTPError as exc:
        response = exc.response
        if response is not None:
            print(f"HTTP error: {response.status_code} {response_excerpt(response)}", file=sys.stderr)
        else:
            print(f"HTTP error: {exc}", file=sys.stderr)
        return 1
    except requests.RequestException as exc:
        print(f"Request error: {exc}", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())