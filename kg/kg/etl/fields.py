"""Allowlisted alert fields and their validators (runtime layer, D11 in docs/decisions.md).

An alert carries attacker-controlled text: the user name of a failed ssh login,
a requested URL, a dropped file's name. Only the fields below reach the graph,
never full_log or other free text, and each value must pass a strict pattern
for its kind. A value that fails becomes null and is counted by property and
reason; the value itself is never printed. Validators accept their own output,
so the rows of a snapshot can be validated again.
"""

import ipaddress
import posixpath
import re
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

MAX_USER = 32  # useradd's default limit on Linux user names
MAX_HOST = 63  # one DNS label
MAX_PATH = 256
MAX_URL = 256

_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")
_PATH = re.compile(r"/[A-Za-z0-9._@+,=~/-]*")
# RFC 3986 path characters (unreserved, sub-delims, ":", "@", "%"-escapes) and "/"
_URL_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")
_METHOD = re.compile(r"[A-Z]{3,10}")
_ALERT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_AGENT_ID = re.compile(r"\d{3,8}")
_DECODER = re.compile(r"[A-Za-z0-9_-]{1,64}")
FIM_EVENTS = frozenset({"added", "modified", "deleted"})


class Rejected(ValueError):
    """A value failed validation; the message is the reason, never the value."""


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        raise Rejected("not a string")
    if len(value) > limit:
        raise Rejected(f"longer than {limit}")
    return value


def _full(pattern: re.Pattern, value: str, what: str) -> str:
    if not pattern.fullmatch(value):
        raise Rejected(f"not a {what}")
    return value


def ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(_text(value, 45)))
    except ValueError as e:
        raise Rejected("not an IP address") from e


def port(value: Any) -> int:
    text = str(value) if isinstance(value, int) else _text(value, 5)
    if not text.isascii() or not text.isdigit() or int(text) > 65535:
        raise Rejected("not a port")
    return int(text)


def user(value: Any) -> str:
    return _full(_USER, _text(value, MAX_USER), "user name")


def host(value: Any) -> str:
    return _full(_HOST, _text(value, MAX_HOST), "host name")


def path(value: Any) -> str:
    """Absolute path, normalised (no `.`, `..` or `//`), safe characters only."""
    text = _text(value, MAX_PATH)
    if not text.startswith("/"):
        raise Rejected("not an absolute path")
    return _full(_PATH, posixpath.normpath(text).replace("//", "/"), "safe path")


def url_path(value: Any) -> str:
    """The path of a requested URL; the query string (free text) is dropped."""
    text = _text(value, MAX_URL * 8).split("?", 1)[0].split("#", 1)[0]
    return _full(_URL_PATH, _text(text, MAX_URL), "URL path")


def http_method(value: Any) -> str:
    return _full(_METHOD, _text(value, 10), "HTTP method")


def http_status(value: Any) -> int:
    text = str(value) if isinstance(value, int) else _text(value, 3)
    if not re.fullmatch(r"[1-5]\d\d", text):
        raise Rejected("not an HTTP status")
    return int(text)


def fim_event(value: Any) -> str:
    if value not in FIM_EVENTS:
        raise Rejected("not a FIM event")
    return value


def level(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 16:
        raise Rejected("not a rule level")
    return value


def alert_id(value: Any) -> str:
    return _full(_ALERT_ID, _text(value, 64), "document id")


def agent_id(value: Any) -> str:
    return _full(_AGENT_ID, _text(value, 8), "agent id")


def decoder(value: Any) -> str:
    return _full(_DECODER, _text(value, 64), "decoder name")


def timestamp(value: Any) -> str:
    """Wazuh's `2026-11-18T04:44:19.009+0000` -> UTC `2026-11-18T04:44:19.009Z`.

    One fixed format, so string order is time order in Cypher.
    """
    try:
        parsed = datetime.strptime(_text(value, 40), "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError as e:
        raise Rejected("not a timestamp") from e
    return (
        parsed.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    )


# Alert property -> validator. These are all the properties an Alert node can have.
ALERT_PROPERTIES: dict[str, Callable[[Any], Any]] = {
    "id": alert_id,
    "timestamp": timestamp,
    "level": level,
    "agent_id": agent_id,
    "decoder": decoder,
    "srcip": ip,
    "srcport": port,
    "dstip": ip,
    "dstport": port,
    "srcuser": user,
    "dstuser": user,
    "url": url_path,
    "http_method": http_method,
    "http_status": http_status,
    "file_path": path,
    "fim_event": fim_event,
}
# Indexer field -> Alert property. Only these fields are requested from the
# indexer (_source includes), so full_log and other free text never arrive.
ALERT_FIELDS: dict[str, str] = {
    "timestamp": "timestamp",
    "rule.level": "level",
    "agent.id": "agent_id",
    "decoder.name": "decoder",
    "data.srcip": "srcip",
    "data.srcport": "srcport",
    "data.dstip": "dstip",
    "data.dstport": "dstport",
    "data.srcuser": "srcuser",
    "data.dstuser": "dstuser",
    "data.url": "url",
    "data.protocol": "http_method",  # web access logs: the request method
    "data.id": "http_status",  # web access logs: the response code
    "syscheck.path": "file_path",  # FIM
    "syscheck.event": "fim_event",
    "data.file": "file_path",  # rootcheck
}
# Read for the relationships, not stored as properties
LINK_FIELDS = ("rule.id", "agent.name")
SOURCE_FIELDS = sorted({*ALERT_FIELDS, *LINK_FIELDS})

# Properties that must be valid, or the whole alert is skipped
REQUIRED = ("id", "timestamp")


def get(doc: Mapping[str, Any], dotted: str) -> Any:
    for key in dotted.split("."):
        if not isinstance(doc, Mapping) or key not in doc:
            return None
        doc = doc[key]
    return doc


def validate(prop: str, value: Any, rejected: Counter) -> Any:
    """The validated value, or None (counted in `rejected`) when it fails."""
    try:
        return ALERT_PROPERTIES[prop](value)
    except Rejected as e:
        rejected[f"{prop}: {e}"] += 1
        return None


def alert_row(doc_id: Any, source: Mapping[str, Any], rejected: Counter) -> dict:
    """Allowlisted, validated properties of one indexer hit; nulls are left out."""
    row: dict[str, Any] = {"id": validate("id", doc_id, rejected)}
    for field, prop in ALERT_FIELDS.items():
        value = get(source, field)
        if value is not None and row.get(prop) is None:
            row[prop] = validate(prop, value, rejected)
    return {k: v for k, v in row.items() if v is not None}


def validate_row(row: Mapping[str, Any], rejected: Counter) -> dict:
    """Re-validate a stored Alert row (snapshot); unknown properties are dropped."""
    out = {}
    for prop, value in row.items():
        if prop not in ALERT_PROPERTIES:
            rejected[f"{prop}: not an allowlisted property"] += 1
        elif (checked := validate(prop, value, rejected)) is not None:
            out[prop] = checked
    return out
