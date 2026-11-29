"""Fetch Metadata classification and privileged-request gating.

The module reads the Sec-Fetch-* request headers, derives the relationship
between the initiator origin and the target URL, and decides whether a
state-changing request may proceed.
"""

from __future__ import annotations

from collections.abc import Mapping

SITE_HEADER = "sec-fetch-site"
MODE_HEADER = "sec-fetch-mode"
DEST_HEADER = "sec-fetch-dest"
USER_HEADER = "sec-fetch-user"

SITES = ("same-origin", "same-site", "cross-site", "none")
MODES = ("navigate", "cors", "no-cors", "same-origin", "websocket")
DESTS = (
    "audio",
    "document",
    "embed",
    "empty",
    "font",
    "iframe",
    "image",
    "manifest",
    "object",
    "report",
    "script",
    "style",
    "track",
    "video",
    "worker",
)

DEFAULT_SITE = "cross-site"
DEFAULT_MODE = "no-cors"
DEFAULT_DEST = "empty"
DEFAULT_PORTS = {"http": "80", "https": "443"}

_META = (SITE_HEADER, MODE_HEADER, DEST_HEADER, USER_HEADER)


def _collect(headers):
    if headers is None:
        return {}, []
    if isinstance(headers, Mapping):
        entries = list(headers.items())
    elif isinstance(headers, (list, tuple)):
        entries = []
        for line in headers:
            if isinstance(line, str):
                if ":" not in line:
                    raise ValueError("invalid header")
                name, _, value = line.partition(":")
                entries.append((name, value))
            elif isinstance(line, (list, tuple)) and len(line) == 2:
                entries.append((line[0], line[1]))
            else:
                raise ValueError("invalid header")
    else:
        raise ValueError("invalid header")
    found = {}
    warnings = []
    for name, value in entries:
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("invalid header")
        key = name.strip().lower()
        if key not in _META:
            continue
        if key in found:
            warnings.append("duplicate:" + key)
            continue
        found[key] = "".join(value.split()).lower()
    return found, warnings


def parse(headers):
    """Classify one request's Fetch Metadata headers."""
    raw, warnings = _collect(headers)
    site = raw.get(SITE_HEADER, "")
    if not site:
        site = DEFAULT_SITE
        warnings.append("site-missing")
    elif site not in SITES:
        site = DEFAULT_SITE
        warnings.append("site-invalid")
    mode = raw.get(MODE_HEADER, "")
    if not mode:
        mode = DEFAULT_MODE
    elif mode not in MODES:
        mode = DEFAULT_MODE
        warnings.append("mode-invalid")
    dest = raw.get(DEST_HEADER, "")
    if not dest:
        dest = DEFAULT_DEST
    elif dest not in DESTS:
        dest = DEFAULT_DEST
        warnings.append("dest-invalid")
    user = raw.get(USER_HEADER, "") == "?1"
    present = tuple(sorted(raw))
    return {
        "site": site,
        "mode": mode,
        "dest": dest,
        "user": user,
        "warnings": sorted(set(warnings)),
        "present": present,
    }


def _parse_url(value):
    if not isinstance(value, str):
        raise ValueError("invalid url")
    scheme, sep, rest = value.strip().partition("://")
    scheme = scheme.lower()
    if not sep or not scheme or not rest:
        raise ValueError("invalid url")
    authority = rest.split("/", 1)[0]
    if not authority or authority.count(":") > 1 or "@" in authority:
        raise ValueError("invalid url")
    host, colon, port = authority.partition(":")
    host = host.rstrip(".").lower()
    if not host:
        raise ValueError("invalid url")
    if colon:
        if not port.isdigit():
            raise ValueError("invalid url")
    else:
        port = DEFAULT_PORTS.get(scheme, "")
    return scheme, host, port


def _site_key(host):
    return ".".join(host.split(".")[-2:])


def relation(origin, target):
    """Return same-origin, same-site or cross-site for two URLs."""
    left = _parse_url(origin)
    right = _parse_url(target)
    if left == right:
        return "same-origin"
    if left[0] == right[0] and _site_key(left[1]) == _site_key(right[1]):
        return "same-site"
    return "cross-site"


def decide(headers, context):
    """Decide whether one request may perform its action."""
    if not isinstance(context, Mapping):
        raise ValueError("invalid context")
    method = context.get("method", "GET")
    if method not in ("GET", "POST"):
        raise ValueError("invalid method")
    stated = parse(headers)
    derived = relation(context.get("origin"), context.get("target"))
    activated = bool(context.get("user_activated", False)) or stated["user"]
    codes = []
    if stated["site"] != "none" and stated["site"] != derived:
        codes.append("site-mismatch")
    if method == "POST":
        if derived == "cross-site":
            codes.append("cross-site-write")
        if derived == "same-site" and not activated:
            codes.append("activation-required")
        if stated["mode"] == "navigate" and stated["dest"] == "document":
            codes.append("navigation-write")
    return {"allow": not codes, "codes": sorted(set(codes))}


def audit(entries):
    """Aggregate decisions for a batch of requests."""
    allowed = 0
    blocked = 0
    by_site = {name: 0 for name in SITES}
    codes = []
    for entry in entries or ():
        if not isinstance(entry, Mapping) or "headers" not in entry or "context" not in entry:
            raise ValueError("invalid entry")
        result = decide(entry["headers"], entry["context"])
        site = parse(entry["headers"])["site"]
        if site in by_site:
            by_site[site] += 1
        if result["allow"]:
            allowed += 1
        else:
            blocked += 1
        for code in result["codes"]:
            if code not in codes:
                codes.append(code)
    return {"allowed": allowed, "blocked": blocked, "by_site": by_site, "codes": sorted(codes)}