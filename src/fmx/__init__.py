"""Public interface for the sec6-fetch-metadata exercise."""

from .metadata import (
    DEFAULT_DEST,
    DEFAULT_MODE,
    DEFAULT_SITE,
    DEST_HEADER,
    DESTS,
    MODE_HEADER,
    MODES,
    SITE_HEADER,
    SITES,
    USER_HEADER,
    audit,
    decide,
    parse,
    relation,
)

__all__ = [
    "DEFAULT_DEST",
    "DEFAULT_MODE",
    "DEFAULT_SITE",
    "DEST_HEADER",
    "DESTS",
    "MODE_HEADER",
    "MODES",
    "SITE_HEADER",
    "SITES",
    "USER_HEADER",
    "audit",
    "decide",
    "parse",
    "relation",
]