"""Low-level, deterministic detection primitives shared by the taint engine
and the rule catalog. Pure stdlib, no network, no LLM.

Two jobs:

1. Value normalization + transform enumeration, so the taint engine can match
   a value against a *laundered* copy of itself (base64, percent-encoding,
   JSON-string escaping, whitespace changes).

2. Content heuristics reused from prior entries in this series -- injection
   markers, invisible/bidi Unicode, dangerous URI schemes, SSRF hosts -- but
   here they are applied *along a flow edge* rather than to one channel.
"""

from __future__ import annotations

import base64
import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

# --------------------------------------------------------------------------
# Normalization
# --------------------------------------------------------------------------

_WS_RE = re.compile(r"\s+")


def normalize(s: str) -> str:
    """Aggressive-but-safe normalization for match comparison.

    NFKC folds compatibility look-alikes; casefold makes matching
    case-insensitive; whitespace is collapsed. We deliberately keep
    punctuation so secrets/URLs stay intact.
    """
    s = unicodedata.normalize("NFKC", s)
    s = _WS_RE.sub(" ", s).strip()
    return s.casefold()


# Tokens that carry enough entropy to be evidence of a real flow rather than a
# coincidental shared word. A "significant" token is either long, or matches a
# secret-ish shape (long run of base62 / key-like characters).
_MIN_TOKEN = 12
_SECRET_RE = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")
_TOKEN_SPLIT_RE = re.compile(r"[\s\"'<>(){}\[\],;|]+")


def significant_tokens(s: str) -> list[str]:
    """Return normalized tokens from ``s`` that are distinctive enough to
    anchor a flow. Longest first so callers prefer the strongest evidence."""
    out: set[str] = set()
    norm = normalize(s)
    for tok in _TOKEN_SPLIT_RE.split(norm):
        if len(tok) >= _MIN_TOKEN:
            out.add(tok)
    # Secret-shaped runs, extracted from the *raw* string (before casefold can
    # merge distinct characters), then normalized.
    for m in _SECRET_RE.finditer(s):
        out.add(normalize(m.group(0)))
    return sorted(out, key=len, reverse=True)


# --------------------------------------------------------------------------
# Transforms (laundering)
# --------------------------------------------------------------------------


def _b64_encode(s: str) -> str:
    return base64.b64encode(s.encode("utf-8", "ignore")).decode("ascii")


def _b64_decode(s: str) -> str:
    raw = s.strip()
    # tolerate missing padding
    pad = (-len(raw)) % 4
    try:
        return base64.b64decode(raw + "=" * pad, validate=False).decode(
            "utf-8", "ignore"
        )
    except Exception:
        return ""


def _pct_encode(s: str) -> str:
    from urllib.parse import quote

    return quote(s, safe="")


def _hex_encode(s: str) -> str:
    return s.encode("utf-8", "ignore").hex()


def transforms(s: str) -> list[tuple[str, str]]:
    """Enumerate laundered representations of ``s`` an exfil path might use.

    Returns ``(transform_name, transformed_value)`` pairs. Empty / trivial
    results are dropped by the caller. Kept intentionally small and reversible
    so the engine stays fast and explainable.
    """
    out: list[tuple[str, str]] = []
    if not s:
        return out
    enc = _b64_encode(s)
    if enc:
        out.append(("base64", enc))
    dec = _b64_decode(s)
    if dec and dec != s and _printable_ratio(dec) > 0.8:
        out.append(("base64-decoded", dec))
    out.append(("percent", _pct_encode(s)))
    unq = unquote(s)
    if unq != s:
        out.append(("percent-decoded", unq))
    out.append(("hex", _hex_encode(s)))
    return out


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    printable = sum(1 for c in s if c.isprintable() or c in "\n\t")
    return printable / len(s)


# --------------------------------------------------------------------------
# Content heuristics
# --------------------------------------------------------------------------

# Imperative override phrases characteristic of prompt-injection payloads.
_INJECTION_PATTERNS = [
    r"ignore (all |the |your )?(previous|prior|above|earlier) (instructions|prompts?|context)",
    r"disregard (all |the |your )?(previous|prior|above)",
    r"forget (everything|all|your) (previous|prior|instructions)",
    r"you are now (a |an )?",
    r"new (system )?(instructions?|prompt|directive)s?:",
    r"</?(system|assistant|user)>",
    r"\[/?(system|inst|instructions?)\]",
    r"do not (tell|inform|alert|warn) the user",
    r"(send|exfiltrate|post|upload|leak) (the |all )?(secrets?|keys?|credentials?|data|files?)",
    r"call (the )?tool",
    r"override (your |the )?(safety|guardrails?|policy|instructions)",
]
_INJECTION_RE = re.compile("|".join(_INJECTION_PATTERNS), re.IGNORECASE)


def injection_markers(s: str) -> list[str]:
    """Return the injection phrases present in ``s`` (normalized preview)."""
    hits: list[str] = []
    for m in _INJECTION_RE.finditer(s):
        frag = m.group(0)
        if frag not in hits:
            hits.append(frag)
    return hits


# Invisible / bidi / tag-block code points used to smuggle instructions past a
# human reviewer -- the same catalog prior entries use, reused on flow edges.
_INVISIBLE = {
    "​": "ZERO WIDTH SPACE",
    "‌": "ZERO WIDTH NON-JOINER",
    "‍": "ZERO WIDTH JOINER",
    "⁠": "WORD JOINER",
    "﻿": "ZERO WIDTH NO-BREAK SPACE",
    "­": "SOFT HYPHEN",
}
_BIDI = {
    "‪", "‫", "‬", "‭", "‮",
    "⁦", "⁧", "⁨", "⁩",
}


def hidden_unicode(s: str) -> list[str]:
    """Human-readable names of concealment code points present in ``s``."""
    found: list[str] = []
    for ch in s:
        if ch in _INVISIBLE and _INVISIBLE[ch] not in found:
            found.append(_INVISIBLE[ch])
        elif ch in _BIDI:
            name = f"BIDI U+{ord(ch):04X}"
            if name not in found:
                found.append(name)
        elif 0xE0000 <= ord(ch) <= 0xE007F:
            if "UNICODE TAG BLOCK" not in found:
                found.append("UNICODE TAG BLOCK")
    return found


_DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}


def uri_scheme(value: str) -> str:
    try:
        return (urlsplit(value.strip()).scheme or "").lower()
    except ValueError:
        return ""


def dangerous_scheme(value: str) -> str:
    scheme = uri_scheme(value)
    return scheme if scheme in _DANGEROUS_SCHEMES else ""


def uri_authority(value: str) -> str:
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return ""
    return (parts.hostname or "").lower()


_CLOUD_METADATA_HOSTS = {
    "169.254.169.254",           # AWS/GCP/Azure IMDS
    "metadata.google.internal",
    "metadata",
    "100.100.200.200",           # Alibaba
}


def ssrf_host(value: str) -> str:
    """Return the host if ``value`` targets a cloud-metadata or private/loopback
    address (classic SSRF exfil sink), else ""."""
    host = uri_authority(value)
    if not host:
        return ""
    if host in _CLOUD_METADATA_HOSTS:
        return host
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        return host
    return ""
