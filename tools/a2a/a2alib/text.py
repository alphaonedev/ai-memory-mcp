"""Text hygiene shared by every A2A tool: control-character sanitising, credential scrubbing and bounded cuts.

Every function here is linear in its input and keeps whole code points (Python strings never split one).
"""

import re
import unicodedata

CONTROL_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
KEEP_IN_MULTILINE = frozenset({"\n", "\t"})
SPACE = " "
REDACTED = "[redacted]"
WS_RUN_RE = re.compile(r"\s+")

# Credential-shaped text never leaves the process for triage: userinfo in a URL, key=value secrets, bearer tokens,
# well-known token prefixes and private key blocks. Bounded quantifiers only.
CRED_URL_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,20}://)[^\s/@]{1,256}@")
CRED_PAIR_RE = re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)([\"']?[ ]{0,3}[:=][ ]{0,3})"
                          r"[^\s\"',;]{1,512}")
CRED_BEARER_RE = re.compile(r"(?i)\bbearer [A-Za-z0-9._~+/=-]{8,512}")
CRED_TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,256}|gh[pousr]_[A-Za-z0-9]{20,256}|github_pat_[A-Za-z0-9_]{20,256}"
                           r"|xox[abprs]-[A-Za-z0-9-]{10,256}|AKIA[A-Z0-9]{16})")
CRED_KEY_RE = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----")


def sanitize(text):
    """Replace every control, format and separator character (newline, ESC, DEL, C1, bidi, U+2028) with a space."""
    return "".join(SPACE if unicodedata.category(c) in CONTROL_CATEGORIES else c for c in str(text))


def sanitize_multiline(text):
    """Like sanitize() but keeps newlines and tabs, for text printed to a reader rather than typed into a pane."""
    return "".join(SPACE if c not in KEEP_IN_MULTILINE and unicodedata.category(c) in CONTROL_CATEGORIES else c
                   for c in str(text))


def one_line(text):
    """Sanitised text with every whitespace run collapsed to one space."""
    return WS_RUN_RE.sub(SPACE, sanitize(text)).strip()


def scrub(text):
    """Redact credential-shaped spans so they never reach a triage hook or a log."""
    text = CRED_URL_RE.sub(lambda m: m.group(1) + REDACTED + "@", text)
    # Bearer first: in "Authorization: Bearer <t>" the pair rule would take "Bearer" as the value and keep <t>.
    text = CRED_BEARER_RE.sub("bearer " + REDACTED, text)
    text = CRED_PAIR_RE.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
    text = CRED_TOKEN_RE.sub(REDACTED, text)
    return CRED_KEY_RE.sub(REDACTED, text)


def cut(text, limit, mark=""):
    """`text` if it fits in `limit` characters, else its head plus `mark`, the whole at most `limit` characters."""
    if len(text) <= limit:
        return text
    if len(mark) >= limit:
        return mark[:limit]
    return text[:limit - len(mark)] + mark
