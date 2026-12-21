"""Text hygiene shared by every A2A tool: control-character sanitising and bounded cuts.

Every function here is linear in its input and keeps whole code points (Python strings never split one).
"""

import re
import unicodedata

CONTROL_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
KEEP_IN_MULTILINE = frozenset({"\n", "\t"})
SPACE = " "
WS_RUN_RE = re.compile(r"\s+")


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


def cut(text, limit, mark=""):
    """`text` if it fits in `limit` characters, else its head plus `mark`, the whole at most `limit` characters."""
    if len(text) <= limit:
        return text
    if len(mark) >= limit:
        return mark[:limit]
    return text[:limit - len(mark)] + mark
