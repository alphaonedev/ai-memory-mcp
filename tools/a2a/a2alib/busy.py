"""Pane-state detection driven by an agent profile (busy, prompt and placeholder patterns from config).

No agent vendor is built in: a profile is data, loaded from the config file. Matching is bounded: only the last
`limit_chars` characters and the last `profile.tail_lines` lines are read, and each line is cut to MAX_LINE_CHARS.
"""

import dataclasses
import enum

MAX_LINE_CHARS = 1024
TYPED_GROUP = "typed"
NBSP = "\u00a0"


class PaneState(str, enum.Enum):
    """The one classification every typing site uses."""

    IDLE = "idle"
    BUSY = "busy"
    TYPED = "typed"
    NO_PROMPT = "no-prompt"
    EMPTY = "empty"


@dataclasses.dataclass(frozen=True)
class PaneProfile:
    """Compiled patterns that read one agent's pane: busy markers, the input prompt and its empty placeholders."""

    name: str
    busy: tuple
    prompt: tuple
    placeholder: tuple
    tail_lines: int


def tail_lines(capture, limit_chars, count):
    """The last `count` non-trailing-blank lines of the last `limit_chars` characters, each cut to MAX_LINE_CHARS."""
    text = capture[-limit_chars:] if limit_chars > 0 else ""
    lines = [line.replace(NBSP, " ").rstrip()[:MAX_LINE_CHARS] for line in text.split("\n")[-(count * 2):]]
    while lines and not lines[-1]:
        lines.pop()
    return lines[-count:]


def typed_text(match):
    """The text after the prompt glyph, or '' when the prompt pattern has no `typed` group."""
    if TYPED_GROUP in match.re.groupindex:
        return (match.group(TYPED_GROUP) or "").strip()
    return ""


def classify_pane(capture, profile, limit_chars):
    """IDLE, BUSY, TYPED, NO_PROMPT or EMPTY for one capture; None (a failed capture) is EMPTY."""
    if not isinstance(capture, str):
        return PaneState.EMPTY
    lines = tail_lines(capture, limit_chars, profile.tail_lines)
    if not lines:
        return PaneState.EMPTY
    for line in lines:
        if any(p.search(line) for p in profile.busy):
            return PaneState.BUSY
    for line in reversed(lines):
        for pattern in profile.prompt:
            match = pattern.search(line)
            if match is None:
                continue
            typed = typed_text(match)
            if not typed or any(p.fullmatch(typed) for p in profile.placeholder):
                return PaneState.IDLE
            return PaneState.TYPED
    return PaneState.NO_PROMPT
