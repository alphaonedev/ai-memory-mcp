"""Pane-state detection driven by an agent profile (busy, prompt, placeholder and echo patterns from config).

No agent vendor is built in: a profile is data, loaded from the config file. Matching is bounded: only the last
`limit_chars` characters and the last `profile.tail_lines` lines are read, and each line is cut to MAX_LINE_CHARS.

Busy markers are read only in the status region, never in the transcript: a message that names a marker ("esc to
interrupt") is echoed into the pane and must not make an idle agent read busy. The anchor is the last line a prompt
pattern matches. The region is every line below the anchor plus at most `footer_lines` text lines above it; a line
with no letter or digit (blank, a box border) is not counted, and the walk upward stops at a line an echo pattern
matches or at an earlier prompt line. With no anchor the region is the last `footer_lines` text lines, walked the
same way. Echo-matching lines are never part of the region.
"""

import dataclasses
import enum

MAX_LINE_CHARS = 1024
TYPED_GROUP = "typed"
NBSP = "\u00a0"
DEFAULT_FOOTER_LINES = 3


class PaneState(str, enum.Enum):
    """The one classification every typing site uses."""

    IDLE = "idle"
    BUSY = "busy"
    TYPED = "typed"
    NO_PROMPT = "no-prompt"
    EMPTY = "empty"


@dataclasses.dataclass(frozen=True)
class PaneProfile:
    """Compiled patterns that read one agent's pane: busy markers, the input prompt, its empty placeholders, the
    echoed-message lines, and how many text lines above the prompt belong to the status region."""

    name: str
    busy: tuple
    prompt: tuple
    placeholder: tuple
    tail_lines: int
    echo: tuple = ()
    footer_lines: int = DEFAULT_FOOTER_LINES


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


def prompt_match(line, profile):
    """The first prompt pattern match on `line`, or None."""
    for pattern in profile.prompt:
        match = pattern.search(line)
        if match is not None:
            return match
    return None


def is_echo(line, profile):
    """True when `line` is an echoed message line (transcript, not status)."""
    return any(p.search(line) for p in profile.echo)


def is_text(line):
    """True when `line` holds a letter or digit; blank lines and borders are not counted toward footer_lines."""
    return any(c.isalnum() for c in line)


def status_region(lines, anchor, profile):
    """The lines busy markers are read in: below the anchor, plus up to footer_lines text lines above it."""
    start = len(lines) if anchor is None else anchor
    region = [] if anchor is None else [line for line in lines[anchor + 1:] if not is_echo(line, profile)]
    counted = 0
    for line in reversed(lines[:start]):
        if counted >= profile.footer_lines or is_echo(line, profile) or prompt_match(line, profile) is not None:
            break
        if is_text(line):
            region.append(line)
            counted += 1
    return region


def classify_pane(capture, profile, limit_chars):
    """IDLE, BUSY, TYPED, NO_PROMPT or EMPTY for one capture; None (a failed capture) is EMPTY."""
    if not isinstance(capture, str):
        return PaneState.EMPTY
    lines = tail_lines(capture, limit_chars, profile.tail_lines)
    if not lines:
        return PaneState.EMPTY
    anchor = None
    match = None
    for index in range(len(lines) - 1, -1, -1):
        match = prompt_match(lines[index], profile)
        if match is not None:
            anchor = index
            break
    for line in status_region(lines, anchor, profile):
        if any(p.search(line) for p in profile.busy):
            return PaneState.BUSY
    if match is None:
        return PaneState.NO_PROMPT
    typed = typed_text(match)
    if not typed or any(p.fullmatch(typed) for p in profile.placeholder):
        return PaneState.IDLE
    return PaneState.TYPED
