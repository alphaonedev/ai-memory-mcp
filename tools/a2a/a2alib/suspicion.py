"""A deliberately broad check for text that may hold a credential; a suspicious message is never triaged.

The check does not locate or mask anything: a message is suspicious as a whole, and a suspicious message is
delivered at once without being shown to a triage hook. Over-withholding is the accepted cost (the message still
reaches the agent); a miss is not. The text is first normalised: decomposed (NFKD), stripped of combining marks and
invisible format characters (zero-width spaces, soft hyphens), recomposed (NFKC) and case-folded. Then, in order:

  undecodable  the text is not a str, is not valid Unicode (a lone surrogate) or cannot be normalised
  look-alike   a letter or digit outside ASCII remains (Cyrillic, Greek and other look-alike letters)
  word         a credential word appears inside a whitespace-separated token once everything but [a-z0-9] is
               removed from it, or inside a run of single-character tokens joined (spaced-out letters)
  armour       an armour word appears the same way, or five dashes appear once all whitespace is removed
  flag         a command-line flag that carries a user, password or header (-u, -p, -H, --user, --header, -uNAME:)
  userinfo     a URL whose authority holds an @, or a token shaped user:secret@host
  run          20 or more characters in a row from the base64, URL-safe base64 or hex alphabets

Every step is a single pass over the text, so the check is linear in its length.
"""

import re
import unicodedata

UNDECODABLE = "undecodable"
LOOKALIKE = "look-alike"
WORD = "word"
ARMOUR = "armour"
FLAG = "flag"
USERINFO = "userinfo"
RUN = "run"

# Credential words, matched as substrings of a squashed token: "pass" covers password, passwd, passphrase and
# PassWord; "key" covers api_key, apiKey and private_key; "auth" covers Authorization and x-auth-token.
WORDS = ("pass", "pwd", "token", "secret", "key", "auth", "cred", "bearer", "basic", "cookie", "session", "sig")
ARMOUR_WORDS = ("begin", "pgp", "private")
ARMOUR_DASHES = "-----"
DROPPED_CATEGORIES = ("Mn", "Mc", "Me", "Cf")
LOOKALIKE_CATEGORY_PREFIXES = ("L", "N")
SQUASH_RE = re.compile(r"[^a-z0-9]+")
BLANK_RE = re.compile(r"\s+")
FLAG_RE = re.compile(r"(?<![\w-])(?:-{1,2}(?:u|p|h|user|header)(?![\w-])|-u[^\s:]*:)")
RUN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20}")
SCHEME_MARK = "://"
AUTHORITY_END_RE = re.compile(r"[/?#]")
USERINFO_MARK = "@"
USERINFO_SEPARATOR = ":"
PATH_MARK = "/"


def normalise(text):
    """The text decomposed, stripped of marks and format characters, recomposed and case-folded."""
    decomposed = unicodedata.normalize("NFKD", text)
    kept = "".join(char for char in decomposed if unicodedata.category(char) not in DROPPED_CATEGORIES)
    return unicodedata.normalize("NFKC", kept).casefold()


def _lookalike(text):
    return any(not char.isascii() and unicodedata.category(char).startswith(LOOKALIKE_CATEGORY_PREFIXES)
               for char in text)


def _squashed(tokens):
    """Each token reduced to [a-z0-9], then every run of one-character tokens joined into one more token."""
    letters = []
    for token in tokens:
        squashed = SQUASH_RE.sub("", token)
        if len(squashed) == 1:
            letters.append(squashed)
            continue
        if letters:
            yield "".join(letters)
            letters = []
        if squashed:
            yield squashed
    if letters:
        yield "".join(letters)


def _userinfo(token):
    """True when the token is a URL whose authority holds an @, or is shaped user:secret@host."""
    scheme = token.find(SCHEME_MARK)
    if scheme >= 0:
        rest = token[scheme + len(SCHEME_MARK):]
        end = AUTHORITY_END_RE.search(rest)
        return USERINFO_MARK in (rest[:end.start()] if end else rest)
    at = token.find(USERINFO_MARK)
    if at < 0:
        return False
    head = token[:at]
    return USERINFO_SEPARATOR in head and PATH_MARK not in head


def reason(text):
    """The reason `text` is suspicious (one of the constants above), or None when it is clean."""
    if not isinstance(text, str):
        return UNDECODABLE
    try:
        text.encode("utf-8")
        normal = normalise(text)
    except (UnicodeError, ValueError):
        return UNDECODABLE
    if _lookalike(normal):
        return LOOKALIKE
    tokens = normal.split()
    found = None
    for squashed in _squashed(tokens):
        if any(word in squashed for word in WORDS):
            return WORD
        if found is None and any(word in squashed for word in ARMOUR_WORDS):
            found = ARMOUR
    if found is None and ARMOUR_DASHES in BLANK_RE.sub("", normal):
        found = ARMOUR
    if found is not None:
        return found
    if FLAG_RE.search(normal):
        return FLAG
    if any(_userinfo(token) for token in tokens):
        return USERINFO
    if RUN_RE.search(normal):
        return RUN
    return None
