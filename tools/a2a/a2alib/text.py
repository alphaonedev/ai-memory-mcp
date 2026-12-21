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

# Credential redaction (scrub) is structural. A key is a run of KEY_CHARS followed (after an optional closing quote
# and blanks) by `=` or `:`. It is sensitive when, split into words on `_`, `-`, `.` and camelCase and case-folded,
# one word is in SECRET_WORDS, two adjacent words are in SECRET_PAIRS, or the words run together end in one of
# SECRET_SUFFIXES. Its value is redacted whole: a quoted value to its closing quote (escapes honoured, to the end of
# the text when unterminated), an Authorization or Cookie value as a header (scheme plus credentials, quoted
# parameters and `,`/`;` lists included), any other value to the next VALUE_STOP character. Every scan moves
# forward only, so the whole pass is linear in the input.
KEY_RE = re.compile(r"[A-Za-z0-9_.\-]+")
BLANKS_RE = re.compile(r"[ \t]*")
SEPARATORS = "=:"
QUOTES = "\"'"
QUOTED_BODY_RE = {q: re.compile(r"[^%s\\]*(?:\\.[^%s\\]*)*" % (q, q), re.DOTALL) for q in QUOTES}
VALUE_STOP = frozenset(" \t\r\n\"',;&()[]{}<>")
HEADER_LIST = ",;"
SECRET_WORDS = frozenset({"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential",
                          "credentials", "authorization", "cookie"})
HEADER_WORDS = frozenset({"authorization", "cookie"})
SECRET_PAIRS = frozenset({("api", "key"), ("access", "key"), ("private", "key"), ("session", "id")})
SECRET_SUFFIXES = ("password", "passwd", "secret", "token", "apikey", "accesskey", "privatekey")
WORD_SPLIT = "_-."
# URL userinfo: everything from after `scheme://` to the last `@` of the authority.
URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,20}://")
URL_AUTHORITY_RE = re.compile(r"[^\s/?#\"'<>]*")
# Free-standing credentials: a Bearer token, well-known token prefixes, private key blocks (to END, or to the end
# of the text when END is missing).
CRED_BEARER_RE = re.compile(r"(?i)\bbearer[ \t]+[A-Za-z0-9._~+/=-]{8,}")
CRED_TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
                           r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[A-Z0-9]{16})")
PEM_BEGIN = "-----BEGIN "
PEM_END = "-----END "
PEM_LABEL_RE = re.compile(r"[A-Z0-9 ]{0,40}PRIVATE KEY-----")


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
    """Redact credential-shaped spans so they never reach a triage hook or a log (linear in the input)."""
    text = _scrub_pem(str(text))
    text = _scrub_userinfo(text)
    text = _scrub_pairs(text)
    # After the pairs: "Authorization: Bearer <t>" is already one header value; this catches a bare Bearer token.
    text = CRED_BEARER_RE.sub("bearer " + REDACTED, text)
    return CRED_TOKEN_RE.sub(REDACTED, text)


def _scrub_pem(text):
    out, pos = [], 0
    start = text.find(PEM_BEGIN)
    while start != -1:
        label = PEM_LABEL_RE.match(text, start + len(PEM_BEGIN))
        if label is None:
            start = text.find(PEM_BEGIN, start + 1)
            continue
        end = len(text)
        probe = text.find(PEM_END, label.end())
        while probe != -1:
            closing = PEM_LABEL_RE.match(text, probe + len(PEM_END))
            if closing is not None:
                end = closing.end()
                break
            probe = text.find(PEM_END, probe + 1)
        out.append(text[pos:start])
        out.append(REDACTED)
        pos = end
        start = text.find(PEM_BEGIN, end)
    out.append(text[pos:])
    return "".join(out)


def _scrub_userinfo(text):
    out, pos = [], 0
    for scheme in URL_SCHEME_RE.finditer(text):
        if scheme.start() < pos:
            continue
        begin = scheme.end()
        end = URL_AUTHORITY_RE.match(text, begin).end()
        at = text.rfind("@", begin, end)
        if at != -1:
            out.append(text[pos:begin])
            out.append(REDACTED)
            pos = at
    out.append(text[pos:])
    return "".join(out)


def key_words(key):
    """The case-folded words of a key: split on `_`, `-`, `.` and camelCase (`xAuthToken` -> x, auth, token)."""
    words, word = [], []
    for index, char in enumerate(key):
        if char in WORD_SPLIT:
            boundary, keep = True, False
        else:
            prev = key[index - 1] if index else ""
            nxt = key[index + 1] if index + 1 < len(key) else ""
            boundary = char.isupper() and (prev.islower() or prev.isdigit() or (prev.isupper() and nxt.islower()))
            keep = True
        if boundary and word:
            words.append("".join(word).casefold())
            word = []
        if keep:
            word.append(char)
    if word:
        words.append("".join(word).casefold())
    return words


def is_secret_key(key):
    """True when the key names a credential (see SECRET_WORDS, SECRET_PAIRS and SECRET_SUFFIXES)."""
    words = key_words(key)
    if any(w in SECRET_WORDS for w in words):
        return True
    if any(pair in SECRET_PAIRS for pair in zip(words, words[1:])):
        return True
    return "".join(words).endswith(SECRET_SUFFIXES)


def _quoted_end(text, index):
    """Index just past the quoted string opening at `index`, and whether it was terminated."""
    quote = text[index]
    end = QUOTED_BODY_RE[quote].match(text, index + 1).end()
    if end < len(text) and text[end] == quote:
        return end + 1, True
    return len(text), False


def _header_end(text, index, enclosing):
    """End of an Authorization or Cookie value: a scheme, then credentials (token68, params, `,`/`;` lists)."""
    items = 0
    while index < len(text) and items < 2:
        start = index
        while index < len(text):
            char = text[index]
            if char == enclosing or char in "\r\n":
                break
            if char in QUOTES:
                index = _quoted_end(text, index)[0]
            elif char in HEADER_LIST:
                index = BLANKS_RE.match(text, index + 1).end()
            elif char in " \t":
                break
            else:
                index += 1
        if index == start:
            break
        items += 1
        after = BLANKS_RE.match(text, index).end()
        if after == len(text) or text[after] in "\r\n" or text[after] == enclosing:
            break
        if items < 2:
            index = after
    return index


def _value_end(text, index):
    while index < len(text) and text[index] not in VALUE_STOP:
        index += 1
    return index


def _scrub_pairs(text):
    out, pos, search = [], 0, 0
    while True:
        key = KEY_RE.search(text, search)
        if key is None:
            break
        index = key.end()
        quoted_key = index < len(text) and text[index] in QUOTES
        if quoted_key:
            index += 1
        index = BLANKS_RE.match(text, index).end()
        if index >= len(text) or text[index] not in SEPARATORS or text.startswith("//", index + 1):
            search = key.end()
            continue
        index += 1
        if not is_secret_key(key.group()):
            search = index
            continue
        begin = BLANKS_RE.match(text, index).end()
        if begin < len(text) and text[begin] in QUOTES:
            end, closed = _quoted_end(text, begin)
            begin += 1
            stop = end - 1 if closed else end
        else:
            opener = text[key.start() - 1] if key.start() else ""
            enclosing = opener if opener in QUOTES and not quoted_key else None
            if HEADER_WORDS.intersection(key_words(key.group())):
                stop = end = _header_end(text, begin, enclosing)
            else:
                stop = end = _value_end(text, begin)
        if stop > begin:
            out.append(text[pos:begin])
            out.append(REDACTED)
            pos = stop
        search = max(end, index)
    out.append(text[pos:])
    return "".join(out)


def cut(text, limit, mark=""):
    """`text` if it fits in `limit` characters, else its head plus `mark`, the whole at most `limit` characters."""
    if len(text) <= limit:
        return text
    if len(mark) >= limit:
        return mark[:limit]
    return text[:limit - len(mark)] + mark
