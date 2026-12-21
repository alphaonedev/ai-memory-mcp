"""A deliberately broad check for text that may hold a credential; a suspicious message is never triaged.

The check does not locate or mask anything: a message is suspicious as a whole, and a suspicious message is
delivered at once without being shown to a triage hook. Over-withholding is the accepted cost (the message still
reaches the agent); a miss on a form that carries an indicator word, a credential flag or armour is not.

decision: normalise-then-match, every step one linear pass, and no regular expression at all, over patterns applied
to raw text, because raw-text patterns missed every encoded or split form in review round 3 and one of them ran in
quadratic time. This module imports no regular-expression engine; tests/test_suspicion.py holds that as a ratchet.

Normalisation, in order (STEPS):

  decode       NFKC, then %xx percent escapes, then HTML character references (&#112; &#x74; &quot;), repeated until
               nothing changes, at most MAX_DECODE_PASSES times. A text still changing after the last pass is
               withheld (reason "depth").
  invisible    format, control, private-use and unassigned characters are removed (zero-width space and joiner,
               word joiner, byte order mark, soft hyphen, bidirectional controls); tab and CR become a space.
  marks        canonical decomposition, combining marks removed, NFKC again (to + combining acute -> token).
  confusables  letters that look like Latin letters are mapped to them (CONFUSABLES: Cyrillic, Greek, small
               capitals, dotless i, l with stroke, sharp s). Words of NON_LATIN_WORDS are looked for just before
               this step and the marks step; a run of DISGUISED_MIN_LETTERS or more letters made only of
               look-alikes (Greek capitals spelling AUTH) is withheld here (reason "mixed"). From this step on the
               text is read two ways: as written, and case-folded first (Greek capital upsilon looks like Y, its
               small letter like u); the second reading is checked for words only.
  join_lines   a word split by a line break, or by a hyphen and a line break, is joined ("to" NL "ken").
  join_letters a run of two or more lone letters or digits, each split by one SPACED_SEPARATORS character, is
               joined (p a s s w o r d, p.w.d, p-a-s-s, p w).

Every comparison below is made on case-folded text. One hit on any rule withholds:

  word      an indicator word of VOCABULARY. Unambiguous words (SUBSTRING_GROUPS: password, secret, foreign and
            phrase words such as "mnemonic" and "seed phrase") count anywhere in a token with
            everything but letters and digits removed, also read with leetspeak digits (LEET). Short words
            (CONTEXT_GROUPS) count as a whole segment of a token (a segment ends at a non-alphanumeric character,
            a lower-to-upper case change or a letter-digit change) when the token holds ':' or '=', or one of the
            next CONTEXT_WINDOW tokens (CONNECTOR_WORDS skipped, at most MAX_CONNECTORS) looks like a value (holds
            a digit, or an upper-case letter after a lower-case one). Words in a non-Latin script (NON_LATIN_WORDS)
            count anywhere in the folded text.
  armour    an ARMOUR_WORDS segment, or five dashes once whitespace is removed (PEM, OpenSSH and PGP armour).
  mixed     after the look-alike mapping, one run of letters still mixes ASCII letters with letters of another
            script (a look-alike the table does not map).
  flag      a command-line credential flag: '-' and one of SHORT_FLAG_LETTERS (case kept), with or without an
            attached value, or '--' and one of CREDENTIAL_FLAGS.
  userinfo  a URL whose authority holds an '@', or a token shaped user:secret@host.
  prefix    a KEY_PREFIXES prefix (AKIA, ghp_, sk- and the like) at the start of a word, followed by
            PREFIX_TAIL_CHARS characters of the base64 and URL-safe alphabets.
  run       RUN_CHARS or more characters in a row from the base64 and URL-safe alphabets that hold a digit, an
            upper-case and a lower-case letter (a commit hash, a path or a branch name is one case only); or a run
            of SHUFFLED_MIN_CHARS or more ASCII letters and digits that holds all three classes and changes class
            at least once every SHUFFLED_CHARS_PER_CHANGE characters (a generated value, not a word or a name).

Fail closed: a text that is not a str or not valid Unicode ("undecodable"), longer than MAX_TEXT_CHARS or longer than
MAX_EXPANDED_CHARS once decoded ("oversize"), still changing after the last decode pass ("depth"), or not checked
within BUDGET_SECS ("timeout", tested after every step) is withheld. a2alib.triage.suspicious withholds on any
exception.

What it cannot catch (README, "What the detector cannot catch"): a bare value with no indicator, flag or armour next
to it (a short password, a value in one letter case or in hex, a generated value shorter than SHUFFLED_MIN_CHARS);
a short word followed by a value with no digit and no case change ("pass hunter"); a seed or recovery phrase with
no phrase word beside it; a message encoded or encrypted as a whole other than by the decoding above (base64 of a
short message, rot13, a cipher); an indicator word in a language or script VOCABULARY does not hold, or written
with a look-alike letter CONFUSABLES does not map and no ASCII letter beside it.
"""

import html.entities
import time
import unicodedata

UNDECODABLE = "undecodable"
OVERSIZE = "oversize"
DEPTH = "depth"
TIMEOUT = "timeout"
WORD = "word"
ARMOUR = "armour"
MIXED = "mixed"
FLAG = "flag"
USERINFO = "userinfo"
PREFIX = "prefix"
RUN = "run"
REASONS = (UNDECODABLE, OVERSIZE, DEPTH, TIMEOUT, WORD, ARMOUR, MIXED, FLAG, USERINFO, PREFIX, RUN)

MAX_TEXT_CHARS = 262_144
MAX_EXPANDED_CHARS = 4 * MAX_TEXT_CHARS
MAX_DECODE_PASSES = 4
BUDGET_SECS = 5.0
RUN_CHARS = 20
ENTITY_MAX_CHARS = 32
NUMERIC_REF_MAX_DIGITS = 8
SPACED_MIN_LETTERS = 2
CONTEXT_WINDOW = 1
LOGIN_WINDOW = 2
MAX_CONNECTORS = 2
LEET_MIN_CHARS = 5
DISGUISED_MIN_LETTERS = 3
SHUFFLED_MIN_CHARS = 10
SHUFFLED_CHARS_PER_CHANGE = 2
CHAR_CLASSES = 3

# The indicator vocabulary, by group (folded, accents removed: the text is compared after the same steps).
PASSWORD_WORDS = ("password", "passwd", "passphrase", "passcode", "passwort", "kennwort", "passord", "paswoord")
SECRET_WORDS = ("secret", "token", "credential", "bearer", "apikey", "accesskey", "privatekey", "authoriz",
                "cookie", "sessionid", "sessid", "jwt")
FOREIGN_WORDS = ("motdepasse", "contrasena", "contrasenya", "senha", "wachtwoord", "losenord", "sifre", "salasana",
                 "heslo", "haslo", "lozinka", "jelszo", "geslo", "adgangskode", "parola", "parool", "slaptazodis",
                 "kodeord", "salasona", "lykilord")
NON_LATIN_WORDS = ("\u043f\u0430\u0440\u043e\u043b",  # Russian, Ukrainian, Bulgarian: parol'
                   "\u30d1\u30b9\u30ef\u30fc\u30c9",  # Japanese: pasuwado
                   "\u6697\u8a3c\u756a\u53f7",  # Japanese: anshou bangou (PIN)
                   "\u5bc6\u7801", "\u5bc6\u78bc",  # Chinese: mima (simplified, traditional)
                   "\ube44\ubc00\ubc88\ud638",  # Korean: bimilbeonho
                   "\u03ba\u03c9\u03b4\u03b9\u03ba",  # Greek: kodikos
                   "\u05e1\u05d9\u05e1\u05de",  # Hebrew: sisma
                   "\u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631",  # Arabic: kalimat al-murur
                   "\u0643\u0644\u0645\u0647 \u0639\u0628\u0648\u0631",  # Persian: kalameh obur
                   "\u092a\u093e\u0938\u0935\u0930\u094d\u0921",  # Hindi: password
                   "\u0e23\u0e2b\u0e31\u0e2a\u0e1c\u0e48\u0e32\u0e19")  # Thai: rahat phan
CODE_WORDS = ("pin", "otp", "totp", "hotp", "mfa", "tfa", "tan")
SHORT_WORDS = ("pass", "passe", "pw", "pwd", "key", "auth", "cred", "creds", "sid", "sig", "clave", "psk", "mdp")
LOGIN_WORDS = ("login", "logon", "signin", "user", "username")
PHRASE_WORDS = ("mnemonic", "seed phrase", "seed words", "recovery phrase", "recovery words", "recovery code",
                "backup code", "secret phrase", "mot de passe")
ARMOUR_WORDS = ("pgp", "openssh")
ARMOUR_DASHES = "-----"
VOCABULARY = {"password": PASSWORD_WORDS, "secret": SECRET_WORDS, "foreign": FOREIGN_WORDS,
              "non-latin": NON_LATIN_WORDS, "phrase": PHRASE_WORDS, "code": CODE_WORDS, "short": SHORT_WORDS,
              "login": LOGIN_WORDS, "armour": ARMOUR_WORDS}
# Matched as substrings of the text with every token reduced to its letters and digits, tokens split by one space.
SUBSTRING_GROUPS = (PASSWORD_WORDS, SECRET_WORDS, FOREIGN_WORDS, PHRASE_WORDS)
CONTEXT_GROUPS = ((CODE_WORDS, CONTEXT_WINDOW), (SHORT_WORDS, CONTEXT_WINDOW), (LOGIN_WORDS, LOGIN_WINDOW))
CONNECTOR_WORDS = frozenset(("code", "is", "was", "for", "of", "the", "number", "no", "nr", "-", ":", "="))
VALUE_MARKS = ":="

# Command-line flags that carry a user, a password or a header: '-' and one of these letters, with or without an
# attached value (-p, -pVALUE, -u, -uNAME:VALUE, -H), or '--' and one of these names (with or without '=VALUE').
SHORT_FLAG_LETTERS = "puH"
CREDENTIAL_FLAGS = frozenset(("user", "pass", "password", "passwd", "header", "token", "secret", "key", "api-key",
                              "apikey", "auth", "cookie", "pin", "otp", "credentials", "client-secret"))

# Look-alike letters (either case) mapped to the lower-case Latin letters they imitate.
CONFUSABLES = {
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u0451": "e", "\u043a": "k", "\u043c": "m", "\u043d": "h",
    "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0455": "s",
    "\u0456": "i", "\u0457": "i", "\u0458": "j", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u04bb": "h",
    "\u04cf": "l", "\u044c": "b",
    "\u0410": "a", "\u0412": "b", "\u0415": "e", "\u041a": "k", "\u041c": "m", "\u041d": "h", "\u041e": "o",
    "\u0420": "p", "\u0421": "c", "\u0422": "t", "\u0423": "y", "\u0425": "x", "\u0405": "s", "\u0406": "i",
    "\u0408": "j",
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b7": "n", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03c9": "w", "\u03f2": "c",
    "\u03f3": "j", "\u03bc": "u",
    "\u0391": "a", "\u0392": "b", "\u0395": "e", "\u0396": "z", "\u0397": "h", "\u0399": "i", "\u039a": "k",
    "\u039c": "m", "\u039d": "n", "\u039f": "o", "\u03a1": "p", "\u03a4": "t", "\u03a5": "y", "\u03a7": "x",
    "\u0131": "i", "\u0142": "l", "\u0141": "l", "\u00f8": "o", "\u00d8": "o", "\u0111": "d", "\u0110": "d",
    "\u0127": "h", "\u019a": "l", "\u0251": "a", "\u0261": "g", "\u0269": "i", "\u00df": "ss", "\u00e6": "ae",
    "\u00c6": "ae", "\u0153": "oe", "\u0152": "oe", "\u00fe": "th", "\u00f0": "d",
    "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d", "\u1d07": "e", "\ua730": "f", "\u0262": "g",
    "\u029c": "h", "\u026a": "i", "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l", "\u1d0d": "m", "\u0274": "n",
    "\u1d0f": "o", "\u1d18": "p", "\u0280": "r", "\ua731": "s", "\u1d1b": "t", "\u1d1c": "u", "\u1d20": "v",
    "\u1d21": "w", "\u028f": "y", "\u1d22": "z",
}
# Published prefixes of issued keys (AWS key ids, Google API keys, GitHub, GitLab and Slack tokens, secret keys),
# case kept, each followed by at least PREFIX_TAIL_CHARS key characters.
KEY_PREFIXES = ("AKIA", "ASIA", "AIza", "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_", "glpat-", "xoxb-",
                "xoxp-", "xoxa-", "xoxs-", "sk-", "sk_live_", "rk_live_")
PREFIX_TAIL_CHARS = 16
LEET = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s"}
CONFUSABLE_TABLE = str.maketrans(CONFUSABLES)
LEET_TABLE = str.maketrans(LEET)
DROPPED_CATEGORIES = frozenset(("Cf", "Cc", "Cs", "Co", "Cn"))
MARK_CATEGORIES = frozenset(("Mn", "Mc", "Me"))
LINE_BREAK = "\n"
KEPT_AS_SPACE = "\t\r\v\f"
SPACED_SEPARATORS = " .-_\u00b7"
HYPHENS = "-\u2010\u2011"
HEX_DIGITS = "0123456789abcdefABCDEF"
DEC_DIGITS = "0123456789"
RUN_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
SCHEME_MARK = "://"
AUTHORITY_ENDS = "/?#"
USERINFO_MARK = "@"
USERINFO_SEPARATOR = ":"
PATH_MARK = "/"
SURROGATE_FIRST, SURROGATE_LAST = 0xD800, 0xDFFF
MAX_CODE_POINT = 0x10FFFF
REPLACEMENT = "\ufffd"


class _Withhold(Exception):
    """Raised inside a step to withhold with a reason."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _bounded(text):
    if len(text) > MAX_EXPANDED_CHARS:
        raise _Withhold(OVERSIZE)
    return text


def _percent(text):
    """%xx escapes decoded; a run of escapes is decoded as UTF-8 (a bad byte becomes U+FFFD)."""
    if "%" not in text:
        return text
    out, pending, i, n = [], bytearray(), 0, len(text)
    while i < n:
        j = text.find("%", i)
        if j < 0:
            j = n
        if j > i:
            if pending:
                out.append(pending.decode("utf-8", "replace"))
                pending.clear()
            out.append(text[i:j])
        if j >= n:
            break
        pair = text[j + 1:j + 3]
        if len(pair) == 2 and pair[0] in HEX_DIGITS and pair[1] in HEX_DIGITS:
            pending.append(int(pair, 16))
            i = j + 3
            continue
        if pending:
            out.append(pending.decode("utf-8", "replace"))
            pending.clear()
        out.append("%")
        i = j + 1
    if pending:
        out.append(pending.decode("utf-8", "replace"))
    return "".join(out)


def _numeric_ref(text, start):
    """(character, end) for a numeric reference whose digits start at `start`, else None. The ';' is optional."""
    digits, base = DEC_DIGITS, 10
    if text[start:start + 1] in ("x", "X"):
        digits, base, start = HEX_DIGITS, 16, start + 1
    end = start
    while end < len(text) and end - start < NUMERIC_REF_MAX_DIGITS and text[end] in digits:
        end += 1
    if end == start:
        return None
    value = int(text[start:end], base)
    bad = value == 0 or value > MAX_CODE_POINT or SURROGATE_FIRST <= value <= SURROGATE_LAST
    return REPLACEMENT if bad else chr(value), end + 1 if text[end:end + 1] == ";" else end


def _entities(text):
    """HTML character references decoded: numeric (&#112; &#x74;, ';' optional) and named (&quot;)."""
    if "&" not in text:
        return text
    out, i = [], 0
    while True:
        j = text.find("&", i)
        if j < 0:
            out.append(text[i:])
            return "".join(out)
        out.append(text[i:j])
        found = None
        if text[j + 1:j + 2] == "#":
            found = _numeric_ref(text, j + 2)
        else:
            k = text.find(";", j + 1, j + 2 + ENTITY_MAX_CHARS)
            if k > j + 1:
                named = html.entities.html5.get(text[j + 1:k + 1])
                if named is not None:
                    found = (named, k + 1)
        if found is None:
            out.append("&")
            i = j + 1
        else:
            out.append(found[0])
            i = found[1]


def decode(text):
    """NFKC, percent and entity decoding to a fixed point within MAX_DECODE_PASSES passes."""
    for _ in range(MAX_DECODE_PASSES):
        nxt = _bounded(_entities(_percent(_bounded(unicodedata.normalize("NFKC", text)))))
        if nxt == text:
            return text
        text = nxt
    raise _Withhold(DEPTH)


def invisible(text):
    """Format, control, private-use and unassigned characters removed; tab, CR, VT and FF become a space."""
    out = []
    for char in text:
        if char == LINE_BREAK:
            out.append(char)
        elif char in KEPT_AS_SPACE:
            out.append(" ")
        elif unicodedata.category(char) not in DROPPED_CATEGORIES:
            out.append(char)
    return "".join(out)


def marks(text):
    """Combining marks removed (canonical decomposition, then NFKC)."""
    decomposed = _bounded(unicodedata.normalize("NFKD", text))
    kept = "".join(char for char in decomposed if unicodedata.category(char) not in MARK_CATEGORIES)
    return _bounded(unicodedata.normalize("NFKC", kept))


def confusables(text):
    """Look-alike letters mapped to the Latin letters they imitate."""
    return _bounded(text.translate(CONFUSABLE_TABLE))


def join_lines(text):
    """A word split by a line break, or by a hyphen and a line break, joined; other line breaks become a space."""
    if LINE_BREAK not in text:
        return text
    out = []
    for line in text.split(LINE_BREAK):
        prev = out[-1].rstrip(" ") if out else ""
        nxt = line.lstrip(" ")
        split_word = prev and nxt and nxt[0].isalnum() and prev[-1].isalnum()
        wrapped = prev and nxt and nxt[0].isalnum() and len(prev) > 1 and prev[-1] in HYPHENS and prev[-2].isalnum()
        if split_word:
            out[-1] = prev + nxt
        elif wrapped:
            out[-1] = prev[:-1] + nxt
        else:
            out.append(line)
    return " ".join(out)


def _lone(text, i):
    """True when text[i] is a letter or digit with no letter or digit on either side."""
    return (text[i].isalnum() and (i == 0 or not text[i - 1].isalnum())
            and (i + 1 == len(text) or not text[i + 1].isalnum()))


def join_letters(text):
    """Each run of SPACED_MIN_LETTERS or more lone letters, split by one separator each, joined into one word."""
    out, i, n = [], 0, len(text)
    while i < n:
        if not _lone(text, i):
            out.append(text[i])
            i += 1
            continue
        letters, j = [text[i]], i
        while j + 2 < n and text[j + 1] in SPACED_SEPARATORS and _lone(text, j + 2):
            letters.append(text[j + 2])
            j += 2
        out.append("".join(letters) if len(letters) >= SPACED_MIN_LETTERS else text[i:j + 1])
        i = j + 1
    return "".join(out)


STEPS = (decode, invisible, marks, confusables, join_lines, join_letters)
# Non-Latin words are looked for before marks are removed (kana voicing marks, Devanagari and Thai vowel signs are
# marks) and again before look-alikes are mapped (a mark over a letter of the word).
NON_LATIN_BEFORE = (marks, confusables)


def _segments(token):
    """Letter and digit runs of a token, split at a lower-to-upper case change and a letter-digit change, folded."""
    out, current, prev = [], [], ""
    for char in token:
        if not char.isalnum():
            if current:
                out.append("".join(current))
                current = []
            prev = ""
            continue
        if current and ((prev.islower() and char.isupper()) or prev.isdigit() != char.isdigit()):
            out.append("".join(current))
            current = []
        current.append(char)
        prev = char
    if current:
        out.append("".join(current))
    return [segment.casefold() for segment in out]


def _value_like(token):
    """True when a token holds a digit or an upper-case letter after a lower-case one."""
    lower_seen = False
    for char in token:
        if char.isdigit() or (lower_seen and char.isupper()):
            return True
        lower_seen = lower_seen or char.islower()
    return False


def _context_hit(tokens, index, window):
    """True when tokens[index] holds ':' or '=', the next token starts with one ("pw = x"), or one of the next
    `window` tokens looks like a value."""
    if any(mark in tokens[index] for mark in VALUE_MARKS):
        return True
    if index + 1 < len(tokens) and tokens[index + 1][:1] in VALUE_MARKS:
        return True
    skipped, seen, j = 0, 0, index + 1
    while j < len(tokens) and seen < window:
        if skipped < MAX_CONNECTORS and tokens[j].casefold() in CONNECTOR_WORDS:
            skipped += 1
        else:
            if _value_like(tokens[j]):
                return True
            seen += 1
        j += 1
    return False


def _squash(token):
    return "".join(char for char in token if char.isalnum()).casefold()


def _words(text):
    """WORD or ARMOUR when the normalised text holds an indicator word, else None."""
    tokens = text.split()
    squashed = " %s " % " ".join(_squash(token) for token in tokens)
    leet = " %s " % " ".join(_squash(token.translate(LEET_TABLE)) for token in tokens)
    for group in SUBSTRING_GROUPS:
        if any(word in squashed for word in group):
            return WORD
        if any(word in leet for word in group if len(word) >= LEET_MIN_CHARS):
            return WORD
    for index, token in enumerate(tokens):
        segments = _segments(token)
        if any(segment in ARMOUR_WORDS for segment in segments):
            return ARMOUR
        for group, window in CONTEXT_GROUPS:
            if any(segment in group for segment in segments) and _context_hit(tokens, index, window):
                return WORD
    return None


def _mixed(text):
    """True when one run of letters holds both an ASCII letter and a letter of another script."""
    ascii_seen = other_seen = False
    for char in text:
        if char.isalpha():
            ascii_seen = ascii_seen or char.isascii()
            other_seen = other_seen or not char.isascii()
            if ascii_seen and other_seen:
                return True
        else:
            ascii_seen = other_seen = False
    return False


def _disguised(text):
    """True when one run of DISGUISED_MIN_LETTERS or more letters is made only of look-alike letters (CONFUSABLES):
    a word written wholly in another script's look-alikes, such as Greek capitals spelling a Latin word."""
    count, other_letter = 0, False
    for char in text + " ":
        if not char.isalpha():
            if count >= DISGUISED_MIN_LETTERS and not other_letter:
                return True
            count, other_letter = 0, False
        elif not char.isascii() and char in CONFUSABLES:
            count += 1
        else:
            other_letter = True
    return False


def _flag(token):
    if token.startswith("--"):
        return token[2:].split("=", 1)[0].casefold() in CREDENTIAL_FLAGS
    return len(token) >= 2 and token[0] in HYPHENS and token[1] in SHORT_FLAG_LETTERS


def _userinfo(token):
    """True when the token is a URL whose authority holds an '@', or is shaped user:secret@host."""
    scheme = token.find(SCHEME_MARK)
    if scheme >= 0:
        rest = token[scheme + len(SCHEME_MARK):]
        ends = [found for found in (rest.find(mark) for mark in AUTHORITY_ENDS) if found >= 0]
        return USERINFO_MARK in (rest[:min(ends)] if ends else rest)
    at = token.find(USERINFO_MARK)
    if at < 0:
        return False
    head = token[:at]
    return USERINFO_SEPARATOR in head and PATH_MARK not in head


def _run(text):
    """True when RUN_CHARS or more RUN_ALPHABET characters in a row hold a digit, an upper and a lower letter."""
    count, digit, upper, lower = 0, False, False, False
    for char in text:
        if char in RUN_ALPHABET:
            count += 1
            digit = digit or char.isdigit()
            upper = upper or char.isupper()
            lower = lower or char.islower()
            if count >= RUN_CHARS and digit and upper and lower:
                return True
        else:
            count, digit, upper, lower = 0, False, False, False
    return False


def _char_class(char):
    return 0 if char.isdigit() else 1 if char.isupper() else 2


def _shuffled(text):
    """True when one run of SHUFFLED_MIN_CHARS or more ASCII letters and digits holds all three classes (digit,
    upper-case, lower-case) and changes class at least once every SHUFFLED_CHARS_PER_CHANGE characters: a generated
    value, not a word, a name or a (one-case) hash."""
    count = changes = 0
    previous = None
    seen = set()
    for char in text + " ":
        if char.isascii() and char.isalnum():
            current = _char_class(char)
            if previous is not None and current != previous:
                changes += 1
            count += 1
            previous = current
            seen.add(current)
            continue
        if count >= SHUFFLED_MIN_CHARS and len(seen) == CHAR_CLASSES and changes * SHUFFLED_CHARS_PER_CHANGE >= count:
            return True
        count = changes = 0
        previous = None
        seen.clear()
    return False


def _non_latin(text):
    folded = text.casefold()
    return any(word in folded for word in NON_LATIN_WORDS) or any(
        word in "".join(folded.split()) for word in NON_LATIN_WORDS)


def _rules(text):
    """The first rule that hits on normalised text, or None."""
    hit = _words(text)
    if hit:
        return hit
    if ARMOUR_DASHES in "".join(text.split()):
        return ARMOUR
    if _mixed(text):
        return MIXED
    tokens = text.split()
    if any(_flag(token) for token in tokens):
        return FLAG
    if any(_userinfo(token.casefold()) for token in tokens):
        return USERINFO
    if _prefixed(text):
        return PREFIX
    if _run(text) or _shuffled(text):
        return RUN
    return None


def _prefixed(text):
    """True when a KEY_PREFIXES prefix starts a word and PREFIX_TAIL_CHARS RUN_ALPHABET characters follow it."""
    for prefix in KEY_PREFIXES:
        at = text.find(prefix)
        while at >= 0:
            tail = text[at + len(prefix):at + len(prefix) + PREFIX_TAIL_CHARS]
            starts_word = at == 0 or not text[at - 1].isalnum()
            if starts_word and len(tail) == PREFIX_TAIL_CHARS and all(char in RUN_ALPHABET for char in tail):
                return True
            at = text.find(prefix, at + 1)
    return False


def _check(text, clock, deadline):
    """Normalise, then match. Two readings run from the look-alike step on: the text as written (every rule) and
    the text folded first (words only), so a capital that looks like one letter and folds to a small letter that
    looks like another (Greek upsilon: Y, then u) is read both ways."""
    readings = (text,)
    for step in STEPS:
        if step in NON_LATIN_BEFORE and any(_non_latin(reading) for reading in readings):
            return WORD
        if step is confusables and _disguised(readings[0]):
            return MIXED
        if step is confusables:
            readings = (confusables(readings[0]), confusables(readings[0].casefold()))
        else:
            readings = tuple(step(reading) for reading in readings)
        if clock() > deadline:
            raise _Withhold(TIMEOUT)
    found = _rules(readings[0])
    if found is None and len(readings) > 1:
        found = _words(readings[1])
    if clock() > deadline:
        raise _Withhold(TIMEOUT)
    return found


def reason(text, clock=time.monotonic):
    """The reason `text` is suspicious (one of REASONS), or None when it is clean."""
    if not isinstance(text, str):
        return UNDECODABLE
    if len(text) > MAX_TEXT_CHARS:
        return OVERSIZE
    try:
        text.encode("utf-8")
    except UnicodeError:
        return UNDECODABLE
    try:
        return _check(text, clock, clock() + BUDGET_SECS)
    except _Withhold as withheld:
        return withheld.reason
