"""Offline idempotent Unicode canonicalization (NFKC + TR39 confusables + Cf strip + digit words)."""

from __future__ import annotations

import re
import unicodedata

# Case-preserving offline TR39 single-codepoint confusable folding table (non-ASCII -> ASCII).
# Keys MUST strictly have ord(ch) >= 128 so ASCII is a guaranteed fixed point.
_RAW_CONFUSABLES: dict[str, str] = {
    # Cyrillic uppercase -> ASCII uppercase
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0500": "D", "\u0415": "E",
    "\u0401": "E", "\u0404": "E", "\u0492": "F", "\u050c": "G", "\u041d": "H",
    "\u04ba": "H", "\u0406": "I", "\u0407": "I", "\u04c0": "I", "\u0408": "J",
    "\u041a": "K", "\u041c": "M", "\u041e": "O", "\u04e8": "O", "\u0420": "P",
    "\u051a": "Q", "\u0405": "S", "\u0422": "T", "\u0423": "Y", "\u04ae": "Y",
    "\u0474": "V", "\u051c": "W", "\u0425": "X", "\u0417": "3", "\ua640": "Z",
    # Cyrillic lowercase -> ASCII lowercase
    "\u0430": "a", "\u0432": "b", "\u044c": "b", "\u0441": "c", "\u0501": "d",
    "\u0435": "e", "\u0451": "e", "\u0454": "e", "\u0493": "f", "\u04bb": "h",
    "\u043d": "h", "\u0456": "i", "\u0457": "i", "\u04cf": "l", "\u0458": "j",
    "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u04e9": "o", "\u0440": "p",
    "\u051b": "q", "\u0455": "s", "\u0442": "t", "\u0443": "y", "\u04af": "y",
    "\u0475": "v", "\u051d": "w", "\u0445": "x", "\u0437": "3", "\ua641": "z",
    # Greek uppercase -> ASCII uppercase
    "\u0391": "A", "\u0392": "B", "\u03f9": "C", "\u0395": "E", "\u03dc": "F",
    "\u0397": "H", "\u0399": "I", "\u037f": "J", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y",
    "\u03a7": "X", "\u0396": "Z",
    # Greek lowercase -> ASCII lowercase
    "\u03b1": "a", "\u03b2": "b", "\u03f2": "c", "\u03b5": "e", "\u03dd": "f",
    "\u03b7": "n", "\u03b9": "i", "\u03f3": "j", "\u03ba": "k", "\u03bc": "u",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u03c7": "x", "\u03b6": "z",
    # Cherokee uppercase-like confusables -> ASCII
    "\u13aa": "A", "\u13f4": "B", "\u13df": "C", "\u13a0": "D", "\u13ac": "E",
    "\u13b6": "G", "\u13bb": "H", "\u13a5": "i", "\u13e0": "J", "\u13e6": "K",
    "\u13de": "L", "\u13b7": "M", "\u13e2": "P", "\u13a1": "R", "\u13da": "S",
    "\u13d5": "S", "\u13a2": "T", "\u13d9": "V", "\u13b3": "W", "\u13a9": "Y",
    "\u13c3": "Z",
    # Armenian confusables -> ASCII
    "\u054d": "U", "\u0555": "O", "\u054f": "S", "\u0570": "h", "\u0578": "n",
    "\u057c": "n", "\u057d": "u", "\u0585": "o", "\u0563": "q",
    # Latin Extended / IPA / Small-Caps / Letterlike -> ASCII
    "\u0131": "i", "\u0237": "j", "\u0141": "L", "\u0142": "l", "\u00d8": "O",
    "\u00f8": "o", "\u0110": "D", "\u0111": "d", "\u0126": "H", "\u0127": "h",
    "\u0166": "T", "\u0167": "t", "\u00df": "ss", "\u1e9e": "SS", "\u00c6": "AE",
    "\u00e6": "ae", "\u0152": "OE", "\u0153": "oe", "\u0251": "a", "\u0261": "g",
    "\u0269": "i", "\u026a": "i", "\u029f": "l", "\u0274": "n", "\u0280": "r",
    "\u028f": "y", "\u0299": "b", "\u1d04": "c", "\u1d05": "d", "\u1d07": "e",
    "\ua730": "f", "\u0262": "g", "\u029c": "h", "\u1d0a": "j", "\u1d0b": "k",
    "\u1d0d": "m", "\u1d0f": "o", "\u1d18": "p", "\ua731": "s", "\u1d1b": "t",
    "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w", "\u1d22": "z", "\u2113": "l",
    "\u212f": "e", "\u210a": "g", "\u2134": "o", "\u2139": "i", "\u017f": "s",
    # Punctuation lookalikes (for decoders like Base64, URL, email, hyphenated IDs)
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-",
    "\u2015": "-", "\u2212": "-", "\u2024": ".", "\u06d4": ".", "\u3002": ".",
    "\uff0e": ".", "\uff20": "@", "\ufe6b": "@", "\u2215": "/", "\u2044": "/",
}

for _k, _v in _RAW_CONFUSABLES.items():
    assert ord(_k) >= 128 and _v.isascii(), f"Invalid confusable entry {_k!r} -> {_v!r}"

_CONFUSABLES_TABLE = str.maketrans(_RAW_CONFUSABLES)

# ASCII control chars excluding \t (9), \n (10), \r (13).
_ASCII_CTRL_TABLE = str.maketrans(
    "", "", "".join(chr(c) for c in range(128) if (c < 32 and c not in (9, 10, 13)) or c == 127)
)

_DIGIT_WORDS: dict[str, str] = {
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_DIGIT_WORD_RE = re.compile(
    r"(?<![a-z])(zero|one|two|three|four|five|six|seven|eight|nine)(?![a-z])"
)
_CAMEL_RE = re.compile(r"([a-z])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_DIGIT_SPACE_RE = re.compile(r"(?<=\d) +(?=\d)")


def coerce_c_str(value: str) -> str:
    """Return a guaranteed exact C-level `builtins.str` without invoking subclass overrides."""
    if type(value) is str:
        return value
    if isinstance(value, str):
        return str.__str__(value)
    raise TypeError(f"Expected str, got {type(value).__name__}")


def _is_invisible_or_ctrl(ch: str) -> bool:
    code = ord(ch)
    if code < 128:
        return (code < 32 and code not in (9, 10, 13)) or code == 127
    if code == 0x00AD or (0xFE00 <= code <= 0xFE0F) or (0xE0100 <= code <= 0xE01EF):
        return True
    cat = unicodedata.category(ch)
    return cat in ("Cf", "Cc")


def strip_invisibles(text: str) -> str:
    """Strip zero-width, Unicode Cf/Cc format/control, soft-hyphen, and variation selectors."""
    s = coerce_c_str(text)
    if s.isascii():
        return s.translate(_ASCII_CTRL_TABLE)
    return "".join(ch for ch in s if not _is_invisible_or_ctrl(ch))


def deconfuse_preserve_case(text: str) -> str:
    """Fold invisibles, NFKC compatibility forms, and TR39 confusables while preserving ASCII case."""
    s = strip_invisibles(text)
    if s.isascii():
        return s
    s = unicodedata.normalize("NFKC", s).translate(_CONFUSABLES_TABLE)
    if s.isascii():
        return s
    # Fold accented Latin characters (NFKD + strip Mn) and non-ASCII decimal digits (Nd).
    out: list[str] = []
    for ch in unicodedata.normalize("NFKD", s):
        if ord(ch) < 128:
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat == "Mn" or cat in ("Cf", "Cc"):
            continue
        if cat == "Nd":
            out.append(str(unicodedata.digit(ch)))
        else:
            out.append(ch)
    res = "".join(out)
    return res if res.isascii() else res.translate(_CONFUSABLES_TABLE)


def canonicalize(text: str) -> str:
    """Idempotent canonical projection (`canonicalize(canonicalize(x)) == canonicalize(x)`).

    Pipeline:
      1. Strip Cf/Cc/zero-width/variation-selector codepoints.
      2. NFKC + offline TR39 confusable table + NFKD accent strip + Unicode Nd digit folding.
      3. Split camelCase boundaries (`ThreeFour` -> `Three Four`), lowercase, project non-[a-z0-9]
         runs to single ASCII spaces `' '`.
      4. Fold standalone English digit words (`zero`..`nine` -> `0`..`9`) and merge adjacent
         digit tokens (`3 4 5` -> `345`).
    Codomain is strictly `[a-z0-9 ]*` with no leading/trailing/double spaces, no standalone
    digit words, and no spaces between digits — every element of the codomain is a fixed point.
    """
    s = deconfuse_preserve_case(text)
    if not s.islower():
        s = _CAMEL_RE.sub(r"\1 \2", s).lower()
    s = _NON_ALNUM_RE.sub(" ", s).strip(" ")
    if not s:
        return ""
    if _DIGIT_WORD_RE.search(s):
        s = _DIGIT_WORD_RE.sub(lambda m: _DIGIT_WORDS[m.group(1)], s)
    if " " in s and any("0" <= ch <= "9" for ch in s):
        s = _DIGIT_SPACE_RE.sub("", s)
    return s
