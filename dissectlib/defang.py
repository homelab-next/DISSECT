"""THE DEFANGING RULE (design 4.3), in one small pure module: no file, no clock, no environment.

By indicator type:

    domain, url, address, email   every scheme `http`, `https`, `ftp` before `://` (any case) is written `hxxp`, `hxxps`, `fxp`;
                                  EVERY `.` is written `[.]` and EVERY `@` is written `[@]`
    file-name, path, registry-key, mutex, text, any unknown type
                                  every `http://`, `https://`, `ftp://` anywhere (any case) is rewritten as above; EVERY `@` is
                                  written `[@]`; dots are kept
    file-hash                     nothing is rewritten: the value must be hexadecimal digits only, 32, 40 or 64 of them;
                                  anything else is kept as type `text`

The rule is idempotent: a value already defanged is unchanged. A value is never rejected for being live: it is rewritten.
The output is plain text, never markup: a markdown link `[x](//host)`, `javascript:` and `<img src=//host>` are made safe too
(`[x]([//]host)`, `javascript[:]`, `<img src=[//]host>`). Every text an output holds goes through `guard` once more before it is printed (defence in depth). There is no function here, or
anywhere in the package, that turns a defanged form back into a live one.

One deliberate reading: the scheme is rewritten wherever `://` follows it, not only at the start of a network value, so that no
output can hold one. A value is read as NFKC with the format and control characters removed BEFORE the rule is applied (ruling 8 of
the reconciliation: a value is judged as stored and as that reading, so what is stored is already that reading); only the ASCII
`[.]` and `[@]` are defanged forms, so a look-alike bracket is not one and its dot is rewritten.

Ruling 7: the `@` of `<id>@<version>` (a plan or label version such as `fk.x@1`) is left alone by `guard` ONLY in an ID-shaped field
or an ID column of an output and only for a value that is exactly such an ID; in a sentence, a note or a body of text a bare `@` is
live and is written `[@]`.
"""

import re
import unicodedata

NETWORK = ("domain", "url", "address", "email")
TYPES = ("domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text")
_SCHEME = re.compile(r"(https?|ftp)(?=://)", re.IGNORECASE)
_WRITTEN = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
# a link that needs no `://`: a script scheme or a data URL (`javascript:` is written `javascript[:]`) and a scheme-relative
# `//host` (written `[//]host`; a `//` after a word, a `:` or a `/`, or before white space, is left alone)
_ACTIVE = re.compile(r"(?i)\b(javascript|vbscript):|\b(data):(?=[a-z]+/[a-z])")
_RELATIVE = re.compile(r"(?<![\w:/\[\\])//(?![/\s])")
_DOT = re.compile(r"\[\.\]|\.")
_AT = re.compile(r"\[@\]|@")
_HEX = re.compile(r"(?:[0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})")
_EXACT_ID = re.compile(r"(?:fk|cap|fam|kind)\.[a-z][a-z0-9-]{1,30}@[1-9][0-9]{0,5}")
# the keys of an output that hold an ID (a column of IDs); the `@` of an exact `<id>@<version>` under one of them is not live
ID_COLUMNS = ("id", "record_id", "plan_ref", "replaces", "target", "related", "replaced_by", "superseded_by", "follows")


def reading(value, keep_lines=False):
    """NFKC, then the format and control characters out (a line feed stays when `keep_lines`): what a later reading of a text sees."""
    value = unicodedata.normalize("NFKC", value)
    return "".join(c for c in value if unicodedata.category(c) != "Cf" and (unicodedata.category(c) != "Cc" or (keep_lines and c == "\n")))


def schemes(value):
    return _SCHEME.sub(lambda m: _WRITTEN[m.group(1).lower()], value)


def links(value):
    """`javascript:`, `vbscript:` and `data:type/subtype` have their colon written `[:]`; a scheme-relative `//host` has its
    slashes written `[//]`. Only these marks are the defanged forms, so the rule is idempotent."""
    value = _ACTIVE.sub(lambda m: (m.group(1) or m.group(2)) + "[:]", value)
    return _RELATIVE.sub("[//]", value)


def safe(value):
    """The rule for text that is not a network value: schemes, script links, scheme-relative links and at-signs."""
    return ats(links(schemes(value)))


def ats(value):
    return _AT.sub("[@]", value)


def dots(value):
    return _DOT.sub("[.]", value)


def is_hex(value):
    return isinstance(value, str) and _HEX.fullmatch(value) is not None


def apply(kind, value):
    """The value of an indicator of this type, defanged. A file-hash is returned as it is: see `indicator`."""
    if kind == "file-hash":
        return value
    value = reading(value)
    if kind in NETWORK:
        return dots(safe(value))
    return safe(value)


def indicator(kind, value):
    """(the type to keep, the defanged value, whether a file-hash was kept as text because it is not hexadecimal)."""
    if kind == "file-hash":
        if is_hex(value):
            return kind, value, False
        return "text", safe(reading(value)), True
    return kind, apply(kind, value), False


def prose(value):
    """A finding or a `where found` text: schemes, script links, scheme-relative links and at-signs rewritten, dots kept. The
    result is plain text: it is never markup, and nothing here makes a link of it (a `[x](//host)` is `[x]([//]host)`)."""
    return safe(reading(value))


def changed(kind, value):
    return indicator(kind, value) != (kind, value, False)


def _lines(value):
    return "\n".join(safe(line) for line in reading(value, keep_lines=True).split("\n"))


def guard_text(value):
    """A text about to be printed: no scheme, no bare `@`. A line feed stays (only the body of `text` holds one), but a scheme or
    an at-sign that only forms across a line end is made safe too, by joining the lines."""
    out = _lines(value)
    flat = reading(out)
    if "\n" in out and safe(flat) != flat:
        out = _lines(out.replace("\n", " "))
    return out


def guard(value, key=None):
    """A document about to be printed, every string of it made safe; a table with a network `type` has its `value` defanged
    by the network rule. Only an exact `<id>@<version>` under an ID column keeps its `@`. Nothing but strings changes."""
    if isinstance(value, str):
        if key in ID_COLUMNS and _EXACT_ID.fullmatch(value):
            return value
        return guard_text(value)
    if isinstance(value, list):
        return [guard(inner, key) for inner in value]
    if isinstance(value, dict):
        network = value.get("type") in NETWORK
        out = {}
        for k, inner in value.items():
            if network and k == "value" and isinstance(inner, str):
                out[k] = guard_text(apply(value["type"], inner))
            else:
                out[k] = guard(inner, k)
        return out
    return value
