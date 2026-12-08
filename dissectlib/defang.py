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
Every text an output holds goes through `guard` once more before it is printed (defence in depth). There is no function here, or
anywhere in the package, that turns a defanged form back into a live one.

One deliberate reading: the scheme is rewritten wherever `://` follows it, not only at the start of a network value, so that no
output can hold one. The `@` of `<id>@<version>` (a plan or label version such as `fk.x@1`) is the library's own notation and is
left alone by `guard`; it is never a mail address, since a digit string follows it and no dot-name.
"""

import re

NETWORK = ("domain", "url", "address", "email")
TYPES = ("domain", "url", "address", "email", "file-hash", "file-name", "path", "registry-key", "mutex", "text")
_SCHEME = re.compile(r"(https?|ftp)(?=://)", re.IGNORECASE)
_WRITTEN = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
_DOT = re.compile(r"\[\.\]|\.")
_AT = re.compile(r"\[@\]|@")
_HEX = re.compile(r"(?:[0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})")
_VERSIONED = re.compile(r"\b((?:fk|cap|fam|kind)\.[a-z][a-z0-9-]{1,30}@[0-9]{1,6})(?![0-9A-Za-z@]|\.[0-9A-Za-z])")


def schemes(value):
    return _SCHEME.sub(lambda m: _WRITTEN[m.group(1).lower()], value)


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
    if kind in NETWORK:
        return dots(ats(schemes(value)))
    return ats(schemes(value))


def indicator(kind, value):
    """(the type to keep, the defanged value, whether a file-hash was kept as text because it is not hexadecimal)."""
    if kind == "file-hash":
        if is_hex(value):
            return kind, value, False
        return "text", ats(schemes(value)), True
    return kind, apply(kind, value), False


def prose(value):
    """A finding or a `where found` text: schemes and at-signs rewritten, dots kept."""
    return ats(schemes(value))


def changed(kind, value):
    return indicator(kind, value)[1] != value


def guard_text(value):
    """A text about to be printed: no scheme, no bare `@` (an `<id>@<version>` is left alone)."""
    out, last = [], 0
    for found in _VERSIONED.finditer(value):
        out.append(ats(schemes(value[last:found.start()])))
        out.append(found.group(1))
        last = found.end()
    out.append(ats(schemes(value[last:])))
    return "".join(out)


def guard(value):
    """A document about to be printed, every string of it made safe; a table with a network `type` has its `value` defanged
    by the network rule. Nothing but strings changes."""
    if isinstance(value, str):
        return guard_text(value)
    if isinstance(value, list):
        return [guard(inner) for inner in value]
    if isinstance(value, dict):
        network = value.get("type") in NETWORK
        out = {}
        for key, inner in value.items():
            if network and key == "value" and isinstance(inner, str):
                out[key] = guard_text(apply(value["type"], inner))
            else:
                out[key] = guard(inner)
        return out
    return value
