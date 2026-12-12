"""RFC 8785 canonical JSON: one value, one string of bytes.

dumps(value) writes a value as the JSON Canonicalization Scheme does, so two
readers with the same value write the same bytes and the same SHA-256:

- no whitespace;
- object members sorted by their names as UTF-16 code units (RFC 8785 3.2.3),
  which differs from code point order only past U+FFFF;
- a string escapes the quote, the backslash and U+0000 to U+001F, with the
  short forms \\b, \\t, \\n, \\f and \\r and lowercase \\u00xx for the rest,
  and writes every other character as UTF-8 (3.2.2.2);
- an integer is written in decimal.

Only strings, booleans, null, integers, lists and objects are written. A
float is refused rather than written by ECMAScript's number rules, and so is
an integer outside the range IEEE 754 holds exactly (I-JSON, RFC 7493). A lone
surrogate is no Unicode text and is refused too.
"""

from .model.values import RefusedError

# The largest integer a double holds exactly, 2^53 - 1. 21 million BTC in sats is below it.
SAFE = 2**53 - 1

SHORT = {"\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}
ESCAPES = str.maketrans(
    {chr(code): SHORT.get(chr(code), f"\\u{code:04x}") for code in range(0x20)}
    | {'"': '\\"', "\\": "\\\\"}
)


def text(value: str) -> str:
    """A string as RFC 8785 writes it, quotes included."""
    return '"' + value.translate(ESCAPES) + '"'


def order(name: str) -> bytes:
    """The sort key of a member name: its UTF-16 code units, big endian."""
    return name.encode("utf-16-be", "surrogatepass")


def write(value: object) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) is int:
        if abs(value) > SAFE:
            raise RefusedError(f"{value} is beyond the integers JSON holds exactly")
        return str(value)
    if isinstance(value, str):
        return text(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(write(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(name, str) for name in value):
            raise RefusedError("an object's member names are strings")
        members = sorted(value, key=order)
        return "{" + ",".join(text(name) + ":" + write(value[name]) for name in members) + "}"
    raise RefusedError(f"canonical JSON here holds no {type(value).__name__}")


def dumps(value: object) -> bytes:
    """value as RFC 8785 canonical JSON, UTF-8 encoded. Raises ValueError or TypeError."""
    try:
        return write(value).encode("utf-8")
    except UnicodeEncodeError:
        raise RefusedError("a string holds a lone surrogate, which is no Unicode text") from None
