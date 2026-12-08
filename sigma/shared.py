import re

from sigma.types import (
    SigmaCasedString,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

negated_line_filter_operator: dict[str, str] = {
    "|=": "!=",
    "!=": "|=",
    "|~": "!~",
    "!~": "|~",
}

negated_label_filter_operator: dict[str, str] = {
    "=": "!=",
    "==": "!=",
    "!=": "=",
    ">": "<=",
    ">=": "<",
    "<": ">=",
    "<=": ">",
}


def sanitize_label_key(key: str, isprefix: bool = True) -> str:
    """Implements the logic used by Loki to sanitize labels.

    See: https://github.com/grafana/loki/blob/main/pkg/logql/log/util.go#L21"""
    # pySigma treats null or empty fields as unbound expressions, rather than keys
    if key is None or len(key) == 0:  # pragma: no cover
        return ""
    key = key.strip()
    if len(key) == 0:
        return key
    if isprefix and key[0] >= "0" and key[0] <= "9":
        key = "_" + key
    return "".join(
        (
            r
            if (r >= "a" and r <= "z")
            or (r >= "A" and r <= "Z")
            or r == "_"
            or (r >= "0" and r <= "9")
            else "_"
        )
        for r in key
    )


def quote_string_value(s: SigmaString) -> str:
    """By default, use the tilde character to quote fields, which needs limited escaping.
    If the value contains a tilde character, use double quotes and apply more rigourous
    escaping."""
    quote = "`"
    if any(c == quote for c in str(s)):
        quote = '"'
    # If our string doesn't contain any tilde characters
    if quote == "`":
        converted = s.convert()
    else:
        converted = s.convert(escape_char="\\", add_escaped='"\\')
    return f"{quote}{converted}{quote}"


def convert_str_to_re(
    value: SigmaString,
    case_insensitive: bool = True,
    field_filter: bool = False,
) -> SigmaRegularExpression:
    """Convert a SigmaString into a regular expression, replacing any
    wildcards with equivalent regular expression operators, and enforcing
    case-insensitive matching"""
    return SigmaRegularExpression(
        ("(?i)" if case_insensitive else "")
        + ("^" if field_filter and not value.startswith(SpecialChars.WILDCARD_MULTI) else "")
        + re.escape(str(value)).replace("\\?", ".").replace("\\*", ".*")
        + ("$" if field_filter and not value.endswith(SpecialChars.WILDCARD_MULTI) else "")
    )


_regexp_flags_prefix = re.compile(r"^(?:\(\?[a-zA-Z]+\))+")


def strip_implicit_wildcards(regexp: str) -> str:
    """Strip leading and trailing zero-length wildcards (`.*`, or the lazy `.*?`) from a
    regular expression that will be used in a Loki line filter, as line filters are not
    anchored, and so they are implicit. Any leading flags, e.g., `(?i)`, are retained.

    Returns an empty string if nothing would remain, i.e., the regular expression will
    match every line. Anchored expressions, and "at least one" wildcards (`.+`) are
    meaningful, and so are not stripped."""
    flags_match = _regexp_flags_prefix.match(regexp)
    flags = flags_match.group(0) if flags_match else ""
    body = regexp[len(flags) :]
    while body.startswith((".*?", ".*")):
        body = body[3:] if body.startswith(".*?") else body[2:]
    while True:
        for suffix in (".*?", ".*"):
            if body.endswith(suffix):
                # An escaped dot, e.g., `\.*`, is a literal dot (any number of times),
                # not a wildcard. The dot is escaped if preceded by an odd number of
                # backslashes.
                prefix = body[: -len(suffix)]
                if (len(prefix) - len(prefix.rstrip("\\"))) % 2 == 0:
                    body = prefix
                    break
        else:
            break
    return flags + body if body else ""


def escape_and_quote_re(r: SigmaRegularExpression, flag_prefix=True) -> str:
    """LogQL does not require any additional escaping for regular expressions if we
    can use the tilde character"""
    if "`" in str(r.regexp):
        return (
            '"'
            + r.escape(
                [
                    '"',
                ],
                flag_prefix=flag_prefix,
            )
            + '"'
        )
    return "`" + r.escape([], "", False, flag_prefix) + "`"


def join_or_values_re(
    exprs: list[SigmaString | SigmaRegularExpression], case_insensitive: bool
) -> str:
    # This makes the regex case insensitive if any values are SigmaStrings
    # or if any of the regexes are case insensitive
    # TODO: can we make this more precise?
    case_insensitive = any(
        (
            isinstance(val, SigmaString)
            and case_insensitive
            and not isinstance(val, SigmaCasedString)
        )
        or (isinstance(val, SigmaRegularExpression) and str(val.regexp).startswith("(?i)"))
        for val in exprs
    )
    vals = [
        convert_str_to_re(val) if isinstance(val, SigmaString) and val.contains_special() else val
        for val in exprs
    ]
    or_value = "|".join(
        (
            re.escape(str(val))
            if isinstance(val, SigmaString)
            else re.sub("^\\(\\?i\\)", "", str(val.regexp))
        )
        for val in vals
    )
    if case_insensitive:
        or_value = f"(?i){or_value}"
    if "`" in or_value:
        or_value = '"' + SigmaRegularExpression(or_value).escape(['"']) + '"'
    else:
        or_value = f"`{or_value}`"
    return or_value


def join_or_values_line_filter(
    exprs: list[SigmaString | SigmaRegularExpression], case_insensitive: bool
) -> str:
    """Join values into a single Loki line filter with `or` alternatives, e.g.,
    `(?i)valueA` or `(?i)valueB`. The line filter operator is inherited by every
    alternative, so each value is emitted as a regular expression, with its own
    case sensitivity flag.

    Requires Loki 3.0 or newer."""
    alternatives = []
    for val in exprs:
        if isinstance(val, SigmaString):
            regexp = re.escape(str(val))
            if case_insensitive and not isinstance(val, SigmaCasedString):
                regexp = f"(?i){regexp}"
            val = SigmaRegularExpression(regexp)
        else:
            # Line filters are not anchored, so leading and trailing wildcards are
            # implicit. If that is all there is, the alternative matches every line, so we
            # leave it as is.
            regexp = strip_implicit_wildcards(str(val.regexp))
            if regexp:
                val = SigmaRegularExpression(regexp, flags=val.flags)
        alternatives.append(escape_and_quote_re(val))
    return " or ".join(alternatives)
