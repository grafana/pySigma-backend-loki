import pytest
from sigma.types import SigmaCasedString, SigmaRegularExpression, SigmaString

from sigma.shared import (
    join_or_values_line_filter,
    join_or_values_re,
    strip_implicit_wildcards,
)


@pytest.mark.parametrize(
    ("regexp", "expected"),
    [
        pytest.param(".*foo.*", "foo", id="both"),
        pytest.param(".*foo", "foo", id="leading"),
        pytest.param("foo.*", "foo", id="trailing"),
        pytest.param("foo", "foo", id="none"),
        pytest.param("(?i).*foo.*", "(?i)foo", id="flags_retained"),
        pytest.param("(?is).*foo.*", "(?is)foo", id="multiple_flags_retained"),
        pytest.param("(?i)(?s).*foo.*", "(?i)(?s)foo", id="multiple_flag_groups_retained"),
        pytest.param(".*?foo.*?", "foo", id="lazy"),
        pytest.param(".*.*foo.*.*", "foo", id="repeated"),
        pytest.param("foo.*bar", "foo.*bar", id="inner_not_stripped"),
        pytest.param(".*foo|bar.*", "foo|bar", id="alternation"),
        pytest.param("(foo.*)", "(foo.*)", id="grouped_not_stripped"),
        pytest.param(".+foo.+", ".+foo.+", id="at_least_one_not_stripped"),
        pytest.param("^.*foo.*$", "^.*foo.*$", id="anchored_not_stripped"),
        pytest.param("foo\\.*", "foo\\.*", id="escaped_dot_not_stripped"),
        pytest.param("foo\\\\.*", "foo\\\\", id="escaped_backslash_then_wildcard"),
        pytest.param("foo\\\\\\.*", "foo\\\\\\.*", id="escaped_backslash_then_escaped_dot"),
        pytest.param(".*", "", id="only_wildcard"),
        pytest.param("(?i).*", "", id="only_wildcard_with_flags"),
        pytest.param(".*.*", "", id="only_wildcards"),
        pytest.param("", "", id="empty"),
    ],
)
def test_strip_implicit_wildcards(regexp: str, expected: str):
    assert strip_implicit_wildcards(regexp) == expected


@pytest.mark.parametrize(
    ("values", "case_insensitive", "expected"),
    [
        pytest.param(
            [SigmaString("valueA"), SigmaString("valueB")],
            True,
            "`(?i)valueA` or `(?i)valueB`",
            id="strings_case_insensitive",
        ),
        pytest.param(
            [SigmaString("valueA"), SigmaString("valueB")],
            False,
            "`valueA` or `valueB`",
            id="strings_case_sensitive",
        ),
        pytest.param(
            [SigmaCasedString("valueA"), SigmaString("valueB")],
            True,
            "`valueA` or `(?i)valueB`",
            id="cased_string_is_case_sensitive",
        ),
        pytest.param(
            [SigmaString("value.A"), SigmaString("value+B")],
            False,
            "`value\\.A` or `value\\+B`",
            id="strings_are_escaped",
        ),
        pytest.param(
            [SigmaString("value`A"), SigmaString('value"B')],
            False,
            '"value`A" or `value"B`',
            id="quoting_is_per_value",
        ),
        pytest.param(
            [SigmaRegularExpression("(?i).*valueA.*"), SigmaRegularExpression("valueB.+")],
            True,
            "`(?i)valueA` or `valueB.+`",
            id="regexes_keep_their_own_flags",
        ),
        pytest.param(
            [SigmaRegularExpression(".*"), SigmaRegularExpression("valueB")],
            False,
            "`.*` or `valueB`",
            id="match_all_alternative_is_left_as_is",
        ),
    ],
)
def test_join_or_values_line_filter(values, case_insensitive: bool, expected: str):
    assert join_or_values_line_filter(values, case_insensitive) == expected


@pytest.mark.parametrize(
    ("values", "case_insensitive", "expected"),
    [
        pytest.param(
            [SigmaString("valueA"), SigmaString("valueB")],
            True,
            "`(?i)valueA|valueB`",
            id="case_insensitive",
        ),
        pytest.param(
            [SigmaString("valueA"), SigmaString("valueB")],
            False,
            "`valueA|valueB`",
            id="case_sensitive",
        ),
        pytest.param(
            [SigmaString("value`A"), SigmaString("valueB")],
            False,
            '"value`A|valueB"',
            id="backtick_quoting",
        ),
    ],
)
def test_join_or_values_re(values, case_insensitive: bool, expected: str):
    assert join_or_values_re(values, case_insensitive) == expected
