import random
import re
import string

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.loki import LogQLBackend

# from sigma.exceptions import SigmaFeatureNotSupportedByBackendError


@pytest.fixture
def loki_backend():
    return LogQLBackend(add_line_filters=True, case_sensitive=True)


# Testing line filters introduction
def test_loki_lf_field_eq(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                condition: sel
        """
        )
    ) == ['{job=~".+"} |= `fieldA=valueA` | logfmt | fieldA=`valueA`']


# A negated line filter (`!= fieldA=valueA`) is never safe: it would also drop
# `fieldA=valueAB`, which does satisfy `fieldA != valueA`
def test_loki_field_not_eq(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                condition: not sel
        """
        )
    ) == ['{job=~".+"} | logfmt | fieldA!=`valueA`']


def test_loki_lf_field_eq_wildcard(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: value?A
                condition: sel
        """
        )
    ) == ['{job=~".+"} |~ `(?i)value.A` | logfmt | fieldA=~`(?i)^value.A$`']


def test_loki_lf_field_not_eq_wildcard(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: value?A
                condition: not sel
        """
        )
    ) == ['{job=~".+"} | logfmt | fieldA!~`(?i)^value.A$`']


def test_loki_lf_field_eq_num(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 100
                condition: sel
        """
        )
    ) == ['{job=~".+"} |= `fieldA=100` | logfmt | fieldA=100']


# Testing boolean logic
def test_loki_lf_and_expression(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
        )
    ) == ['{job=~".+"} |= `fieldA=valueA` | logfmt | fieldA=`valueA` and fieldB=`valueB`']


# Must not introduce partial negations, since it would exclude valid log entries
# such as: fieldA=good fieldB=good fieldC=value
def test_loki_lf_not_and_expression(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: not sel
        """
        )
    ) == ['{job=~".+"} | logfmt | fieldA!=`valueA` or fieldB!=`valueB`']


def test_loki_lf_or_expression(loki_backend: LogQLBackend):
    """Test that, when an OR condition contains a common substring in all arguments,
    the substring will be used as a line filter.

    In this case, we know: the parser is logfmt and therefore a log entry of interest
    should contain at least fieldA=valueA or fieldB=valueB. It means it will contain at
    the very least =value (the longest common substring between those two values) and
    hence we can use it as a line filter."""
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: 1 of sel*
        """
        )
    ) == [
        '{job=~".+"} |= `fieldA=valueA` or `fieldB=valueB` | logfmt | fieldA=`valueA` or fieldB=`valueB`'
    ]


def test_loki_lf_not_or_expression(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: not 1 of sel*
        """
        )
    ) == ['{job=~".+"} | logfmt | fieldA!=`valueA` and fieldB!=`valueB`']


def test_loki_lf_or_no_filter_expression(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: windows
            detection:
                sel1:
                    aaaa: bbbb
                sel2:
                    cccc: dddd
                condition: 1 of sel*
        """
        )
    ) == [
        '{job=~"eventlog|winlog|windows|fluentbit.*"} |= `bbbb` or `dddd` | json | aaaa=`bbbb` or cccc=`dddd`'
    ]


def test_loki_lf_and_or_expression(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA1
                        - valueA2
                    fieldB:
                        - valueB1
                        - valueB2
                condition: sel
        """
        )
    ) == [
        (
            '{job=~".+"} |= `fieldA=valueA1` or `fieldA=valueA2` | logfmt | '
            "(fieldA=`valueA1` or fieldA=`valueA2`) and "
            "(fieldB=`valueB1` or fieldB=`valueB2`)"
        )
    ]


def test_loki_lf_or_and_expression(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA1
                    fieldB: valueB1
                sel2:
                    fieldA: valueA2
                    fieldB: valueB2
                condition: 1 of sel*
        """
        )
    ) == [
        (
            '{job=~".+"} |= `fieldA=valueA1` or `fieldA=valueA2` | logfmt | '
            "fieldA=`valueA1` and fieldB=`valueB1` or "
            "fieldA=`valueA2` and fieldB=`valueB2`"
        )
    ]


# Loki doesn't support in expressions, so in this case, multiple or conditions should be produced
def test_loki_lf_in_expression(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC
                condition: sel
        """
        )
    ) == [
        (
            '{job=~".+"} |= `fieldA=valueA` or `fieldA=valueB` or `fieldA=valueC` | logfmt | '
            "fieldA=`valueA` or fieldA=`valueB` "
            "or fieldA=`valueC`"
        )
    ]


def test_loki_lf_all_query(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|all:
                        - valueA
                        - valueB
                condition: sel
        """
        )
    ) == ['{job=~".+"} |= `fieldA=valueA` | logfmt | fieldA=`valueA` and fieldA=`valueB`']


def test_loki_lf_all_contains_query(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|all|contains:
                        - valueA
                        - valueB
                condition: sel
        """
        )
    ) == [
        (
            '{job=~".+"} |~ `(?i)valueA` | logfmt | fieldA=~`(?i).*valueA.*` '
            "and fieldA=~`(?i).*valueB.*`"
        )
    ]


# Testing different search identifiers
def test_loki_lf_null(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: null
                condition: sel
        """
        )
    ) == ['{job=~".+"} |= `fieldA=` | logfmt | fieldA=``']


# Loki does not support wildcards, so we use case-insensitive regular expressions instead
def test_loki_lf_wildcard_single(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: va?ue
                condition: sel
        """
        )
    ) == ['{job=~".+"} |~ `(?i)va.ue` | logfmt | fieldA=~`(?i)^va.ue$`']


def test_loki_lf_wildcard_multi(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: value*
                condition: sel
        """
        )
    ) == ['{job=~".+"} |~ `(?i)value` | logfmt | fieldA=~`(?i)^value.*`']


# Wildcarded searches may include other regex metacharacters -
# these need to be escaped to prevent them from being used in the transformed query
def test_loki_lf_wildcard_escape(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: ^v)+[al]u(e*$
                condition: sel
        """
        )
    ) == [
        (
            '{job=~".+"} |~ `(?i)\\^v\\)\\+\\[al\\]u\\(e.*\\$` | logfmt | '
            "fieldA=~`(?i)^\\^v\\)\\+\\[al\\]u\\(e.*\\$$`"
        )
    ]


def test_loki_lf_regex_query(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel
        """
        )
    ) == ['{job=~".+"} |= `fieldB=foo` | logfmt | fieldA=~`foo.*bar` and fieldB=`foo`']


def test_loki_lf_field_re_tilde(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: value`A
                condition: sel
        """
        )
    ) == ['{job=~".+"} |~ "value`A" | logfmt | fieldA=~"value`A"']


def test_loki_lf_field_re_tilde_double_quote(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: v"alue`A
                condition: sel
        """
        )
    ) == ['{job=~".+"} |~ "v\\"alue`A" | logfmt | fieldA=~"v\\"alue`A"']


def test_loki_lf_field_startswith(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|startswith: foo
                condition: sel
        """
        )
    ) == ['{job=~".+"} |~ `(?i)foo` | logfmt | fieldA=~`(?i)^foo.*`']


def test_loki_lf_field_endswith(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|endswith: bar
                condition: sel
        """
        )
    ) == ['{job=~".+"} |~ `(?i)bar` | logfmt | fieldA=~`(?i).*bar$`']


def test_loki_lf_field_contains(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|contains: ooba
                condition: sel
        """
        )
    ) == ['{job=~".+"} |~ `(?i)ooba` | logfmt | fieldA=~`(?i).*ooba.*`']


def test_loki_lf_cidr_query(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|cidr: 192.168.0.0/16
                condition: sel
        """
        )
    ) == ['{job=~".+"} |= ip("192.168.0.0/16") | logfmt | fieldA=ip("192.168.0.0/16")']


def test_loki_lf_not_cidr_query(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|cidr: 192.168.0.0/16
                condition: not sel
        """
        )
    ) == ['{job=~".+"} | logfmt | fieldA!=ip("192.168.0.0/16")']


def test_loki_lf_base64_query(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|base64: value
                condition: sel
        """
        )
    ) == ['{job=~".+"} |= `fieldA=dmFsdWU=` | logfmt | fieldA=`dmFsdWU=`']


def test_loki_lf_base64offset_query(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|base64offset: value
                condition: sel
        """
        )
    ) == ['{job=~".+"} | logfmt | fieldA=`dmFsdW` or fieldA=`ZhbHVl` or fieldA=`2YWx1Z`']


def test_loki_lf_field_name_with_whitespace(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
              title: Test
              status: test
              logsource:
                  category: test_category
                  product: test_product
              detection:
                  sel:
                      field name: value
                  condition: sel
          """
        )
    ) == ['{job=~".+"} |= `field name=value` | logfmt | field_name=`value`']


def test_loki_lf_field_name_leading_num(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
              title: Test
              status: test
              logsource:
                  category: test_category
                  product: test_product
              detection:
                  sel:
                      0field: value
                  condition: sel
          """
        )
    ) == ['{job=~".+"} |= `0field=value` | logfmt | _0field=`value`']


def test_loki_lf_field_name_invalid(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
              title: Test
              status: test
              logsource:
                  category: test_category
                  product: test_product
              detection:
                  sel:
                      field.name@A-Z: value
                  condition: sel
          """
        )
    ) == ['{job=~".+"} |= `field.name@A-Z=value` | logfmt | field_name_A_Z=`value`']


# Ensure existing line filters prevent addition of new ones
def test_loki_lf_unbound(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    value
                sel:
                    fieldA: valueA
                condition: keywords and sel
        """
        )
    ) == ['{job=~".+"} |= `value` | logfmt | fieldA=`valueA`']


def test_loki_lf_and_unbound(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keyword1:
                    valueA
                keyword2:
                    valueB
                sel:
                    fieldA: valueA
                condition: keyword1 and keyword2 and sel
        """
        )
    ) == ['{job=~".+"} |= `valueA` |= `valueB` | logfmt | fieldA=`valueA`']


def test_loki_lf_or_unbound(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - valueA
                    - valueB
                sel:
                    fieldA: valueA
                condition: keywords and sel
        """
        )
    ) == ['{job=~".+"} |~ `valueA` or `valueB` | logfmt | fieldA=`valueA`']


# Testing specific logsources and other Sigma features
def test_loki_lf_windows_logsource(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
              title: Test
              status: test
              logsource:
                  category: test_category
                  product: windows
              detection:
                  sel:
                      key1.key2: value
                  condition: sel
          """
        )
    ) == ['{job=~"eventlog|winlog|windows|fluentbit.*"} |= `value` | json | key1_key2=`value`']


def test_loki_lf_azure_logsource(loki_backend: LogQLBackend):
    assert loki_backend.convert(
        SigmaCollection.from_yaml(
            """
              title: Test
              status: test
              logsource:
                  category: test_category
                  product: azure
              detection:
                  sel:
                      key1.key2: value
                  condition: sel
          """
        )
    ) == ['{job="logstash"} |= `value` | json | key1_key2=`value`']


def test_loki_lf_very_long_query_or(loki_backend: LogQLBackend):
    long_field = f"longField{'A' * 50}"
    yaml = (
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel_each:
                    {long_field}: valueA
                sel_partitioned:
                    longFieldB|contains:
"""
        + "\n".join(
            "                       - " + "".join(random.choices(string.ascii_letters, k=50))
            for _ in range(100)
        )
        + """
                condition: all of sel_*
            """
    )
    test = loki_backend.convert(SigmaCollection.from_yaml(yaml))
    assert (
        len(test) > 1
        and all(f"{long_field}=`valueA`" in q for q in test)
        and all(f"|= `{long_field}=valueA` |" in q for q in test)
        and all(len(q) < 5120 for q in test)
    )


def test_loki_lf_very_long_query_or_right_filters(loki_backend: LogQLBackend):
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel_A:
                    fieldA: value{"A" * 4000}
                sel_B:
                    fieldB: value{"B" * 4000}
                condition: 1 of sel_*
            """
    test = loki_backend.convert(SigmaCollection.from_yaml(yaml))
    assert len(test) > 1 and all(
        re.match("|= `field([AB])=value\1{4000}` | .* | field\1=`value\1{4000}`", q) for q in test
    )


# OR'd conditions are introduced as a single Loki `or` line filter, with one alternative per
# branch, whenever every branch can be turned into a line filter
@pytest.mark.parametrize(
    ("detection", "expected"),
    [
        pytest.param(
            """
                sel1:
                    fieldA: [valueA, valueB]
                sel2:
                    fieldB: valueC
                condition: 1 of sel*
            """,
            '{job=~".+"} |= `fieldA=valueA` or `fieldA=valueB` or `fieldB=valueC` | logfmt | '
            "fieldA=`valueA` or fieldA=`valueB` or fieldB=`valueC`",
            id="strings",
        ),
        pytest.param(
            """
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB|re: 'val+ue'
                condition: 1 of sel*
            """,
            '{job=~".+"} |~ `fieldA=valueA` or `val+ue` | logfmt | fieldA=`valueA` or '
            "fieldB=~`val+ue`",
            id="string_and_regex",
        ),
        pytest.param(
            """
                sel1:
                    fieldA|cidr: 10.0.0.0/8
                sel2:
                    fieldB|cidr: 192.168.0.0/16
                condition: 1 of sel*
            """,
            '{job=~".+"} |= ip("10.0.0.0/8") or ip("192.168.0.0/16") | logfmt | '
            'fieldA=ip("10.0.0.0/8") or fieldB=ip("192.168.0.0/16")',
            id="cidrs",
        ),
        pytest.param(
            """
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB|cidr: 10.0.0.0/8
                condition: 1 of sel*
            """,
            '{job=~".+"} |= `fieldA=valueA` or ip("10.0.0.0/8") | logfmt | fieldA=`valueA` or '
            'fieldB=ip("10.0.0.0/8")',
            id="string_and_cidr",
        ),
        pytest.param(
            """
                sel1:
                    fieldA: valueA
                    fieldB: valueBvalueB
                sel2:
                    fieldC: valueC
                condition: 1 of sel*
            """,
            '{job=~".+"} |= `fieldB=valueBvalueB` or `fieldC=valueC` | logfmt | '
            "fieldA=`valueA` and fieldB=`valueBvalueB` or fieldC=`valueC`",
            id="longest_candidate_of_and_branch",
        ),
        pytest.param(
            """
                sel1:
                    fieldA: [valueA, valueB]
                sel2:
                    fieldB: valueC
                condition: sel1 or sel2
            """,
            '{job=~".+"} |= `fieldA=valueA` or `fieldA=valueB` or `fieldB=valueC` | logfmt | '
            "fieldA=`valueA` or fieldA=`valueB` or fieldB=`valueC`",
            id="nested_or_is_flattened",
        ),
    ],
)
def test_loki_lf_or_alternatives(loki_backend: LogQLBackend, detection: str, expected: str):
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
{detection}
            """
    assert loki_backend.convert(SigmaCollection.from_yaml(yaml)) == [expected]


# If any branch cannot be turned into a line filter, the OR must not be filtered at all, as
# a line only matching that branch would be dropped
@pytest.mark.parametrize(
    ("detection", "expected"),
    [
        pytest.param(
            """
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: sel1 or not sel2
            """,
            '{job=~".+"} | logfmt | fieldA=`valueA` or fieldB!=`valueB`',
            id="negated_branch",
        ),
        pytest.param(
            """
                sel1:
                    fieldA|re: 'val+ue'
                sel2:
                    fieldB|cidr: 10.0.0.0/8
                condition: sel1 or sel2
            """,
            '{job=~".+"} | logfmt | fieldA=~`val+ue` or fieldB=ip("10.0.0.0/8")',
            id="regex_and_cidr",
        ),
    ],
)
def test_loki_lf_or_no_alternatives(loki_backend: LogQLBackend, detection: str, expected: str):
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
{detection}
            """
    assert loki_backend.convert(SigmaCollection.from_yaml(yaml)) == [expected]


# Too many alternatives would duplicate most of the query, so the longest common substring
# is used instead
@pytest.mark.parametrize(("count", "or_filter"), [(10, True), (11, False)])
def test_loki_lf_or_too_many_alternatives(loki_backend: LogQLBackend, count: int, or_filter: bool):
    values = [f"value{i:02d}" for i in range(count)]
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: [{", ".join(values)}]
                condition: sel
            """
    test = loki_backend.convert(SigmaCollection.from_yaml(yaml))
    expected = " or ".join(f"`fieldA={v}`" for v in values) if or_filter else "`fieldA=value`"
    assert test == [
        f'{{job=~".+"}} |= {expected} | logfmt | ' + " or ".join(f"fieldA=`{v}`" for v in values)
    ]


# Outside of logfmt, no field name is included in the filter, so the alternatives may have no
# common substring at all, in which case no line filter can be introduced
def test_loki_lf_or_too_many_alternatives_no_common_substring(loki_backend: LogQLBackend):
    values = [chr(ord("a") + i) * 4 for i in range(11)]
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: windows
            detection:
                sel:
                    fieldA: [{", ".join(values)}]
                condition: sel
            """
    assert loki_backend.convert(SigmaCollection.from_yaml(yaml)) == [
        '{job=~"eventlog|winlog|windows|fluentbit.*"} | json | '
        + " or ".join(f"fieldA=`{v}`" for v in values)
    ]


# The length limit applies to the rendered filter, so quoting and the `or` separators count
@pytest.mark.parametrize(("length", "or_filter"), [(80, True), (90, False)])
def test_loki_lf_or_rendered_length(loki_backend: LogQLBackend, length: int, or_filter: bool):
    values = [f"{'x' * length}{i}" for i in range(10)]
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: [{", ".join(values)}]
                condition: sel
            """
    expected = (
        " or ".join(f"`fieldA={v}`" for v in values) if or_filter else f"`fieldA={'x' * length}`"
    )
    assert loki_backend.convert(SigmaCollection.from_yaml(yaml)) == [
        f'{{job=~".+"}} |= {expected} | logfmt | ' + " or ".join(f"fieldA=`{v}`" for v in values)
    ]


# Likewise, long alternatives would bloat the query
def test_loki_lf_or_too_long_alternatives(loki_backend: LogQLBackend):
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: [value{"A" * 500}, value{"B" * 500}]
                condition: sel
            """
    test = loki_backend.convert(SigmaCollection.from_yaml(yaml))
    assert test == [
        (
            '{job=~".+"} |= `fieldA=value` | logfmt | '
            f"fieldA=`value{'A' * 500}` or fieldA=`value{'B' * 500}`"
        )
    ]


# Leading and trailing wildcards are implicit in line filters, so they are not inferred
@pytest.mark.parametrize(
    ("field_expr", "expected"),
    [
        pytest.param(
            "fieldA|contains: valueA",
            '{job=~".+"} |~ `(?i)valueA` | logfmt | fieldA=~`(?i).*valueA.*`',
            id="contains",
        ),
        pytest.param(
            "fieldA|re: '^.*valueA.*$'",
            '{job=~".+"} |~ `valueA` | logfmt | fieldA=~`^.*valueA.*$`',
            id="anchored_regex",
        ),
        pytest.param(
            "fieldA|re: '.*'",
            '{job=~".+"} | logfmt | fieldA=~`.*`',
            id="only_wildcard",
        ),
        pytest.param(
            "fieldA|re: '^.*$'",
            '{job=~".+"} | logfmt | fieldA=~`^.*$`',
            id="anchored_only_wildcard",
        ),
    ],
)
def test_loki_lf_strips_implicit_wildcards(
    loki_backend: LogQLBackend, field_expr: str, expected: str
):
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    {field_expr}
                condition: sel
            """
    assert loki_backend.convert(SigmaCollection.from_yaml(yaml)) == [expected]


# Regular expression flags (e.g., |re|i) must be retained by line filters, otherwise they
# would be stricter than the query they accompany, and drop valid hits
@pytest.mark.parametrize(
    ("detection", "expected"),
    [
        pytest.param(
            """
                sel:
                    fieldA|re|i: Foo
                condition: sel
            """,
            '{job=~".+"} |~ `(?i)Foo` | logfmt | fieldA=~`(?i)Foo`',
            id="single",
        ),
        pytest.param(
            """
                sel:
                    fieldA|re|i|s: Foo
                condition: sel
            """,
            '{job=~".+"} |~ `(?is)Foo` | logfmt | fieldA=~`(?is)Foo`',
            id="multiple_flags",
        ),
        pytest.param(
            """
                sel:
                    fieldA|re|i: .*Foo.*
                condition: sel
            """,
            '{job=~".+"} |~ `(?i)Foo` | logfmt | fieldA=~`(?i).*Foo.*`',
            id="with_wildcards",
        ),
        pytest.param(
            """
                sel:
                    fieldA|re|i: FooBar
                    fieldB: x
                condition: sel
            """,
            '{job=~".+"} |~ `(?i)FooBar` | logfmt | fieldA=~`(?i)FooBar` and fieldB=`x`',
            id="and",
        ),
        pytest.param(
            """
                sel1:
                    fieldA: x
                sel2:
                    fieldB|re|i: Foo
                condition: 1 of sel*
            """,
            '{job=~".+"} |~ `fieldA=x` or `(?i)Foo` | logfmt | fieldA=`x` or fieldB=~`(?i)Foo`',
            id="or",
        ),
    ],
)
def test_loki_lf_regex_flags(loki_backend: LogQLBackend, detection: str, expected: str):
    yaml = f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
{detection}
            """
    assert loki_backend.convert(SigmaCollection.from_yaml(yaml)) == [expected]


# A negative line filter drops every line containing the pattern *anywhere*, not just
# those where the negated field matches it, so it can hide valid hits (e.g. a value
# an attacker placed in a different field, or `fieldA=valueAB` for `fieldA != valueA`).
# Negated conditions must therefore never be lifted into a line filter, whatever the
# value type, modifier or case mode.
@pytest.mark.parametrize("case_sensitive", [True, False])
@pytest.mark.parametrize(
    "field_expr",
    [
        "fieldA: value",
        "fieldA|cased: value",
        "fieldA: 5",
        "fieldA: null",
        "fieldA: value?A",
        "fieldA|contains: value",
        "fieldA|startswith: value",
        "fieldA|endswith: value",
        "fieldA|endswith: ['value', 'other']",
        "fieldA|re: 'val.e'",
        "fieldA|cidr: 192.168.0.0/16",
    ],
)
def test_loki_lf_negated_condition_never_adds_negative_line_filter(
    case_sensitive: bool, field_expr: str
):
    backend = LogQLBackend(add_line_filters=True, case_sensitive=case_sensitive)
    query = backend.convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    m: x
                filter:
                    {field_expr}
                condition: sel and not filter
        """
        )
    )[0]
    pre_parser = query.split("| logfmt")[0]
    assert "!~" not in pre_parser
    assert "!=" not in pre_parser
    # The field-level exclusion must still be applied after parsing
    assert "fieldA!" in query
