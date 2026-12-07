import pytest
from sigma.conversion.state import ConversionState

from sigma.backends.loki.deferred import (
    LogQLDeferredLineFilterOrExpression,
    LogQLDeferredUnboundCIDRExpression,
    LogQLDeferredUnboundRegexpExpression,
    LogQLDeferredUnboundStrExpression,
)


@pytest.fixture
def state() -> ConversionState:
    return ConversionState()


def test_line_filter_or_expression(state: ConversionState):
    expr = LogQLDeferredLineFilterOrExpression(state, ["`valueA`", "`valueB`"])
    assert expr.finalize_expression() == "|= `valueA` or `valueB`"


def test_line_filter_or_expression_regex(state: ConversionState):
    expr = LogQLDeferredLineFilterOrExpression(state, ["`valueA`", "`valueB.+`"], "|~")
    assert expr.finalize_expression() == "|~ `valueA` or `valueB.+`"


@pytest.mark.parametrize(
    ("op", "negated"), [("|=", "!="), ("!=", "|="), ("|~", "!~"), ("!~", "|~")]
)
def test_line_filter_or_expression_negate(state: ConversionState, op: str, negated: str):
    # Negating an OR gives lines that match none of the alternatives, e.g.,
    # `!= `a` or `b`` excludes lines containing either
    expr = LogQLDeferredLineFilterOrExpression(state, ["`valueA`", "`valueB`"], op).negate()
    assert expr.finalize_expression() == f"{negated} `valueA` or `valueB`"


def test_unbound_str_expression_negate(state: ConversionState):
    expr = LogQLDeferredUnboundStrExpression(state, "`value`").negate()
    assert expr.finalize_expression() == "!= `value`"


def test_unbound_cidr_expression_negate(state: ConversionState):
    expr = LogQLDeferredUnboundCIDRExpression(state, "10.0.0.0/8").negate()
    assert expr.finalize_expression() == '!= ip("10.0.0.0/8")'


@pytest.mark.parametrize(
    ("regexp", "quoted"),
    [("val+ue", "`val+ue`"), ('val`ue\\"', '"val`ue\\\\\\""')],
)
def test_unbound_regexp_expression_negate(state: ConversionState, regexp: str, quoted: str):
    expr = LogQLDeferredUnboundRegexpExpression(state, regexp).negate()
    assert expr.finalize_expression() == f"!~ {quoted}"
