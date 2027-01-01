import copy
import math
import re
from collections import deque
from collections.abc import Callable, Sequence
from difflib import SequenceMatcher
from enum import Enum, auto
from re import Pattern
from typing import (
    Any,
    ClassVar,
    NamedTuple,
)
from warnings import warn

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionIdentifier,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionType,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.correlations import (
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationTypeLiteral,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaConversionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
)
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SigmaTimestampPart,
    TimestampPart,
)
from yaml import dump

from sigma.backends.loki.deferred import (
    LogQLDeferredLabelFilterExpression,
    LogQLDeferredLabelFormatExpression,
    LogQLDeferredLineFilterOrExpression,
    LogQLDeferredOrUnboundExpression,
    LogQLDeferredType,
    LogQLDeferredUnboundCIDRExpression,
    LogQLDeferredUnboundRegexpExpression,
    LogQLDeferredUnboundStrExpression,
)
from sigma.pipelines.loki import LokiCustomAttributes
from sigma.shared import (
    convert_str_to_re,
    escape_and_quote_re,
    quote_string_value,
    sanitize_label_key,
    strip_implicit_wildcards,
)

Conditions = (
    ConditionIdentifier
    | ConditionItem
    | ConditionFieldEqualsValueExpression
    | ConditionValueExpression
    | None
)


class LogQLLogParser(Enum):  # would be a little nicer as a StrEnum, requires Python 3.11
    """The different log parsers available in LogQL.

    See: https://grafana.com/docs/loki/latest/logql/log_queries/#parser-expression"""

    JSON = "json"
    LOGFMT = "logfmt"
    PATTERN = "pattern"
    REGEXP = "regexp"
    UNPACK = "unpack"

    def __str__(self):
        return self.value


class LogQLLineFilterInfo(NamedTuple):
    value: str
    negated: bool
    deftype: auto
    # Only set when deftype is LogQLDeferredType.OR: the (flattened) candidates that
    # are OR'd together, any one of which could be present in a matching log line
    alternatives: tuple["LogQLLineFilterInfo", ...] = ()


# Limits on the OR'd alternatives that are introduced as a single line filter, which
# duplicate values already in the query. Beyond these, the inferred filter would bloat the
# query (Loki limits query length, see the partitioning below), so we fall back to the
# (shorter, but less selective) longest common substring of the alternatives
MAX_LINE_FILTER_ALTERNATIVES = 10
MAX_LINE_FILTER_ALTERNATIVES_LENGTH = 1000


class LogQLBackend(TextQueryBackend):
    """Loki LogQL query backend. Generates LogQL queries as described in the Loki documentation:

    https://grafana.com/docs/loki/latest/logql/log_queries/"""

    # The backend generates grouping if required
    name: ClassVar[str] = "Grafana Loki"
    identifier: ClassVar[str] = "loki"
    formats: ClassVar[dict[str, str]] = {
        "default": "Plain Loki queries",
        "ruler": "Loki 'ruler' output format for generating alerts",
        "grafana_alerting": "Grafana Alerting provisioning YAML format",
    }
    requires_pipeline: ClassVar[bool] = False

    # Operator precedence: tuple of Condition{AND,OR} in order of precedence.
    # LogQL lacks a NOT operator - is replicated by applying De Morgan's laws instead
    # mypy type: ignore required as the annotation on precedence requires 3 ConditionItems
    precedence: ClassVar[tuple[ConditionItem, ConditionItem]] = (
        ConditionAND,
        ConditionOR,
    )  # type: ignore[assignment]
    # Expression for precedence override grouping as format string with {expr} placeholder
    group_expression: ClassVar[str] = "({expr})"

    # Generated query tokens
    token_separator: str = " "  # separator inserted between all boolean operators
    or_token: ClassVar[str] = "or"
    and_token: ClassVar[str] = "and"

    # Rather than picking between "s and `s, defaulting to `s
    str_quote: ClassVar[str] = "`"
    escape_char: ClassVar[str] = "\\"
    add_escaped: ClassVar[str] = "\\"
    filter_chars: ClassVar[str] = ""

    field_replace_pattern: ClassVar[Pattern] = re.compile("[^a-zA-Z0-9_:]+")
    anchor_replace_pattern: ClassVar[Pattern] = re.compile(
        "^(?P<ext>\\(\\?[^)]\\))?(?P<start>\\^)?(?P<body>.*?)(?P<end>\\$)?$"
    )

    current_templates: ClassVar[bool | None] = None
    # Leave this to be set by the below function
    eq_token: ClassVar[str]
    field_null_expression: ClassVar[str]
    re_expression: ClassVar[str]
    re_flag_prefix: bool = True
    cidr_expression: ClassVar[str]
    compare_op_expression: ClassVar[str]
    compare_operators: ClassVar[dict[CompareOperators, str]]
    case_sensitive_match_expression: ClassVar[str]
    field_exists_expression: ClassVar[str]
    field_not_exists_expression: ClassVar[str]

    @staticmethod
    def set_expression_templates(negated: bool) -> None:
        """When converting field expressions, the TextBackend class uses the below
        variables to format the rule. As LogQL applies negation directly via
        expressions, we need to dynamically update these depending on whether the
        expression was negated or not."""
        if negated == LogQLBackend.current_templates:
            return  # nothing to do!

        # Set the expression templates regardless of the negation state
        LogQLBackend.compare_op_expression = "{field}{operator}{value}"

        if negated:
            LogQLBackend.eq_token = "!="
            LogQLBackend.field_null_expression = "{field}!=``"
            LogQLBackend.re_expression = "{field}!~{regex}"
            LogQLBackend.cidr_expression = '{field}!=ip("{value}")'
            LogQLBackend.compare_operators = {
                SigmaCompareExpression.CompareOperators.LT: ">=",
                SigmaCompareExpression.CompareOperators.LTE: ">",
                SigmaCompareExpression.CompareOperators.GT: "<=",
                SigmaCompareExpression.CompareOperators.GTE: "<",
            }
            LogQLBackend.case_sensitive_match_expression = "{field}!={value}"
            LogQLBackend.field_exists_expression = '{field}=""'
            LogQLBackend.field_not_exists_expression = '{field}!=""'
        else:
            LogQLBackend.eq_token = "="
            LogQLBackend.field_null_expression = "{field}=``"
            LogQLBackend.re_expression = "{field}=~{regex}"
            LogQLBackend.cidr_expression = '{field}=ip("{value}")'
            LogQLBackend.compare_operators = {
                SigmaCompareExpression.CompareOperators.LT: "<",
                SigmaCompareExpression.CompareOperators.LTE: "<=",
                SigmaCompareExpression.CompareOperators.GT: ">",
                SigmaCompareExpression.CompareOperators.GTE: ">=",
            }
            LogQLBackend.case_sensitive_match_expression = "{field}={value}"
            LogQLBackend.field_exists_expression = '{field}!=""'
            LogQLBackend.field_not_exists_expression = '{field}=""'

        # Cache the state of these variables, so we don't keep setting them needlessly
        LogQLBackend.current_templates = negated

    # LogQL does not support wildcards, but we convert them to regular expressions
    # Character used as multi-character wildcard (replaced with .*)
    wildcard_multi: ClassVar[str] = "*"
    # Character used as single-character wildcard (replaced with .)
    wildcard_single: ClassVar[str] = "?"

    # Regular expressions
    re_escape_char: ClassVar[str] = "\\"
    # mypy type: ignore required due to incorrect typing on TextQueryBackend
    re_escape: ClassVar[tuple[str]] = ()  # type: ignore[assignment]

    unbound_value_str_expression: ClassVar[str] = "{value}"
    unbound_value_num_expression: ClassVar[str] = "{value}"
    unbound_value_re_expression: ClassVar[str] = "{value}"
    unbound_value_cidr_expression: ClassVar[str] = '|= ip("{value}")'

    deferred_start: ClassVar[str] = ""
    deferred_separator: ClassVar[str] = " "
    deferred_only_query: ClassVar[str] = ""

    # Correlation rule support
    correlation_methods: ClassVar[dict[str, str]] = {
        "default": "Use LogQL metric queries to correlate events"
    }
    event_count_correlation_query: ClassVar[dict[str, str]] = {
        "default": "{aggregate} {condition}",
    }
    value_count_correlation_query: ClassVar[dict[str, str]] = {
        "default": "{aggregate} {condition}",
    }
    value_sum_correlation_query: ClassVar[dict[str, str]] = {
        "default": "{aggregate} {condition}",
    }
    value_avg_correlation_query: ClassVar[dict[str, str]] = {
        "default": "{aggregate} {condition}",
    }
    value_median_correlation_query: ClassVar[dict[str, str]] = {
        "default": "{aggregate} {condition}",
    }
    value_percentile_correlation_query: ClassVar[dict[str, str]] = {
        "default": "{aggregate} {condition}",
    }
    correlation_search_single_rule_expression = "{query}"
    event_count_aggregation_expression: ClassVar[dict[str, str]] = {
        "default": "sum{groupby}({range_vector_function}({search} [{timespan}]))",
    }
    # Note: here groupby includes field appended to the end, due to the overriden implementation of
    #       convert_correlation_aggregation_from_template
    value_count_aggregation_expression: ClassVar[dict[str, str]] = {
        "default": "count without ({field}) (sum{groupby}({range_vector_function}({search} [{timespan}])))",
    }
    # value_sum uses sum_over_time, which (unlike avg_over_time/quantile_over_time) does not
    # support a by/without grouping clause of its own, so grouping is done via an outer sum()
    value_sum_aggregation_expression: ClassVar[dict[str, str]] = {
        "default": "sum{groupby}({range_vector_function}({search} | unwrap {field} [{timespan}]))",
    }
    # avg_over_time and quantile_over_time support grouping directly, which (unlike wrapping in
    # an outer aggregation operator) correctly aggregates over the raw unwrapped values rather
    # than over per-stream averages/quantiles
    value_avg_aggregation_expression: ClassVar[dict[str, str]] = {
        "default": "{range_vector_function}({search} | unwrap {field} [{timespan}]){groupby}",
    }
    value_median_aggregation_expression: ClassVar[dict[str, str]] = {
        "default": "{range_vector_function}({percentile}, {search} | unwrap {field} [{timespan}]){groupby}",
    }
    value_percentile_aggregation_expression: ClassVar[dict[str, str]] = {
        "default": "{range_vector_function}({percentile}, {search} | unwrap {field} [{timespan}]){groupby}",
    }
    # Loki supports all the default time span specifiers (s, m, h, d) defined for correlation rules
    timespan_mapping: ClassVar[dict[str, str]] = {}
    groupby_expression: ClassVar[dict[str, str]] = {
        "default": " by ({fields}) ",
    }
    groupby_field_expression: ClassVar[dict[str, str]] = {
        "default": "{field}",
    }
    groupby_field_expression_joiner: ClassVar[dict[str, str]] = {
        "default": ", ",
    }
    event_count_condition_expression: ClassVar[dict[str, str]] = {
        "default": "{op} {count}",
    }
    value_count_condition_expression: ClassVar[dict[str, str]] = {
        "default": "{op} {count}",
    }
    value_sum_condition_expression: ClassVar[dict[str, str]] = {
        "default": "{op} {count}",
    }
    value_avg_condition_expression: ClassVar[dict[str, str]] = {
        "default": "{op} {count}",
    }
    value_median_condition_expression: ClassVar[dict[str, str]] = {
        "default": "{op} {count}",
    }
    value_percentile_condition_expression: ClassVar[dict[str, str]] = {
        "default": "{op} {count}",
    }
    # Taken from https://pkg.go.dev/time#pkg-constants
    timestamp_part_mapping: ClassVar[dict[TimestampPart, str]] = {
        TimestampPart.MINUTE: "04",
        TimestampPart.HOUR: "15",
        TimestampPart.DAY: "02",
        TimestampPart.MONTH: "01",
        TimestampPart.YEAR: "2006",
    }

    # Loki-specific functionality
    add_line_filters: bool = False
    case_sensitive: bool = False

    # Grafana Alerting options
    grafana_datasource_uid: str = "loki"
    grafana_folder: str = "sigma"
    grafana_org_id: int = 1
    grafana_interval: str = "1m"
    grafana_contact_point: str = "default"
    loki_group_by_field: str = ""

    # Field Ref Match Tracker
    label_tracker: int = 0

    def __init__(
        self,
        processing_pipeline: ProcessingPipeline | None = None,
        collect_errors: bool = False,
        add_line_filters: bool | str = False,
        case_sensitive: bool | str = False,
        grafana_datasource_uid: str = "loki",
        grafana_folder: str = "sigma",
        grafana_org_id: int | str = 1,
        grafana_interval: str = "1m",
        grafana_contact_point: str = "default",
        loki_group_by_field: str = "",
    ):
        super().__init__(processing_pipeline, collect_errors)
        # mypy type: ignore required due to incorrect typing on Backend
        self.last_processing_pipeline: ProcessingPipeline | None = processing_pipeline  # type: ignore[assignment]

        if isinstance(add_line_filters, bool):
            self.add_line_filters = add_line_filters
        else:
            self.add_line_filters = add_line_filters.lower() == "true"
        if isinstance(case_sensitive, bool):
            self.case_sensitive = case_sensitive
        else:
            self.case_sensitive = case_sensitive.lower() == "true"

        # Grafana Alerting options
        self.grafana_datasource_uid = grafana_datasource_uid
        self.grafana_folder = grafana_folder
        self.grafana_org_id = (
            int(grafana_org_id) if isinstance(grafana_org_id, str) else grafana_org_id
        )
        self.grafana_interval = grafana_interval
        self.grafana_contact_point = grafana_contact_point
        self.loki_group_by_field = loki_group_by_field

        # Queries as produced before applying the output format, for use by correlation rules
        self._embedded_query: str = ""
        self._embedded_queries: list[str | DeferredQueryExpression] = []

    # Loki-specific functions

    def select_log_parser(self, rule: SigmaRule) -> str | LogQLLogParser:
        """Select a relevant log parser based on common approaches to ingesting data into Loki.
        Currently defaults to logfmt, but will use the json parser for Windows, Azure and Zeek
        signatures."""
        if LokiCustomAttributes.PARSER.value in rule.custom_attributes:
            return rule.custom_attributes[LokiCustomAttributes.PARSER.value]
        # TODO: this currently supports two commonly used formats -
        # more advanced parser formats would be required/more efficient for other sources
        if rule.logsource.product in ("windows", "azure", "zeek"):
            # Most Windows log data comes from EventLog, and both Promtail and FluentD
            # exporters produce JSON output for Loki.
            # Azure log data also arrives in Loki in JSON format, via the Logstash exporter
            # - Note: if you are using the Azure data source in Grafana, the query language
            # is Kusto QL
            # Zeek's default log file format (TSV) is not clearly supported by promtail/loki - but
            # fortunately Zeek also offers a JSON format alternative.
            # See:
            #  - https://grafana.com/docs/loki/latest/clients/promtail/scraping/#windows-event-log
            #  - https://blog.e-mundo.de/post/painless-and-secure-windows-event-log-delivery-with-fluent-bit-loki-and-grafana/
            #  - https://www.elastic.co/guide/en/logstash/current/plugins-inputs-azure_event_hubs.html
            #  - https://docs.zeek.org/en/master/log-formats.html#zeek-json-format-logs
            return LogQLLogParser.JSON
        # default to logfmt - relevant for auditd, and many other applications
        return LogQLLogParser.LOGFMT

    def select_log_stream(self, rule: SigmaRule) -> str:
        """Select a logstream based on the logsource information included within a rule and
        following the assumptions described in select_log_parser."""
        if LokiCustomAttributes.LOGSOURCE_SELECTION.value in rule.custom_attributes:
            return rule.custom_attributes[LokiCustomAttributes.LOGSOURCE_SELECTION.value]
        logsource = rule.logsource
        if logsource.product == "windows":
            return '{job=~"eventlog|winlog|windows|fluentbit.*"}'
        if logsource.product == "azure":
            return '{job="logstash"}'
        # By default, bring back all log streams
        return '{job=~".+"}'

    def partition_rule(self, condition: Conditions, partitions: int) -> list[Conditions]:
        """Given a rule that is (probably) going to generate a query that is longer
        than the maximum query length for LogQL, break it into smaller conditions, by
        identifying the highest level OR in the parse tree and equally dividing its
        arguments between copies of the same rule.

        Notes:
            This code makes a number of assumptions about a rule:
             - a rule contains at least one OR (warning if one can't be found)
             - all arguments of the top-OR are same length (likely a bad assumption!)
             - if we had multiple parsed_conditions, they each need processing
               separately
        """
        new_conditions: list[Conditions] = []
        for part_ind in range(partitions):
            condition_copy = copy.deepcopy(condition)
            # Find the top-OR and partition it
            found_or = False
            conditions = deque[Conditions]()
            conditions.append(condition_copy)
            while conditions:
                # breadth-first search the parse tree to find the highest OR
                cond = conditions.popleft()
                if isinstance(cond, ConditionOR):
                    arg_count = len(cond.args)
                    # If we need more partitions than arguments to the top OR, try with
                    # just that many
                    if arg_count < partitions:
                        warn(
                            f"Too few arguments to highest OR, reducing partition "
                            f"count to {arg_count}",
                        )
                        return self.partition_rule(condition, arg_count)
                    start = part_ind * int(arg_count / partitions)
                    end = (part_ind + 1) * int(arg_count / partitions)
                    cond.args = cond.args[start:end]
                    found_or = True
                    break
                if isinstance(cond, ConditionItem):
                    for arg in cond.args:
                        conditions.append(arg)
            if not found_or:
                # No OR statement within the large query, so probably no way of
                # dividing query
                warn(
                    "Cannot partition a rule that exceeds query length limits due to lack of ORs",
                )
                return [condition]
            new_conditions.append(condition_copy)
        return new_conditions

    def convert_field_expression_to_line_filter(
        self,
        expr: ConditionFieldEqualsValueExpression,
        log_parser: str | LogQLLogParser,
    ) -> LogQLLineFilterInfo | None:
        """Given a field expression, attempt to convert it into a valid line filter
        that can be added to a query to improve its performance without reducing the
        number of results that will be produced by that query. Returns None if no such
        filter can be created."""
        # Never introduce a negated line filter. It would drop every line containing
        # the pattern *anywhere* (not just where this field matches it), which can
        # exclude valid hits: the field name and anchors are lost for regexes/CIDRs,
        # and even a logfmt `field=value` is a prefix match that also hides
        # `field=value2` (and `field=` hides every line that sets the field at all).
        if getattr(expr, "negated", False):
            return None
        if log_parser is LogQLLogParser.LOGFMT and isinstance(
            expr.value, (SigmaString, SigmaNumber, SigmaBool, SigmaNull)
        ):
            value = "" if isinstance(expr.value, SigmaNull) else str(expr.value)
            return LogQLLineFilterInfo(
                value=f"{expr.field}={value}",
                negated=False,
                deftype=LogQLDeferredType.STR,
            )
        elif isinstance(expr.value, (SigmaString, SigmaNumber, SigmaBool)):
            return LogQLLineFilterInfo(
                value=str(expr.value),
                negated=False,
                deftype=LogQLDeferredType.STR,
            )
        elif isinstance(expr.value, SigmaRegularExpression):
            # Could include field name if entries are logfmt and doesn't start with wildcard
            regexp = str(expr.value.regexp)
            anchors = LogQLBackend.anchor_replace_pattern.match(str(expr.value.regexp))
            if (
                anchors
                and anchors.group("body")
                and (anchors.group("start") or anchors.group("end"))
            ):
                regexp = (anchors.group("ext") if anchors.group("ext") else "") + anchors.group(
                    "body"
                )
            # Flags (e.g., from |re|i) are not part of the pattern, but the filter must
            # respect them, otherwise it may be stricter than the query it accompanies
            flags = SigmaRegularExpression("", flags=expr.value.flags).escape(flag_prefix=True)
            if flags and not regexp.startswith(flags):
                regexp = flags + regexp
            # Leading and trailing wildcards are implicit in a line filter, so if nothing
            # else remains, the filter would match every line and is of no use. The
            # wildcards are only stripped when the filter is generated, so that they
            # do not change which candidate is selected.
            if not strip_implicit_wildcards(regexp):
                return None
            return LogQLLineFilterInfo(
                value=regexp,
                negated=False,
                deftype=LogQLDeferredType.REGEXP,
            )
        elif isinstance(expr.value, SigmaCIDRExpression):
            # Could include field name if entries are logfmt
            return LogQLLineFilterInfo(
                value=expr.value.cidr,
                negated=False,
                deftype=LogQLDeferredType.CIDR,
            )
        else:
            # Can't necessarily assume the field will appear in the log file for an
            # arbitary log format
            return None

    def find_longest_common_string_line_filter(
        self,
        candidates: Sequence[LogQLLineFilterInfo | None],
        log_parser: str | LogQLLogParser,
    ) -> LogQLLineFilterInfo | None:
        """Finds the longest line filter that will match all of the candidate line
        filters provided, using difflib's SequenceMatcher to find the relevant
        string. All candidate values cannot be None, must not be negated, and must be
        string values."""
        # If, for *any* of the candidates, no valid line filter was generated, they are
        # negated, or they are not strings, we cannot ensure that the generated filter
        # will necessarily catch all arguments and we must return no filter
        any_issues = any(
            (
                cand is None
                or getattr(cand, "negated", False)
                or cand.deftype is not LogQLDeferredType.STR
            )
            for cand in candidates
        )
        if any_issues:
            return None
        matcher = None
        match = None
        value: str | None = None
        # Finding the longest common substring of a list of strings, by repeatedly
        # calling SequenceMatcher's find_longest_match. The 1st candidate is cached
        # in the 2nd sequence (b), then following candidates are set as the 1st
        # sequence (a). The longest match between a and b is then found, each time
        # reducing the search region of b based on the previous match.
        # See: https://docs.python.org/3/library/difflib.html#difflib.SequenceMatcher
        for cand in candidates:
            if cand is None:
                return None  # prior check should have caught this, but double checking
            if matcher is None or value is None:
                # First iteration: initialise sequence matcher with the first
                # candidate as sequence 2
                value = cand.value
                matcher = SequenceMatcher(None, b=value)
            else:
                # Subsequent iterations: use the current candidate as sequence 1
                matcher.set_seq1(cand.value)
                # If we've previously found a match, only use the current matched
                # region in b for this search, otherwise use the whole string
                blo = match.b if match else 0
                bhi = match.b + match.size if match else len(value)
                match = matcher.find_longest_match(0, len(cand.value), blo, bhi)
                # If the current match length is 0, there was no common substring
                # between all of the candidates found using this greedy strategy
                if match.size == 0:
                    return None
        if matcher and match and value:
            start = match.b
            end = match.b + match.size
            return LogQLLineFilterInfo(
                value=value[start:end],
                negated=False,
                deftype=LogQLDeferredType.STR,
            )
        # Only reachable with a single candidate, which callers no longer pass
        return None  # pragma: no cover

    @staticmethod
    def line_filter_length(cand: LogQLLineFilterInfo) -> int:
        """The length of a candidate line filter, used as a proxy for how selective it
        is. An OR is only as selective as its shortest alternative."""
        if cand.deftype is LogQLDeferredType.OR:
            return min(len(alt.value) for alt in cand.alternatives)
        return len(cand.value)

    def combine_or_line_filters(
        self,
        candidates: list[LogQLLineFilterInfo | None],
        log_parser: str | LogQLLogParser,
    ) -> LogQLLineFilterInfo | None:
        """Combine the candidate line filters of an OR into a single candidate. If, for
        *any* of the candidates, no valid line filter was generated, or it is negated, we
        cannot ensure that the generated filter will catch every branch of the OR, and
        must return no filter. Otherwise, each branch contributes an alternative to a
        Loki `or` line filter, i.e., `|= `valueA` or `valueB``."""
        alternatives: list[LogQLLineFilterInfo] = []
        for cand in candidates:
            if cand is None or cand.negated:
                return None
            # ORs nested in ORs (or ANDs) are flattened into the same list
            for alt in cand.alternatives if cand.deftype is LogQLDeferredType.OR else (cand,):
                if alt not in alternatives:
                    alternatives.append(alt)
        types = {alt.deftype for alt in alternatives}
        # Every alternative shares the operator, which cannot be both a regular
        # expression match (|~) and an IP match (|=)
        if LogQLDeferredType.REGEXP in types and LogQLDeferredType.CIDR in types:
            return None
        if len(alternatives) <= 1:
            return alternatives[0] if alternatives else None
        # The length is that of the rendered filter, as quoting, escaping and the `or`
        # separators all add to the length of the query
        _, values = self.render_or_line_filter(alternatives)
        if (
            len(alternatives) <= MAX_LINE_FILTER_ALTERNATIVES
            and sum(len(value) + len(" or ") for value in values)
            <= MAX_LINE_FILTER_ALTERNATIVES_LENGTH
        ):
            return LogQLLineFilterInfo(
                value="",
                negated=False,
                deftype=LogQLDeferredType.OR,
                alternatives=tuple(alternatives),
            )
        # Too many (or too long) alternatives: the longest common substring of all of them is
        # permissible as a line filter, as every alternative must contain at least it
        return self.find_longest_common_string_line_filter(alternatives, log_parser)

    @staticmethod
    def render_or_line_filter(
        alternatives: tuple[LogQLLineFilterInfo, ...] | list[LogQLLineFilterInfo],
    ) -> tuple[str, list[str]]:
        """Render the alternatives of an OR'd candidate as a line filter operator and the
        list of quoted values that are OR'd together."""
        if any(alt.deftype is LogQLDeferredType.REGEXP for alt in alternatives):
            # Regular expression match: strings need escaping to be treated literally
            return "|~", [
                escape_and_quote_re(
                    SigmaRegularExpression(
                        strip_implicit_wildcards(alt.value)
                        if alt.deftype is LogQLDeferredType.REGEXP
                        else re.escape(alt.value)
                    )
                )
                for alt in alternatives
            ]
        return "|=", [
            (
                f'ip("{alt.value}")'
                if alt.deftype is LogQLDeferredType.CIDR
                else quote_string_value(SigmaString(alt.value))
            )
            for alt in alternatives
        ]

    def build_or_line_filter(
        self, alternatives: tuple[LogQLLineFilterInfo, ...], state: ConversionState
    ) -> DeferredQueryExpression:
        """Convert the alternatives of an OR'd candidate into a deferred line filter."""
        op, values = self.render_or_line_filter(alternatives)
        return LogQLDeferredLineFilterOrExpression(state, values, op)

    def generate_candidate_line_filter(
        self, cond: Conditions, log_parser: str | LogQLLogParser
    ) -> LogQLLineFilterInfo | None:
        """Given a condition, attempt to find the longest string in queries that could
        be used as line filters, which should improve the overall performance of the
        generated Loki queries."""
        if isinstance(cond, ConditionFieldEqualsValueExpression):
            return self.convert_field_expression_to_line_filter(cond, log_parser)
        # AND clauses: any of the values could be true - so pick the longest one
        if isinstance(cond, ConditionAND):
            candidates = [self.generate_candidate_line_filter(arg, log_parser) for arg in cond.args]
            longest = None
            for cand in candidates:
                if cand and (
                    longest is None
                    or self.line_filter_length(cand) > self.line_filter_length(longest)
                ):
                    longest = cand
            return longest
        # OR clauses: any one of the values could be present, so we need a line filter
        # that allows each of them
        elif isinstance(cond, ConditionOR):
            candidates = [self.generate_candidate_line_filter(arg, log_parser) for arg in cond.args]
            return self.combine_or_line_filters(candidates, log_parser)
        else:  # pragma: no cover
            # The above should cover all existing Sigma classes, but just in case...
            # (Helpful for spotting ConditionNOTs that somehow got through)
            raise SigmaError(f"Unhandled type by Loki backend: {cond.__class__.__name__!s}")

    def update_parsed_conditions(self, condition: Conditions, negated: bool = False) -> Conditions:
        """Do a depth-first recursive search of the parsed items and update conditions
        to meet LogQL's structural requirements:

        - LogQL does not support wildcards in strings, so we convert them instead to
          regular expressions
        - LogQL does case sensitive searches by default, but Sigma strings are case
          insensitive, so to be fully spec compliant, we have to convert them into
          regular expressions with a leading (?i) flag
          - to enforce case_sensitive matching, rather than the Sigma default, set
            case_sensitive to True
        - LogQL does not support NOT operators, so we use De Morgan's law to push the
          negation down the tree (flipping ANDs and ORs and swapping operators, i.e.,
          = becomes !=, etc.)
        """
        if not condition:
            return condition
        if isinstance(
            condition,
            (ConditionFieldEqualsValueExpression, ConditionValueExpression),
        ) and (
            isinstance(condition.value, SigmaString)
            and (not self.case_sensitive or condition.value.contains_special())
            and not isinstance(condition.value, SigmaCasedString)
        ):
            condition.value = convert_str_to_re(
                condition.value,
                field_filter=isinstance(condition, ConditionFieldEqualsValueExpression),
            )
        if isinstance(condition, ConditionItem):
            if isinstance(condition, ConditionNOT) and condition.args[0] is not None:
                negated = not negated
                # Remove the ConditionNOT as the parent
                condition.args[0].parent = condition.parent
                return self.update_parsed_conditions(condition.args[0], negated)
            elif isinstance(condition, (ConditionAND, ConditionOR)):
                if negated:
                    new_condition: ConditionItem
                    if isinstance(condition, ConditionAND):
                        new_condition = ConditionOR(condition.args, condition.source)
                    else:
                        new_condition = ConditionAND(condition.args, condition.source)
                    # Update the parent references to reflect the new structure
                    new_condition.parent = condition.parent
                    for i in range(len(condition.args)):
                        if condition.args[i] is not None:
                            condition.args[i].parent = new_condition  # type: ignore
                            condition.args[i] = self.update_parsed_conditions(
                                condition.args[i], negated
                            )
                    setattr(new_condition, "negated", negated)  # noqa: B010
                    return new_condition
                else:
                    for i in range(len(condition.args)):
                        condition.args[i] = self.update_parsed_conditions(
                            condition.args[i], negated
                        )
        # Record negation appropriately
        # NOTE: the negated property does not exist on the above classes,
        # so using setattr to set it dynamically
        setattr(condition, "negated", negated)  # noqa: B010
        return condition

    # Overriding Sigma TextQueryBackend functionality as necessary
    def convert_rule(
        self,
        rule: SigmaRule,
        output_format: str | None = None,
        callback: Callable[[SigmaRule, str | None, int, Any, Any], Any] | None = None,
    ) -> list[str | DeferredQueryExpression]:
        """Convert a single Sigma rule into one or more queries, based on the maximum
        estimated length of a generated query, and updating the parse tree
        appropriately.
        """
        attempted_conversion = False
        attempt_shortening = False
        error_state = "initialising"
        try:
            self.last_processing_pipeline = (
                self.backend_processing_pipeline
                + self.processing_pipeline
                + self.output_format_processing_pipeline[output_format or self.default_format]
            )

            error_state = "applying processing pipeline on"
            self.last_processing_pipeline.apply(rule)  # 1. Apply transformations
            states = [
                ConversionState(processing_state=dict(self.last_processing_pipeline.state))
                for _ in rule.detection.parsed_condition
            ]

            # 1.5. Apply Loki parse tree changes BEFORE attempting to convert a rule
            # When finalising a query from a condition, the index it is associated with
            # is the index of the parsed_condition from the rule detection. As this
            # code may partition one or more of these conditions into multiple
            # conditions, we explicitly associate them together here so the
            # relationship can be maintained throughout.
            conditions: list[tuple[int, Conditions]] = [
                (index, self.update_parsed_conditions(cond.parsed))
                for index, cond in enumerate(rule.detection.parsed_condition)
            ]
            shortened_conditions: list[tuple[int, Conditions]] = []
            finalized_queries: list[str | DeferredQueryExpression] = []
            # The queries as referenced by correlation rules, before any output format is applied
            embedded_queries: list[str | DeferredQueryExpression] = []

            threshold_length = 4096  # 80% of Loki limit (5120) due to query expansion
            while not attempted_conversion or attempt_shortening:
                if attempt_shortening:
                    conditions = shortened_conditions
                    attempt_shortening = False

                error_state = "converting"
                # 2. Convert conditions
                queries = []
                for index, cond in conditions:
                    query = self.convert_condition(cond, states[index])
                    if callback is not None:
                        query = callback(rule, output_format, index, cond, query)
                    queries.append((index, query))

                for index, query in queries:
                    if not states[index].has_deferred() and self.add_line_filters:
                        # 2.5. Introduce line filters
                        error_state = "introducing line filters"
                        log_parser = self.select_log_parser(rule)
                        candidate_lfs = [
                            self.generate_candidate_line_filter(cond, log_parser)
                            for _, cond in conditions
                        ]
                        if candidate_lfs and candidate_lfs[0] is not None:
                            value, negated, def_type, alternatives = candidate_lfs[0]
                            line_filter: DeferredQueryExpression | None = None
                            if def_type is LogQLDeferredType.OR:
                                line_filter = self.build_or_line_filter(alternatives, states[index])
                            elif def_type is LogQLDeferredType.STR:
                                line_filter = LogQLDeferredUnboundStrExpression(
                                    states[index],
                                    self.convert_value_str(SigmaString(value), states[index]),
                                )
                            elif def_type is LogQLDeferredType.REGEXP:
                                line_filter = LogQLDeferredUnboundRegexpExpression(
                                    states[index], strip_implicit_wildcards(value)
                                )
                            elif def_type is LogQLDeferredType.CIDR:
                                line_filter = LogQLDeferredUnboundCIDRExpression(
                                    states[index], value
                                )
                            if line_filter and negated:
                                line_filter.negate()

                    error_state = "finalizing query for"
                    final_query = self.finalize_query(
                        rule,
                        query,
                        index,
                        states[index],
                        output_format or self.default_format,
                    )
                    if isinstance(final_query, str):
                        if len(final_query) < threshold_length:
                            # If the query is within the threshold length, all is well
                            finalized_queries.append(final_query)
                            embedded_queries.append(self._embedded_query)
                        elif not attempted_conversion:
                            # If this is the first pass, try to shorten the condition
                            shortened_conditions.extend(
                                (index, cond)  # Ensure the index-cond remain associated
                                for cond in self.partition_rule(
                                    conditions[index][1],
                                    math.ceil(len(final_query) / threshold_length),
                                )
                            )
                            attempt_shortening = True
                        else:
                            # Otherwise, produce the query anyway
                            finalized_queries.append(final_query)
                            embedded_queries.append(self._embedded_query)
                    else:
                        finalized_queries.append(final_query)
                        embedded_queries.append(self._embedded_query)
                attempted_conversion = True
            rule.set_conversion_result(
                embedded_queries if rule._backreferences else finalized_queries
            )
            rule.set_conversion_states(states)
            if rule._output:
                return finalized_queries
            else:
                return []

        except SigmaError as e:
            if self.collect_errors:
                self.errors.append((rule, e))
                return []
            else:
                raise
        except Exception as e:  # pragma: no cover
            # enrich all other exceptions with Sigma-specific context information
            msg = f" (while {error_state} rule {rule.source!s})"
            if len(e.args) > 1:
                e.args = (e.args[0] + msg,) + e.args[1:]
            else:
                e.args = (e.args[0] + msg,)
            raise

    def convert_value_re(self, r: SigmaRegularExpression, state: ConversionState) -> str:
        return escape_and_quote_re(r, self.re_flag_prefix)

    def convert_condition_or(
        self, cond: ConditionOR, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Implements OR'd unbounded conditions as a single line filter that combines the
        search terms with `or`.

        An unbounded condition cannot be OR'd with anything other than other unbounded
        string or regular expression conditions (as we cannot implement such an expression
        in LogQL), so any other combination raises an error rather than silently dropping
        conditions. The same applies to a negated OR of multiple unbounded conditions, which
        is how `not (a and b)` is represented, as LogQL can only express "none of" for a
        negated line filter, rather than "not all of"."""
        unbound_deferred_or = None
        for arg in cond.args:
            if isinstance(arg, ConditionValueExpression) and isinstance(
                arg.value, (SigmaString, SigmaRegularExpression)
            ):
                if unbound_deferred_or is None:
                    unbound_deferred_or = LogQLDeferredOrUnboundExpression(
                        state, [], "|~", not self.case_sensitive
                    )
                    if getattr(cond, "negated", False):
                        unbound_deferred_or.negate()
                unbound_deferred_or.exprs.append(arg.value)
        if unbound_deferred_or is not None:
            if len(unbound_deferred_or.exprs) != len(cond.args):
                raise SigmaFeatureNotSupportedByBackendError(
                    "Operator 'or' not supported by the backend for unbound conditions combined "
                    "with field conditions or other conditions",
                    source=cond.source,
                )
            if getattr(cond, "negated", False) and len(unbound_deferred_or.exprs) > 1:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Operator 'not' not supported by the backend for multiple unbound conditions "
                    "combined with 'and'",
                    source=cond.source,
                )
        if unbound_deferred_or is not None:
            return unbound_deferred_or
        else:
            joiner = self.token_separator + self.or_token + self.token_separator
            # mypy type: ignore required as mypy is unable to expand ABC ConditionItem to subclasses
            return joiner.join(
                converted
                for converted in (
                    (
                        self.convert_condition(arg, state)  # type: ignore
                        if isinstance(
                            arg,
                            (
                                ConditionFieldEqualsValueExpression,
                                ConditionValueExpression,
                            ),
                        )
                        or self.compare_precedence(cond, arg)
                        else self.convert_condition_group(arg, state)
                    )
                    for arg in cond.args
                )
                if converted is not None
                and not isinstance(converted, DeferredQueryExpression)
                and len(converted) > 0
            )

    def convert_condition_and(
        self, cond: ConditionAND, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Checks that unbounded conditions are not also being combined with ORs
        (as we cannot implement such an expression with regexes)."""
        if cond.parent_condition_chain_contains(ConditionOR):
            for arg in cond.args:
                if isinstance(arg, ConditionValueExpression):
                    raise SigmaFeatureNotSupportedByBackendError(
                        "Operator 'or' not supported by the backend for unbound conditions "
                        "combined with 'and'",
                        source=cond.source,
                    )
        joiner = self.token_separator + self.and_token + self.token_separator
        # mypy type: ignore required as mypy is unable to expand ABC ConditionItem to subclasses
        return joiner.join(
            converted
            for converted in (
                (
                    self.convert_condition(arg, state)  # type: ignore
                    if isinstance(
                        arg,
                        (
                            ConditionFieldEqualsValueExpression,
                            ConditionValueExpression,
                        ),
                    )
                    or self.compare_precedence(cond, arg)
                    else self.convert_condition_group(arg, state)
                )
                for arg in cond.args
            )
            if converted is not None
            and not isinstance(converted, DeferredQueryExpression)
            and len(converted) > 0
        )

    def convert_condition_field_eq_field(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """
        Constructs a condition that compares two fields in a log line to enable us to
        search for logs where the values of two labels are the same.
        """

        if isinstance(cond, ConditionFieldEqualsValueExpression) and isinstance(
            cond.value, SigmaFieldReference
        ):
            field1, field2 = self.convert_condition_field_eq_field_escape_and_quote(
                cond.field, cond.value.field
            )
            label = f"match_{self.label_tracker}"
            comparison = "eq"
            if cond.value.starts_with and cond.value.ends_with:
                comparison = "contains"
            elif cond.value.starts_with:
                comparison = "hasPrefix"
            elif cond.value.ends_with:
                comparison = "hasSuffix"
            # This gets added by the base class to the state, so we don't need
            # to return this here, see __post_init__()
            LogQLDeferredLabelFormatExpression(
                state,
                label,
                f"{{{{ if {comparison} .{field2} .{field1} }}}}true{{{{ else }}}}false{{{{ end }}}}",
            )
            expr = LogQLDeferredLabelFilterExpression(
                state,
                label,
                "=",
                "true",
            )
            if getattr(cond, "negated", False):
                expr.negate()
            self.label_tracker += 1

            return expr
        return ""

    def convert_condition_field_eq_val_timestamp_part(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Return unsupported for week timestamp part, otherwise use deferred label format and filter"""
        if isinstance(cond.value, SigmaTimestampPart):
            if cond.value.timestamp_part == TimestampPart.WEEK:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Field equals week value expressions are not supported by the backend"
                )
            field = self.escape_and_quote_field(cond.field)
            timestamp_part = self.timestamp_part_mapping[cond.value.timestamp_part]
            label = f"date_{self.label_tracker}"
            # This gets added by the base class to the state, so we don't need
            # to return this here, see __post_init__()
            LogQLDeferredLabelFormatExpression(
                state, label, f'{{{{ date "{timestamp_part}" (unixToTime .{field}) }}}}'
            )
            expr = LogQLDeferredLabelFilterExpression(state, label, value=str(cond.value))
            if getattr(cond, "negated", False):
                expr.negate()
            self.label_tracker += 1

            return expr
        return ""

    def convert_condition_field_eq_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Adjust the expression templates based on whether the condition is negated,
        prior to converting it. Not required for convert_condition_val, as they use
        deferred expressions, which use a different approach."""
        LogQLBackend.set_expression_templates(getattr(cond, "negated", False))
        return super().convert_condition_field_eq_val(cond, state)

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        if not self.case_sensitive and isinstance(cond.value, SigmaString) and len(cond.value) > 0:
            cond.value = convert_str_to_re(cond.value, True, True)
            return super().convert_condition_field_eq_val_re(cond, state)
        return super().convert_condition_field_eq_val_str(cond, state)

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """If the cased modifier is combined with startswith/endswith/contains
        modifiers, Sigma introduces wildcards that are then not handled correctly
        by Loki. So, in those cases, we convert the string to a regular expression."""
        if isinstance(cond.value, SigmaString) and cond.value.contains_special():
            cond.value = convert_str_to_re(cond.value, False, True)
            return super().convert_condition_field_eq_val_re(cond, state)
        return super().convert_condition_field_eq_val_str_case_sensitive(cond, state)

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Converts all unbound wildcard conditions into regular expression queries,
        replacing wildcards with appropriate regex metacharacters."""
        if isinstance(cond.value, SigmaString):
            expr = LogQLDeferredUnboundStrExpression(
                state, self.convert_value_str(cond.value, state)
            )
        else:
            raise SigmaError("convert_condition_val_str called on non-string value")
        if getattr(cond, "negated", False):
            expr.negate()
        return expr

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Convert unbound numeric queries into deferred line filters."""
        expr = LogQLDeferredUnboundStrExpression(state, str(cond.value))
        if getattr(cond, "negated", False):
            expr.negate()
        return expr

    def convert_condition_val_re(  # type: ignore[override]
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> None | str | DeferredQueryExpression:
        """Convert unbound regular expression queries into deferred line filters. Ignoring mypy
        warning on return type, as this function may result in removing the condition.
        """
        if not isinstance(cond.value, SigmaRegularExpression):
            raise SigmaError("convert_condition_val_re called on non-regex value")
        # Strip outer zero-length wildcards (.*), as they are implicit in a Loki line filter
        stripped = strip_implicit_wildcards(str(cond.value.regexp))
        if not stripped:
            # If there's no value between these wildcards, we can ignore the filter
            return None
        if stripped != str(cond.value.regexp):
            cond.value.regexp = SigmaString(stripped)
        expr = LogQLDeferredUnboundStrExpression(
            state, self.convert_value_re(cond.value, state), "|~"
        )
        if getattr(cond, "negated", False):
            expr.negate()
        return expr

    def convert_condition_field_eq_expansion(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Select appropriate condition to join together field values and push down
        negation"""
        if not isinstance(cond.value, SigmaExpansion):
            raise SigmaError("convert_condition_field_eq_expansion called on non-expansion value")
        is_negated = getattr(cond, "negated", False)
        LogQLBackend.set_expression_templates(is_negated)
        exprs = [
            ConditionFieldEqualsValueExpression(cond.field, value) for value in cond.value.values
        ]
        # Fun fact: map(lamdba expr: setattr(expr, "negated", is_negated), exprs)
        # does nothing!
        for expr in exprs:
            setattr(expr, "negated", is_negated)  # noqa: B010
        # mypy type: ignore due to List[A] and List[A | B | C] being considered different
        new_condition: ConditionType
        if is_negated:
            new_condition = ConditionAND(exprs, cond.source)  # type: ignore[arg-type]
        else:
            new_condition = ConditionOR(exprs, cond.source)  # type: ignore[arg-type]
        return self.convert_condition(new_condition, state)

    # Loki has strict rules about field (label) names, so use their rules
    def escape_and_quote_field(self, field_name: str) -> str:
        """Use Loki's sanitize function to ensure the field name is appropriately escaped."""
        return sanitize_label_key(field_name)

    # If a string doesn't contain a tilde character, easier to use it to quote strings,
    # otherwise we will default to using a double quote character, and escape the string
    # appropriately
    def convert_value_str(self, s: SigmaString, state: ConversionState) -> str:
        return quote_string_value(s)

    # Overriding the implementation to provide the query to the aggregation
    def convert_correlation_aggregation_from_template(
        self,
        rule: SigmaCorrelationRule,
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
        search: str,
    ) -> str:
        templates = getattr(self, f"{correlation_type}_aggregation_expression")
        if templates is None:
            raise NotImplementedError(
                f"Correlation type '{correlation_type}' is not supported by backend."
            )
        template = templates[method]
        # When doing a value_count correlation, Loki must append the value field to the group-by
        groups = rule.group_by
        if (
            correlation_type == "value_count"
            and isinstance(rule.condition, SigmaCorrelationCondition)
            and rule.condition.fieldref
        ):
            if not groups:
                groups = []
            if isinstance(rule.condition.fieldref, str):
                groups.append(rule.condition.fieldref)
            else:
                groups.extend(rule.condition.fieldref)
        # value_avg/value_median/value_percentile append the group-by directly onto the
        # unwrapped range vector function (rather than wrapping in an outer aggregation
        # operator like sum() or avg()). Unlike outer aggregation operators, omitting the
        # by/without clause entirely does *not* collapse all series into one - it leaves every
        # extracted field as a distinct label, so with no group-by we must emit an explicit
        # empty "by ()" to force aggregation across all matching series into a single result.
        elif correlation_type in ("value_avg", "value_median", "value_percentile") and not groups:
            groups = []
        value_calc_range_vector_functions = {
            "value_sum": "sum_over_time",
            "value_avg": "avg_over_time",
            "value_median": "quantile_over_time",
            "value_percentile": "quantile_over_time",
        }
        if correlation_type in value_calc_range_vector_functions:
            range_vector_function = value_calc_range_vector_functions[correlation_type]
        else:
            range_vector_function = "count_over_time"
            if (
                (correlation_type in ("value_count", "event_count"))
                and isinstance(rule.condition, SigmaCorrelationCondition)
                and (
                    (
                        rule.condition.count == 0
                        and rule.condition.op
                        in (
                            SigmaCorrelationConditionOperator.EQ,
                            SigmaCorrelationConditionOperator.LTE,
                        )
                    )
                    or (
                        rule.condition.count == 1
                        and rule.condition.op == SigmaCorrelationConditionOperator.LT
                    )
                )
            ):
                range_vector_function = "absent_over_time"
                # Since absent_over_time returns a 1 when the condition is true, we need to update the condition to an equality condition
                rule.condition.op = SigmaCorrelationConditionOperator.EQ
                rule.condition.count = 1
        # value_median always computes the 50th percentile; value_percentile requires the
        # percentile to be specified in the condition
        percentile = ""
        if correlation_type == "value_median":
            percentile = "0.5"
        elif correlation_type == "value_percentile":
            if (
                not isinstance(rule.condition, SigmaCorrelationCondition)
                or rule.condition.percentile is None
            ):
                raise SigmaConversionError(
                    rule,
                    rule.source,
                    "Percentile must be specified in condition for value_percentile correlation type",
                )
            percentile = str(rule.condition.percentile / 100)
        fieldref = (
            rule.condition.fieldref
            if isinstance(rule.condition, SigmaCorrelationCondition)
            else None
        )
        field = self.escape_and_quote_field(fieldref) if isinstance(fieldref, str) else fieldref
        return template.format(
            rule=rule,
            referenced_rules=self.convert_referenced_rules(rule.rules, method)
            if rule.rules
            else "",
            field=field,
            percentile=percentile,
            timespan=self.convert_timespan(rule.timespan, method),
            groupby=self.convert_correlation_aggregation_groupby_from_template(groups, method),
            search=search,
            range_vector_function=range_vector_function,
        ).rstrip()

    # Temporal correlation rule support: identifying two or more distinct events that occur
    # within the same time window is implemented by aggregating each referenced rule into its
    # own metric query, and combining them with LogQL's "and" set operator, which returns the
    # intersection of vectors that have exactly matching label sets. See:
    # https://sigmahq.io/docs/meta/correlations.html#temporal
    # https://grafana.com/docs/loki/latest/query/query_reference/#logical-and-set-operators
    def convert_correlation_temporal_search(
        self, rule: SigmaCorrelationRule, rule_reference: SigmaRuleReference
    ) -> str:
        """Build the metric search expression for a single rule referenced by a temporal
        correlation rule, renaming any aliased group-by fields to their shared alias name so
        that the resulting vectors line up correctly for use with the "and" operator."""
        queries = rule_reference.rule.get_conversion_result()
        if len(queries) != 1:
            raise SigmaFeatureNotSupportedByBackendError(
                "Temporal correlation rules are only supported for Sigma rules that convert "
                "into a single query."
            )
        search = queries[0]
        renames = [
            f"{self.escape_and_quote_field(alias.alias)}="
            f"{self.escape_and_quote_field(alias.mapping[rule_reference])}"
            for alias in rule.aliases
            if rule_reference in alias.mapping
        ]
        if renames:
            if isinstance(rule_reference.rule, SigmaCorrelationRule):
                raise SigmaFeatureNotSupportedByBackendError(
                    "Temporal correlation aliases cannot be applied to a referenced "
                    "correlation rule — LogQL's label_format works on log pipelines, "
                    "not metric expressions. Align group-by field names in the nested "
                    "correlation instead."
                )
            search = f"{search} | label_format {', '.join(renames)}"
        return search

    def convert_correlation_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        """Convert a (basic, unordered) temporal correlation rule into a LogQL query that
        intersects a metric query per referenced rule using the "and" operator."""
        condition = rule.condition
        # required for mypy type checking
        assert isinstance(condition, SigmaCorrelationCondition)
        rule_count = len(rule.referenced_rules)
        if (
            condition.op
            not in (
                SigmaCorrelationConditionOperator.GTE,
                SigmaCorrelationConditionOperator.EQ,
            )
            or condition.count != rule_count
        ):
            raise SigmaFeatureNotSupportedByBackendError(
                "The Loki backend only supports temporal correlation rules that require all "
                "referenced rules to match within the timespan (i.e., no condition, or a "
                "condition equivalent to requiring all rules to match)."
            )

        timespan = self.convert_timespan(rule.timespan, method)
        groupby = self.convert_correlation_aggregation_groupby_from_template(rule.group_by, method)
        aggregation_template = self.event_count_aggregation_expression[method]
        aggregates = []
        for rule_reference in rule.referenced_rules:
            search = self.convert_correlation_temporal_search(rule, rule_reference)
            # A referenced rule that is itself a correlation has already been converted to
            # a metric expression with its own time window and grouping — re-wrapping it in
            # count_over_time(...[timespan]) produces invalid LogQL (parse error), so use
            # the inner metric query directly.
            if isinstance(rule_reference.rule, SigmaCorrelationRule):
                aggregates.append(search)
            else:
                aggregates.append(
                    aggregation_template.format(
                        rule=rule,
                        referenced_rules="",
                        field=None,
                        timespan=timespan,
                        groupby=groupby,
                        search=search,
                        range_vector_function="count_over_time",
                    )
                )
        joiner = f"{self.token_separator}{self.and_token}{self.token_separator}"
        return [joiner.join(aggregates)]

    def convert_correlation_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        raise SigmaFeatureNotSupportedByBackendError(
            "Ordered temporal correlation rules are not supported by the Loki backend, as "
            "LogQL's logical/set operators do not support enforcing an order between events."
        )

    def convert_correlation_extended_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        raise SigmaFeatureNotSupportedByBackendError(
            "Extended (boolean) temporal correlation conditions are not supported by the Loki "
            "backend."
        )

    def convert_correlation_extended_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        raise SigmaFeatureNotSupportedByBackendError(
            "Ordered temporal correlation rules are not supported by the Loki backend, as "
            "LogQL's logical/set operators do not support enforcing an order between events."
        )

    # Swapping the meaning of "deferred" expressions so they appear at the start of a query,
    # rather than the end (since this is the recommended approach for LogQL), and add in log
    # stream selectors & parser
    def finalize_query(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: str | DeferredQueryExpression,
        index: int,
        state: ConversionState,
        output_format: str,
    ) -> str | DeferredQueryExpression:
        """Complete the conversion of the query, selecting an appropriate log parser if necessary,
        and pre-pending deferred line filters."""
        if isinstance(rule, SigmaRule):
            # selecting an appropriate log parser to use
            log_parser = str(self.select_log_parser(rule))
            query_log_parser = (
                f"{'| ' if not log_parser.lstrip().startswith('|') else ''}{log_parser}"
                f"{' |' if not log_parser.rstrip().endswith('|') else ''}"
            )
            if isinstance(query, DeferredQueryExpression):
                query = self.deferred_only_query
            elif query is not None and len(query) > 0:
                query = f"{query_log_parser} {query}"
            elif query is None:
                query = ""
            if state.has_deferred():
                standard_deferred = [
                    expression.finalize_expression()
                    for expression in state.deferred
                    if not isinstance(
                        expression,
                        (
                            LogQLDeferredLabelFormatExpression,
                            LogQLDeferredLabelFilterExpression,
                        ),
                    )
                ]
                label_formats = [
                    expression.finalize_expression()
                    for expression in state.deferred
                    if isinstance(expression, LogQLDeferredLabelFormatExpression)
                ]
                label_field_filters = [
                    expression.finalize_expression()
                    for expression in state.deferred
                    if isinstance(expression, LogQLDeferredLabelFilterExpression)
                ]
                field_ref_expression = ""
                field_ref_filters_expression = ""
                if len(label_formats) > 0:
                    label_fmt = ",".join(label_formats)
                    field_ref_expression = (
                        "| " if len(query) > 0 else f"{query_log_parser} "
                    ) + f"label_format {label_fmt}"
                    filter_fmt = f" {self.and_token} "
                    field_ref_filters_expression = f" | {filter_fmt.join(label_field_filters)}"

                query = (
                    self.deferred_separator.join(standard_deferred)
                    + (" " + query if len(query) > 0 else "")
                    + field_ref_expression
                    + field_ref_filters_expression
                )
                # Since we've already processed the deferred parts, we can clear them
                state.deferred.clear()
            if rule.fields and len(rule.fields) > 0:
                line_fmt_fields = " ".join(
                    "{{." + sanitize_label_key(field) + "}}" for field in rule.fields
                )
                query = f'{query} | line_format "{line_fmt_fields}"'
            # Select an appropriate source based on the logsource
            query = f"{self.select_log_stream(rule)} {query}"
            self._embedded_query = query
            return super().finalize_query(rule, query, index, state, output_format)
        elif isinstance(rule, SigmaCorrelationRule):
            self._embedded_queries.append(query)
            return super().finalize_query(rule, query, index, state, output_format)
        else:
            raise NotImplementedError("Rule type is not supported by backend.")

    def convert_correlation_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str | None = None,
        callback: Any = None,
    ) -> list[Any]:
        """Convert a correlation rule. Correlation rules that are referenced by another
        correlation rule must keep their plain metric query as conversion result, rather than
        the output format specific finalization of it (e.g. a ruler alert)."""
        self._embedded_queries = []
        result = super().convert_correlation_rule(rule, output_format, method, callback)
        if rule._backreferences:
            rule.set_conversion_result(self._embedded_queries)
        return result

    def finalize_query_default(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> str:
        return query

    def finalize_output_default(self, queries: list[str]) -> list[str]:
        return list(queries)

    def finalize_query_ruler(
        self, rule: SigmaRule | SigmaCorrelationRule, query: str, index: int, state: ConversionState
    ) -> dict[str, Any]:
        """Use information from the Sigma rule to produce human readable information for
        an alert."""
        alert = self.field_replace_pattern.sub("_", rule.title).strip("_")
        # A correlation rule's query is already a metric query that includes its condition
        expr = (
            query
            if isinstance(rule, SigmaCorrelationRule)
            else f"sum(count_over_time({query} [1m])) or vector(0) > 0"
        )
        ruler = {
            "alert": alert,
            "annotations": {"description": rule.description, "summary": rule.title},
            "expr": expr,
            "labels": {},
        }
        # mypy type: ignores because types here are unnecessary
        if rule.author:
            ruler["annotations"]["author"] = rule.author  # type: ignore
        if rule.level:
            ruler["labels"]["severity"] = rule.level.name.lower()  # type: ignore
        return ruler

    def finalize_output_ruler(self, queries: list[dict[str, Any]]) -> str:
        """Produce a collection of alert queries bundled together in a single Loki ruler
        YAML format."""
        rules = {"groups": [{"name": "Sigma rules", "rules": queries}]}
        return dump(rules)

    def finalize_query_grafana_alerting(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> dict[str, Any]:
        """Convert a Sigma rule into Grafana Alerting provisioning format."""
        import hashlib

        # Generate UID from rule ID or title
        if rule.id:
            uid = str(rule.id)
        else:
            hash_obj = hashlib.md5(rule.title.encode())
            uid = hash_obj.hexdigest()[:14]

        title = self.field_replace_pattern.sub("_", rule.title).strip("_")
        description = rule.description or rule.title or ""

        # Wrap query in aggregation (skip if already a metric query from correlation rules)
        if query.lstrip().startswith(("sum", "count", "avg", "min", "max")):
            wrapped_expr = query
        elif self.loki_group_by_field:
            wrapped_expr = f"sum by ({self.loki_group_by_field})(count_over_time({query}[1m])) > 0"
        else:
            wrapped_expr = f"sum(count_over_time({query}[1m])) > 0"

        # Build labels
        labels: dict[str, str] = {}
        level_map = {
            "critical": "critical",
            "high": "warning",
            "medium": "info",
            "low": "info",
            "informational": "info",
        }
        if rule.level:
            labels["severity"] = level_map.get(rule.level.name.lower(), "info")
        if rule.id:
            labels["sigma_id"] = str(rule.id)

        return {
            "uid": uid,
            "title": title,
            "condition": "A",
            "data": [
                {
                    "refId": "A",
                    "queryType": "instant",
                    "relativeTimeRange": {
                        "from": 600,
                        "to": 0,
                    },
                    "datasourceUid": self.grafana_datasource_uid,
                    "model": {
                        "direction": "backward",
                        "editorMode": "code",
                        "expr": wrapped_expr,
                        "instant": True,
                        "intervalMs": 1000,
                        "maxDataPoints": 43200,
                        "queryType": "instant",
                        "refId": "A",
                    },
                }
            ],
            "noDataState": "OK",
            "execErrState": "OK",
            "annotations": {
                "summary": rule.title,
                "description": description,
            },
            "labels": labels,
            "isPaused": False,
            "notification_settings": {
                "receiver": self.grafana_contact_point,
            },
        }

    def finalize_output_grafana_alerting(self, queries: list[dict[str, Any]]) -> str:
        """Produce Grafana Alerting provisioning YAML format."""
        grafana_config = {
            "apiVersion": 1,
            "groups": [
                {
                    "orgId": self.grafana_org_id,
                    "name": self.grafana_interval,
                    "folder": self.grafana_folder,
                    "interval": self.grafana_interval,
                    "rules": queries,
                }
            ],
        }
        return dump(
            grafana_config,
            default_flow_style=False,
            sort_keys=False,
            width=1000,
            allow_unicode=True,
        )
