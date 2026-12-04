"""
Tests for failure handling when a rule filter raises an exception.

When filter evaluation fails, the hit must still be recorded using the rule's
original mode and risk level (it must not be silently dropped, e.g. by a
previously matched filter that set `RuleMode.ALLOWED`), and the exception must
be logged. When filters evaluate normally, their overrides and the metrics
callback behave exactly as before.
"""

import logging
from typing import Dict, Optional
from unittest import mock

import pytest

from cfripper.config.config import Config
from cfripper.config.filter import Filter
from cfripper.model.enums import RuleMode, RuleRisk
from cfripper.model.result import Result
from cfripper.rule_processor import RuleProcessor
from cfripper.rules.base_rules import Rule


class FailingRule(Rule):
    """Minimal concrete rule which always reports one failure when invoked."""

    def invoke(self, cfmodel=None, extras: Optional[Dict] = None) -> Result:
        result = Result()
        self.add_failure_to_result(
            result,
            "something is wrong",
            context={"config": self._config, "logical_id": "LogicalId"},
        )
        return result


@pytest.fixture(autouse=True)
def reenable_logging(caplog):
    # The session-scoped conftest disables all logging; re-enable it so caplog
    # can capture the filter exception records emitted by the rule.
    logging.disable(logging.NOTSET)
    caplog.set_level(logging.ERROR)
    yield
    logging.disable(logging.CRITICAL)


def _failing_filter(**kwargs) -> Filter:
    # Evaluating `in` against a non-iterable right operand raises a TypeError
    # when the filter is called, i.e. during rule evaluation rather than setup.
    return Filter(eval={"in": ["a", 123]}, reason="failing filter", **kwargs)


def test_failing_filter_does_not_suppress_the_failure(caplog):
    # Without the fix, an ALLOWED filter matching before another filter raises
    # would leave rule_mode=ALLOWED and the hit would be dropped.
    config = Config(
        rules=["FailingRule"],
        aws_account_id="123456789012",
        stack_name="mockstack",
        rules_filters=[
            Filter(
                rule_mode=RuleMode.ALLOWED,
                eval={"eq": [1, 1]},
                reason="matching allow filter",
                rules={"FailingRule"},
            ),
            _failing_filter(rules={"FailingRule"}),
        ],
    )
    rule = FailingRule(config)

    result = rule.invoke()

    assert not result.valid
    assert len(result.failures) == 1
    failure = result.failures[0]
    # Reported with the rule's original mode and risk, not the filter override.
    assert failure.rule_mode == RuleMode.BLOCKING
    assert failure.risk_value == RuleRisk.MEDIUM
    assert failure.reason == "something is wrong"
    assert any("Exception raised while evaluating rule FailingRule" in record.message for record in caplog.records)


def test_failing_filter_is_logged_even_when_it_is_the_only_filter(caplog):
    config = Config(
        rules=["FailingRule"],
        aws_account_id="123456789012",
        stack_name="mockstack",
        rules_filters=[_failing_filter(rules={"FailingRule"})],
    )
    rule = FailingRule(config)

    result = rule.invoke()

    assert not result.valid
    assert len(result.failures) == 1
    assert result.failures[0].rule_mode == RuleMode.BLOCKING
    assert any("failing filter" in record.message for record in caplog.records)
    # The log record carries the exception traceback.
    assert any(record.exc_info is not None and isinstance(record.exc_info[1], TypeError) for record in caplog.records)


def test_normal_filters_still_override_rule_mode_and_risk():
    config = Config(
        rules=["FailingRule"],
        aws_account_id="123456789012",
        stack_name="mockstack",
        rules_filters=[
            Filter(
                rule_mode=RuleMode.MONITOR,
                risk_value=RuleRisk.LOW,
                eval={"eq": [1, 1]},
                reason="matching filter",
                rules={"FailingRule"},
            )
        ],
    )
    rule = FailingRule(config)

    result = rule.invoke()

    assert result.valid  # MONITOR failures do not invalidate the result
    assert len(result.failures) == 1
    assert result.failures[0].rule_mode == RuleMode.MONITOR
    assert result.failures[0].risk_value == RuleRisk.LOW


def test_normal_filter_that_allows_suppresses_the_failure():
    config = Config(
        rules=["FailingRule"],
        aws_account_id="123456789012",
        stack_name="mockstack",
        rules_filters=[
            Filter(
                rule_mode=RuleMode.ALLOWED,
                eval={"eq": [1, 1]},
                reason="matching allow filter",
                rules={"FailingRule"},
            )
        ],
    )
    rule = FailingRule(config)

    result = rule.invoke()

    assert result.valid
    assert result.failures == []


def test_metrics_logger_is_called_for_normal_matching_filters():
    metrics_logger = mock.Mock()
    config = Config(
        rules=["FailingRule"],
        aws_account_id="123456789012",
        stack_name="mockstack",
        metrics_logger=metrics_logger,
        rules_filters=[
            Filter(
                rule_mode=RuleMode.MONITOR,
                eval={"eq": [1, 1]},
                reason="matching filter",
                rules={"FailingRule"},
            )
        ],
    )
    rule = FailingRule(config)

    rule.invoke()

    metrics_logger.assert_called_once_with(rule="FailingRule", filter_reason="matching filter")


def test_metrics_logger_is_not_called_for_a_raising_filter(caplog):
    metrics_logger = mock.Mock()
    config = Config(
        rules=["FailingRule"],
        aws_account_id="123456789012",
        stack_name="mockstack",
        metrics_logger=metrics_logger,
        rules_filters=[_failing_filter(rules={"FailingRule"})],
    )
    rule = FailingRule(config)

    rule.invoke()

    metrics_logger.assert_not_called()


def test_rule_processor_still_counts_rule_failures_when_a_filter_raises():
    # End-to-end through RuleProcessor: the exception is caught inside the rule
    # (filter level), so the rule itself does not crash and the hit is counted.
    config = Config(
        rules=["FailingRule"],
        aws_account_id="123456789012",
        stack_name="mockstack",
        rules_filters=[
            Filter(
                rule_mode=RuleMode.ALLOWED,
                eval={"eq": [1, 1]},
                reason="matching allow filter",
                rules={"FailingRule"},
            ),
            _failing_filter(rules={"FailingRule"}),
        ],
    )
    processor = RuleProcessor(FailingRule(config))

    result = processor.process_cf_template(cfmodel=mock.Mock(), config=config)

    assert result.exceptions == []
    assert len(result.failures) == 1
    assert result.failures[0].rule_mode == RuleMode.BLOCKING


def test_rule_processor_still_catches_and_counts_rule_level_exceptions():
    # The existing RuleProcessor behaviour of capturing rule crashes is intact.
    crashing_rule = mock.Mock()
    crashing_rule.rule_mode = RuleMode.BLOCKING
    crashing_rule.invoke.side_effect = ValueError("rule crashed")

    processor = RuleProcessor(crashing_rule)
    result = processor.process_cf_template(cfmodel=mock.Mock(), config=mock.Mock())

    assert len(result.exceptions) == 1
    assert isinstance(result.exceptions[0], ValueError)
    assert result.failures == []
