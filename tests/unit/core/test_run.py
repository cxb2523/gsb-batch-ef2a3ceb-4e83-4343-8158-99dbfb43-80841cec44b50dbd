# Copyright 2026 Secure Sauce LLC
# SPDX-License-Identifier: BUSL-1.1
"""Unit tests for :class:`precli.core.run.Run` metric aggregation.

Suppressed results must be counted as notes (their original severity is
irrelevant once the suppression is active), while unsuppressed results keep
their error/warning/note counts.
"""

import logging

import pytest

from precli.core import run as run_module
from precli.core.artifact import Artifact
from precli.core.level import Level
from precli.core.run import Run
from precli.parsers import python

# One unsuppressed PY004 (ERROR) and one suppressed PY004 (originally ERROR),
# plus one unsuppressed PY001 (WARNING) and one suppressed PY001 (originally
# WARNING). Enabling all rules makes PY001 (disabled by its default config)
# fire as well.
SUPPRESSED_SOURCE = (
    "import hashlib\n"
    "\n"
    "hashlib.md5()\n"
    "hashlib.md5()  # suppress: PY004\n"
    "assert True\n"
    "assert True  # suppress: PY001\n"
)

# The same code without any suppression comments: two errors and two
# warnings, no notes.
UNSUPPRESSED_SOURCE = (
    "import hashlib\n"
    "\n"
    "hashlib.md5()\n"
    "hashlib.md5()\n"
    "assert True\n"
    "assert True\n"
)


@pytest.fixture
def python_parser(monkeypatch):
    """Give Run a private Python parser so rule-enabled mutations from the
    ``enabled=["all"]`` config cannot leak into the shared parser registry
    used by other tests."""
    parser = python.Python(skip_tests=False)
    monkeypatch.setattr(run_module, "parsers", {"python": parser})
    return parser


def _run_on_source(tmp_path, name: str, source: str) -> Run:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    run = Run(
        config={"enabled": ["all"]},
        artifacts=[Artifact(str(path))],
        debug=logging.CRITICAL,
    )
    run.invoke()
    return run


class TestRunMetrics:
    def test_suppressed_results_count_as_notes(self, tmp_path, python_parser):
        run = _run_on_source(tmp_path, "suppressed.py", SUPPRESSED_SOURCE)

        assert len(run.results) == 4

        by_line = {
            result.location.start_line: result for result in run.results
        }

        unsuppressed_error = by_line[3]
        assert unsuppressed_error.rule_id == "PY004"
        assert unsuppressed_error.suppression is None
        assert unsuppressed_error.level == Level.ERROR

        suppressed_error = by_line[4]
        assert suppressed_error.rule_id == "PY004"
        assert suppressed_error.suppression is not None
        assert suppressed_error.level == Level.NOTE

        unsuppressed_warning = by_line[5]
        assert unsuppressed_warning.rule_id == "PY001"
        assert unsuppressed_warning.suppression is None
        assert unsuppressed_warning.level == Level.WARNING

        suppressed_warning = by_line[6]
        assert suppressed_warning.rule_id == "PY001"
        assert suppressed_warning.suppression is not None
        assert suppressed_warning.level == Level.NOTE

        metrics = run.metrics
        assert metrics.files == 1
        assert metrics.lines == 6
        # The two suppressed alerts (one originally ERROR, one originally
        # WARNING) are both counted as notes; the unsuppressed counts are
        # unchanged.
        assert metrics.errors == 1
        assert metrics.warnings == 1
        assert metrics.notes == 2

    def test_unsuppressed_counts_match_severity(self, tmp_path, python_parser):
        run = _run_on_source(tmp_path, "clean.py", UNSUPPRESSED_SOURCE)

        assert len(run.results) == 4
        assert all(result.suppression is None for result in run.results)

        metrics = run.metrics
        assert metrics.errors == 2
        assert metrics.warnings == 2
        assert metrics.notes == 0

    def test_metrics_aggregate_across_files(self, tmp_path, python_parser):
        suppressed_path = tmp_path / "suppressed.py"
        suppressed_path.write_text(SUPPRESSED_SOURCE, encoding="utf-8")
        clean_path = tmp_path / "clean.py"
        clean_path.write_text(UNSUPPRESSED_SOURCE, encoding="utf-8")

        run = Run(
            config={"enabled": ["all"]},
            artifacts=[
                Artifact(str(suppressed_path)),
                Artifact(str(clean_path)),
            ],
            debug=logging.CRITICAL,
        )
        run.invoke()

        metrics = run.metrics
        assert metrics.files == 2
        assert metrics.lines == 12
        # Suppressed file: 1 error, 1 warning, 2 notes.
        # Clean file:      2 errors, 2 warnings, 0 notes.
        assert metrics.errors == 3
        assert metrics.warnings == 3
        assert metrics.notes == 2

    def test_metrics_are_consistent_with_rendered_result_state(
        self, tmp_path, python_parser
    ):
        run = _run_on_source(tmp_path, "render.py", SUPPRESSED_SOURCE)

        for result in run.results:
            if result.suppression is not None:
                assert result.level == Level.NOTE
                assert result.fixes == []
                assert result.message == (
                    "This issue is being suppressed via an inline comment."
                )
            else:
                assert result.level in (Level.ERROR, Level.WARNING)

        # Every result is accounted for exactly once in the metrics.
        metrics = run.metrics
        assert metrics.errors + metrics.warnings + metrics.notes == len(
            run.results
        )
