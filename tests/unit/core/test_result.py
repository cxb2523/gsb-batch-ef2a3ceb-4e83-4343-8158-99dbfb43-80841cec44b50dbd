# Copyright 2026 Secure Sauce LLC
# SPDX-License-Identifier: BUSL-1.1
"""Unit tests for the Result suppression lifecycle.

Suppression is the single source of truth for a result's lifecycle: applying
a suppression switches level/message/fixes to the suppressed state, and
clearing it (``suppression = None``) restores the pre-suppression values.
The snippet always describes the original source location and is unaffected
by the toggle.
"""

from precli.core.artifact import Artifact
from precli.core.fix import Fix
from precli.core.level import Level
from precli.core.location import Location
from precli.core.result import SUPPRESSION_MESSAGE
from precli.core.result import Result
from precli.core.suppression import Suppression

SUPPRESSED_MESSAGE = "This issue is being suppressed via an inline comment."


def make_suppression(rules=("PY004",), start_line: int = 4) -> Suppression:
    return Suppression(
        location=Location(start_line=start_line, end_line=start_line),
        rules=set(rules),
    )


def make_fix() -> Fix:
    return Fix(
        description="Use a strong hash instead of md5.",
        deleted_location=Location(
            start_line=4,
            end_line=4,
            start_column=16,
            end_column=20,
        ),
        inserted_content="sha256",
    )


class TestResultSuppressionLifecycle:
    def test_normal_alert_keeps_its_level_message_and_fixes(self):
        fix = make_fix()
        result = Result(
            rule_id="PY004",
            location=Location(start_line=4, end_line=4),
            level=Level.ERROR,
            message="The hash function 'hashlib.md5' is vulnerable.",
            fixes=[fix],
            snippet="hashlib.md5()\n",
        )

        assert result.suppression is None
        assert result.level == Level.ERROR
        assert result.message == (
            "The hash function 'hashlib.md5' is vulnerable."
        )
        assert result.fixes == [fix]
        assert result.fixes[0].description == (
            "Use a strong hash instead of md5."
        )
        assert result.snippet == "hashlib.md5()\n"

    def test_applying_suppression_switches_to_suppressed_state(self):
        fix = make_fix()
        snippet = "hashlib.md5()  # suppress: PY004\n"
        result = Result(
            rule_id="PY004",
            location=Location(start_line=4, end_line=4),
            level=Level.ERROR,
            message="Original vulnerability message.",
            fixes=[fix],
            snippet=snippet,
        )
        suppression = make_suppression()

        result.suppression = suppression

        assert result.suppression is suppression
        assert result.level == Level.NOTE
        assert result.message == SUPPRESSION_MESSAGE
        assert result.message == SUPPRESSED_MESSAGE
        assert result.fixes == []
        # The snippet still corresponds to the original source position.
        assert result.snippet == snippet
        assert "hashlib.md5()" in result.snippet

    def test_clearing_suppression_restores_pre_suppression_state(self):
        fix = make_fix()
        snippet = "hashlib.md5()\n"
        result = Result(
            rule_id="PY004",
            location=Location(start_line=4, end_line=4),
            level=Level.WARNING,
            message="Original warning message.",
            fixes=[fix],
            snippet=snippet,
        )

        original_level = result.level
        original_message = result.message
        original_fixes = result.fixes
        original_snippet = result.snippet

        result.suppression = make_suppression()
        assert result.level == Level.NOTE
        assert result.message == SUPPRESSED_MESSAGE
        assert result.fixes == []

        result.suppression = None

        assert result.suppression is None
        assert result.level == original_level == Level.WARNING
        assert (
            result.message == original_message == "Original warning message."
        )
        assert result.fixes == original_fixes
        # The original fix objects are restored, not copies.
        assert result.fixes[0] is fix
        assert result.snippet == original_snippet == snippet
        assert "hashlib.md5()" in result.snippet

    def test_suppression_supplied_to_constructor_follows_lifecycle(self):
        suppression = make_suppression()
        result = Result(
            rule_id="PY004",
            location=Location(start_line=4, end_line=4),
            level=Level.ERROR,
            message="Constructor original message.",
            fixes=[make_fix()],
            snippet="hashlib.md5()\n",
            suppression=suppression,
        )

        assert result.suppression is suppression
        assert result.level == Level.NOTE
        assert result.message == SUPPRESSED_MESSAGE
        assert result.fixes == []

        result.suppression = None

        assert result.level == Level.ERROR
        assert result.message == "Constructor original message."
        assert len(result.fixes) == 1
        assert result.fixes[0].inserted_content == "sha256"

    def test_replacing_suppression_does_not_lose_restore_values(self):
        result = Result(
            rule_id="PY004",
            location=Location(start_line=4, end_line=4),
            level=Level.ERROR,
            message="Original message.",
            fixes=[make_fix()],
            snippet="hashlib.md5()\n",
        )

        result.suppression = make_suppression(rules={"PY004"})
        result.suppression = make_suppression(rules={"PY005"})

        assert result.level == Level.NOTE
        assert result.message == SUPPRESSED_MESSAGE
        assert result.fixes == []

        result.suppression = None

        assert result.level == Level.ERROR
        assert result.message == "Original message."
        assert len(result.fixes) == 1

    def test_clearing_without_an_active_suppression_is_a_noop(self):
        result = Result(
            rule_id="PY001",
            location=Location(start_line=2, end_line=2),
            level=Level.NOTE,
            message="A note.",
            snippet="assert True\n",
        )

        result.suppression = None

        assert result.suppression is None
        assert result.level == Level.NOTE
        assert result.message == "A note."
        assert result.fixes == []

    def test_snippet_built_from_artifact_remains_stable_across_toggle(
        self, tmp_path
    ):
        source = "import hashlib\n\nhashlib.md5()\n"
        path = tmp_path / "sample.py"
        path.write_text(source, encoding="utf-8")

        artifact = Artifact(str(path))
        artifact.contents = source.encode("utf-8")
        location = Location(
            start_line=3,
            end_line=3,
            start_column=0,
            end_column=13,
        )
        result = Result(
            rule_id="PY004",
            location=location,
            artifact=artifact,
            level=Level.ERROR,
            message="Weak hash.",
            fixes=[make_fix()],
        )

        snippet_before = result.snippet
        assert "hashlib.md5()" in snippet_before

        result.suppression = make_suppression()
        assert result.snippet == snippet_before
        assert "hashlib.md5()" in result.snippet

        result.suppression = None
        assert result.snippet == snippet_before
        assert "hashlib.md5()" in result.snippet
