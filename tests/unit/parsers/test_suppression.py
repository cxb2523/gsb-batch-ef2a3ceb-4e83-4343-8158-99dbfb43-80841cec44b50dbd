# Copyright 2026 Secure Sauce LLC
# SPDX-License-Identifier: BUSL-1.1
"""Unit tests for inline suppression comment parsing.

Covers multiple rule references on a single comment line (comma and
whitespace separated), case-insensitive matching of rule IDs and rule names,
and the requirement that a suppression only applies to results produced by
the referenced rules.
"""

from types import SimpleNamespace

from precli.core.artifact import Artifact
from precli.core.level import Level
from precli.parsers import go
from precli.parsers import python


class TestSuppressionCommentParsing:
    @classmethod
    def setup_class(cls):
        cls.python_parser = python.Python(skip_tests=False)
        cls.go_parser = go.Go()

    def _parse_python(self, tmp_path, source: str, config=None):
        path = tmp_path / "sample.py"
        path.write_text(source, encoding="utf-8")
        return self.python_parser.parse(
            Artifact(str(path)), config if config is not None else {}
        )

    def test_multiple_rule_ids_comma_separated(self, tmp_path):
        source = (
            "import hashlib\n"
            "\n"
            "hashlib.md5()  # suppress: PY001, PY002, PY003, PY004, PY005\n"
        )
        results = self._parse_python(tmp_path, source)

        assert len(results) == 1
        result = results[0]
        assert result.rule_id == "PY004"
        assert result.level == Level.NOTE
        assert result.suppression is not None
        assert result.suppression.rules == {
            "PY001",
            "PY002",
            "PY003",
            "PY004",
            "PY005",
        }

    def test_multiple_rule_ids_without_spaces_after_commas(self, tmp_path):
        source = (
            "import hashlib\n" "\n" "hashlib.md5()  # suppress: PY001,PY004\n"
        )
        results = self._parse_python(tmp_path, source)

        assert len(results) == 1
        result = results[0]
        assert result.rule_id == "PY004"
        assert result.level == Level.NOTE
        # Every token on the line is captured, not just the last repetition.
        assert result.suppression.rules == {"PY001", "PY004"}

    def test_multiple_rule_ids_separated_by_whitespace(self, tmp_path):
        source = (
            "import hashlib\n" "\n" "hashlib.md5()  # suppress: PY003 PY004\n"
        )
        results = self._parse_python(tmp_path, source)

        result = results[0]
        assert result.rule_id == "PY004"
        assert result.level == Level.NOTE
        assert result.suppression.rules == {"PY003", "PY004"}

    def test_rule_id_matched_case_insensitively_lowercase(self, tmp_path):
        source = "import hashlib\n" "\n" "hashlib.md5()  # suppress: py004\n"
        results = self._parse_python(tmp_path, source)

        result = results[0]
        assert result.rule_id == "PY004"
        assert result.level == Level.NOTE
        # The comment spelling is normalized to the canonical rule ID.
        assert result.suppression.rules == {"PY004"}

    def test_rule_id_matched_case_insensitively_mixed_case(self, tmp_path):
        source = "import hashlib\n" "\n" "hashlib.md5()  # suppress: Py004\n"
        results = self._parse_python(tmp_path, source)

        assert results[0].level == Level.NOTE
        assert results[0].suppression.rules == {"PY004"}

    def test_suppress_keyword_matched_case_insensitively(self, tmp_path):
        source = "import hashlib\n" "\n" "hashlib.md5()  # SUPPRESS: PY004\n"
        results = self._parse_python(tmp_path, source)

        assert results[0].level == Level.NOTE
        assert results[0].suppression.rules == {"PY004"}

    def test_rule_name_matched_case_insensitively_snake_case(self, tmp_path):
        # ``improper_check`` is the unique name of PY001 (the assert rule,
        # which is disabled in its default configuration).
        source = "assert True  # suppress: IMPROPER_CHECK\n"
        results = self._parse_python(
            tmp_path, source, config={"enabled": ["all"]}
        )

        assert len(results) == 1
        result = results[0]
        assert result.rule_id == "PY001"
        assert result.level == Level.NOTE
        assert result.suppression.rules == {"PY001"}

    def test_rule_name_lowercase_snake_case(self, tmp_path):
        source = "assert True  # suppress: improper_check\n"
        results = self._parse_python(
            tmp_path, source, config={"enabled": ["all"]}
        )

        result = results[0]
        assert result.rule_id == "PY001"
        assert result.level == Level.NOTE
        assert result.suppression.rules == {"PY001"}

    def test_shared_rule_name_resolves_to_all_holders(self, tmp_path):
        # ``reversible_one_way_hash`` is the CWE-derived name shared by the
        # weak-hash rules PY002, PY004 and PY006.
        source = (
            "import hashlib\n"
            "\n"
            "hashlib.md5()  # suppress: reversible_one_way_hash\n"
        )
        results = self._parse_python(tmp_path, source)

        result = results[0]
        assert result.rule_id == "PY004"
        assert result.level == Level.NOTE
        assert result.suppression.rules == {"PY002", "PY004", "PY006"}

    def test_only_named_rule_is_suppressed_when_multiple_alert_on_line(
        self, tmp_path
    ):
        # A single line produces both PY004 (weak hash) and PY001 (assert).
        # The comment names only PY004, so PY001 must remain a live warning.
        source = (
            "import hashlib\n"
            "\n"
            "hashlib.md5(); assert True  # suppress: PY004\n"
        )
        results = self._parse_python(
            tmp_path, source, config={"enabled": ["all"]}
        )

        assert len(results) == 2
        by_rule = {result.rule_id: result for result in results}

        suppressed = by_rule["PY004"]
        assert suppressed.level == Level.NOTE
        assert suppressed.suppression is not None
        assert suppressed.suppression.rules == {"PY004"}

        untouched = by_rule["PY001"]
        assert untouched.level == Level.WARNING
        assert untouched.suppression is None

    def test_wrong_rule_reference_does_not_suppress(self, tmp_path):
        source = "import hashlib\n" "\n" "hashlib.md5()  # suppress: PY005\n"
        results = self._parse_python(tmp_path, source)

        result = results[0]
        assert result.rule_id == "PY004"
        assert result.level == Level.ERROR
        assert result.suppression is None

    def test_unknown_rule_reference_creates_no_suppression(self, tmp_path):
        source = "import hashlib\n" "\n" "hashlib.md5()  # suppress: NOPE999\n"
        results = self._parse_python(tmp_path, source)

        result = results[0]
        assert result.rule_id == "PY004"
        assert result.level == Level.ERROR
        assert result.suppression is None

    def test_trailing_prose_after_rule_list_is_ignored(self, tmp_path):
        source = (
            "import hashlib\n"
            "\n"
            "hashlib.md5()  # suppress: PY004 for legacy compatibility\n"
        )
        results = self._parse_python(tmp_path, source)

        result = results[0]
        assert result.rule_id == "PY004"
        assert result.level == Level.NOTE
        assert result.suppression.rules == {"PY004"}

    def test_kebab_case_name_and_suffixed_id_resolve_case_insensitively(self):
        parser = python.Python(skip_tests=False)
        parser.rules["custom-rule"] = SimpleNamespace(
            id="PY001C",
            name="requests-insecure-verify",
        )

        assert parser._resolve_suppressed_rules(
            "Requests-Insecure-Verify"
        ) == {"PY001C"}
        assert parser._resolve_suppressed_rules("py001c") == {"PY001C"}
        assert parser._resolve_suppressed_rules(
            "requests-insecure-verify"
        ) == {"PY001C"}
        assert parser._resolve_suppressed_rules("does-not-exist") == set()
        assert parser._resolve_suppressed_rules("  ") == set()

    def test_go_rule_name_matched_case_insensitively(self, tmp_path):
        path = tmp_path / "sample.go"
        path.write_text(
            "package main\n"
            "\n"
            'import "crypto/md5"\n'
            "\n"
            "func main() {\n"
            "\th := md5.New() // suppress: REVERSIBLE_ONE_WAY_HASH\n"
            "}\n",
            encoding="utf-8",
        )
        results = self.go_parser.parse(Artifact(str(path)))

        assert len(results) == 1
        result = results[0]
        assert result.rule_id == "GO002"
        assert result.level == Level.NOTE
        assert result.suppression.rules == {"GO002"}
