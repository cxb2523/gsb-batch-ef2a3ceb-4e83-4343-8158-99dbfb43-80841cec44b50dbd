# Copyright 2024 Secure Sauce LLC
# SPDX-License-Identifier: BUSL-1.1
from typing import Optional

from precli.core.artifact import Artifact
from precli.core.fix import Fix
from precli.core.kind import Kind
from precli.core.level import Level
from precli.core.linecache import LineCache
from precli.core.location import Location
from precli.core.suppression import Suppression
from precli.rules import Rule

#: Message shown for a result whose suppression is active.
SUPPRESSION_MESSAGE = "This issue is being suppressed via an inline comment."


class Result:
    def __init__(
        self,
        rule_id: str,
        location: Location,
        artifact: Optional[Artifact] = None,
        kind: Kind = Kind.FAIL,
        level: Optional[Level] = None,
        message: Optional[str] = None,
        fixes: Optional[list[Fix]] = None,
        suppression: Optional[Suppression] = None,
        snippet: Optional[str] = None,
    ):
        self._rule_id = rule_id
        self._artifact = artifact
        self._kind = kind
        rule = Rule.get_by_id(self._rule_id)
        default_config = rule.config if rule else None
        self._rank = default_config.rank if default_config else -1.0
        if level:
            self._level = level
        elif default_config:
            self._level = default_config.level
        self._location = location
        if message:
            self._message = message
        else:
            self._message = Rule.get_by_id(self._rule_id).message
        self._fixes = fixes if fixes is not None else []

        # The suppression is the single source of truth for the result
        # lifecycle. While active it swaps the level, message and fixes to
        # their suppressed values; the pre-suppression values are retained
        # here so clearing the suppression restores them exactly.
        self._suppression: Optional[Suppression] = None
        self._unsuppressed_level: Optional[Level] = None
        self._unsuppressed_message: Optional[str] = None
        self._unsuppressed_fixes: Optional[list[Fix]] = None

        if snippet is not None:
            self._snippet = snippet
        else:
            self._init_snippet(artifact)

        if suppression is not None:
            self.suppression = suppression

    def _init_snippet(self, artifact: Artifact):
        if artifact is not None:
            self._snippet = ""
            try:
                linecache = LineCache(
                    artifact.file_name,
                    artifact.contents.decode(encoding=artifact.encoding),
                )
                for i in range(
                    self._location.start_line - 1, self._location.end_line + 2
                ):
                    self._snippet += linecache.getline(i)
            except UnicodeDecodeError:
                pass

    @property
    def rule_id(self) -> str:
        """
        The ID of the rule.

        The IDs match ??XXX where ?? is language identifier and XXX is a
        unique number.
        """
        return self._rule_id

    @property
    def artifact(self) -> Optional[Artifact]:
        """Artifact, typically the file."""
        return self._artifact

    @artifact.setter
    def artifact(self, artifact: Artifact):
        """Set the file artifact."""
        self._artifact = artifact
        self._init_snippet(artifact)

    @property
    def location(self) -> Location:
        """
        The location of the issue.

        A location object indicates coordinates within a source file where
        the issue was found.
        """
        return self._location

    @property
    def kind(self) -> Kind:
        """
        The nature of the result.

        Typically having a value of pass or fail to indicate the nature of
        the result.
        """
        return self._kind

    @property
    def level(self) -> Level:
        """
        The result severity level.

        Setting a suppression switches the level to NOTE; clearing the
        suppression restores the level held before suppression.
        """
        return self._level

    @property
    def message(self) -> str:
        """The result issue message.

        While suppressed this is the suppression notice; clearing the
        suppression restores the original issue message.
        """
        return self._message

    @property
    def rank(self) -> float:
        """
        The rank of the issue.

        The value defaults to the value from the default configuration of the
        rule.
        """
        return self._rank

    @property
    def fixes(self) -> list[Fix]:
        """The suggested fixes for the issue.

        Suppressed results expose no fixes; clearing the suppression restores
        the original fix suggestions.
        """
        return self._fixes

    @property
    def suppression(self) -> Optional[Suppression]:
        """Possible suppressions of the result."""
        return self._suppression

    @suppression.setter
    def suppression(self, suppression: Optional[Suppression]):
        """Set or clear the suppression of this result.

        Assigning a :class:`Suppression` immediately moves the result into
        its suppressed lifecycle state: the level becomes ``NOTE``, the
        message becomes the suppression notice and the fixes are cleared.
        Assigning ``None`` restores the level, message and fixes that were
        in place before the suppression was applied. The snippet is never
        touched because it describes the original source location.
        """
        if suppression is None:
            if self._suppression is not None:
                self._level = self._unsuppressed_level
                self._message = self._unsuppressed_message
                self._fixes = self._unsuppressed_fixes
                self._unsuppressed_level = None
                self._unsuppressed_message = None
                self._unsuppressed_fixes = None
            self._suppression = None
            return

        if self._suppression is None:
            # Capture the active (pre-suppression) lifecycle values only on
            # the transition from unsuppressed to suppressed so that
            # replacing one suppression with another does not overwrite the
            # values needed for restoration.
            self._unsuppressed_level = self._level
            self._unsuppressed_message = self._message
            self._unsuppressed_fixes = self._fixes

        self._suppression = suppression
        self._level = Level.NOTE
        self._message = SUPPRESSION_MESSAGE
        self._fixes = []

    @property
    def snippet(self) -> str:
        """Snippet of context of the code."""
        return self._snippet
