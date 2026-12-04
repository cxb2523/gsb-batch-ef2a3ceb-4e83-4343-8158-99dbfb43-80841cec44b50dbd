"""
Tests that the cached set of trusted principals (`valid_principals`) is isolated
per config instance.

`PrincipalCheckingRule` used to keep the cache in a class attribute, so scanning
with one config and then another in the same process could make the second scan
reuse principals derived from the first config. These tests pin the expected
behaviour for both the base rule and the cross-account subclass.
"""

from typing import Dict, Optional

import pytest
from pycfmodel.model.cf_model import CFModel

from cfripper.config.config import Config
from cfripper.model.result import Result
from cfripper.rules.base_rules import PrincipalCheckingRule
from cfripper.rules.cross_account_trust import CrossAccountTrustRule
from cfripper.rules.s3_bucket_policy import S3BucketPolicyPrincipalRule
from cfripper.rules.wildcard_principals import GenericWildcardPrincipalRule
from tests.utils import get_cfmodel_from


class FakePrincipalCheckingRule(PrincipalCheckingRule):
    def invoke(self, cfmodel: CFModel, extras: Optional[Dict] = None) -> Result:
        return Result()


@pytest.fixture()
def cross_account_template():
    return get_cfmodel_from("rules/CrossAccountTrustRule/iam_root_role_cross_account.json").resolve()


def test_valid_principals_are_isolated_between_configs():
    rule = FakePrincipalCheckingRule(
        Config(
            aws_account_id="111111111111",
            aws_principals=["principal-a"],
            aws_service_accounts={"service-a": ["svc-a-1", "svc-a-2"]},
        )
    )

    first_principals = rule.valid_principals
    assert first_principals == {"111111111111", "principal-a", "svc-a-1", "svc-a-2"}

    # Reusing the same rule instance with a different config must not return
    # principals cached for the first config.
    rule._config = Config(
        aws_account_id="222222222222",
        aws_principals=["principal-b"],
        aws_service_accounts={"service-b": ["svc-b-1"]},
    )

    assert rule.valid_principals == {"222222222222", "principal-b", "svc-b-1"}
    # The first config's principals must not leak into the second scan.
    assert "111111111111" not in rule.valid_principals
    assert "principal-a" not in rule.valid_principals
    assert "svc-a-1" not in rule.valid_principals


def test_valid_principals_are_recomputed_for_each_config_in_sequence():
    # Mirrors the real-world usage: one rule instance scanned twice in the same
    # process with different configs.
    rule = FakePrincipalCheckingRule(Config(aws_account_id="111111111111"))
    assert "111111111111" in rule.valid_principals

    rule._config = Config(aws_account_id="222222222222")
    second_principals = rule.valid_principals
    assert "222222222222" in second_principals
    assert "111111111111" not in second_principals

    # Switching back to the first config recomputes its set correctly.
    rule._config = Config(aws_account_id="111111111111")
    assert "111111111111" in rule.valid_principals
    assert "222222222222" not in rule.valid_principals


def test_valid_principals_cache_is_stored_on_the_instance_not_the_class():
    rule_a = FakePrincipalCheckingRule(
        Config(aws_account_id="111111111111", aws_service_accounts={"service-a": ["a1"]})
    )
    rule_b = FakePrincipalCheckingRule(
        Config(aws_account_id="222222222222", aws_service_accounts={"service-b": ["b1"]})
    )

    rule_a.valid_principals

    # No class-level cache may exist that rule_b could inherit.
    assert not hasattr(PrincipalCheckingRule, "_valid_principals")
    assert rule_b.valid_principals == {"222222222222", "b1"}
    assert rule_a.valid_principals == {"111111111111", "a1"}


def test_get_allowed_from_config_follows_the_current_config():
    rule = FakePrincipalCheckingRule(Config(aws_service_accounts={"service-a": ["a1", "a2"], "service-b": ["b1"]}))
    assert rule._get_allowed_from_config(["service-a"]) == {"a1", "a2"}
    assert rule._get_allowed_from_config(["service-b"]) == {"b1"}
    assert rule._get_allowed_from_config() == {"a1", "a2", "b1"}

    rule._config = Config(aws_service_accounts={"service-c": ["c1", "c2"]})
    assert rule._get_allowed_from_config() == {"c1", "c2"}
    assert rule._get_allowed_from_config(["service-c"]) == {"c1", "c2"}


def test_cross_account_trust_rule_principals_change_with_config(cross_account_template):
    # The template trusts principals in accounts 123456789 and 999999999.
    config = Config(aws_account_id="123456789")
    rule = CrossAccountTrustRule(config)
    result = rule.invoke(cross_account_template)
    assert not result.valid
    assert {failure.reason for failure in result.failures} == {
        "RootRole has forbidden cross-account trust relationship with arn:aws:iam::999999999:role/someuser@bla.com"
    }

    # Pointing the same rule at a different config, where 999999999 is now the
    # trusted account, must invalidate the previously cached principals: the
    # remaining principals belong to 123456789 and are therefore cross-account.
    rule._config = Config(aws_account_id="999999999")
    result = rule.invoke(cross_account_template)
    assert not result.valid
    assert {failure.reason for failure in result.failures} == {
        "RootRole has forbidden cross-account trust relationship with arn:aws:iam::123456789:user/someuser@bla.com",
        "RootRole has forbidden cross-account trust relationship with arn:aws:iam::123456789:root",
    }


def test_cross_account_trust_rule_does_not_inherit_aws_principals(cross_account_template):
    # Cross-account rules deliberately exclude `aws_principals` from the trusted
    # set (only service accounts and the current account count).
    rule = CrossAccountTrustRule(Config(aws_account_id="123456789", aws_principals=["arn:aws:iam::999999999:root"]))
    result = rule.invoke(cross_account_template)
    assert not result.valid
    assert all("999999999" in failure.reason for failure in result.failures)


def test_s3_bucket_policy_rule_follows_aws_principals_from_each_config():
    # `S3BucketPolicyPrincipalRule` uses the base `valid_principals` property, so
    # principals allowed in one config must not leak into the next scan.
    template = get_cfmodel_from("rules/S3BucketPolicyPrincipalRule/bad_template.json").resolve()

    rule = S3BucketPolicyPrincipalRule(Config(aws_account_id="123456789012", aws_principals=["1234556", "1234557"]))
    first_result = rule.invoke(template)
    assert first_result.valid

    # Switching to a config without those principals must surface both violations
    # instead of reusing the cached set from the first config.
    rule._config = Config(aws_account_id="123456789012")
    second_result = rule.invoke(template)
    assert not second_result.valid
    offending = {
        account for failure in second_result.failures for account in ("1234556", "1234557") if account in failure.reason
    }
    assert offending == {"1234556", "1234557"}


def test_wildcard_principal_rule_service_filter_follows_the_current_config():
    # GenericWildcardPrincipalRule exempts identifiers returned by
    # `_get_allowed_from_config(services=None)`. A second config with different
    # service accounts must use its own service accounts, not the first config's.
    rule = GenericWildcardPrincipalRule(
        Config(aws_account_id="123456789012", aws_service_accounts={"elb": ["999000111222"]})
    )
    assert rule._get_allowed_from_config() == {"999000111222"}

    rule._config = Config(aws_account_id="123456789012", aws_service_accounts={"cloudtrail": ["888000333444"]})
    assert rule._get_allowed_from_config() == {"888000333444"}
    assert rule.valid_principals == {"123456789012", "888000333444"}
    assert "999000111222" not in rule.valid_principals


def test_reusing_rule_instance_with_two_different_account_configs_isolation_end_to_end(cross_account_template):
    # Acceptance scenario verbatim: two configs with different `aws_account_id`
    # invoking the same rule instance in sequence, each getting its own set.
    first_config = Config(aws_account_id="123456789")
    second_config = Config(aws_account_id="999999999")

    rule = CrossAccountTrustRule(first_config)
    first_set = set(rule.valid_principals)

    rule._config = second_config
    second_set = set(rule.valid_principals)

    assert "123456789" in first_set and "999999999" not in first_set
    assert "999999999" in second_set and "123456789" not in second_set

    # Both scans with the same rule instance produce the correct mirror-image
    # decisions on the same template.
    rule._config = first_config
    first_result = rule.invoke(cross_account_template)
    rule._config = second_config
    second_result = rule.invoke(cross_account_template)
    assert {f.reason for f in first_result.failures} != {f.reason for f in second_result.failures}
