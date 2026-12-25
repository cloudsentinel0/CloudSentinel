"""The policy for the scanner's own role."""

import make_policy
import pytest

from cloudsentinel.collect.catalogue import load


def test_the_saved_policy_fits_the_catalogue() -> None:
    assert make_policy.POLICY.read_text() == make_policy.as_text(make_policy.build(load()))


def test_it_allows_reading_settings_and_nothing_else() -> None:
    allow, deny = make_policy.build(load())["Statement"]
    assert len(allow["Action"]) == 115
    assert not [a for a in allow["Action"] if "*" in a]
    only = {"Describe", "Get", "List", "Lookup", "Simulate", "GET"}
    assert not [a for a in allow["Action"] if not a.split(":")[1].startswith(tuple(only))]
    assert (allow["Effect"], deny["Effect"]) == ("Allow", "Deny")
    assert {"s3:GetObject*", "secretsmanager:GetSecretValue", "kms:Decrypt"} <= set(deny["Action"])


def test_a_deny_that_blocks_a_call_we_need_is_noticed() -> None:
    with pytest.raises(ValueError, match="s3:GetBucketPolicy"):
        make_policy.build(load(), ["s3:getbucketp*"])


def test_a_policy_that_is_too_long_is_noticed() -> None:
    with pytest.raises(ValueError, match="characters"):
        make_policy.build(load(), [f"x:Action{n}" for n in range(300)])
