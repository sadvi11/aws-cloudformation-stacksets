"""Do these templates actually carry the controls they claim?

cfn-lint checks that a template is valid CloudFormation. Valid and secure are
different questions - a template with no encryption anywhere is perfectly
valid.

These assert the security properties, and they run against two inputs: the
real templates, which must pass, and a deliberately broken fixture, which must
fail. A check that has only ever seen correct input is a check nobody has
tested.
"""
import os

import pytest
import yaml

HERE = os.path.dirname(__file__)
TEMPLATE_DIR = os.path.join(HERE, "..", "templates")
BAD_TEMPLATE = os.path.join(HERE, "fixtures", "insecure-baseline.yaml")


class CfnLoader(yaml.SafeLoader):
    """CloudFormation short forms are YAML tags SafeLoader rejects.

    !Ref, !GetAtt, !Sub and friends parse as unknown tags. They are resolved
    to a plain representation here because these tests care about structure,
    not about evaluating intrinsics.
    """


def _tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return {f"Fn::{suffix}": loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {f"Fn::{suffix}": loader.construct_sequence(node)}
    return {f"Fn::{suffix}": loader.construct_mapping(node)}


CfnLoader.add_multi_constructor("!", _tag)


def load(path):
    with open(path) as f:
        return yaml.load(f, Loader=CfnLoader)


def resources_of(doc, cfn_type):
    return {
        name: body
        for name, body in (doc.get("Resources") or {}).items()
        if body.get("Type") == cfn_type
    }


@pytest.fixture(scope="session")
def baseline():
    return load(os.path.join(TEMPLATE_DIR, "security-baseline.yaml"))


@pytest.fixture(scope="session")
def insecure():
    return load(BAD_TEMPLATE)


# ---------------------------------------------------------------------------
# The checks, expressed once so they can run against both inputs
# ---------------------------------------------------------------------------
def buckets_are_encrypted(doc):
    for name, b in resources_of(doc, "AWS::S3::Bucket").items():
        if not b.get("Properties", {}).get("BucketEncryption"):
            return False, f"{name} has no BucketEncryption"
    return True, ""


def buckets_block_public_access(doc):
    for name, b in resources_of(doc, "AWS::S3::Bucket").items():
        cfg = b.get("Properties", {}).get("PublicAccessBlockConfiguration")
        if not cfg or not all(
            cfg.get(k) is True
            for k in (
                "BlockPublicAcls",
                "BlockPublicPolicy",
                "IgnorePublicAcls",
                "RestrictPublicBuckets",
            )
        ):
            return False, f"{name} does not block all four public access vectors"
    return True, ""


def trails_are_multi_region_and_validated(doc):
    for name, t in resources_of(doc, "AWS::CloudTrail::Trail").items():
        p = t.get("Properties", {})
        if p.get("IsMultiRegionTrail") is not True:
            return False, f"{name} is single-region - other regions are unrecorded"
        if p.get("EnableLogFileValidation") is not True:
            return False, f"{name} has no log file validation - tampering is undetectable"
    return True, ""


def no_security_group_open_to_the_world(doc):
    for name, sg in resources_of(doc, "AWS::EC2::SecurityGroup").items():
        for rule in sg.get("Properties", {}).get("SecurityGroupIngress") or []:
            if rule.get("CidrIp") == "0.0.0.0/0":
                return False, f"{name} admits 0.0.0.0/0"
    return True, ""


def volumes_are_encrypted(doc):
    for name, v in resources_of(doc, "AWS::EC2::Volume").items():
        if v.get("Properties", {}).get("Encrypted") is not True:
            return False, f"{name} is unencrypted"
    return True, ""


CHECKS = [
    buckets_are_encrypted,
    buckets_block_public_access,
    trails_are_multi_region_and_validated,
    no_security_group_open_to_the_world,
    volumes_are_encrypted,
]


# ---------------------------------------------------------------------------
# The real template must pass every check
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_baseline_passes(baseline, check):
    ok, why = check(baseline)
    assert ok, why


# ---------------------------------------------------------------------------
# The broken fixture must fail them. This is the half that proves the checks
# work at all.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_insecure_fixture_is_rejected(insecure, check):
    ok, _ = check(insecure)
    assert not ok, (
        f"{check.__name__} PASSED the deliberately insecure fixture - it is not "
        "detecting anything"
    )


# ---------------------------------------------------------------------------
# Properties specific to the audit trail
# ---------------------------------------------------------------------------
def test_audit_bucket_survives_stack_deletion(baseline):
    """Deleting the stack must not destroy the record of what happened before.

    That window is exactly what an attacker would want removed.
    """
    for name, b in resources_of(baseline, "AWS::S3::Bucket").items():
        assert b.get("DeletionPolicy") == "Retain", (
            f"{name} would be deleted with the stack, taking the audit trail"
        )


def test_audit_bucket_denies_plaintext_http(baseline):
    policies = resources_of(baseline, "AWS::S3::BucketPolicy")
    assert policies, "the audit bucket has no policy"
    found = False
    for name, p in policies.items():
        for stmt in p["Properties"]["PolicyDocument"]["Statement"]:
            cond = stmt.get("Condition", {}).get("Bool", {})
            if stmt.get("Effect") == "Deny" and cond.get("aws:SecureTransport") is False:
                found = True
    assert found, (
        "nothing denies aws:SecureTransport=false - the audit trail is readable "
        "over plain HTTP"
    )


def test_config_recorder_has_rules_attached(baseline):
    """A recorder with no rules observes everything and enforces nothing."""
    recorders = resources_of(baseline, "AWS::Config::ConfigurationRecorder")
    rules = resources_of(baseline, "AWS::Config::ConfigRule")
    assert recorders, "no Config recorder"
    assert len(rules) >= 4, f"only {len(rules)} Config rules attached"


def test_log_retention_is_bounded(baseline):
    """An unbounded retention default is the most common source of quiet spend."""
    lifecycle = None
    for _, b in resources_of(baseline, "AWS::S3::Bucket").items():
        lifecycle = b.get("Properties", {}).get("LifecycleConfiguration")
    assert lifecycle, "no lifecycle policy - logs accumulate forever"
    rules = lifecycle.get("Rules") or []
    assert any(r.get("ExpirationInDays") for r in rules), (
        "no expiration rule - storage grows without limit"
    )


# ---------------------------------------------------------------------------
# StackSet operational safety
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def stackset():
    return load(os.path.join(TEMPLATE_DIR, "baseline-stackset.yaml"))


def test_stackset_stops_on_first_failure(stackset):
    """The default tolerates failures and keeps going.

    That turns one bad template into many half-configured accounts, and
    half-configured is harder to reason about than not-configured.
    """
    sets = resources_of(stackset, "AWS::CloudFormation::StackSet")
    assert sets, "no StackSet defined"
    for name, s in sets.items():
        prefs = s["Properties"].get("OperationPreferences", {})
        assert prefs.get("FailureToleranceCount") == 0, (
            f"{name} tolerates failures - a broken template would roll out widely"
        )
        assert prefs.get("MaxConcurrentCount") == 1, (
            f"{name} deploys concurrently - a broken template hits many accounts "
            "before anyone notices"
        )


def test_stackset_removes_stacks_when_an_account_leaves(stackset):
    """Otherwise a stack is orphaned in an account nobody governs any more."""
    for name, s in resources_of(stackset, "AWS::CloudFormation::StackSet").items():
        auto = s["Properties"].get("AutoDeployment", {})
        assert auto.get("Enabled") is True, (
            f"{name}: auto-deployment off - new accounts get no baseline"
        )
        assert auto.get("RetainStacksOnAccountRemoval") is False, (
            f"{name}: stacks are retained when an account leaves the OU"
        )


def test_stackset_declares_iam_capability(stackset):
    """The baseline creates an IAM role. Without this the StackSet fails in
    every account with a message that does not obviously say why.
    """
    for name, s in resources_of(stackset, "AWS::CloudFormation::StackSet").items():
        caps = s["Properties"].get("Capabilities") or []
        assert any("IAM" in c for c in caps), f"{name} does not declare an IAM capability"
