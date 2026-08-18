# CloudFormation StackSets — an organization-wide security baseline

[![CI](https://github.com/sadvi11/aws-cloudformation-stacksets/actions/workflows/ci.yml/badge.svg)](https://github.com/sadvi11/aws-cloudformation-stacksets/actions/workflows/ci.yml)
![CloudFormation](https://img.shields.io/badge/CloudFormation-StackSets-FF9900?logo=amazonaws&logoColor=white)
![cfn-lint](https://img.shields.io/badge/cfn--lint-0%20findings-3ecca0)
![Tests](https://img.shields.io/badge/tests-17%2C%20both%20directions-2088ff)
![License](https://img.shields.io/badge/License-MIT-green)

A security baseline — CloudTrail, Config with four rules, GuardDuty, encrypted
log storage — deployed to **every account in an organization**, including
accounts created after it is set up.

**17 assertions, run in both directions:** the real templates must pass, and a
deliberately insecure fixture must fail.

---

## Why this repository is the most completely verified of the three

`cfn-lint` validates CloudFormation **offline**, against AWS's published
resource specification. No account, no credentials, no deployment.

So unlike a Terraform plan — which proves the configuration composes — this
genuinely proves the templates are **correct CloudFormation**. There is no
"never deployed" caveat on template validity itself.

What it does *not* prove is that the StackSet has been rolled out to a real
organization. It has not.

## cfn-lint caught a resource type I invented

Worth recording, because it is the argument for the tool.

The first draft used `AWS::S3::AccountPublicAccessBlock` to set account-level
public access blocking. cfn-lint rejected it:

```
E3006 Resource type 'AWS::S3::AccountPublicAccessBlock' does not exist
```

**It doesn't exist.** Account-level blocking is an S3 Control API call
(`PutPublicAccessBlock`) with no native CloudFormation resource — doing it in
CFN needs a Lambda-backed custom resource.

That would have deployed fine right up until it didn't. The template now says
so in a comment, and points at where the control actually belongs: a Service
Control Policy, which has the better property of not being switchable from
inside the account.

---

## What the baseline deploys

| Resource | Why |
|---|---|
| **CloudTrail** — multi-region, log-file validation | Activity in an unwatched region is exactly where it happens |
| **Config recorder + 4 rules** | A recorder with no rules observes everything and enforces nothing |
| **GuardDuty** | Conditional, since enabling it twice under a delegated admin is an error |
| **S3 bucket** — KMS, versioned, `DeletionPolicy: Retain` | Deleting the stack must not destroy the record of what happened before |
| **Bucket policy** denying `aws:SecureTransport: false` | Otherwise the audit trail is readable over plain HTTP |
| **Lifecycle** — IA at 30d, Glacier at 90d, expiry | Unbounded retention is the quietest source of cloud spend |

## Three StackSet settings that matter

```yaml
PermissionModel: SERVICE_MANAGED
AutoDeployment:
  Enabled: true
  RetainStacksOnAccountRemoval: false
OperationPreferences:
  MaxConcurrentCount: 1
  FailureToleranceCount: 0
```

**`SERVICE_MANAGED`** uses Organizations' own trust path. `SELF_MANAGED` needs
an execution role in every target account — one more thing to get wrong, per
account.

**`AutoDeployment`** is what makes "every account is covered" stay true. An
account created tomorrow gets the baseline with nobody doing anything.

**`FailureToleranceCount: 0` with `MaxConcurrentCount: 1`** deploys to one
account first and stops on the first failure. The defaults tolerate failures
and continue — which turns one bad template into many half-configured accounts,
and half-configured is harder to reason about than not-configured.

---

## Tested in both directions

```console
$ cfn-lint templates/*.yaml
(no output — zero findings)

$ cfn-lint tests/fixtures/insecure-baseline.yaml
E3002/W2001/... rejected, as required

$ pytest tests/ -v
test_baseline_passes[buckets_are_encrypted]                     PASSED
test_baseline_passes[buckets_block_public_access]               PASSED
test_baseline_passes[trails_are_multi_region_and_validated]     PASSED
test_baseline_passes[no_security_group_open_to_the_world]       PASSED
test_baseline_passes[volumes_are_encrypted]                     PASSED
test_insecure_fixture_is_rejected[buckets_are_encrypted]        PASSED
test_insecure_fixture_is_rejected[buckets_block_public_access]  PASSED
test_insecure_fixture_is_rejected[trails_are_multi_region...]   PASSED
test_insecure_fixture_is_rejected[no_security_group_open...]    PASSED
test_insecure_fixture_is_rejected[volumes_are_encrypted]        PASSED
test_audit_bucket_survives_stack_deletion                       PASSED
test_audit_bucket_denies_plaintext_http                         PASSED
test_config_recorder_has_rules_attached                         PASSED
test_log_retention_is_bounded                                   PASSED
test_stackset_stops_on_first_failure                            PASSED
test_stackset_removes_stacks_when_an_account_leaves             PASSED
test_stackset_declares_iam_capability                           PASSED

17 passed
```

**Every security check runs twice** — once against the real template, which
must pass, and once against `tests/fixtures/insecure-baseline.yaml`, which must
fail. A check that has only ever seen correct input is a check nobody has
tested.

CI does the same to `cfn-lint` itself: if it *accepts* the insecure fixture,
the build fails. A linter configured to check nothing would otherwise pass
everything silently.

---

## Why CloudFormation here, when I prefer Terraform

An honest answer, since I use Terraform in most of my other work.

**StackSets are the native mechanism** for deploying into many accounts and
regions from a management account, using an AWS-managed trust path instead of
credentials for every target account. Terraform can manage multiple accounts
with provider aliases, but you are then managing the credentials and state for
each one yourself.

Plenty of Canadian enterprises are also CloudFormation-native — particularly
in finance and government, where it predates their Terraform adoption. Being
able to read and write both is the practical position.

## Honest limits

- **Never deployed to a real organization.** Template validity is fully
  verified; rollout is not.
- **No drift detection.** `DetectStackSetDrift` is the mechanism and it needs a
  live StackSet.
- **No cfn-guard policy rules.** The Python assertions cover the same ground
  here; cfn-guard would be the more standard tool at larger scale.
- **The baseline is deliberately small.** A real one would add Security Hub,
  IAM Access Analyzer, and org-wide EBS encryption defaults.
