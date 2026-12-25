# Engineering checkpoint

## 2026-12-19

Initial preview on feature/offline-adapter for release/0.1.0. Two OpenTofu plan-only tests cover scoped resources, role separation and wildcard rejection. See the [PR and checks](https://github.com/flowaxis-dev/bootstrap/pulls?q=is%3Apr+head%3Afeature%2Foffline-adapter) for the reviewed revision. Review private environment bindings, trust and boundaries separately before an authorized pilot. No live operations.

## 2026-12-22

Draft generic AWS access bootstrap in `cfn/`: one access template, three example stack templates, two cfn-guard rule sets and negative fixtures. `tests/cfn/run.sh` passed locally with cfn-lint 1.64.0 and cfn-guard 3.4.0, and the check workflow now runs it. The IAM-role fixture and the missing-Retain fixture are rejected by the stack rules. Not deployed and not tested against an account. Launching the access stack creates IAM roles and needs separate authorization.

## 2026-12-25

Access template prepared for `v4`. The GitHub subject now carries the numeric organization and repository IDs and the trust requires the caller branch. The proposer read actions moved out of the statement conditioned on `cloudformation:RoleArn`: the service authorization reference lists that key for `CreateChangeSet` but not for `DescribeChangeSet`, `DescribeStacks` or `ListChangeSets`. State and artifact buckets added. New `cfn/access/lambda-app.yaml` with publish, plan and apply roles and the runtime boundary for one Lambda application. A guard rule requires audience, subject, branch and workflow tag on every GitHub role, with a negative fixture. `tests/cfn/run.sh` and the OpenTofu tests pass locally. Nothing was launched and no trust or permission was exercised in an account. `GitHubOrgId` and `CallerRepoId` are new required parameters for stacks created from `v3`.

Consolidated with the proposer fix: a change set without declared resource types is denied, workflow tags may be `vN` or `vN.N.N`, and the publish, plan and apply roles carry a delivery boundary. The application template no longer names one application's parameter: the namespace, the writable parameter and its key are optional. Create-only publishing now uses the documented `Null` test on `s3:if-none-match`. `tests/cfn` evaluates the policies, boundaries and trusts offline. Not validated with Access Analyzer or an account.

Customer managed KMS keys removed for `v5`: the `kms-key.yaml` stack, the KMS permissions of the exec role, the KMS types in the change-set allowlist and guard, and `ParameterKeyArn` in the application template. `SecureString` parameters use the default `aws/ssm` key. With `ParameterNamespace`, the runtime boundary now allows that use through SSM for the own namespace only. The access template needs `cloud-aws` `v5`, because `v4` declares the KMS types. `tests/cfn/run.sh` passes locally. Not exercised in an account.

Complementary infrastructure prepared for `v6`: each application may create the services listed in `cfn/README.md` in its own root module, limited by name, parameter path or the `flowaxis:app` tag. The delivery boundary stays under 6144 characters by allowing nine services in full. New `infra-*`, `access-*`, `compute-write` and `storage-write` policies name the actions and resources, and a `guard` policy holds the denies that did not fit. Role names and outputs did not change. `tests/cfn/test_app_infra.py` covers other applications, missing tags, roles without the boundary, changes to the pipeline itself, data actions and the writable parameter. Actions, resources and condition keys were compared with the AWS service authorization reference. `tests/cfn/run.sh` passes locally. Not validated with Access Analyzer or an account.
