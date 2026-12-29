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

Roles pipeline prepared for `v7`. The access template gains the proposer, executor and two CloudFormation execution roles for `<Prefix>-app-*` and `<Prefix>-roles-*` stacks, a create-only layer publisher and three fixed permissions boundaries. The boundaries of `lambda-app.yaml` moved there: a pipeline that writes a stack must not write the limit of that stack. They separate applications by the `flowaxis:app` tag of the acting role. `KeepOldBoundaries=true` keeps the boundaries of a `v6` stack byte for byte, which `tests/cfn` checks with digests. `tests/cfn/test_roles_pipeline.py` covers stacks out of scope, roles without the boundary, changes to the pipeline itself and the trust of each role. `tests/cfn/run.sh` passes locally. Not validated with Access Analyzer or an account.

## 2026-12-26

Central roles prepared for `v8`. The access template gains `<Prefix>-publish`, `<Prefix>-plan` and `<Prefix>-apply`, seven managed policies and the parameters `Environment` and `DeployTag`, and loses `CallerRef`. All GitHub roles use the environment `sandbox` or `prod`. State, registry and artifacts are separated by the subject `repository_id:<ID>`, in the identity policies and in the bucket policies. The runtime ceiling refuses what another repository tagged. The condition keys of the IAM actions were compared with the AWS service reference. `tests/cfn/test_central_roles.py` covers the trusts and the four locks, `tests/cfn/policy.py` now evaluates the bucket policies, and two guard rules and two negative fixtures were added. `tests/cfn/run.sh` passes locally with 95 tests. `lambda-app.yaml` did not change. Not validated with Access Analyzer or an account. The least certain part is the subject as a policy variable: AWS documents it, and nobody ran it here. If it fails, the bucket policies deny everything to the three roles, so the error is a refusal and not an exposure. The alternative is a Cognito identity pool.

The account test of the custom subject was skipped by decision of the owner. The README now says that it is untested and that no state may move before it.

## 2026-12-26 · Release flow

`release-flow.yml` calls the flow of Core `v2.1.0`: it opens the pull requests from a change to `release/X.Y.Z` and from there to `main`, and the merge into `main` creates the tag. People only merge. From here on each version has its own release branch, instead of the fixed `release/0.1.0`. No library code changed.

## 2026-12-26 · Shared use

By decision of the owner, applications of the same prefix and account share everything they use, secrets and data included, and only roles and policies stay per application. The runtime ceiling now compares with the prefix instead of the application, gains `execute-api:Invoke` and `dynamodb:ListStreams`, and denies the buckets of the pipeline. It stays under 6144 characters with the longest names, with 47 to spare, so the next addition has to shorten something. The fourth lock of Plan and Apply lets a repository look up settings and add routes, integrations, domain mappings and subscriptions to resources of another. The condition keys were compared with the AWS service reference: `execute-api:Invoke` accepts no tag and `ListStreams` accepts no resource. `tests/cfn` covers the shared actions, another prefix, another account, changes to resources of others and the pipeline buckets. `tests/cfn/run.sh` passes locally with 102 tests. Not validated with Access Analyzer or an account.

## 2026-12-27 · Tags on API stages

A deployment with `v8.2.0` failed in `CreateStage` with tags: AWS asked for `apigateway:TagResource` on `/apis/<id>/stages`, and no policy allowed it. `<Prefix>-pipeline-change-access` now allows it, and `apigateway:UntagResource` for symmetry. The locks did not change: a stage with the tag of another repository stays refused, and Plan gets neither action. The action list of AWS that `cfn-lint` uses has neither name, so W3037 is off for this policy only; without that, the two new names are the only ones it reports. The first is confirmed by the error, the second is not. `tests/cfn/run.sh` passes locally with 103 tests. Not validated with Access Analyzer or an account.

## 2026-12-27 · Branch names of the release flow

`release-flow.yml` and the review check use Core `v2.2.1`, so `feat/**`, `chore/**` and `claude/**` work like `feature/**`, `dev/**` and `fix/**`. A test keeps both on the same commit, because an older review refuses the names that a newer flow accepts. No template changed, so `<Prefix>-access` needs no update for this version.

## 2026-12-27 · Whole services instead of single actions

The template changed three times in two days, and two of those were only an action missing from a list. By decision of the owner, Plan and Apply now have whole services, or every action on one kind of resource, on the same resources as before. The new `<Prefix>-pipeline-limits` refuses what must stay out. IAM and SSM keep closed lists. The owner lock did not change, except that the settings of buckets can be read by other repositories, like those of queues and tables. The list of services in `iam:PassRole` is gone, because the ceiling limits each role wherever it goes. `lambda:AddPermission` accepts any AWS service instead of eleven.

Protected retention came with it: Object Lock, Roles Anywhere profiles, a template for trust anchors that only an administrator launches, and an optional budget.

The newly allowed actions were listed by comparing both versions with the AWS service reference. That list is what filled the limits. `tests/cfn/run.sh` passes locally with 115 tests. One old test changed on purpose: it refused `ec2.amazonaws.com` as the caller of a function. With the longest names the largest policy, the runtime ceiling, has 6,106 of 6,144 characters, so the next addition there has to shorten something. Policy was NOT validated with Access Analyzer — manual review required before attachment. Nothing ran in an account. AWS does not say whether `CreateProfile` needs `iam:PassRole`; Apply has it for its own roles in any case.

## 2026-12-27 · Notice of a manual update in the GitHub Release

`release-flow.yml` and the review check use Core `v2.3.0`, which publishes a GitHub Release with each tag and accepts the pull requests of Dependabot. The flow gets the path of `cfn/access/bootstrap-access.yaml`, so a version that changes it asks for the manual update of `<Prefix>-access`. A test checks the path. No template changed, so this version needs no new update, and its Release has no notice. The first notice comes with the next change of the template.

## 2026-12-27 · Static sites

The access stack creates one origin access control per prefix, `<Prefix>-site`, and `<Prefix>-publish` also accepts `site-publish.yml` of `cloud-aws`. No permission of Plan or Apply changed: the tests confirm with the offline model that the existing ones cover a distribution, its functions, the files with the owner tag and a certificate in `us-east-1`, and that nobody in a pipeline changes the shared access control or a CloudFront policy. The policies stay closed because AWS gives them neither a tag nor a name in the ARN (service authorization reference, read on 2026-12-27). Nothing ran in an account.

## 2026-12-28 · KMS for ACM certificates

A deployment with `v8.4.0` failed in `RequestCertificate`, in `us-east-1`, with `AccessDeniedException` on a KMS action whose name AWS cut after `kms:Descr`. Apply had KMS only through Lambda, Secrets Manager and Parameter Store in the region of the stack. The new statement `CertificateKeys` of `<Prefix>-pipeline-change-compute` allows `kms:CreateGrant`, `kms:DescribeKey`, `kms:Encrypt` and `kms:GenerateDataKey` in this account, only through ACM in the region of the stack or in `us-east-1`. Plan did not change. The ACM page on API permissions does not mention KMS (read on 2026-12-28), so only the describe action is confirmed by the error; the others follow the statement next to it. The roles of the older model, in `lambda-app.yaml`, have the same gap and did not change. `tests/cfn/run.sh` passes locally with 119 tests. Policy was NOT validated with Access Analyzer — manual review required before attachment. Nothing ran in an account.

## 2026-12-29 · GitHub App in the release flow

`release-flow.yml` and the review check use Core `v3.0.0`. The pull requests of the flow are opened with a token of the GitHub App in `FLOW_APP_CLIENT_ID` and `FLOW_APP_PRIVATE_KEY` instead of `FLOW_TOKEN`, so their checks start without a click. Without the App the run fails and says what is missing. The tag still uses `GITHUB_TOKEN`.
