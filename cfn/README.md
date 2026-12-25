# Generic AWS access bootstrap (CloudFormation)

Draft for review. Nothing here is applied by CI and nothing runs against AWS from this repository. Templates are validated statically with `cfn-lint` and `cfn-guard` (`tests/cfn/run.sh`).

## What it does

`access/bootstrap-access.yaml` is launched once per account by a human, as a stack named `<Prefix>-access`. It creates:

| Role | Who assumes it | What it can do |
|---|---|---|
| `<Prefix>-mcp-proposer` | the principal passed as `ProposerPrincipalArn` | Create change sets only, on stacks named `<Prefix>-bootstrap-*`, with a reviewed template URL, an allowlist of resource types and the exec role. Cannot execute, create, update or delete stacks. |
| `<Prefix>-workflow-proposer` | GitHub OIDC, workflow `bootstrap-propose.yml` at `refs/tags/<WorkflowTag>` and environment `<Prefix>-bootstrap-propose` | Same as above, plus publishing reviewed templates under `stacks/` in the template bucket. |
| `<Prefix>-workflow-executor` | GitHub OIDC, workflow `bootstrap-execute.yml` at `refs/tags/<WorkflowTag>` and environment `<Prefix>-bootstrap-apply` | Execute and read change sets on `<Prefix>-bootstrap-*` stacks. Cannot create, update or delete stacks. |
| `<Prefix>-cfn-exec` | CloudFormation only | Create Lambda layer versions, plain SSM parameters and log groups under the prefix. Explicit deny on `iam:*`, `sts:AssumeRole` and `organizations:*`. |

Both GitHub roles accept only runs from `CallerRef` (default `refs/heads/main`) and the immutable subject format `repo:<org>@<org id>/<repo>@<repo id>:environment:<name>`, which GitHub uses for repositories created after 2026-07-15. An older repository has to opt in to that format first.

The stack also creates two private, versioned buckets: `<Prefix>-tofu-state-<account>-<region>` and `<Prefix>-artifacts-<account>-<region>`.

Because change sets are created without capabilities, CloudFormation also refuses any template that would create IAM resources.

## One Lambda application

`access/lambda-app.yaml` is launched once per application and account, as `<Prefix>-app-<App>`, after the access stack. It creates:

| Name | Used by | What it can do |
|---|---|---|
| `<Prefix>-<App>-publish` | `cloud-aws` `lambda-publish.yml@<PublishTag>`, environment `<Environment>-publish` | Create objects under `<App>/` in the artifact bucket without overwriting, and read them back. |
| `<Prefix>-<App>-plan` | `iac-opentofu` `deploy.yml@<DeployTag>`, environment `<Environment>-plan` | Read the state, the artifact and the current function, role and log group. |
| `<Prefix>-<App>-apply` | same workflow, environment `<Environment>` | Change only that function, its log group, its runtime role and its `invoke-*` policies. |
| `<Prefix>-<App>-boundary` | runtime role `<Prefix>-<App>-runtime` | Own logs and own environment decryption. With `ParameterNamespace`, also read `/<Prefix>/<ParameterNamespace>/`, including `SecureString` values, and overwrite only `WritableParameter`. |
| `<Prefix>-<App>-delivery-boundary` | the three roles above | Upper limit: this application's objects, function, log group and runtime role. Denies widening any identity. |

Apply can write the runtime role only while it carries that boundary. It cannot attach policies or publish policy versions. The trust itself cannot require a human reviewer: that gate is in `deploy.yml`, whose tag the trust pins.

There is no key to create or pass. The Lambda environment uses the default `aws/lambda` key and `SecureString` parameters use the default `aws/ssm` key: create them without `--key-id`. Access is limited by the function ARN or the service and parameter ARN in the encryption context, not by a key ID. Any principal in the account that may read a parameter through SSM can also decrypt it with `aws/ssm`, so `ssm:GetParameter` is the control.

## Rules the templates enforce

- Workflows are referenced by immutable `vN` or `vN.N.N` tags. Immutability comes from the `immutable-version-tags` rulesets, so a tag in a trust policy is as fixed as a commit.
- Every managed resource keeps `DeletionPolicy` and `UpdateReplacePolicy` set to `Retain`.
- `cloudformation:RoleArn` conditions only `CreateChangeSet`. The other proposer actions never send that key.
- A change set must declare its resource types. Pair this template with a `bootstrap-propose.yml` that passes `--resource-types`: the tags `v2` and `v3` of `cloud-aws` do not, and `v4` still declares the KMS types, so this policy denies all three. It needs `v5` or later.
- The access stack is outside the `<Prefix>-bootstrap-*` scope, so the pipeline cannot change its own trust.
- SSM `SecureString` is not created here because CloudFormation cannot create it.

## Parameters

`Prefix`, `GitHubOrg`, `GitHubOrgId`, `WorkflowOrg`, `WorkflowRepo`, `CallerRepo`, `CallerRepoId`, `CallerRef`, `WorkflowTag`, `ProposerPrincipalArn`, `CreateOidcProvider`. The stack creates its own private template bucket `<Prefix>-templates-<account>-<region>` (versioned, SSE-S3, public access blocked, TLS only, Retain). There are no defaults tied to any project. Confirm before launch that the account has no existing GitHub OIDC provider when you pass `false`. Create the stack with termination protection on (`aws cloudformation create-stack --enable-termination-protection`, or `update-termination-protection` afterwards); it cannot be set from the template. Every resource carries `flowaxis:*` tags. Use WorkflowOrg=GitHubOrg with your own copy of the workflows, or point WorkflowOrg at a public organization to consume its reusable workflows by immutable tag; nothing runs in that organization, the code runs in your runners and your account.

## Validate locally

```sh
pip install cfn-lint==1.64.0   # plus cfn-guard 3.4.0 on PATH
bash tests/cfn/run.sh
```

`tests/cfn/test_*.py` resolve the templates and evaluate requests against their policies, boundaries and trusts. They model the documented condition keys. They are not IAM and do not replace Access Analyzer.

The negative fixtures in `tests/cfn/negative/` must fail the stack rules: one contains an IAM role, one a KMS key and one omits `Retain`.

## Limits

Not tested against a real account, and the policies were not run through IAM Access Analyzer. The OIDC `job_workflow_ref` condition and the `cloudformation:*` condition keys should be confirmed in a disposable account before first use. Creating the access stack creates IAM roles and needs a separate authorization.
