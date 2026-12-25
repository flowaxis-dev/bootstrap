# Generic AWS access bootstrap (CloudFormation)

Draft for review. Nothing here is applied by CI and nothing runs against AWS from this repository. Templates are validated statically with `cfn-lint` and `cfn-guard` (`tests/cfn/run.sh`).

## What it does

`access/bootstrap-access.yaml` is launched once per account by a human, as a stack named `<Prefix>-access`. It creates:

| Role | Who assumes it | What it can do |
|---|---|---|
| `<Prefix>-mcp-proposer` | the principal passed as `ProposerPrincipalArn` | Create change sets only, on stacks named `<Prefix>-bootstrap-*`, with a reviewed template URL, an allowlist of resource types and the exec role. Cannot execute, create, update or delete stacks. |
| `<Prefix>-workflow-proposer` | GitHub OIDC, workflow `bootstrap-propose.yml` at `refs/tags/<WorkflowTag>` and environment `<Prefix>-bootstrap-propose` | Same as above, plus publishing reviewed templates under `stacks/` in the template bucket. |
| `<Prefix>-workflow-executor` | GitHub OIDC, workflow `bootstrap-execute.yml` at `refs/tags/<WorkflowTag>` and environment `<Prefix>-bootstrap-apply` | Execute and read change sets on `<Prefix>-bootstrap-*` stacks. Cannot create, update or delete stacks. |
| `<Prefix>-cfn-exec` | CloudFormation only | Create KMS keys and aliases, Lambda layer versions, plain SSM parameters and log groups under the prefix. Explicit deny on `iam:*`, `sts:AssumeRole`, `organizations:*`, `kms:ScheduleKeyDeletion` and `kms:DisableKey`. |

Because change sets are created without capabilities, CloudFormation also refuses any template that would create IAM resources.

## Rules the templates enforce

- Workflows are referenced by immutable `vN` or `vN.N.N` tags. Immutability comes from the `immutable-version-tags` rulesets, so a tag in a trust policy is as fixed as a commit.
- Every managed resource keeps `DeletionPolicy` and `UpdateReplacePolicy` set to `Retain`.
- `cloudformation:RoleArn` conditions only `CreateChangeSet`. The other proposer actions never send that key, so requiring it there denied every read.
- A change set must declare its resource types. Pair this template with a `bootstrap-propose.yml` that passes `--resource-types`: the tags `v2` and `v3` of `cloud-aws` do not, and this policy denies them.
- The access stack is outside the `<Prefix>-bootstrap-*` scope, so the pipeline cannot change its own trust.
- SSM `SecureString` is not created here because CloudFormation cannot create it.

## Parameters

`Prefix`, `GitHubOrg`, `GitHubOrgId`, `CallerRepoId`, `WorkflowOrg`, `WorkflowRepo`, `CallerRepo`, `WorkflowTag`, `ProposerPrincipalArn`, `CreateOidcProvider`. The stack creates its own private template bucket `<Prefix>-templates-<account>-<region>` (versioned, SSE-S3, public access blocked, TLS only, Retain). There are no defaults tied to any project.

GitHub sends an immutable OIDC subject (`repo:org@id/repo@id:...`) for repositories created, renamed or transferred after 2026-07-15, and for older ones that opted in. The trust accepts exactly one format. Check which one the caller sends and set both ids when `use_immutable_subject` is true:

```sh
gh api repos/ORG/REPO/actions/oidc/customization/sub
gh api repos/ORG/REPO --jq '.owner.id, .id'
```

 Confirm before launch that the account has no existing GitHub OIDC provider when you pass `false`. Create the stack with termination protection on (`aws cloudformation create-stack --enable-termination-protection`, or `update-termination-protection` afterwards); it cannot be set from the template. Every resource carries `flowaxis:*` tags. Use WorkflowOrg=GitHubOrg with your own copy of the workflows, or point WorkflowOrg at a public organization to consume its reusable workflows by immutable tag; nothing runs in that organization, the code runs in your runners and your account.

## Validate locally

```sh
pip install cfn-lint==1.64.0   # plus cfn-guard 3.4.0 on PATH
bash tests/cfn/run.sh
```

`tests/cfn/test_access.py` resolves the template and evaluates requests against its policies and trusts: reads without `RoleArn`, change sets with a missing or wrong role, template or type list, and both subject formats. It models the documented condition keys. It is not IAM and does not replace Access Analyzer.

The negative fixtures in `tests/cfn/negative/` must fail the stack rules: one contains an IAM role, the other omits `Retain`.

## Limits

Not tested against a real account, and the policies were not run through IAM Access Analyzer. The OIDC `job_workflow_ref` condition and the `cloudformation:*` condition keys should be confirmed in a disposable account before first use. Creating the access stack creates IAM roles and needs a separate authorization.
