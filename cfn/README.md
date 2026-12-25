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
| `<Prefix>-<App>-plan` | `iac-opentofu` `deploy.yml@<DeployTag>`, environment `<Environment>-plan` | Read the state, the artifact, the current function, role and log group, and the complementary infrastructure below. |
| `<Prefix>-<App>-apply` | same workflow, environment `<Environment>` | Change that function, its log group, its runtime role, its `invoke-*` policies and the complementary infrastructure below. |
| `<Prefix>-<App>-boundary` | runtime role `<Prefix>-<App>-runtime` | Own logs, own environment decryption and use of the application's own resources. With `ParameterNamespace`, also read `/<Prefix>/<ParameterNamespace>/`, including `SecureString` values, and overwrite only `WritableParameter`. |
| `<Prefix>-<App>-delivery-boundary` | the three roles above | Upper limit: this application's names, tags and parameters. Denies widening any identity. |
| `<Prefix>-<App>-guard` | plan and apply | Only denies: data, public buckets, the application tag and `WritableParameter`. |
| `<Prefix>-<App>-*-read` | plan and apply | Actions that read the complementary infrastructure. |
| `<Prefix>-<App>-*-write` | apply | Actions that change it. |

Apply can write a role of the application only while that role carries the runtime boundary. It cannot change the publish, plan and apply roles or the policies of this stack, and it cannot publish new versions of `invoke-*` policies. The trust itself cannot require a human reviewer: that gate is in `deploy.yml`, whose tag the trust pins.

There is no key to create or pass. The Lambda environment uses the default `aws/lambda` key and `SecureString` parameters use the default `aws/ssm` key: create them without `--key-id`. Access is limited by the function ARN or the service and parameter ARN in the encryption context, not by a key ID. Any principal in the account that may read a parameter through SSM can also decrypt it with `aws/ssm`, so `ssm:GetParameter` is the control.

### Complementary infrastructure

The OpenTofu root module of the application may create these resources with no parameter and no change here:

| Group | Services |
|---|---|
| Data and configuration | SSM Parameter Store, Secrets Manager, S3, DynamoDB |
| Messages and events | SQS, SNS, EventBridge, EventBridge Scheduler, Step Functions |
| Entry and login | API Gateway, Cognito, CloudFront, ACM |
| Observation | CloudWatch Logs, alarms, dashboards |
| Compute and identity | other Lambda functions, layers and event source mappings; IAM roles and policies |

A resource belongs to the application in one of these ways:

- **Name.** `<Prefix>-<App>` or `<Prefix>-<App>-*`. Log groups may also be `/aws/lambda/<Prefix>-<App>*`. Schedules use that name in the default group or in a group with that name. Event buses, rules and archives follow the same names.
- **Parameter path.** `/<Prefix>/<ParameterNamespace>/*`. Without `ParameterNamespace` there is no parameter access.
- **Tag.** API Gateway, Cognito, CloudFront and ACM generate the ID, so they need the tag `flowaxis:app = <App>` at creation. Every later action needs the same tag on the resource. Nobody can add the tag to an existing resource, change its value or remove it.

```hcl
provider "aws" {
  default_tags {
    tags = { "flowaxis:app" = "api" }
  }
}
```

Every S3 object of the root module also needs that tag. Plan and Apply read only objects that carry it, so files that the application stored stay unread.

Every role needs `permissions_boundary` set to the `RuntimeBoundaryArn` output, and its name must not end in `-publish`, `-plan` or `-apply`. Policy names must not end in `-boundary`, `-guard`, `-read` or `-write`. Those endings belong to this stack.

The runtime boundary lets a function use every own resource. The policy of its role still decides what it really gets.

**Secrets reach the state.** Plan and Apply can read the values of the application's secrets and parameters, except `WritableParameter`. OpenTofu stores the values it manages in the state, which `deploy.yml` encrypts with the passphrase of the application repository. Whoever holds that passphrase and can read the state, or can run code in the plan or apply job, can read them. Prefer write-only arguments or values created outside the root module.

Deleting or replacing a resource still needs `allow-destroy` in `deploy.yml`. These policies allow the deletion; the workflow is the gate.

Always denied: the pipeline roles and policies, the OIDC provider, the `<Prefix>-access` stack, IAM users, `iam:PassRole` to roles of others or to services outside the list, EC2, VPC, RDS, own KMS keys, Organizations, Billing, Cognito users, DynamoDB items, messages, public access settings of S3, and `WritableParameter`.

#### Exceptions

| Service | What stays out | Why |
|---|---|---|
| CloudFront | Origin access controls and cache, origin request and response headers policies are read only. Use the managed ones or create them outside. | They accept neither a name in the ARN nor a tag. |
| Cognito | Identity pool role mappings are read only. | `SetIdentityPoolRoles` accepts neither a name nor a tag. |
| API Gateway | No account settings, no VPC links and no access logs for HTTP APIs. | Account-wide settings, network, and `logs:CreateLogDelivery` on `*`. |
| Step Functions | No execution logging. | It also needs the account-wide `logs:*LogDelivery` actions. |
| EventBridge | No connections, API destinations or `PutPermission`. | They reach outside the application. |
| Secrets Manager | No rotation. | It needs `lambda:InvokeFunction` for Apply. |
| S3 | The public access block, ACL and ownership resources cannot be declared, and replication is not allowed. New buckets already block public access. Buckets with old object versions cannot be emptied from here. | One action both closes and opens a bucket. |
| Lambda | Function URLs only with `AWS_IAM`. An event source mapping created without the application tag cannot be tagged later. | A URL without authentication is public. |

#### What IAM cannot check here

- An `App` cannot start with the name of another `App` plus `-`: `api` would own the resources of `api-v2`. CloudFormation cannot compare stacks, so check this before launch.
- `App` cannot start with a word that names resources of the access stack, such as `cfn`, `tofu` or `workflow`. The template refuses it.
- Policies of queues, topics, buckets and buses may name another account. IAM does not see their content: review it in the plan.
- An alarm may notify any SNS topic, for a topic shared by several applications.
- Apply can overwrite or delete an object of an own bucket by its key, because S3 has no condition for that.
- The functions of the application may read its data and write `WritableParameter`. Apply deploys their code, so the review of the plan protects that data too.
- A resource deleted outside OpenTofu may give 403 instead of 404 on the next plan, because the tag no longer exists. Remove it from the state.

#### Update from `v5`

Update the existing stack `<Prefix>-app-<App>` with the new template, the same parameters and `CAPABILITY_NAMED_IAM`. Role names, both boundary names and the outputs stay, and no existing resource needs a new tag. The change set must show no replacement: it adds seven managed policies and modifies the others in place. The template exceeds the 51,200 bytes that the CLI accepts in `--template-body`. Upload it in the console, or run `aws cloudformation deploy` with `--s3-bucket`.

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

Not tested against a real account, and the policies were not run through IAM Access Analyzer. Creating a tagged resource is the least certain part: the policy accepts a tag request only while the ARN ends in the literal `*` of a resource without an ID, which AWS does not document for every service. If it differs, the creation fails closed. The OIDC `job_workflow_ref` condition and the `cloudformation:*` condition keys should be confirmed in a disposable account before first use. Creating the access stack creates IAM roles and needs a separate authorization.
