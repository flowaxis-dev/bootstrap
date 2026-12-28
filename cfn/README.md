# Generic AWS access bootstrap (CloudFormation)

Draft for review. Nothing here is applied by CI and nothing runs against AWS from this repository. Templates are validated statically with `cfn-lint` and `cfn-guard` (`tests/cfn/run.sh`).

## What it does

`access/bootstrap-access.yaml` is launched once per account by a human, as a stack named `<Prefix>-access`. It creates:

| Role | Who assumes it | What it can do |
|---|---|---|
| `<Prefix>-mcp-proposer` | the principal passed as `ProposerPrincipalArn` | Create change sets only, on stacks named `<Prefix>-bootstrap-*`, with a reviewed template URL, an allowlist of resource types and the exec role. Cannot execute, create, update or delete stacks. |
| `<Prefix>-workflow-proposer` | GitHub OIDC, workflow `bootstrap-propose.yml` at `refs/tags/<WorkflowTag>` and environment `<Environment>` | Same as above, plus publishing reviewed templates under `stacks/` in the template bucket. |
| `<Prefix>-workflow-executor` | GitHub OIDC, workflow `bootstrap-execute.yml` at `refs/tags/<WorkflowTag>` and environment `<Environment>` | Execute and read change sets on `<Prefix>-bootstrap-*` stacks. Cannot create, update or delete stacks. |
| `<Prefix>-cfn-exec` | CloudFormation only | Create Lambda layer versions, plain SSM parameters and log groups under the prefix. Explicit deny on `iam:*`, `sts:AssumeRole` and `organizations:*`. |
| `<Prefix>-iam-proposer` | GitHub OIDC, `roles-propose.yml`, environment `<Environment>` | Create change sets on `<Prefix>-app-*` and `<Prefix>-roles-*` stacks, with templates under `roles/` and only `AWS::IAM::Role` and `AWS::IAM::ManagedPolicy`. Cannot execute or import. |
| `<Prefix>-iam-executor` | GitHub OIDC, `roles-execute.yml`, environment `<Environment>` | Execute and read change sets on the same stacks. Cannot create them. |
| `<Prefix>-iam-exec-app` | CloudFormation, for `<Prefix>-app-*` | Write the roles `<Prefix>-*-publish`, `-plan` and `-apply` with the boundary `<Prefix>-delivery-ceiling`, and the policies `<Prefix>-*-read`, `-write` and `-guard`. |
| `<Prefix>-iam-exec-roles` | CloudFormation, for `<Prefix>-roles-*` | Write the roles and policies `<Prefix>-roles-*`, the roles with the boundary `<Prefix>-roles-ceiling`. |
| `<Prefix>-layer-publisher` | GitHub OIDC, `layer-publish.yml`, environment `<Environment>` | Create objects under `layers/` in the template bucket without overwriting. Cannot read anything. |
| `<Prefix>-publish` | GitHub OIDC, any repository of `GitHubOrg`, `cloud-aws` `lambda-publish.yml` or `site-publish.yml` | Create ZIPs under the ID of the running repository, without overwriting. |
| `<Prefix>-plan` | GitHub OIDC, any repository of `GitHubOrg`, `iac-opentofu` `plan.yml` | Read the own state, the registries and the infrastructure. Changes nothing. |
| `<Prefix>-apply` | GitHub OIDC, any repository of `GitHubOrg`, `iac-opentofu` `deploy.yml` | Change the infrastructure and write the own state and registry. |

`Environment` is `sandbox` or `prod`, one per account. Every GitHub role accepts only that GitHub environment, with runs from `main` for `prod` and from `release/**` for `sandbox`. The workflow file separates the roles. The last three roles are described in [Central roles](#central-roles). The others also need one calling repository, in the immutable subject format `repo:<org>@<org id>/<repo>@<repo id>:environment:<name>`, which GitHub uses for repositories created after 2026-07-15. An older repository has to opt in to that format first.

The stack also creates two private, versioned buckets: `<Prefix>-tofu-state-<account>-<region>` and `<Prefix>-artifacts-<account>-<region>`.

Change sets on `<Prefix>-bootstrap-*` are created without capabilities, so CloudFormation also refuses any template there that would create IAM resources. `<Prefix>-cfn-exec` still has no IAM permission.

## Central roles

> **Not tested in AWS.** The separation by `repository_id:<ID>` is documented by AWS and was only modelled offline here. Do not migrate any state to the new key before confirming, in a real account, that a repository reaches its own key and is refused on the key of another.

Every repository of `GitHubOrg` uses the same three roles, so a new repository needs no stack. The control step in `iac-opentofu` decides what a repository may change. IAM has four locks for what must hold even without that step:

1. **State, registry and artifacts.** The keys start with `repository_id:<ID>`. The identity policies and the bucket policies compare them with the subject of the token, so a repository reaches only its own. The registries `repository_id:<ID>.resources.json` have only names, and every repository may read them.
2. **Runtime roles.** A role needs the boundary `<Prefix>-runtime-ceiling` and the tag `flowaxis:repo` of its creator. Nobody removes either one.
3. **The pipeline itself.** Its roles, policies, buckets and OIDC provider do not change from a pipeline.
4. **Tags.** What carries `flowaxis:repo` of another repository cannot be changed, nor its values read, and nobody can sign with the ID of another. `iac-opentofu` puts the tag on every resource. [Shared use](#shared-use) lists what is open.

Each repository must ask GitHub for the subject `repository_id:<ID>`, because it is the only claim that AWS keeps in the session. A token in the default format is refused. The setup is in `docs/pipeline-v2.md` of `flowaxis-dev/core`.

### Whole services, with limits

Plan and Apply have no list of single actions for the services below. An action that AWS adds to them, or that an application needs for the first time, works without a new version of this template.

| Services | What limits them |
|---|---|
| Alarms and dashboards, DynamoDB, EventBridge, Scheduler, Secrets Manager, SNS, SQS, Step Functions | Names `<Prefix>-*` |
| S3 | Every setting of buckets `<Prefix>-*`. Actions on objects stay in a list |
| Lambda, CloudWatch Logs | Every function, and the log groups of the prefix and of Lambda |
| API Gateway, Cognito user pools, Roles Anywhere profiles | The tag of the owner |
| ACM, CloudFront, Cognito identity pools | Only kinds of resources that carry tags, because the tag separates the repositories |

IAM keeps a closed list, and so does SSM. A service outside the table still needs a new version and a manual update.

`<Prefix>-pipeline-limits` holds what stays refused on purpose, whoever owns the resource:

- **Data.** Items, messages, log contents, executions, function calls and Cognito users.
- **Protected objects.** `s3:BypassGovernanceRetention`, `s3:PutObjectRetention`, `s3:PutObjectLegalHold` and deleting a version. The runtime ceiling refuses the bypass too.
- **Public access.** The public access block, ownership and ACLs of buckets, function URLs without `AWS_IAM`, and secret policies without `BlockPublicPolicy`.
- **Trust anchors and revocation lists** of Roles Anywhere. See [Trust anchors](#trust-anchors).
- **Other accounts and private keys.** Exporting a certificate, sharing a layer, an event bus or a log group, and permissions to call a function for anything but an AWS service.
- **Alarms** that do more than notify a topic or call a function of the account.

The price of not listing each action: if AWS adds one that reads data under a new name, in a service of the table, Apply has it until it enters the limits.

### Trust anchors

A machine outside AWS enters with a certificate through IAM Roles Anywhere. Whoever controls the trust anchor decides which certificates enter the account, so an administrator creates it and no pipeline changes it:

```sh
aws cloudformation deploy --stack-name <Prefix>-anchor-<Name> --template-file cfn/access/trust-anchor.yaml \
  --parameter-overrides Prefix=<Prefix> Name=<Name> RepositoryId=<ID> CertificateBundle="$(cat ca.pem)"
```

`RepositoryId` is the only repository whose roles may trust the anchor. IAM does not compare the anchor in the trust of a role, so the control step of `iac-opentofu` `v3.3` does. The pipeline of that repository then creates the role and the profile.

### Static sites

A site is a private bucket behind CloudFront. `modules/static-site` in `iac-opentofu` creates it with the central roles, and no repository needs a role of its own.

- **Origin access control.** This stack creates one, `<Prefix>-site`, for every site of the prefix. AWS gives it neither a tag nor a name in the ARN, so a pipeline that could create one could also change those of others. Sharing it opens nothing: the policy of each bucket accepts only its own distribution, by `aws:SourceArn`. The deploy workflow finds it by name and passes the ID to the root, so nobody copies it.
- **Cache, origin request and response headers policies** stay read only for the same reason. The managed ones cover the cache and the APIs. Own headers, such as the CSP, come from a CloudFront function, which carries the tags of its repository.
- **Files.** Apply uploads them with the tag `flowaxis:repo` of the repository, as for every object. It cannot write an object without it.
- **Domain.** The certificate must be in `us-east-1`, and Apply may request it there from any region. Route 53 and WAF stay out: a DNS record has no owner tag, so IAM would let a repository change the records of the others in a shared zone.

### Shared use

Applications of the same prefix and account share everything they use. Only roles and policies belong to one application. No list and no approval is needed: the policy of the application's own runtime role names what it uses.

| | Open to every application of the prefix | Only the owner |
|---|---|---|
| Runtime role | Queues, topics, event buses, functions, state machines, HTTP and REST APIs, tables, buckets, Cognito users, and reading secrets and parameters | Logs, metrics, and writing the value of a secret or parameter |
| Apply | Routes and integrations in an HTTP API, mappings in a domain name, subscriptions to a topic | Everything else: deleting or changing the settings of a resource, and any role or policy |
| Plan and Apply | Settings of APIs, queues, topics, tables, event buses and user pools, for `data` blocks | Values, code and policies |

- **What identifies the prefix.** The name `<Prefix>-*`, or the tag `flowaxis:prefix`, which `iac-opentofu` `v3.2` puts on every resource. Cognito, CloudFront and functions with another name need the tag, so they open to the others only after the next apply of their owner.
- **Secrets are shared too.** Every repository of `GitHubOrg` writes the policy of its own role, so it can read every secret and parameter under the prefix. Keep a secret that others must not see under another prefix or in another account.
- **Data too.** Any function whose policy says so can write or delete items, objects and Cognito users of another application.
- **The buckets of the pipeline stay closed** to every runtime role.
- **A shared HTTP API** needs `auto_deploy` in its stage, or the routes of the others never go live. Deleting the API deletes them too.
- **`sandbox` and `prod`** are separate accounts, and the ceiling only names its own. The ARN of a bucket has no account, so a bucket policy must not name the other account.

**What only the control step protects between repositories:**

- The prefix of an API that a function calls. `execute-api:Invoke` has neither a tag nor a name in the ARN, so the ceiling opens every API of the account. This matters only with more than one prefix in an account.
- A route, integration, domain mapping or subscription that one repository added to a resource of another.

- `iam:PassRole`. AWS says that tags give no reliable result there.
- Buckets of applications and their objects, until ABAC is on in the bucket. `iac-opentofu` `v3.3` turns it on after each run with the AWS provider 6.23 or newer.
- The mode of Object Lock. IAM has no condition for it, and `COMPLIANCE` cannot be undone, so the step refuses it.
- The trust anchor and the certificate that a role accepts, and the roles in a Roles Anywhere profile.
- A resource without `flowaxis:repo`, such as one made by hand or not yet applied with the tag, and every service that does not evaluate tags in an action. An untagged parameter or secret under the prefix is shared: every repository can read it. Tag what belongs to one repository only.
- The tag `flowaxis:app` of a runtime role, which decides what the function reaches.
- The skill ID in a permission for Alexa Smart Home (`alexa-connectedhome.amazon.com`). Apply may add that permission, and AWS does not give `lambda:AddPermission` a condition key for the token. The step refuses a permission without `event_source_token`, because any skill could then call the function.

The HCL of a repository runs in the same job as its credentials. The step refuses provisioners and unknown providers, but it cannot judge every expression. These four locks are the limit for code that means harm. Whoever may push to `release/**` or `main` of any repository of the organization is trusted up to that limit.

`lambda-app.yaml` is the older model, with three roles per application. It keeps working, so that each repository can move alone, and it is not needed for new ones.

## Stacks with roles

A pipeline that writes roles must not write its own limits. The limits therefore live here, in the stack that only a human updates:

| Policy | Limits |
|---|---|
| `<Prefix>-delivery-ceiling` | publish, plan and apply roles of every application |
| `<Prefix>-runtime-ceiling` | roles that an application's root module creates: use of what the prefix [shares](#shared-use), and no change of settings |
| `<Prefix>-roles-ceiling` | roles of `<Prefix>-roles-*` stacks: logs under `/<Prefix>/`, reads of `/<Prefix>/*` parameters and invocation of `<Prefix>-*` functions |

One policy serves every application because it compares names and tags with the tag `flowaxis:app` of the role that acts. A role without that tag can do nothing. `flowaxis:parameters` and `flowaxis:writable` do the same for the parameter path and the writable parameter.

IAM enforces these rules, not only the workflow:

- Creating a role, or changing its boundary, needs the exact ceiling. Changing its trust, its policies or its settings, or deleting it, needs a role that already has it. Tags are the exception, see below. In `<Prefix>-app-*` a role with the boundary of `v6` may also change, so that it can move to the ceiling.
- Nobody in the pipeline can write a ceiling or an old boundary, remove a boundary, pass a role, or touch the roles of this stack, the OIDC provider, IAM users or names outside the prefix.
- Each stack scope works only with its own execution role.

**IAM does not check these.** Only the workflows and whoever reads the review do:

- **Tags.** `iam:TagRole` and `iam:UntagRole` accept no boundary condition, so IAM limits them only by role name. The tag `flowaxis:app` ties a role to its application, and a wrong value there would give the role the logs, metrics and writable values of another application. `roles-propose.yml` and `roles-execute.yml` require the application of the stack name, and refuse the three tags in `<Prefix>-roles-*`.
- **Content.** What a trust or a policy says. The ceiling still limits what a policy can give.
- **Names between applications.** IAM lets the execution role write the roles of any application. The workflows accept only the names of the stack's own application.

A role for `<Prefix>-roles-<name>` is defined in the calling repository:

```yaml
Resources:
  Reports:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Sub '${Prefix}-roles-reports'
      PermissionsBoundary: !Sub 'arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/${Prefix}-roles-ceiling'
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: {Service: lambda.amazonaws.com}
            Action: sts:AssumeRole
```

Service coverage of `<Prefix>-roles-ceiling` grows only by a change here and a manual update of this stack.

## One Lambda application

`access/lambda-app.yaml` is launched once per application and account, as `<Prefix>-app-<App>`, after the access stack. `roles-propose.yml` and `roles-execute.yml` of `cloud-aws` do it. It creates:

| Name | Used by | What it can do |
|---|---|---|
| `<Prefix>-<App>-publish` | `cloud-aws` `lambda-publish.yml@<PublishTag>`, environment `<Environment>-publish` | Create objects under `<App>/` in the artifact bucket without overwriting, and read them back. |
| `<Prefix>-<App>-plan` | `iac-opentofu` `deploy.yml@<DeployTag>`, environment `<Environment>-plan` | Read the state, the artifact, the current function, role and log group, and the complementary infrastructure below. |
| `<Prefix>-<App>-apply` | same workflow, environment `<Environment>` | Change that function, its log group, its runtime role, its `invoke-*` policies and the complementary infrastructure below. |
| `<Prefix>-runtime-ceiling` (access stack) | runtime role `<Prefix>-<App>-runtime` | Own logs, own environment decryption and use of what the prefix [shares](#shared-use). With `ParameterNamespace`, also overwrite `WritableParameter`. |
| `<Prefix>-delivery-ceiling` (access stack) | the three roles above | Upper limit: this application's names, tags and parameters. Denies widening any identity. |
| `<Prefix>-<App>-guard` | plan and apply | Only denies: data, public buckets, the application tag and `WritableParameter`. |
| `<Prefix>-<App>-read` | plan and apply | Read the state, the artifact, and the functions, layers, roles and log groups of the application, and decrypt the function environment. |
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

Every role needs `permissions_boundary` set to the `RuntimeBoundaryArn` output, which is `<Prefix>-runtime-ceiling`. It also needs the tag `flowaxis:app = <App>`, and `flowaxis:parameters = <ParameterNamespace>` and `flowaxis:writable = <WritableParameter>` when it uses them: without the tag the ceiling allows nothing. Its name must not end in `-publish`, `-plan` or `-apply`. Policy names must not end in `-boundary`, `-guard`, `-read` or `-write`. Those endings belong to this stack.

The runtime boundary lets a function use every resource that the prefix [shares](#shared-use). The policy of its role still decides what it really gets. An application with `KeepOldBoundaries=true` keeps the older limit, its own resources only, until its roles move to the new boundary.

**Secrets reach the state.** Plan and Apply can read the values of the application's secrets and parameters, except `WritableParameter`. OpenTofu stores the values it manages in the state, which `deploy.yml` encrypts with the passphrase of the application repository. Whoever holds that passphrase and can read the state, or can run code in the plan or apply job, can read them. Prefer write-only arguments or values created outside the root module.

Deleting or replacing a resource still needs `allow-destroy` in `deploy.yml`. These policies allow the deletion; the workflow is the gate.

Always denied: the pipeline roles and policies, the OIDC provider, the `<Prefix>-access` stack, IAM users, `iam:PassRole` to roles of others or to services outside the list, EC2, VPC, RDS, own KMS keys, Organizations, Billing, Cognito users, DynamoDB items, messages, public access settings of S3, and `WritableParameter`.

#### Exceptions

| Service | What stays out | Why |
|---|---|---|
| CloudFront | Origin access controls and cache, origin request and response headers policies are read only. Private buckets use the [shared access control](#static-sites). Use the managed cache and origin request policies, and a CloudFront function for own response headers. | They accept neither a name in the ARN nor a tag, so one repository could change those of another. |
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

## Which versions need an update

From `v8.3.1` on, each version has a [GitHub Release](https://github.com/flowaxis-dev/bootstrap/releases). When `access/bootstrap-access.yaml` changed since the version before, its title and a box at the top ask for a manual UPDATE of `<Prefix>-access`. When you skip versions, read the ones in between too. `v8.3.0` and older have no Release: see the sections below.

## Update to `v8.4.1`

Up to `v8.4.0`, `RequestCertificate` fails with `AccessDeniedException` on a KMS action, because ACM uses the key `aws/acm` with the permissions of the caller. Update `<Prefix>-access` by hand, with `CAPABILITY_NAMED_IAM` and the same parameters. Coming from `v8.4.0`, the change set must show one policy changed in place, `<Prefix>-pipeline-change-compute`, and nothing else. An application that requests no certificate does not need this version.

## Update to `v8.4`

For static sites. Update `<Prefix>-access` by hand, with `CAPABILITY_NAMED_IAM` and the same parameters. Coming from `v8.3`, the change set must show one new resource, `SiteAccessControl`, and one change in place, the trust of `<Prefix>-publish`, which also accepts `site-publish.yml`. Nothing is removed or replaced. The person who runs it needs `cloudfront:CreateOriginAccessControl`. A Lambda application does not need this version.

## Update to `v8.3`

1. Move the applications to `iac-opentofu/...@v3.3.0` first. From this update on, IAM lets a pipeline turn on Object Lock, and only that version refuses `COMPLIANCE`. With `DeployTag=v3` an application could still call an older one. `DeployTag=v3.3.0` closes that, and then every new version of `iac-opentofu` needs an update here.
2. Update `<Prefix>-access` by hand, with `CAPABILITY_NAMED_IAM` and the same parameters. Coming from `v8.2.1` or `v8.2.2`, the change set must show one new policy, `<Prefix>-pipeline-limits`, and changes in place in `<Prefix>-runtime-ceiling`, `<Prefix>-pipeline-view`, `<Prefix>-pipeline-change-named`, `<Prefix>-pipeline-change-compute`, `<Prefix>-pipeline-change-access`, `<Prefix>-pipeline-locks` and the roles `<Prefix>-plan` and `<Prefix>-apply`. Nothing is removed or replaced.
3. Run the deploy of each application once, so that ABAC is on in its buckets.

`MonthlyBudget` and `BudgetEmail` are new and optional. Together they create `<Prefix>-monthly`, a budget for the whole account that warns at 80% spent and at 100% forecast. Empty, they create nothing. No pipeline can change it. The address is a parameter of the stack, so whoever reads the stack sees it.

## Update to `v8.2.1`

`v8.2.0` refuses `CreateStage` of an HTTP API with tags, because AWS also asks for `apigateway:TagResource`. Update `<Prefix>-access` by hand, with `CAPABILITY_NAMED_IAM` and the same parameters. Coming from `v8.2.0`, the change set must show one policy changed in place, `<Prefix>-pipeline-change-access`, and nothing else. Coming from an older version, it also shows what the next section lists, and the steps there apply.

## Update to `v8.2`

Update `<Prefix>-access` by hand in each account, with `CAPABILITY_NAMED_IAM` and the same parameters. The change set must show two policies changed in place, `<Prefix>-runtime-ceiling` and `<Prefix>-pipeline-locks`, and nothing else. From then on the applications share what [Shared use](#shared-use) lists, secrets included. `iac-opentofu` `v3.2` adds the tag `flowaxis:prefix` and accepts routes, mappings and subscriptions in resources of other repositories. With `DeployTag=v3` it needs no change here.

Move the applications to `iac-opentofu/...@v3.2.0` first. The fixed tag `v3` stays at the older version, which neither adds the tag nor checks calls to APIs. In an account with more than one prefix, also set `DeployTag` to `v3.2.0` in this update, so that no repository can deploy without that check.

## Migrate to `v8`

> **Not tested in AWS.** The separation by `repository_id:<ID>` is documented by AWS and was only modelled offline here. Do not migrate any state to the new key before confirming, in a real account, that a repository reaches its own key and is refused on the key of another.

`v8` needs `cloud-aws` `v7`, `iac-opentofu` `v3` and a `pipeline.yaml` with `schema: v2`. If the update to `v7` was not done, go straight to `v8` after step 1 of [Migrate to v7](#migrate-to-v7).

1. **Update `<Prefix>-access` by hand**, with `CAPABILITY_NAMED_IAM`. Set `Environment` to `sandbox` or `prod`, `WorkflowTag` to `v7` and `DeployTag` to `v3`. `CallerRef` no longer exists. Keep every other value, above all `CreateOidcProvider`. From `v7`, the change set must show three new roles, seven new policies and changes in place, with no removal and no replacement. Use the console or `--s3-bucket`, because the template exceeds the limit of `--template-body`.
2. **In the infrastructure repository**, create the environments `sandbox` and `prod`, and call `cloud-aws` at `v7` with `environment`. The trust no longer accepts older tags. This repository keeps the default subject of GitHub.
3. **In each application repository**, create the two environments and ask for the custom subject, as in `docs/pipeline-v2.md` of `flowaxis-dev/core`. From that moment its old roles refuse it, so do the next steps right after.
4. **Copy the state once**, as an administrator, from `<app>/tofu.tfstate` to `repository_id:<ID>.json` in the same bucket. Keep the old object. Do not run the old and the new pipeline on the same application after this.
5. **Run `terraform-plan`.** It must show only the tag `flowaxis:repo` and, for a role, the boundary `<Prefix>-runtime-ceiling`. Anything else means that the state is not the right one: stop there. Then run `lambda-deploy`.
6. **Delete `<Prefix>-app-<App>`** when nothing uses it. If a runtime role still has the boundary of that stack, step 5 is not finished.

An `App` of the older model cannot be called `pipeline`: its policies would have the names of the new ones.

## Migrate to `v7`

Do these steps in order. `v7` needs `cloud-aws` `v6`; `iac-opentofu` stays on `v2`.

1. **Bring each application stack to `v6` first**, if it is still on `v5`: update `<Prefix>-app-<App>` with the `v6` template, the same parameters and `CAPABILITY_NAMED_IAM`. `v6` changes the two boundaries of the application, and the pipeline cannot write a boundary. A stack on `v5` is refused later.
2. **Create three environments** in the calling repository: `<Prefix>-iam-propose`, `<Prefix>-iam-apply` and `<Prefix>-layer-publish`. Limit them to `main` and require reviewers on `<Prefix>-iam-apply`.
3. **Update `<Prefix>-access` by hand one last time**, with the `v7` template and `CAPABILITY_NAMED_IAM`. Change one parameter: `WorkflowTag`, from `v5` to `v6`. Keep every other value, above all `CreateOidcProvider`: another value there would remove or duplicate the provider. The change set must show five new roles, three new policies and changes in place, with no removal and no replacement. The template exceeds the 51,200 bytes of `--template-body`: upload it in the console, or run `aws cloudformation deploy` with `--s3-bucket`.
4. **Pin the callers** of `bootstrap-propose.yml` and `bootstrap-execute.yml` to `cloud-aws` `v6`. The trust no longer accepts `v5`.
5. **Adopt each application stack** with `roles-propose.yml`, the current parameters and `KeepOldBoundaries=true`. Roles and policies stay: the change set moves the three roles to `<Prefix>-delivery-ceiling`, adds their tags and changes policies in place. Without `KeepOldBoundaries=true` it would remove the two old boundaries, and `roles-execute.yml` refuses that.
6. **Move the runtime roles** when convenient: add the tags above, switch `permissions_boundary` to `<Prefix>-runtime-ceiling` and apply. When no role uses the old boundaries, propose `KeepOldBoundaries=false` and execute with `allow-remove`.

New applications start at the pipeline with `KeepOldBoundaries=false`.

A new tag of `iac-opentofu` or `cloud-aws` for one application changes `DeployTag` or `PublishTag`, which goes through the pipeline. A new tag for the `bootstrap-*`, `roles-*` and `layer-publish` workflows changes the trust of the pipeline itself, so it always needs a manual update of `<Prefix>-access`. Update it only when you need the new version.

## Rules the templates enforce

- Workflows are referenced by immutable `vN` or `vN.N.N` tags. Immutability comes from the `immutable-version-tags` rulesets, so a tag in a trust policy is as fixed as a commit.
- In the templates of `stacks/`, every resource keeps `DeletionPolicy` and `UpdateReplacePolicy` set to `Retain`. In `access/`, only the buckets, their policies and the OIDC provider do. Roles and managed policies do not: deleting `<Prefix>-access` or `<Prefix>-app-<App>` deletes those accesses. Use termination protection on both.
- `cloudformation:RoleArn` conditions only `CreateChangeSet`. The other proposer actions never send that key.
- A change set must declare its resource types. Pair this template with a `bootstrap-propose.yml` that passes `--resource-types`: the tags `v2` and `v3` of `cloud-aws` do not, and `v4` still declares the KMS types, so this policy denies all three. It needs `v5` or later.
- The access stack is outside the `<Prefix>-bootstrap-*`, `<Prefix>-app-*` and `<Prefix>-roles-*` scopes, so no pipeline can change its own trust.
- SSM `SecureString` is not created here because CloudFormation cannot create it.

## Parameters

`Prefix`, `GitHubOrg`, `GitHubOrgId`, `WorkflowOrg`, `WorkflowRepo`, `CallerRepo`, `CallerRepoId`, `Environment`, `WorkflowTag`, `DeployTag`, `ProposerPrincipalArn`, `CreateOidcProvider`, and the optional `MonthlyBudget` and `BudgetEmail`. The stack creates its own private template bucket `<Prefix>-templates-<account>-<region>` (versioned, SSE-S3, public access blocked, TLS only, Retain). There are no defaults tied to any project. Confirm before launch that the account has no existing GitHub OIDC provider when you pass `false`. Create the stack with termination protection on (`aws cloudformation create-stack --enable-termination-protection`, or `update-termination-protection` afterwards); it cannot be set from the template. The roles, the buckets and the OIDC provider carry `flowaxis:*` tags. Managed policies and bucket policies do not. Use WorkflowOrg=GitHubOrg with your own copy of the workflows, or point WorkflowOrg at a public organization to consume its reusable workflows by immutable tag; nothing runs in that organization, the code runs in your runners and your account.

## Validate locally

```sh
pip install cfn-lint==1.64.0   # plus cfn-guard 3.4.0 on PATH
bash tests/cfn/run.sh
```

`tests/cfn/test_*.py` resolve the templates and evaluate requests against their policies, boundaries and trusts. They model the documented condition keys. They are not IAM and do not replace Access Analyzer.

The negative fixtures in `tests/cfn/negative/` must fail the stack rules: one contains an IAM role, one a KMS key and one omits `Retain`. Those in `tests/cfn/negative-access/` must fail the access rules: a trust without a branch or without the owner, a delivery role without a boundary and a central role without the locks.

## Limits

Not tested against a real account, and the policies were not run through IAM Access Analyzer. No `Prefix` in an account may start with another one plus `-`: the names of the longer one would match the shorter one. Do not attach a policy written by the pipeline to a role without a boundary. The layer publisher cannot read, so it cannot compare an object that already exists. Creating a tagged resource is the least certain part: the policy accepts a tag request only while the ARN ends in the literal `*` of a resource without an ID, which AWS does not document for every service. If it differs, the creation fails closed. The OIDC `job_workflow_ref` condition and the `cloudformation:*` condition keys should be confirmed in a disposable account before first use. Creating the access stack creates IAM roles and needs a separate authorization.
