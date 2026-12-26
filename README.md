# Optional IAM policy preview

Provider-free OpenTofu module that renders example GitHub trust, a boundary ARN and distinct publishing and Lambda deployment documents. It creates no roles, policies, backend or resources. Validate the OIDC subject format and branch protection for the actual environment before any use. No plan or apply access is granted. The preview does not enforce a boundary, prove effective permissions or qualify for deployment.

```sh
tofu init -backend=false -input=false && tofu validate && tofu test
```

Two OpenTofu plan-only tests cover scoped resources, role separation and wildcard rejection. See [progress](docs/progress.md) and [roadmap](roadmap.md).

Review [OIDC configuration](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws) and [Lambda action scopes](https://docs.aws.amazon.com/service-authorization/latest/reference/list_lambda.html) before adapting these synthetic outputs. The suggested environment subject assumes that exact subject format. Check actual claims independently.

## AWS access bootstrap

[`cfn/`](cfn/README.md) is separate from the module above and does create resources: CloudFormation templates for the roles, permissions boundaries and buckets that the FlowAxis pipelines use, one stack per account and one per application. Its README covers what each stack creates, the limits and the migration notes.
