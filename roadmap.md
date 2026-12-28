# Roadmap

- In review — Optional IAM policy preview.
- Review private environment bindings, trust and boundaries separately before an authorized pilot.
- Verify compatibility with Core and obtain publication approval before making a major ref available.
- In review — Generic access bootstrap template and stack rules in `cfn/`. Next: confirm OIDC and CloudFormation condition keys in a disposable account, then request authorization to launch the access stack.
- In review — Access template `v4` and per-application delivery roles. Next: launch in a real account after authorization and confirm the first OIDC login of each role.
- In review — Removal of customer managed KMS keys. Next: tag as `v5` after merge, together with `cloud-aws` `v5`.
- In review — Complementary infrastructure per application. Next: run Access Analyzer and create one tagged resource of each service in a disposable account, then tag as `v6` after merge.
- In review — Pipeline for stacks with roles and layer archives. Tagged as `v7`.
- In review — Central publish, plan and apply roles with four locks, and two environments. Next: tag as `v8` after merge, then confirm in a real account that `token.actions.githubusercontent.com:sub` works as a policy variable, before moving any state.
- In review — Shared use between applications of a prefix. Next: update the access stack by hand, then confirm in an account that one application reaches a queue and an API of another.
- In review — Whole services with limits, protected retention, trust anchors and a budget. Next: run Access Analyzer, update the access stack of a sandbox account by hand, then create a bucket with Object Lock from a pipeline and confirm that another repository cannot change it.

- Release flow in use: pull requests and tags are created by Core `flow.yml`. Next: confirm the first automatic tag of this repository.
- In review — Notice of a manual update in the GitHub Release. Next: confirm it on the first version that changes the access template.
- In review — Origin access control for static sites and publication from `site-publish.yml`. Next: update the access stack by hand, then deliver one site in a sandbox account.
- In review — KMS through ACM for the certificates that Apply requests. Next: update the access stack by hand, then repeat the request that failed.
