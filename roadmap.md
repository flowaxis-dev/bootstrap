# Roadmap

- In review — Optional IAM policy preview.
- Review private environment bindings, trust and boundaries separately before an authorized pilot.
- Verify compatibility with Core and obtain publication approval before making a major ref available.
- In review — Generic access bootstrap template and stack rules in `cfn/`. Next: confirm OIDC and CloudFormation condition keys in a disposable account, then request authorization to launch the access stack.
- In review — Access template `v4` and per-application delivery roles. Next: launch in a real account after authorization and confirm the first OIDC login of each role.
- In review — Removal of customer managed KMS keys. Next: tag as `v5` after merge, together with `cloud-aws` `v5`.
- In review — Complementary infrastructure per application. Next: run Access Analyzer and create one tagged resource of each service in a disposable account, then tag as `v6` after merge.
- In review — Pipeline for stacks with roles and layer archives. Next: run Access Analyzer, tag as `v7` after merge, together with `cloud-aws` `v6`, and confirm the adoption of one application stack.
