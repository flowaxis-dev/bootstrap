# Engineering checkpoint

## 2026-12-19

Initial preview on feature/offline-adapter for release/0.1.0. Two OpenTofu plan-only tests cover scoped resources, role separation and wildcard rejection. See the [PR and checks](https://github.com/flowaxis-dev/bootstrap/pulls?q=is%3Apr+head%3Afeature%2Foffline-adapter) for the reviewed revision. Review private environment bindings, trust and boundaries separately before an authorized pilot. No live operations.

## 2026-12-22

Draft generic AWS access bootstrap in `cfn/`: one access template, three example stack templates, two cfn-guard rule sets and negative fixtures. `tests/cfn/run.sh` passed locally with cfn-lint 1.64.0 and cfn-guard 3.4.0, and the check workflow now runs it. The IAM-role fixture and the missing-Retain fixture are rejected by the stack rules. Not deployed and not tested against an account. Launching the access stack creates IAM roles and needs separate authorization.

## 2026-12-25 · Proposer policy

The proposer policy required `cloudformation:RoleArn` on read actions that never send it, so `bootstrap-propose.yml` would have been denied at its first read. The condition now covers only `CreateChangeSet`. Two related gaps found on review: the type allowlist was skipped when a change set declared no types, and the trusts accepted only name-based OIDC subjects while repositories created after 2026-07-15 send immutable ones. `tests/cfn/test_access.py` covers the three cases and fails on the previous template. Offline only. Not validated with Access Analyzer or an account. Requires a `cloud-aws` tag whose propose workflow passes `--resource-types`.
