#!/usr/bin/env bash
# Offline static validation for the CloudFormation templates. Needs cfn-lint and cfn-guard on PATH,
# and a python3 that can import yaml (cfn-lint installs it).
set -euo pipefail
cd "$(dirname "$0")/../.."
cfn-lint cfn/access/*.yaml cfn/stacks/*.yaml tests/cfn/negative/no-retain.yaml
for access in cfn/access/*.yaml; do
  cfn-guard validate -r cfn/guard/bootstrap-access.guard -d "$access"
done
for stack in cfn/stacks/*.yaml; do
  cfn-guard validate -r cfn/guard/bootstrap-stacks.guard -d "$stack"
done
for bad in tests/cfn/negative/*.yaml; do
  if cfn-guard validate -r cfn/guard/bootstrap-stacks.guard -d "$bad" >/dev/null 2>&1; then
    echo "negative fixture unexpectedly passed: $bad" >&2
    exit 1
  fi
done
for bad in tests/cfn/negative-access/*.yaml; do
  if cfn-guard validate -r cfn/guard/bootstrap-access.guard -d "$bad" >/dev/null 2>&1; then
    echo "negative fixture unexpectedly passed: $bad" >&2
    exit 1
  fi
done
python3 -m unittest discover -s tests/cfn
echo "cfn validation ok"
