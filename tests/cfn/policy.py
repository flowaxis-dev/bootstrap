"""Offline evaluator for the subset of IAM and CloudFormation these templates use.

It resolves a template with sample parameters and decides one request against the resulting
policies. It is a regression model, not IAM: it does not replace Access Analyzer or an account.
Unknown functions and operators raise instead of being ignored.
"""
import fnmatch
import re

import yaml

# Condition keys per action, from the AWS service authorization reference (2026-12-25).
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudformation.html
CLOUDFORMATION_KEYS = {
    "CreateChangeSet": {"ChangeSetName", "DisableValidation", "ImportResourceTypes", "ResourceTypes",
                        "RoleArn", "StackPolicyUrl", "TemplateUrl"},
    "DescribeChangeSet": {"ChangeSetName"},
    "ExecuteChangeSet": {"ChangeSetName"},
    "GetTemplateSummary": {"TemplateUrl"},
    "DescribeStacks": set(),
    "DescribeStackEvents": set(),
    "GetTemplate": set(),
    "ListChangeSets": set(),
}


class Loader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {suffix: value}


Loader.add_multi_constructor("!", _tag)
ACCOUNT, REGION = "111122223333", "us-east-1"


class Template:
    def __init__(self, path, parameters, region=REGION, access=None):
        """access is the <Prefix>-access template, which holds policies that other templates name by ARN."""
        self.access = access
        with open(path, encoding="utf-8") as handle:
            self.raw = yaml.load(handle, Loader)
        declared = self.raw["Parameters"]
        self.values = {k: v["Default"] for k, v in declared.items() if "Default" in v}
        self.values.update(parameters)
        if set(self.values) != set(declared):
            raise ValueError(f"parameters differ: {set(self.values) ^ set(declared)}")
        for name, value in self.values.items():
            # CloudFormation evaluates Java patterns. This subset reads the same in Python.
            pattern = declared[name].get("AllowedPattern")
            if pattern and not re.fullmatch(pattern, value):
                raise ValueError(f"{name} does not match its pattern")
            if value not in declared[name].get("AllowedValues", [value]):
                raise ValueError(f"{name} is not an allowed value")
        self.values.update({"AWS::AccountId": ACCOUNT, "AWS::Region": region, "AWS::Partition": "aws"})
        for rule in self.raw.get("Rules", {}).values():
            for item in rule["Assertions"]:
                if not self.resolve(item["Assert"]):
                    raise ValueError(item["AssertDescription"])
        self.resources = {k: self.resolve(v) for k, v in self.raw["Resources"].items()
                          if "Condition" not in v or self.resolve(self.raw["Conditions"][v["Condition"]])}

    def arn(self, name):
        resource = self.raw["Resources"][name]
        properties = resource["Properties"]
        kind = resource["Type"]
        if kind == "AWS::IAM::Role":
            return f"arn:aws:iam::{ACCOUNT}:role/{self.resolve(properties['RoleName'])}"
        if kind == "AWS::IAM::ManagedPolicy":
            return f"arn:aws:iam::{ACCOUNT}:policy/{self.resolve(properties['ManagedPolicyName'])}"
        if kind == "AWS::S3::Bucket":
            return f"arn:aws:s3:::{self.resolve(properties['BucketName'])}"
        raise ValueError(f"no ARN model for {kind}")

    def reference(self, name):
        if name in self.values:
            return self.values[name]
        if self.raw["Resources"][name]["Type"] == "AWS::S3::Bucket":
            return self.arn(name).rpartition(":")[2]
        return self.arn(name)

    def resolve(self, value):
        if isinstance(value, list):
            items = [self.resolve(v) for v in value]
            return [v for v in items if v != {"Ref": "AWS::NoValue"}]
        if not isinstance(value, dict):
            return value
        if len(value) == 1:
            (name, body), = value.items()
            if name == "Ref":
                return value if body == "AWS::NoValue" else self.reference(body)
            if name == "GetAtt":
                target, _, attribute = body.partition(".")
                if attribute != "Arn":
                    raise ValueError(f"unsupported attribute {body}")
                return self.arn(target)
            if name == "Sub":
                def replace(match):
                    key = match.group(1)
                    if key.startswith("!"):
                        return "${" + key[1:] + "}"
                    return self.arn(key[:-4]) if key.endswith(".Arn") else self.reference(key)
                return re.sub(r"\$\{([^}]+)\}", replace, body)
            if name == "Equals":
                first, second = self.resolve(body)
                return first == second
            if name in ("And", "Or"):
                return (all if name == "And" else any)(self.resolve(body))
            if name == "Not":
                return not self.resolve(body)[0]
            if name == "If":
                chosen = self.resolve(self.raw["Conditions"][body[0]])
                return self.resolve(body[1] if chosen else body[2])
        resolved = {k: self.resolve(v) for k, v in value.items()}
        return {k: v for k, v in resolved.items() if v != {"Ref": "AWS::NoValue"}}

    def statements(self, role):
        properties = self.resources[role]["Properties"]
        found = [s for p in properties.get("Policies", []) for s in p["PolicyDocument"]["Statement"]]
        for arn in properties.get("ManagedPolicyArns", []):
            found += self.managed(arn)
        return found

    def managed(self, arn):
        for name, resource in self.resources.items():
            if resource["Type"] == "AWS::IAM::ManagedPolicy" and self.arn(name) == arn:
                return resource["Properties"]["PolicyDocument"]["Statement"]
        if self.access:
            return self.access.managed(arn)
        raise ValueError(f"policy {arn} is not in this template")

    def allowed(self, role, action, resource, **context):
        """Identity policy and, when present, the permissions boundary must both allow."""
        context = {k.replace("__", ":"): v for k, v in context.items()}
        boundary = self.resources[role]["Properties"].get("PermissionsBoundary")
        context = {**self.principal_tags(role), **context}
        layers = [self.statements(role)] + ([self.managed(boundary)] if boundary else [])
        return all(decide(layer, action, resource, context) for layer in layers)

    def principal_tags(self, role):
        return {f"aws:PrincipalTag/{tag['Key']}": tag["Value"] for tag in self.resources[role]["Properties"].get("Tags", [])}

    def bucket_denies(self, bucket, role, action, resource, **context):
        """Whether the policy of a bucket refuses a request of a role that the identity policy may allow."""
        context = {"aws:SecureTransport": "true", "aws:PrincipalArn": self.arn(role),
                   **{k.replace("__", ":"): v for k, v in context.items()}}
        policy, = [r["Properties"]["PolicyDocument"]["Statement"] for r in self.resources.values()
                   if r["Type"] == "AWS::S3::BucketPolicy" and r["Properties"]["Bucket"] == bucket]
        return any(decide([{**s, "Effect": "Allow"}], action, resource, context) for s in policy if s["Effect"] == "Deny")

    def trusts(self, role, **claims):
        document = self.resources[role]["Properties"]["AssumeRolePolicyDocument"]
        context = {f"token.actions.githubusercontent.com:{k}": v for k, v in claims.items()}
        return any(s["Effect"] == "Allow" and s["Action"] == "sts:AssumeRoleWithWebIdentity"
                   and conditions(s.get("Condition", {}), context) for s in document["Statement"])


def many(value):
    return value if isinstance(value, list) else [value]


def like(value, pattern):
    return fnmatch.fnmatchcase(value, pattern.replace("[", "[[]"))


def expand(values, context):
    """Replace policy variables. A value whose variable is missing equals nothing, so it is dropped."""
    found = []
    for value in values:
        names = re.findall(r"\$\{([^}]+)\}", value) if isinstance(value, str) else []
        if all(name in context for name in names):
            found.append(re.sub(r"\$\{([^}]+)\}", lambda m: context[m.group(1)], value) if names else value)
    return found


def conditions(block, context):
    for operator, tests in block.items():
        for key, expected in tests.items():
            present, actual = key in context, context.get(key)
            wanted = [str(v).lower() if isinstance(v, bool) else v for v in expand(many(expected), context)]
            if operator == "Null":
                matched = (wanted == ["true"]) != present
            elif operator in ("StringEquals", "Bool"):
                matched = present and str(actual) in wanted
            elif operator == "BoolIfExists":
                matched = not present or str(actual) in wanted
            elif operator == "StringNotEquals":
                matched = not present or str(actual) not in wanted
            elif operator in ("StringLike", "ArnEquals", "ArnLike"):
                matched = present and any(like(actual, w) for w in wanted)
            elif operator in ("StringNotLike", "ArnNotEquals", "ArnNotLike"):
                matched = not present or not any(like(actual, w) for w in wanted)
            elif operator == "ForAnyValue:StringNotLike":
                matched = present and any(not any(like(a, w) for w in wanted) for a in actual)
            elif operator == "ForAnyValue:StringEqualsIgnoreCase":
                matched = present and any(a.lower() == w.lower() for a in actual for w in wanted)
            elif operator == "ForAllValues:StringLike":
                # IAM treats a missing key as an empty set, which matches.
                matched = all(any(like(a, w) for w in wanted) for a in actual or [])
            else:
                raise ValueError(f"unsupported operator {operator}")
            if not matched:
                return False
    return True


def decide(statements, action, resource, context):
    verdict = False
    for statement in statements:
        if "NotAction" in statement:
            hit = not any(like(action.lower(), a.lower()) for a in many(statement["NotAction"]))
        else:
            hit = any(like(action.lower(), a.lower()) for a in many(statement["Action"]))
        if "NotResource" in statement:
            hit = hit and not any(like(resource, r) for r in expand(many(statement["NotResource"]), context))
        else:
            hit = hit and any(like(resource, r) for r in expand(many(statement["Resource"]), context))
        if hit and conditions(statement.get("Condition", {}), context):
            if statement["Effect"] == "Deny":
                return False
            verdict = True
    return verdict


def unsupported_keys(statements):
    """Allow statements that ask an action for a CloudFormation key it never sends."""
    found = []
    for statement in statements:
        if statement["Effect"] != "Allow":
            continue
        keys = {k.split(":", 1)[1] for tests in statement.get("Condition", {}).values()
                for k in tests if k.startswith("cloudformation:")}
        for action in many(statement.get("Action", [])):
            service, _, name = action.partition(":")
            if service == "cloudformation":
                found += [f"{action} never sends cloudformation:{k}" for k in sorted(keys - CLOUDFORMATION_KEYS[name])]
    return found
