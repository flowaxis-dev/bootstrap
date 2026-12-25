import json
from pathlib import Path
import unittest

from policy import ACCOUNT, REGION, Template, decide

ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = f"arn:aws:s3:::fx-artifacts-{ACCOUNT}-{REGION}/api/x.zip"
STATE = f"arn:aws:s3:::fx-tofu-state-{ACCOUNT}-{REGION}/api/tofu.tfstate"
FUNCTION = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:api"
RUNTIME = f"arn:aws:iam::{ACCOUNT}:role/fx-api-runtime"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/fx-api-boundary"
KEY = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/00000000-0000-0000-0000-000000000000"
WORKFLOWS = {"PublishRole": ("cloud-aws", "lambda-publish.yml@refs/tags/v4", "prod-publish"),
             "PlanRole": ("iac-opentofu", "deploy.yml@refs/tags/v2", "prod-plan"),
             "ApplyRole": ("iac-opentofu", "deploy.yml@refs/tags/v2", "prod")}


def load(region=REGION, **changes):
    values = dict(Prefix="fx", App="api", GitHubOrg="acme", GitHubOrgId="10", AppRepo="api", AppRepoId="20",
                  Environment="prod", WorkflowOrg="flowaxis-dev", PublishTag="v4", DeployTag="v2")
    values.update(changes)
    return Template(ROOT / "cfn/access/lambda-app.yaml", values, region)


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.template = load()

    def check(self, expected, role, action, resource, **context):
        with self.subTest(role=role, action=action, resource=resource, context=context):
            self.assertEqual(self.template.allowed(role, action, resource, **context), expected)

    def test_publish_only_creates_its_own_artifacts(self):
        self.check(True, "PublishRole", "s3:PutObject", ARTIFACT, **{"s3:if-none-match": "*"})
        self.check(False, "PublishRole", "s3:PutObject", ARTIFACT)
        self.check(True, "PublishRole", "s3:GetObjectVersion", ARTIFACT)
        self.check(False, "PublishRole", "s3:PutObject", ARTIFACT.replace("/api/", "/other/"), **{"s3:if-none-match": "*"})
        self.check(False, "PublishRole", "s3:DeleteObject", ARTIFACT)
        self.check(False, "PublishRole", "s3:GetObject", STATE)
        self.check(False, "PublishRole", "lambda:UpdateFunctionCode", FUNCTION)

    def test_plan_reads_and_never_writes(self):
        self.check(True, "PlanRole", "s3:GetObject", STATE)
        self.check(True, "PlanRole", "lambda:GetFunction", FUNCTION)
        self.check(True, "PlanRole", "iam:GetRole", RUNTIME)
        self.check(False, "PlanRole", "s3:PutObject", STATE)
        self.check(False, "PlanRole", "s3:PutObject", STATE + ".tflock")
        self.check(False, "PlanRole", "lambda:UpdateFunctionCode", FUNCTION)
        self.check(False, "PlanRole", "iam:PutRolePolicy", RUNTIME, **{"iam:PermissionsBoundary": BOUNDARY})

    def test_apply_is_limited_to_its_application(self):
        for action, resource in (("s3:PutObject", STATE), ("s3:PutObject", STATE + ".tflock"),
                                 ("s3:DeleteObject", STATE + ".tflock"), ("lambda:UpdateFunctionCode", FUNCTION),
                                 ("lambda:UpdateAlias", FUNCTION + ":live")):
            self.check(True, "ApplyRole", action, resource)
            self.check(False, "ApplyRole", action, resource.replace("api", "other"))
        self.check(False, "ApplyRole", "s3:DeleteObject", STATE)
        self.check(False, "ApplyRole", "s3:PutObject", ARTIFACT, **{"s3:if-none-match": "*"})
        for principal in ("*", ACCOUNT, "ec2.amazonaws.com"):
            self.check(False, "ApplyRole", "lambda:AddPermission", FUNCTION, **{"lambda:Principal": principal})

    def test_apply_cannot_escape_the_runtime_boundary(self):
        for action in ("iam:CreateRole", "iam:PutRolePolicy"):
            self.check(True, "ApplyRole", action, RUNTIME, **{"iam:PermissionsBoundary": BOUNDARY})
            self.check(False, "ApplyRole", action, RUNTIME)
            self.check(False, "ApplyRole", action, RUNTIME, **{"iam:PermissionsBoundary": BOUNDARY + "2"})
        self.check(True, "ApplyRole", "iam:PassRole", RUNTIME, **{"iam:PassedToService": "lambda.amazonaws.com"})
        self.check(False, "ApplyRole", "iam:PassRole", RUNTIME, **{"iam:PassedToService": "ec2.amazonaws.com"})

    def test_boundary_holds_when_a_role_policy_is_widened(self):
        for role in WORKFLOWS:
            policies = self.template.resources[role]["Properties"].setdefault("Policies", [])
            policies.append({"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}})
            own = f"arn:aws:iam::{ACCOUNT}:role/fx-api-apply"
            for action, resource in (("iam:AttachRolePolicy", own), ("iam:AttachRolePolicy", RUNTIME),
                                     ("iam:DeleteRolePermissionsBoundary", RUNTIME), ("iam:PutRolePolicy", own),
                                     ("iam:CreatePolicyVersion", BOUNDARY), ("iam:CreateUser", "*"),
                                     ("iam:UpdateAssumeRolePolicy", RUNTIME), ("s3:DeleteObject", STATE),
                                     ("s3:GetObject", STATE.replace("/api/", "/other/")), ("ec2:RunInstances", "*"),
                                     ("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT}:role/admin"),
                                     ("lambda:InvokeFunction", FUNCTION.replace("api", "other"))):
                self.check(False, role, action, resource)

    def test_each_role_trusts_one_workflow_environment_and_branch(self):
        for role, (repo, workflow, environment) in WORKFLOWS.items():
            good = dict(aud="sts.amazonaws.com", ref="refs/heads/main",
                        sub=f"repo:acme@10/api@20:environment:{environment}",
                        job_workflow_ref=f"flowaxis-dev/{repo}/.github/workflows/{workflow}")
            self.assertTrue(self.template.trusts(role, **good))
            for key, bad in (("aud", "other"), ("ref", "refs/heads/feature/x"), ("sub", "repo:acme/api:environment:prod"),
                             ("job_workflow_ref", good["job_workflow_ref"].replace("tags/v", "tags/v9"))):
                with self.subTest(role=role, key=key):
                    self.assertFalse(self.template.trusts(role, **{**good, key: bad}))


class RuntimeTests(unittest.TestCase):
    ALWAYS = {"OwnLogs", "OwnEnvironment", "UseOwnResources", "UseOwnTagged", "OwnMetrics", "OwnSecretEncryption"}

    def sids(self, template):
        return {s["Sid"] for s in template.managed(BOUNDARY)}

    def test_parameter_access_is_optional(self):
        self.assertEqual(self.sids(load()), self.ALWAYS)
        full = load(ParameterNamespace="api", WritableParameter="Counter")
        self.assertEqual(self.sids(full), self.ALWAYS | {"ReadOwnParameters", "OverwriteOneParameter",
                                                         "OwnParameterEncryption"})
        write = next(s for s in full.managed(BOUNDARY) if s["Sid"] == "OverwriteOneParameter")
        self.assertEqual(write["Resource"], f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/fx/api/Counter")
        with self.assertRaises(ValueError):
            load(WritableParameter="Counter")

    def test_default_keys_work_only_for_the_own_function_and_parameters(self):
        parameter = f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/fx/api/Token"
        ssm = {"kms:ViaService": f"ssm.{REGION}.amazonaws.com", "kms:EncryptionContext:PARAMETER_ARN": parameter}
        environment = {"kms:EncryptionContext:aws:lambda:FunctionArn": FUNCTION}
        plain, full = load().managed(BOUNDARY), load(ParameterNamespace="api").managed(BOUNDARY)
        for statements in (plain, full):
            self.assertTrue(decide(statements, "kms:Decrypt", KEY, environment))
            self.assertFalse(decide(statements, "kms:Decrypt", KEY, {}))
        for action in ("kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"):
            with self.subTest(action=action):
                self.assertTrue(decide(full, action, KEY, ssm))
                self.assertFalse(decide(plain, action, KEY, ssm))
                self.assertFalse(decide(full, action, KEY, {**ssm, "kms:ViaService": f"s3.{REGION}.amazonaws.com"}))
                self.assertFalse(decide(full, action, KEY, {
                    **ssm, "kms:EncryptionContext:PARAMETER_ARN": parameter.replace("/api/", "/other/")}))

    def test_delivery_roles_encrypt_the_environment_only_through_lambda(self):
        template = load()
        through = {"kms:ViaService": f"lambda.{REGION}.amazonaws.com"}
        self.assertTrue(template.allowed("ApplyRole", "kms:Encrypt", KEY, **through))
        self.assertTrue(template.allowed("ApplyRole", "kms:CreateGrant", KEY, **through, **{"kms:GrantIsForAWSResource": "true"}))
        self.assertFalse(template.allowed("ApplyRole", "kms:Encrypt", KEY))
        for role in ("PlanRole", "ApplyRole"):
            self.assertTrue(template.allowed(role, "kms:Decrypt", KEY, **through,
                                             **{"kms:EncryptionContext:aws:lambda:FunctionArn": FUNCTION}))

    def test_managed_policies_fit_the_iam_limit(self):
        # The longest names that the parameters accept, in a region with one of the longest names.
        template = load(region="ap-southeast-1", Prefix="a" * 12, App="b" * 40, ParameterNamespace="c" * 40,
                        WritableParameter="d" * 100, InvokePrincipal="events.amazonaws.com")
        for name, resource in template.resources.items():
            if resource["Type"] == "AWS::IAM::ManagedPolicy":
                size = len(json.dumps(resource["Properties"]["PolicyDocument"], separators=(",", ":")))
                self.assertLessEqual(size, 6144, name)
            else:
                self.assertLessEqual(len(resource["Properties"].get("ManagedPolicyArns", [])), 10, name)


if __name__ == "__main__":
    unittest.main()
