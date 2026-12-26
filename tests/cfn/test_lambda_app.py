import hashlib
import json
from pathlib import Path
import unittest

from policy import ACCOUNT, REGION, Template, decide

ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = f"arn:aws:s3:::fx-artifacts-{ACCOUNT}-{REGION}/api/x.zip"
STATE = f"arn:aws:s3:::fx-tofu-state-{ACCOUNT}-{REGION}/api/tofu.tfstate"
FUNCTION = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:api"
RUNTIME = f"arn:aws:iam::{ACCOUNT}:role/fx-api-runtime"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/fx-runtime-ceiling"
OLD_BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/fx-api-boundary"
KEY = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/00000000-0000-0000-0000-000000000000"
WORKFLOWS = {"PublishRole": ("cloud-aws", "lambda-publish.yml@refs/tags/v4", "prod-publish"),
             "PlanRole": ("iac-opentofu", "deploy.yml@refs/tags/v2", "prod-plan"),
             "ApplyRole": ("iac-opentofu", "deploy.yml@refs/tags/v2", "prod")}

V6 = {
    (): {
        "RuntimeBoundary": "dca34974be15043fee20873b0f0071b1509ff4da0e60ddeb3b92be71092231e5",
        "DeliveryBoundary": "0c4612a3f845120ae5635f148977a09121163c54f127fed0ada1bb5bb7974e05",
    },
    (("ParameterNamespace", "api"), ("WritableParameter", "Counter")): {
        "RuntimeBoundary": "55a04252baf2224be655de9e762fd19730cf3c174d1c5e30912925ecda8a4b19",
        "DeliveryBoundary": "9b943b60f5818bfb0bcba68d8982cff86a4c98d24615e4f3f891856b5e46a23f",
    },
}


def load_access(region=REGION, **changes):
    values = dict(Prefix="fx", GitHubOrg="acme", WorkflowRepo="cloud-aws", WorkflowOrg="flowaxis-dev", CallerRepo="infra",
                  GitHubOrgId="10", CallerRepoId="20", WorkflowTag="v6", Environment="prod", CreateOidcProvider="true",
                  ProposerPrincipalArn=f"arn:aws:iam::{ACCOUNT}:role/mcp")
    values.update(changes)
    return Template(ROOT / "cfn/access/bootstrap-access.yaml", values, region)


def load(region=REGION, **changes):
    values = dict(Prefix="fx", App="api", GitHubOrg="acme", GitHubOrgId="10", AppRepo="api", AppRepoId="20",
                  Environment="prod", WorkflowOrg="flowaxis-dev", PublishTag="v4", DeployTag="v2")
    values.update(changes)
    return Template(ROOT / "cfn/access/lambda-app.yaml", values, region,
                    load_access(region, Prefix=values["Prefix"]))


def runtime_tags(**tags):
    """Tags that the root module gives to a runtime role, as the ceiling sees them."""
    return {f"aws:PrincipalTag/flowaxis:{name}": value for name, value in tags.items()}


class DeliveryTests(unittest.TestCase):
    OPTIONS = {}

    def setUp(self):
        self.template = load(**self.OPTIONS)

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


class AdoptedDeliveryTests(DeliveryTests):
    """A stack that was launched before v7 keeps its own runtime boundary too."""
    OPTIONS = {"KeepOldBoundaries": "true"}

    def test_the_old_runtime_boundary_still_works(self):
        for action in ("iam:CreateRole", "iam:PutRolePolicy"):
            self.check(True, "ApplyRole", action, RUNTIME, **{"iam:PermissionsBoundary": OLD_BOUNDARY})
        self.assertFalse(load().allowed("ApplyRole", "iam:PutRolePolicy", RUNTIME, **{"iam:PermissionsBoundary": OLD_BOUNDARY}))

    def test_the_old_boundaries_equal_v6(self):
        # The pipeline cannot write a boundary, so an adoption must not change one. Digests taken from tag v6.
        for options, digests in V6.items():
            template = load(KeepOldBoundaries="true", **dict(options))
            for name, digest in digests.items():
                properties = json.dumps(template.resources[name]["Properties"], sort_keys=True)
                self.assertEqual(hashlib.sha256(properties.encode()).hexdigest(), digest, (name, options))

    def test_names_and_logical_ids_of_v6_stay(self):
        names = {k: v["Properties"].get("RoleName") or v["Properties"]["ManagedPolicyName"] for k, v in self.template.resources.items()}
        self.assertEqual(names, {
            "RuntimeBoundary": "fx-api-boundary", "DeliveryBoundary": "fx-api-delivery-boundary", "PublishRole": "fx-api-publish",
            "ReadPolicy": "fx-api-read", "GuardPolicy": "fx-api-guard", "InfraReadPolicy": "fx-api-infra-read",
            "AccessReadPolicy": "fx-api-access-read", "InfraWritePolicy": "fx-api-infra-write",
            "ComputeWritePolicy": "fx-api-compute-write", "StorageWritePolicy": "fx-api-storage-write",
            "AccessWritePolicy": "fx-api-access-write", "PlanRole": "fx-api-plan", "ApplyRole": "fx-api-apply"})


class RuntimeTests(unittest.TestCase):
    PARAMETER = f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/fx/api/Token"

    def setUp(self):
        self.statements = load_access().managed(BOUNDARY)

    def test_parameters_are_read_by_all_and_written_by_the_owner(self):
        counter = self.PARAMETER.replace("Token", "Counter")
        plain, reader = runtime_tags(app="api"), runtime_tags(app="api", parameters="api")
        writer = runtime_tags(app="api", parameters="api", writable="Counter")
        overwrite = {"ssm:Overwrite": "true"}
        for parameter in (self.PARAMETER, self.PARAMETER.replace("/api/", "/other/")):
            self.assertTrue(decide(self.statements, "ssm:GetParameter", parameter, plain))
            self.assertFalse(decide(self.statements, "ssm:GetParameter", parameter, {}))
        self.assertFalse(decide(self.statements, "ssm:GetParameter", self.PARAMETER.replace("/fx/", "/zz/"), reader))
        self.assertFalse(decide(self.statements, "ssm:PutParameter", counter, {**reader, **overwrite}))
        self.assertTrue(decide(self.statements, "ssm:PutParameter", counter, {**writer, **overwrite}))
        self.assertFalse(decide(self.statements, "ssm:PutParameter", counter, writer))
        self.assertFalse(decide(self.statements, "ssm:PutParameter", counter.replace("/api/", "/other/"), {**writer, **overwrite}))
        self.assertFalse(decide(self.statements, "ssm:PutParameter", self.PARAMETER, {**writer, **overwrite}))
        with self.assertRaises(ValueError):
            load(WritableParameter="Counter")

    def test_a_role_without_the_application_tag_can_do_nothing(self):
        for action, resource, shared in (
                ("logs:PutLogEvents", f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/aws/lambda/api:log-stream:x", False),
                ("dynamodb:GetItem", f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/fx-api", True),
                ("execute-api:Invoke", f"arn:aws:execute-api:{REGION}:{ACCOUNT}:abc/live/GET/x", True), ("dynamodb:ListStreams", "*", True)):
            self.assertTrue(decide(self.statements, action, resource, runtime_tags(app="api")))
            self.assertEqual(decide(self.statements, action, resource, runtime_tags(app="other")), shared)
            self.assertFalse(decide(self.statements, action, resource, {}))

    def test_default_keys_work_only_for_the_own_function_and_through_the_service(self):
        ssm = {"kms:ViaService": f"ssm.{REGION}.amazonaws.com", "kms:EncryptionContext:PARAMETER_ARN": self.PARAMETER}
        environment = {"kms:EncryptionContext:aws:lambda:FunctionArn": FUNCTION}
        plain, full = runtime_tags(app="api"), runtime_tags(app="api", parameters="api")
        self.assertTrue(decide(self.statements, "kms:Decrypt", KEY, {**plain, **environment}))
        self.assertFalse(decide(self.statements, "kms:Decrypt", KEY, {**runtime_tags(app="other"), **environment}))
        self.assertFalse(decide(self.statements, "kms:Decrypt", KEY, plain))
        for action in ("kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"):
            with self.subTest(action=action):
                self.assertTrue(decide(self.statements, action, KEY, {**full, **ssm}))
                self.assertEqual(decide(self.statements, action, KEY, {**plain, **ssm}), action == "kms:Decrypt")
                self.assertFalse(decide(self.statements, action, KEY, {**full, **ssm, "kms:ViaService": f"s3.{REGION}.amazonaws.com"}))
                other = {**full, **ssm, "kms:EncryptionContext:PARAMETER_ARN": self.PARAMETER.replace("/api/", "/other/")}
                self.assertEqual(decide(self.statements, action, KEY, other), action == "kms:Decrypt")
                other["kms:EncryptionContext:PARAMETER_ARN"] = self.PARAMETER.replace("/fx/", "/zz/")
                self.assertFalse(decide(self.statements, action, KEY, other))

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
                        WritableParameter="d" * 100, InvokePrincipal="events.amazonaws.com", KeepOldBoundaries="true")
        for name, resource in {**template.access.resources, **template.resources}.items():
            if resource["Type"] == "AWS::IAM::ManagedPolicy":
                size = len(json.dumps(resource["Properties"]["PolicyDocument"], separators=(",", ":")))
                self.assertLessEqual(size, 6144, name)
            elif resource["Type"] == "AWS::IAM::Role":
                self.assertLessEqual(len(resource["Properties"].get("ManagedPolicyArns", [])), 10, name)
                inline = [json.dumps(p["PolicyDocument"], separators=(",", ":")) for p in resource["Properties"].get("Policies", [])]
                self.assertLessEqual(sum(map(len, inline)), 10240, name)


if __name__ == "__main__":
    unittest.main()
