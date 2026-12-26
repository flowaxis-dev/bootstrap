"""The pipeline for stacks with IAM: who may propose, who may execute and what CloudFormation may write."""
import unittest

from policy import ACCOUNT, REGION, decide, unsupported_keys
from test_lambda_app import load as load_app, load_access

IAM = f"arn:aws:iam::{ACCOUNT}:"
STACKS = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/"
APP_STACK, ROLES_STACK = STACKS + "fx-app-api/1", STACKS + "fx-roles-reports/1"
BUCKET = f"fx-templates-{ACCOUNT}-{REGION}"
CEILING = {"iam__PermissionsBoundary": IAM + "policy/fx-delivery-ceiling"}
ROLES_CEILING = {"iam__PermissionsBoundary": IAM + "policy/fx-roles-ceiling"}
EXEC = ("IamExecAppRole", "IamExecRolesRole")
ROLE_CHANGES = ("CreateRole", "PutRolePolicy", "AttachRolePolicy", "DetachRolePolicy", "DeleteRolePolicy", "UpdateAssumeRolePolicy",
                "UpdateRole", "UpdateRoleDescription", "DeleteRole", "PutRolePermissionsBoundary")
WRITES = ROLE_CHANGES + ("DeleteRolePermissionsBoundary", "TagRole", "UntagRole", "CreatePolicy", "CreatePolicyVersion",
                         "DeletePolicy", "DeletePolicyVersion", "SetDefaultPolicyVersion", "PassRole")


class PipelineCase(unittest.TestCase):
    def setUp(self):
        self.template = load_access()

    def check(self, expected, role, action, resource, **context):
        with self.subTest(role=role, action=action, resource=resource, context=context):
            self.assertEqual(self.template.allowed(role, action, resource, **context), expected)


class ExecutionRoleTests(PipelineCase):
    def test_a_role_needs_the_fixed_boundary(self):
        attached = {"iam__PolicyARN": IAM + "policy/fx-api-read"}
        own = {"iam__PolicyARN": IAM + "policy/fx-roles-reports"}
        cases = (("IamExecAppRole", "role/fx-api-apply", CEILING, attached), ("IamExecRolesRole", "role/fx-roles-reports", ROLES_CEILING, own))
        for role, name, boundary, policy in cases:
            for action in ROLE_CHANGES:
                self.check(True, role, "iam:" + action, IAM + name, **boundary, **policy)
                self.check(False, role, "iam:" + action, IAM + name, **policy)
                self.check(False, role, "iam:" + action, IAM + name, iam__PermissionsBoundary="arn:aws:iam::aws:policy/AdministratorAccess", **policy)
        # Each execution role has its own ceiling.
        self.check(False, "IamExecAppRole", "iam:CreateRole", IAM + "role/fx-api-apply", **ROLES_CEILING)
        self.check(False, "IamExecRolesRole", "iam:CreateRole", IAM + "role/fx-roles-reports", **CEILING)

    def test_a_policy_written_by_the_pipeline_is_never_a_boundary(self):
        for name in ("fx-api-read", "fx-api-write", "fx-api-guard", "fx-roles-reports"):
            for role, target in (("IamExecAppRole", "role/fx-api-apply"), ("IamExecRolesRole", "role/fx-roles-reports")):
                for action in ("CreateRole", "PutRolePermissionsBoundary", "PutRolePolicy"):
                    self.check(False, role, "iam:" + action, IAM + target, iam__PermissionsBoundary=IAM + "policy/" + name)

    def test_an_adopted_role_changes_only_towards_the_ceiling(self):
        old = {"iam__PermissionsBoundary": IAM + "policy/fx-api-delivery-boundary"}
        target = IAM + "role/fx-api-apply"
        self.check(True, "IamExecAppRole", "iam:PutRolePolicy", target, **old)
        self.check(True, "IamExecAppRole", "iam:PutRolePermissionsBoundary", target, **CEILING)
        for action in ("CreateRole", "PutRolePermissionsBoundary"):
            self.check(False, "IamExecAppRole", "iam:" + action, target, **old)
        for action in ("CreatePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion", "TagPolicy"):
            for name in ("fx-api-boundary", "fx-api-delivery-boundary"):
                self.check(False, "IamExecAppRole", "iam:" + action, IAM + "policy/" + name)

    def test_only_own_policies_are_attached(self):
        for policy in ("arn:aws:iam::aws:policy/AdministratorAccess", IAM + "policy/fx-propose-changesets", IAM + "policy/other-read"):
            self.check(False, "IamExecAppRole", "iam:AttachRolePolicy", IAM + "role/fx-api-apply", **CEILING, iam__PolicyARN=policy)
            self.check(False, "IamExecRolesRole", "iam:AttachRolePolicy", IAM + "role/fx-roles-reports", **ROLES_CEILING, iam__PolicyARN=policy)

    def test_nothing_that_limits_the_pipeline_can_change(self):
        fixed = [v["Properties"] for v in self.template.resources.values() if v["Type"].startswith("AWS::IAM::") and "Properties" in v]
        names = ["role/" + p["RoleName"] for p in fixed if "RoleName" in p] + ["policy/" + p["ManagedPolicyName"] for p in fixed if "ManagedPolicyName" in p]
        self.assertGreaterEqual(len(names), 13)
        names += ["oidc-provider/token.actions.githubusercontent.com", "user/fx-roles-someone", "group/fx-roles-team",
                  "role/other-api-apply", "role/admin", "policy/other-api-read", "instance-profile/fx-roles-x"]
        for role in EXEC:
            for name in names:
                for action in WRITES:
                    for boundary in (CEILING, ROLES_CEILING, {}):
                        self.check(False, role, "iam:" + action, IAM + name, **boundary, iam__PolicyARN=IAM + "policy/fx-api-read")
            for action in ("CreateUser", "CreateAccessKey", "CreateLoginProfile", "AttachUserPolicy"):
                self.check(False, role, "iam:" + action, IAM + "user/fx-roles-someone")
            for action in ("CreateOpenIDConnectProvider", "DeleteOpenIDConnectProvider", "AddClientIDToOpenIDConnectProvider"):
                self.check(False, role, "iam:" + action, IAM + "oidc-provider/token.actions.githubusercontent.com")

    def test_no_boundary_removal_no_pass_role_and_no_other_service(self):
        for role, target, boundary in (("IamExecAppRole", "role/fx-api-apply", CEILING), ("IamExecRolesRole", "role/fx-roles-reports", ROLES_CEILING)):
            for action in ("iam:DeleteRolePermissionsBoundary", "iam:PassRole", "sts:AssumeRole", "cloudformation:CreateStack", "s3:GetObject"):
                self.check(False, role, action, IAM + target, **boundary)

    def test_the_old_execution_role_still_has_no_iam(self):
        for action in WRITES:
            self.check(False, "ExecRole", "iam:" + action, IAM + "role/fx-api-apply", **CEILING)

    def test_only_cloudformation_uses_them(self):
        for role in ("ExecRole", *EXEC):
            statement, = self.template.resources[role]["Properties"]["AssumeRolePolicyDocument"]["Statement"]
            self.assertEqual(statement["Principal"], {"Service": "cloudformation.amazonaws.com"})
            self.assertEqual(statement["Condition"], {"StringEquals": {"aws:SourceAccount": ACCOUNT}})


class ProposeAndExecuteTests(PipelineCase):
    def setUp(self):
        super().setUp()
        self.request = {"cloudformation__RoleArn": IAM + "role/fx-iam-exec-app",
                        "cloudformation__TemplateUrl": f"https://{BUCKET}.s3.{REGION}.amazonaws.com/roles/abc/lambda-app.yaml",
                        "cloudformation__ResourceTypes": ["AWS::IAM::Role", "AWS::IAM::ManagedPolicy"]}

    def propose(self, expected, stack=APP_STACK, **changes):
        self.check(expected, "IamProposerRole", "cloudformation:CreateChangeSet", stack,
                   **{k: v for k, v in {**self.request, **changes}.items() if v is not None})

    def test_only_the_two_scopes(self):
        self.propose(True)
        self.propose(True, ROLES_STACK, cloudformation__RoleArn=IAM + "role/fx-iam-exec-roles")
        for name in ("fx-access/1", "fx-bootstrap-keys/1", "fx-application/1", "other-app-api/1"):
            for exec_role in ("fx-iam-exec-app", "fx-iam-exec-roles", "fx-cfn-exec"):
                self.propose(False, STACKS + name, cloudformation__RoleArn=IAM + "role/" + exec_role)
            self.check(False, "IamExecutorRole", "cloudformation:ExecuteChangeSet", STACKS + name)

    def test_each_scope_uses_its_own_execution_role(self):
        self.propose(False, ROLES_STACK)
        self.propose(False, APP_STACK, cloudformation__RoleArn=IAM + "role/fx-iam-exec-roles")
        self.propose(False, cloudformation__RoleArn=None)

    def test_template_and_types_are_limited(self):
        for url in (f"https://{BUCKET}.s3.{REGION}.amazonaws.com/stacks/abc/x.yaml", "https://elsewhere.s3.amazonaws.com/roles/x.yaml", None):
            self.propose(False, cloudformation__TemplateUrl=url)
        for types in (["AWS::IAM::Role", "AWS::IAM::User"], ["AWS::IAM::OIDCProvider"], ["AWS::Lambda::Function"], None):
            self.propose(False, cloudformation__ResourceTypes=types)
        self.propose(False, cloudformation__ImportResourceTypes=["AWS::IAM::Role"])

    def test_proposing_and_executing_are_separate(self):
        for stack in (APP_STACK, ROLES_STACK):
            self.check(False, "IamProposerRole", "cloudformation:ExecuteChangeSet", stack)
            self.check(True, "IamExecutorRole", "cloudformation:ExecuteChangeSet", stack)
            self.check(False, "IamExecutorRole", "cloudformation:CreateChangeSet", stack, **self.request)
            for role in ("IamProposerRole", "IamExecutorRole"):
                for action in ("CreateStack", "UpdateStack", "DeleteStack", "SetStackPolicy"):
                    self.check(False, role, "cloudformation:" + action, stack)
            # The pipeline without IAM never reaches these stacks, and this one never reaches the others.
            for role in ("WorkflowProposerRole", "ExecutorRole"):
                self.check(False, role, "cloudformation:CreateChangeSet", stack, **self.request)
                self.check(False, role, "cloudformation:ExecuteChangeSet", stack)

    def test_the_proposer_passes_only_the_two_execution_roles(self):
        passed = {"iam__PassedToService": "cloudformation.amazonaws.com"}
        for name, expected in (("fx-iam-exec-app", True), ("fx-iam-exec-roles", True), ("fx-cfn-exec", False), ("admin", False)):
            self.check(expected, "IamProposerRole", "iam:PassRole", IAM + "role/" + name, **passed)
        self.check(False, "IamProposerRole", "iam:PassRole", IAM + "role/fx-iam-exec-app", iam__PassedToService="lambda.amazonaws.com")
        for action in WRITES:
            for role in ("IamProposerRole", "IamExecutorRole"):
                self.check(False, role, "iam:" + action, IAM + "role/fx-api-apply", **CEILING)

    def test_templates_are_created_and_never_replaced(self):
        objects = f"arn:aws:s3:::{BUCKET}/"
        once = {"s3__if-none-match": "*"}
        self.check(True, "IamProposerRole", "s3:PutObject", objects + "roles/a/x.yaml", **once)
        self.check(False, "IamProposerRole", "s3:PutObject", objects + "roles/a/x.yaml")
        for prefix in ("stacks/a/x.yaml", "layers/a.zip"):
            self.check(False, "IamProposerRole", "s3:PutObject", objects + prefix, **once)

    def test_conditions_use_keys_that_the_actions_send(self):
        for role in ("IamProposerRole", "IamExecutorRole"):
            self.assertEqual(unsupported_keys(self.template.statements(role)), [])


class LayerPublisherTests(PipelineCase):
    def test_it_only_creates_layer_archives(self):
        archive, once = f"arn:aws:s3:::{BUCKET}/layers/{'a' * 64}.zip", {"s3__if-none-match": "*"}
        self.check(True, "LayerPublisherRole", "s3:PutObject", archive, **once)
        self.check(False, "LayerPublisherRole", "s3:PutObject", archive)
        for action in ("s3:GetObject", "s3:DeleteObject", "s3:ListBucket", "s3:PutObjectAcl", "cloudformation:CreateChangeSet", "iam:PassRole"):
            self.check(False, "LayerPublisherRole", action, archive, **once)
        for other in (f"{BUCKET}/stacks/x.yaml", f"{BUCKET}/roles/x.yaml", f"fx-artifacts-{ACCOUNT}-{REGION}/layers/x.zip",
                      f"fx-tofu-state-{ACCOUNT}-{REGION}/layers/x.zip"):
            for action in ("s3:PutObject", "s3:GetObject"):
                self.check(False, "LayerPublisherRole", action, "arn:aws:s3:::" + other, **once)


class TrustTests(PipelineCase):
    # One environment for all of them. The workflow file keeps the roles apart.
    ROLES = {"IamProposerRole": "roles-propose", "IamExecutorRole": "roles-execute", "LayerPublisherRole": "layer-publish",
             "WorkflowProposerRole": "bootstrap-propose", "ExecutorRole": "bootstrap-execute"}

    def claims(self, workflow, environment="prod", repository="acme@10/infra@20", ref="refs/heads/main", tag="refs/tags/v6"):
        return dict(aud="sts.amazonaws.com", sub=f"repo:{repository}:environment:{environment}", ref=ref,
                    job_workflow_ref=f"flowaxis-dev/cloud-aws/.github/workflows/{workflow}.yml@{tag}")

    def test_each_role_accepts_one_environment_workflow_branch_and_tag(self):
        for role, own in self.ROLES.items():
            for claims in self.ROLES.values():
                self.assertEqual(self.template.trusts(role, **self.claims(claims)), claims == own, (role, claims))
            for change in ({"repository": "acme@10/infra@21"}, {"repository": "acme/infra"}, {"ref": "refs/heads/other"},
                           {"ref": "refs/pull/1/merge"}, {"environment": "sandbox"}, {"environment": "fx-iam-apply"}, {"tag": "refs/tags/v5"}, {"tag": "refs/heads/main"}):
                self.assertFalse(self.template.trusts(role, **self.claims(own, **change)), (role, change))


class CeilingTests(PipelineCase):
    def test_a_delivery_role_without_the_application_tag_has_only_shared_reads(self):
        ceiling = self.template.managed(IAM + "policy/fx-delivery-ceiling")
        tag = {"aws:PrincipalTag/flowaxis:app": "api"}
        for action, resource in (("lambda:UpdateFunctionCode", f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:api"),
                                 ("s3:GetObject", f"arn:aws:s3:::fx-tofu-state-{ACCOUNT}-{REGION}/api/x"),
                                 ("iam:GetRole", IAM + "role/fx-api-runtime")):
            self.assertTrue(decide(ceiling, action, resource, tag))
            self.assertFalse(decide(ceiling, action, resource, {}))
            self.assertFalse(decide(ceiling, action, resource, {"aws:PrincipalTag/flowaxis:app": "other"}))

    def test_a_standalone_role_reaches_no_pipeline_resource(self):
        ceiling = self.template.managed(IAM + "policy/fx-roles-ceiling")
        self.assertTrue(decide(ceiling, "logs:PutLogEvents", f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/fx/x:log-stream:y", {}))
        self.assertTrue(decide(ceiling, "ssm:GetParameter", f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/fx/x", {}))
        for action, resource in (("iam:CreateRole", IAM + "role/fx-roles-x"), ("sts:AssumeRole", IAM + "role/fx-iam-exec-app"),
                                 ("cloudformation:CreateChangeSet", APP_STACK), ("s3:GetObject", f"arn:aws:s3:::{BUCKET}/roles/x"),
                                 ("s3:GetObject", f"arn:aws:s3:::fx-tofu-state-{ACCOUNT}-{REGION}/api/x"),
                                 ("ssm:PutParameter", f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/fx/x")):
            self.assertFalse(decide(ceiling, action, resource, {}), action)

    def test_application_roles_carry_the_ceiling_and_the_tag(self):
        app = load_app()
        for role in ("PublishRole", "PlanRole", "ApplyRole"):
            self.assertEqual(app.resources[role]["Properties"]["PermissionsBoundary"], IAM + "policy/fx-delivery-ceiling")
            self.assertEqual(app.principal_tags(role)["aws:PrincipalTag/flowaxis:app"], "api")
        self.assertFalse([k for k in app.resources if k.endswith("Boundary")])


if __name__ == "__main__":
    unittest.main()
