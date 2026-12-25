from pathlib import Path
import unittest

from policy import ACCOUNT, REGION, Template, unsupported_keys

ROOT = Path(__file__).resolve().parents[2]
TYPES = ["AWS::Lambda::LayerVersion", "AWS::SSM::Parameter", "AWS::Logs::LogGroup"]
STACK = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/fx-bootstrap-keys/11111111"
READS = ("DescribeChangeSet", "DescribeStacks", "GetTemplateSummary", "ListChangeSets")


def load(**changes):
    values = dict(Prefix="fx", GitHubOrg="acme", WorkflowRepo="cloud-aws", WorkflowOrg="flowaxis-dev",
                  CallerRepo="infra", GitHubOrgId="10", CallerRepoId="20", WorkflowTag="v4", CreateOidcProvider="true",
                  ProposerPrincipalArn=f"arn:aws:iam::{ACCOUNT}:role/mcp")
    values.update(changes)
    return Template(ROOT / "cfn/access/bootstrap-access.yaml", values)


class ProposerTests(unittest.TestCase):
    def setUp(self):
        self.template = load()
        self.request = {
            "cloudformation__RoleArn": f"arn:aws:iam::{ACCOUNT}:role/fx-cfn-exec",
            "cloudformation__TemplateUrl":
                f"https://fx-templates-{ACCOUNT}-{REGION}.s3.{REGION}.amazonaws.com/stacks/abc/ssm-parameter.yaml",
            "cloudformation__ResourceTypes": TYPES}

    def allowed(self, action, resource=STACK, role="WorkflowProposerRole", **context):
        return self.template.allowed(role, "cloudformation:" + action, resource, **context)

    def test_reads_do_not_depend_on_a_create_only_key(self):
        for role in ("WorkflowProposerRole", "McpProposerRole"):
            for action in READS:
                with self.subTest(role=role, action=action):
                    self.assertTrue(self.allowed(action, role=role))
                    self.assertFalse(self.allowed(action, STACK.replace("fx-bootstrap", "other"), role=role))

    def test_create_requires_role_template_and_types(self):
        self.assertTrue(self.allowed("CreateChangeSet", **self.request))
        for key, bad in (("cloudformation__RoleArn", f"arn:aws:iam::{ACCOUNT}:role/admin"),
                         ("cloudformation__TemplateUrl", "https://elsewhere.s3.amazonaws.com/stacks/a.yaml"),
                         ("cloudformation__ResourceTypes", TYPES + ["AWS::IAM::Role"]),
                         ("cloudformation__ResourceTypes", TYPES + ["AWS::KMS::Key"])):
            with self.subTest(key=key):
                self.assertFalse(self.allowed("CreateChangeSet", **{**self.request, key: bad}))
                missing = {k: v for k, v in self.request.items() if k != key}
                self.assertFalse(self.allowed("CreateChangeSet", **missing))

    def test_proposer_never_executes(self):
        for action in ("ExecuteChangeSet", "CreateStack", "UpdateStack", "DeleteStack"):
            self.assertFalse(self.allowed(action, **self.request))

    def test_exec_role_has_no_kms_access(self):
        self.assertNotIn("kms:", str(self.template.statements("ExecRole")))

    def test_every_allow_uses_keys_its_actions_send(self):
        for role in ("WorkflowProposerRole", "McpProposerRole", "ExecutorRole"):
            self.assertEqual(unsupported_keys(self.template.statements(role)), [])


class TrustTests(unittest.TestCase):
    def claims(self, repository="acme@10/infra@20", environment="fx-bootstrap-propose", tag="v4", ref="refs/heads/main"):
        return dict(aud="sts.amazonaws.com", sub=f"repo:{repository}:environment:{environment}", ref=ref,
                    job_workflow_ref=f"flowaxis-dev/cloud-aws/.github/workflows/bootstrap-propose.yml@refs/tags/{tag}")

    def test_only_the_exact_caller_is_trusted(self):
        template = load()
        self.assertTrue(template.trusts("WorkflowProposerRole", **self.claims()))
        for changes in ({"repository": "acme/infra"}, {"repository": "acme@10/infra@21"},
                        {"environment": "fx-bootstrap-apply"}, {"tag": "v3"}, {"ref": "refs/heads/other"}):
            with self.subTest(changes=changes):
                self.assertFalse(template.trusts("WorkflowProposerRole", **self.claims(**changes)))
        self.assertFalse(template.trusts("ExecutorRole", **self.claims(environment="fx-bootstrap-apply")))

    def test_ids_are_required_and_tags_are_versions(self):
        for changes in ({"GitHubOrgId": ""}, {"CallerRepoId": ""}, {"WorkflowTag": "main"}, {"WorkflowTag": "v1.2"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                load(**changes)
        load(WorkflowTag="v1.2.0")


if __name__ == "__main__":
    unittest.main()
