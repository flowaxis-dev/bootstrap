"""The three roles that every repository shares, and the four locks that keep one repository out of another."""
import json
import unittest

from policy import ACCOUNT, REGION, decide
from test_lambda_app import load_access

ME, OTHER = "repository_id:20", "repository_id:30"
IAM = f"arn:aws:iam::{ACCOUNT}:"
STATE, ARTIFACTS = f"fx-tofu-state-{ACCOUNT}-{REGION}", f"fx-artifacts-{ACCOUNT}-{REGION}"
CEILING = IAM + "policy/fx-runtime-ceiling"
API = f"arn:aws:apigateway:{REGION}::/apis/abc"
BUS = f"arn:aws:events:{REGION}:{ACCOUNT}:event-bus/fx-api"
POOL = f"arn:aws:cognito-idp:{REGION}:{ACCOUNT}:userpool/{REGION}_x"
TABLE = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/fx-api"
TOPIC = f"arn:aws:sns:{REGION}:{ACCOUNT}:fx-api-alerts"
FUNCTION = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:api"
QUEUE = f"arn:aws:sqs:{REGION}:{ACCOUNT}:fx-api-jobs"
SECRET = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:fx-api-key-AbCdEf"
SUB = "token.actions.githubusercontent.com:sub"
TAG = "aws:ResourceTag/flowaxis:repo"
NEW = "aws:RequestTag/flowaxis:repo"
WORKFLOWS = {"PublishRole": "cloud-aws/.github/workflows/lambda-publish.yml@refs/tags/v7",
             "PlanRole": "iac-opentofu/.github/workflows/plan.yml@refs/tags/v3",
             "ApplyRole": "iac-opentofu/.github/workflows/deploy.yml@refs/tags/v3"}


class CentralCase(unittest.TestCase):
    def setUp(self):
        self.template = load_access(WorkflowTag="v7")

    def allowed(self, role, action, resource, sub=ME, **context):
        context = {SUB: sub, **{k.replace("__", ":"): v for k, v in context.items()}}
        if not self.template.allowed(role, action, resource, **context):
            return False
        bucket = resource.removeprefix("arn:aws:s3:::").partition("/")[0]
        return bucket not in (STATE, ARTIFACTS) or not self.template.bucket_denies(bucket, role, action, resource, **context)

    def check(self, expected, role, action, resource, **context):
        with self.subTest(role=role, action=action, resource=resource, context=context):
            self.assertEqual(self.allowed(role, action, resource, **context), expected)


class TrustTests(CentralCase):
    def claims(self, role, **changes):
        return {**dict(aud="sts.amazonaws.com", sub=ME, repository_owner_id="10", environment="prod", ref="refs/heads/main",
                       job_workflow_ref="flowaxis-dev/" + WORKFLOWS[role]), **changes}

    def test_each_role_accepts_only_its_own_workflow(self):
        for role in WORKFLOWS:
            for other in WORKFLOWS:
                self.assertEqual(self.template.trusts(role, **self.claims(other)), role == other, (role, other))

    def test_later_versions_of_the_same_major_only(self):
        own = self.claims("PlanRole")["job_workflow_ref"]
        for tag, expected in (("v3.1.0", True), ("v30", False), ("v4", False), ("v2", False)):
            changed = own.replace("refs/tags/v3", "refs/tags/" + tag)
            self.assertEqual(self.template.trusts("PlanRole", **self.claims("PlanRole", job_workflow_ref=changed)), expected, tag)

    def test_everything_else_is_refused(self):
        for role in WORKFLOWS:
            for change in ({"sub": "repo:acme@10/api@20:environment:prod"}, {"sub": "repo:acme/api:ref:refs/heads/main"},
                           {"repository_owner_id": "11"}, {"environment": "sandbox"}, {"environment": "prod-plan"},
                           {"ref": "refs/heads/release/1.0.0"}, {"ref": "refs/pull/1/merge"}, {"aud": "other"},
                           {"job_workflow_ref": f"evil/{WORKFLOWS[role]}"},
                           {"job_workflow_ref": "flowaxis-dev/" + WORKFLOWS[role].replace("refs/tags/", "refs/heads/")}):
                self.assertFalse(self.template.trusts(role, **self.claims(role, **change)), (role, change))
                missing = {k: v for k, v in self.claims(role).items() if k not in change}
                self.assertFalse(self.template.trusts(role, **missing), (role, "missing", change))

    def test_sandbox_runs_from_release_branches(self):
        template = load_access(WorkflowTag="v7", Environment="sandbox")
        for role in WORKFLOWS:
            claims = self.claims(role, environment="sandbox")
            self.assertTrue(template.trusts(role, **{**claims, "ref": "refs/heads/release/0.1.0"}))
            self.assertFalse(template.trusts(role, **claims))

    def test_names_and_locks(self):
        for role, name in (("PublishRole", "fx-publish"), ("PlanRole", "fx-plan"), ("ApplyRole", "fx-apply")):
            self.assertEqual(self.template.arn(role), IAM + "role/" + name)
        for role in ("PlanRole", "ApplyRole"):
            self.assertIn(IAM + "policy/fx-pipeline-locks", self.template.resources[role]["Properties"]["ManagedPolicyArns"])


class StateLockTests(CentralCase):
    """First lock: state, registry and artifacts."""

    def key(self, name, bucket=STATE):
        return f"arn:aws:s3:::{bucket}/{name}"

    def test_plan_reads_and_apply_writes_the_own_state(self):
        for name in (f"{ME}.json", f"{ME}.json.tflock"):
            for role in ("PlanRole", "ApplyRole"):
                self.check(True, role, "s3:GetObject", self.key(name))
            self.check(True, "ApplyRole", "s3:PutObject", self.key(name))
            self.check(False, "PlanRole", "s3:PutObject", self.key(name))
        self.check(True, "ApplyRole", "s3:DeleteObject", self.key(f"{ME}.json.tflock"))
        self.check(True, "ApplyRole", "s3:PutObject", self.key(f"{ME}.resources.json"))
        for role in ("PlanRole", "ApplyRole"):
            self.check(True, role, "s3:ListBucket", f"arn:aws:s3:::{STATE}", s3__prefix="repository_id:")

    def test_nobody_reaches_the_state_of_another_repository(self):
        # A tag of its own on the object, or in the request, does not help.
        tags = {"s3:ExistingObjectTag/flowaxis:repo": ME, "s3:RequestObjectTag/flowaxis:repo": ME, "s3:if-none-match": "*"}
        for role in WORKFLOWS:
            for name in (f"{OTHER}.json", f"{OTHER}.json.tflock", f"{ME}0.json", "api/tofu.tfstate"):
                for action in ("GetObject", "GetObjectVersion", "PutObject", "DeleteObject", "DeleteObjectVersion",
                               "PutObjectTagging", "AbortMultipartUpload"):
                    self.check(False, role, "s3:" + action, self.key(name), **tags)
                    self.assertTrue(self.template.bucket_denies(STATE, role, "s3:" + action, self.key(name), **{SUB: ME, **tags}))

    def test_registries_of_others_are_read_only(self):
        name = self.key(f"{OTHER}.resources.json")
        for role in ("PlanRole", "ApplyRole"):
            self.check(True, role, "s3:GetObject", name)
        for role in WORKFLOWS:
            for action in ("PutObject", "DeleteObject", "PutObjectTagging", "PutObjectAcl"):
                self.check(False, role, "s3:" + action, name)
                self.assertTrue(self.template.bucket_denies(STATE, role, "s3:" + action, name, **{SUB: ME}))

    def test_artifacts_belong_to_the_repository_that_published_them(self):
        own, other = self.key(f"{ME}/x.zip", ARTIFACTS), self.key(f"{OTHER}/x.zip", ARTIFACTS)
        self.check(True, "PublishRole", "s3:PutObject", own, **{"s3:if-none-match": "*"})
        self.check(False, "PublishRole", "s3:PutObject", own)
        for role in WORKFLOWS:
            self.check(True, role, "s3:GetObject", own)
            for action in ("s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectVersion"):
                self.check(False, role, action, other, **{"s3:if-none-match": "*", "s3:ExistingObjectTag/flowaxis:repo": ME})
        self.check(False, "PublishRole", "s3:DeleteObject", own)

    def test_a_token_without_the_custom_subject_reaches_nothing(self):
        for sub in ("repo:acme/api:environment:prod", ""):
            for name in (f"{ME}.json", f"{OTHER}.json"):
                self.check(False, "ApplyRole", "s3:GetObject", self.key(name), sub=sub)

    def test_other_principals_keep_their_access(self):
        # The policy of the bucket names the central roles only: roles of the older stacks go on as before.
        self.assertFalse(self.template.bucket_denies(STATE, "ExecutorRole", "s3:GetObject", self.key("api/tofu.tfstate")))


class RoleLockTests(CentralCase):
    """Second and third locks: runtime roles, and what belongs to the pipeline."""
    ROLE = IAM + "role/fx-api-runtime"

    def test_a_role_needs_the_ceiling_and_the_owner(self):
        good = {"iam:PermissionsBoundary": CEILING, NEW: ME}
        self.check(True, "ApplyRole", "iam:CreateRole", self.ROLE, **good)
        for change in ({"iam:PermissionsBoundary": "arn:aws:iam::aws:policy/AdministratorAccess"}, {NEW: OTHER}):
            self.check(False, "ApplyRole", "iam:CreateRole", self.ROLE, **{**good, **change})
        for missing in good:
            self.check(False, "ApplyRole", "iam:CreateRole", self.ROLE, **{k: v for k, v in good.items() if k != missing})
        self.check(False, "PlanRole", "iam:CreateRole", self.ROLE, **good)

    def test_changes_keep_the_ceiling_and_the_owner(self):
        own = {TAG: ME, "iam:PermissionsBoundary": CEILING}
        for action in ("PutRolePolicy", "AttachRolePolicy", "DetachRolePolicy", "UpdateAssumeRolePolicy", "UpdateRole"):
            self.check(True, "ApplyRole", "iam:" + action, self.ROLE, **own)
            self.check(False, "ApplyRole", "iam:" + action, self.ROLE, **{TAG: ME})
            self.check(False, "ApplyRole", "iam:" + action, self.ROLE, **{**own, TAG: OTHER})
        self.check(False, "ApplyRole", "iam:DeleteRolePermissionsBoundary", self.ROLE, **own)
        self.check(True, "ApplyRole", "iam:UntagRole", self.ROLE, **{TAG: ME, "aws:TagKeys": ["team"]})
        self.check(False, "ApplyRole", "iam:UntagRole", self.ROLE, **{TAG: ME, "aws:TagKeys": ["FlowAxis:Repo"]})
        self.check(True, "ApplyRole", "iam:DeleteRole", self.ROLE, **{TAG: ME})
        self.check(False, "ApplyRole", "sts:AssumeRole", self.ROLE, **own)

    def test_nothing_of_the_pipeline_can_change(self):
        fixed = [v["Properties"] for v in self.template.resources.values() if v["Type"].startswith("AWS::IAM::") and "Properties" in v]
        names = ["role/" + p["RoleName"] for p in fixed if "RoleName" in p] + ["policy/" + p["ManagedPolicyName"] for p in fixed if "ManagedPolicyName" in p]
        self.assertGreaterEqual(len(names), 20)
        names += ["oidc-provider/token.actions.githubusercontent.com", "role/fx-api-publish", "role/fx-api-plan", "role/fx-api-apply",
                  "policy/fx-api-boundary", "policy/fx-api-delivery-boundary", "policy/fx-api-guard", "role/admin", "user/someone"]
        context = {"iam:PermissionsBoundary": CEILING, NEW: ME, "iam:PassedToService": "lambda.amazonaws.com"}
        for role in ("PlanRole", "ApplyRole"):
            for name in names:
                for action in ("CreateRole", "PutRolePolicy", "AttachRolePolicy", "DetachRolePolicy", "DeleteRolePolicy", "DeleteRole",
                               "UpdateAssumeRolePolicy", "PutRolePermissionsBoundary", "TagRole", "UntagRole", "PassRole", "CreatePolicy",
                               "CreatePolicyVersion", "SetDefaultPolicyVersion", "DeletePolicy", "DeletePolicyVersion", "TagPolicy",
                               "UpdateOpenIDConnectProviderThumbprint", "DeleteOpenIDConnectProvider", "CreateUser"):
                    self.check(False, role, "iam:" + action, IAM + name, **context)

    def test_the_pipeline_buckets_cannot_change(self):
        for bucket in (STATE, ARTIFACTS, f"fx-templates-{ACCOUNT}-{REGION}"):
            for action in ("DeleteBucket", "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketVersioning", "PutLifecycleConfiguration"):
                self.check(False, "ApplyRole", "s3:" + action, f"arn:aws:s3:::{bucket}")
        for action in ("s3:GetObject", "s3:PutObject", "s3:DeleteObject"):
            self.check(False, "ApplyRole", action, f"arn:aws:s3:::fx-templates-{ACCOUNT}-{REGION}/stacks/x.yaml",
                       **{"s3:ExistingObjectTag/flowaxis:repo": ME, "s3:RequestObjectTag/flowaxis:repo": ME})
        self.check(True, "ApplyRole", "s3:PutBucketPolicy", "arn:aws:s3:::fx-api-uploads")

    def test_no_stack_and_no_other_identity(self):
        for action in ("cloudformation:CreateStack", "cloudformation:ExecuteChangeSet", "iam:CreateAccessKey", "organizations:LeaveOrganization"):
            for role in WORKFLOWS:
                self.check(False, role, action, "*")


class OwnerLockTests(CentralCase):
    """Fourth lock: the tag flowaxis:repo."""
    CHANGES = (("lambda:UpdateFunctionCode", FUNCTION), ("lambda:DeleteFunction", FUNCTION), ("sqs:DeleteQueue", QUEUE),
               ("secretsmanager:PutSecretValue", SECRET), ("apigateway:DELETE", f"arn:aws:apigateway:{REGION}::/apis/abc"),
               ("cognito-idp:DeleteUserPool", f"arn:aws:cognito-idp:{REGION}:{ACCOUNT}:userpool/x"))
    READS = (("lambda:GetFunction", FUNCTION), ("secretsmanager:GetSecretValue", SECRET),
             ("ssm:GetParameter", f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/fx/api/key"))

    def test_only_the_owner_reads_and_changes(self):
        for action, resource in self.CHANGES + self.READS:
            self.check(True, "ApplyRole", action, resource, **{TAG: ME})
            self.check(False, "ApplyRole", action, resource, **{TAG: OTHER})
        for action, resource in self.READS:
            self.check(True, "PlanRole", action, resource, **{TAG: ME})
            self.check(True, "PlanRole", action, resource)
            self.check(False, "PlanRole", action, resource, **{TAG: OTHER})
        for action, resource in self.CHANGES:
            self.check(False, "PlanRole", action, resource, **{TAG: ME})

    def test_only_listed_services_may_invoke(self):
        # The authorization reference gives AddPermission only these keys: a tag, lambda:Principal and lambda:FunctionUrlAuthType.
        # The policy must not ask for lambda:EventSourceToken, which AWS sends with InvokeFunction only.
        for principal in ("alexa-connectedhome.amazon.com", "apigateway.amazonaws.com", "events.amazonaws.com"):
            context = {"lambda:Principal": principal}
            self.check(True, "ApplyRole", "lambda:AddPermission", FUNCTION, **{TAG: ME}, **context)
            self.check(False, "ApplyRole", "lambda:AddPermission", FUNCTION, **{TAG: OTHER}, **context)
            self.check(False, "PlanRole", "lambda:AddPermission", FUNCTION, **{TAG: ME}, **context)
        for principal in ("*", "444455556666", "ec2.amazonaws.com", "alexa-connectedhome.amazonaws.com"):
            self.check(False, "ApplyRole", "lambda:AddPermission", FUNCTION, **{TAG: ME, "lambda:Principal": principal})

    def test_nobody_signs_with_another_owner(self):
        create = ("lambda:CreateFunction", FUNCTION)
        self.check(True, "ApplyRole", *create, **{NEW: ME})
        self.check(False, "ApplyRole", *create, **{NEW: OTHER})
        self.check(False, "ApplyRole", "lambda:TagResource", FUNCTION, **{TAG: ME, NEW: OTHER})

    def test_the_stage_of_an_api_takes_tags(self):
        # CreateStage with tags asks for apigateway:TagResource on the collection of stages, besides apigateway:POST.
        for action in ("apigateway:TagResource", "apigateway:UntagResource"):
            for resource in (API + "/stages", API + "/stages/live"):
                self.check(True, "ApplyRole", action, resource, **{TAG: ME})
                self.check(False, "ApplyRole", action, resource, **{TAG: OTHER})
                self.check(False, "PlanRole", action, resource, **{TAG: ME})
        self.check(True, "ApplyRole", "apigateway:TagResource", API + "/stages", **{NEW: ME})
        self.check(False, "ApplyRole", "apigateway:TagResource", API + "/stages", **{NEW: OTHER})

    def test_data_of_the_applications_stays_out(self):
        table = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/fx-api"
        for role in ("PlanRole", "ApplyRole"):
            for action, resource in (("dynamodb:GetItem", table), ("dynamodb:Scan", table), ("sqs:ReceiveMessage", QUEUE),
                                     ("ssm:GetParametersByPath", f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/fx"),
                                     ("lambda:InvokeFunction", FUNCTION), ("s3:PutBucketAcl", "arn:aws:s3:::fx-api")):
                self.check(False, role, action, resource, **{TAG: ME})

    def test_settings_of_the_others_can_be_looked_up(self):
        for action, resource in (("sqs:GetQueueAttributes", QUEUE), ("sns:GetTopicAttributes", TOPIC), ("dynamodb:DescribeTable", TABLE),
                                 ("events:DescribeEventBus", BUS), ("apigateway:GET", API), ("cognito-idp:DescribeUserPool", POOL)):
            for role in ("PlanRole", "ApplyRole"):
                self.check(True, role, action, resource, **{TAG: OTHER})

    def test_a_shared_api_and_topic_take_additions_of_the_others(self):
        domain = f"arn:aws:apigateway:{REGION}::/domainnames/api.example.com"
        added = [("apigateway:POST", API + "/routes"), ("apigateway:PATCH", API + "/routes/r1"), ("apigateway:DELETE", API + "/routes/r1"),
                 ("apigateway:POST", API + "/integrations"), ("apigateway:DELETE", API + "/integrations/i1"),
                 ("apigateway:POST", domain + "/apimappings"), ("sns:Subscribe", TOPIC), ("sns:Unsubscribe", TOPIC),
                 ("sns:SetSubscriptionAttributes", TOPIC)]
        for action, resource in added:
            self.check(True, "ApplyRole", action, resource, **{TAG: OTHER})
            self.check(False, "PlanRole", action, resource, **{TAG: OTHER})
        for action, resource in (("apigateway:PATCH", API), ("apigateway:DELETE", API), ("apigateway:PATCH", API + "/stages/live"),
                                 ("apigateway:POST", API + "/authorizers"), ("apigateway:DELETE", domain), ("apigateway:PATCH", domain),
                                 ("sns:DeleteTopic", TOPIC), ("sns:SetTopicAttributes", TOPIC), ("sns:AddPermission", TOPIC),
                                 ("sqs:SetQueueAttributes", QUEUE), ("dynamodb:UpdateTable", TABLE), ("dynamodb:DeleteTable", TABLE),
                                 ("events:DeleteEventBus", BUS), ("events:PutPermission", BUS), ("cognito-idp:UpdateUserPool", POOL),
                                 ("iam:PutRolePolicy", IAM + "role/fx-billing"), ("iam:DeleteRole", IAM + "role/fx-billing"),
                                 ("iam:CreatePolicyVersion", IAM + "policy/fx-billing"), ("iam:DeletePolicy", IAM + "policy/fx-billing")):
            context = {TAG: OTHER, "iam:PermissionsBoundary": CEILING}
            self.check(False, "ApplyRole", action, resource, **context)
            # The same request on an own resource passes, except for the action that no role has.
            self.check(action != "events:PutPermission", "ApplyRole", action, resource, **{**context, TAG: ME})

    def test_policies_compare_with_the_subject_only(self):
        # Of the claims of GitHub, AWS keeps the subject in the session. Any other one would match nothing.
        for name, resource in self.template.resources.items():
            if resource["Type"] in ("AWS::IAM::ManagedPolicy", "AWS::S3::BucketPolicy"):
                text = json.dumps(resource).replace(SUB, "")
                self.assertNotIn("token.actions.githubusercontent.com:", text, name)


class SharedUseTests(CentralCase):
    """A function uses what any application of the prefix owns, and changes nothing of it."""
    ROLE = {"aws:PrincipalTag/flowaxis:app": "api", "aws:PrincipalTag/flowaxis:repo": ME}

    def use(self, expected, action, resource, **context):
        with self.subTest(action=action, resource=resource, context=context):
            self.assertEqual(decide(self.template.managed(CEILING), action, resource, {**self.ROLE, TAG: OTHER, **context}), expected)

    @staticmethod
    def arn(service, name, account=ACCOUNT):
        return f"arn:aws:{service}:{REGION}:{account}:{name}"

    def shared(self, prefix="fx", account=ACCOUNT):
        named = [("sqs:SendMessage", "sqs", "{}-billing"), ("sqs:ReceiveMessage", "sqs", "{}-billing"), ("sqs:DeleteMessage", "sqs", "{}-billing"),
                 ("sns:Publish", "sns", "{}-billing"), ("events:PutEvents", "events", "event-bus/{}-billing"),
                 ("lambda:InvokeFunction", "lambda", "function:{}-billing"), ("lambda:InvokeFunction", "lambda", "function:{}-billing:live"),
                 ("states:StartExecution", "states", "stateMachine:{}-billing"), ("states:DescribeExecution", "states", "execution:{}-billing:1"),
                 ("dynamodb:PutItem", "dynamodb", "table/{}-billing"), ("dynamodb:Query", "dynamodb", "table/{}-billing/index/date"),
                 ("dynamodb:GetRecords", "dynamodb", "table/{}-billing/stream/1"), ("ssm:GetParameter", "ssm", "parameter/{}/billing/key"),
                 ("secretsmanager:GetSecretValue", "secretsmanager", "secret:{}-billing-AbCdEf")]
        return [(action, self.arn(service, name.format(prefix), account)) for action, service, name in named]

    def test_every_application_of_the_prefix_is_shared(self):
        for action, resource in self.shared() + [("s3:GetObject", "arn:aws:s3:::fx-billing/a"), ("s3:PutObject", "arn:aws:s3:::fx-billing/a"),
                                                 ("execute-api:Invoke", self.arn("execute-api", "abc/live/GET/x")), ("dynamodb:ListStreams", "*")]:
            self.use(True, action, resource)

    def test_another_prefix_or_account_is_not(self):
        for action, resource in self.shared("zz") + self.shared(account="444455556666") + [
                ("s3:GetObject", "arn:aws:s3:::zz-billing/a"), ("execute-api:Invoke", self.arn("execute-api", "abc/live/GET/x", "444455556666"))]:
            self.use(False, action, resource)

    def test_the_prefix_tag_opens_what_has_no_prefix_in_the_arn(self):
        for action, resource in (("cognito-idp:AdminGetUser", POOL), ("lambda:InvokeFunction", self.arn("lambda", "function:billing"))):
            self.use(True, action, resource, **{"aws:ResourceTag/flowaxis:prefix": "fx"})
            self.use(False, action, resource, **{"aws:ResourceTag/flowaxis:prefix": "zz"})
            self.use(False, action, resource)

    def test_nothing_of_another_application_changes(self):
        for action, resource in (("sqs:DeleteQueue", QUEUE), ("sqs:PurgeQueue", QUEUE), ("sqs:SetQueueAttributes", QUEUE), ("sns:Subscribe", TOPIC),
                                 ("dynamodb:DeleteTable", TABLE), ("events:DeleteEventBus", BUS), ("apigateway:POST", API + "/routes"),
                                 ("lambda:UpdateFunctionCode", self.arn("lambda", "function:fx-billing")), ("s3:DeleteBucket", "arn:aws:s3:::fx-billing"),
                                 ("s3:PutBucketPolicy", "arn:aws:s3:::fx-billing"), ("cognito-idp:DeleteUserPool", POOL),
                                 ("secretsmanager:PutSecretValue", self.arn("secretsmanager", "secret:fx-billing-AbCdEf")),
                                 ("ssm:PutParameter", self.arn("ssm", "parameter/fx/billing/key")),
                                 ("logs:PutLogEvents", self.arn("logs", "log-group:/aws/lambda/fx-billing:log-stream:x")),
                                 ("iam:PassRole", IAM + "role/fx-billing"), ("sts:AssumeRole", IAM + "role/fx-billing"),
                                 ("iam:PutRolePolicy", IAM + "role/fx-billing"), ("iam:CreatePolicyVersion", IAM + "policy/fx-billing")):
            self.use(False, action, resource, **{"aws:ResourceTag/flowaxis:prefix": "fx", "ssm:Overwrite": "true"})

    def test_the_buckets_of_the_pipeline_stay_closed(self):
        for name in ("tofu-state", "artifacts", "templates"):
            bucket = f"arn:aws:s3:::fx-{name}-{ACCOUNT}-{REGION}"
            for action, resource in (("s3:GetObject", bucket + "/a"), ("s3:PutObject", bucket + "/a"), ("s3:DeleteObject", bucket + "/a"),
                                     ("s3:ListBucket", bucket)):
                self.use(False, action, resource)


if __name__ == "__main__":
    unittest.main()
