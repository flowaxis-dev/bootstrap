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
        # A site and a Lambda publish with the same role, each from its own file.
        for name, expected in (("site-publish", True), ("layer-publish", False), ("site-publish2", False)):
            own = self.claims("PublishRole")["job_workflow_ref"].replace("lambda-publish", name)
            for reference in (own, own + ".1.0"):
                self.assertEqual(self.template.trusts("PublishRole", **self.claims("PublishRole", job_workflow_ref=reference)), expected, reference)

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
            for name in ("locks", "limits"):
                self.assertIn(IAM + "policy/fx-pipeline-" + name, self.template.resources[role]["Properties"]["ManagedPolicyArns"])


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

    def test_only_services_may_invoke(self):
        # The authorization reference gives AddPermission only these keys: a tag, lambda:Principal and lambda:FunctionUrlAuthType.
        # The policy must not ask for lambda:EventSourceToken, which AWS sends with InvokeFunction only.
        for principal in ("alexa-connectedhome.amazon.com", "apigateway.amazonaws.com", "events.amazonaws.com", "a-new-service.amazonaws.com"):
            context = {"lambda:Principal": principal}
            self.check(True, "ApplyRole", "lambda:AddPermission", FUNCTION, **{TAG: ME}, **context)
            self.check(False, "ApplyRole", "lambda:AddPermission", FUNCTION, **{TAG: OTHER}, **context)
            self.check(False, "PlanRole", "lambda:AddPermission", FUNCTION, **{TAG: ME}, **context)
        for principal in ("*", "444455556666", "arn:aws:iam::444455556666:root", "amazonaws.com", "evil.example.com"):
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


class ServiceTests(CentralCase):
    """Whole services are allowed, so that a new action needs no new version. The limits say what stays out."""
    BUCKET = "arn:aws:s3:::fx-backup"
    ALARM = f"arn:aws:cloudwatch:{REGION}:{ACCOUNT}:alarm:fx-api"
    LOGS = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/aws/lambda/api"
    PROFILE = f"arn:aws:rolesanywhere:{REGION}:{ACCOUNT}:profile/1"
    ANCHOR = f"arn:aws:rolesanywhere:{REGION}:{ACCOUNT}:trust-anchor/1"
    LAYER = f"arn:aws:lambda:{REGION}:{ACCOUNT}:layer:fx-a"

    def test_an_action_that_nobody_listed(self):
        for action, resource in (("sqs:NewSetting", QUEUE), ("dynamodb:NewSetting", TABLE), ("lambda:PutNewConfig", FUNCTION),
                                 ("logs:PutNewPolicy", self.LOGS), ("events:NewSetting", BUS), ("s3:PutBucketNewSetting", self.BUCKET),
                                 ("s3:PutNewConfiguration", self.BUCKET), ("cognito-idp:SetNewSetting", POOL), ("apigateway:NewAction", API),
                                 ("rolesanywhere:PutNewSetting", self.PROFILE)):
            self.check(True, "ApplyRole", action, resource, **{TAG: ME})
            self.check(False, "ApplyRole", action, resource, **{TAG: OTHER})
            self.check(False, "PlanRole", action, resource, **{TAG: ME})

    def test_services_and_names_out_of_the_list(self):
        for action, resource in (("ec2:RunInstances", "*"), ("budgets:ModifyBudget", "*"), ("iam:CreateUser", "*"), ("iam:NewAction", IAM + "role/fx-a"),
                                 ("sqs:DeleteQueue", QUEUE.replace("fx-", "zz-")), ("s3:PutBucketPolicy", "arn:aws:s3:::zz-backup"),
                                 ("cloudfront:CreateOriginAccessControl", "*"), ("cloudfront:DeleteKeyGroup", "*"),
                                 ("cloudfront:CreateSavingsPlan", "*"), ("cognito-identity:SetIdentityPoolRoles", "*"),
                                 ("cognito-identity:GetOpenIdTokenForDeveloperIdentity", "*")):
            self.check(False, "ApplyRole", action, resource)

    def test_what_a_static_site_needs(self):
        distribution = f"arn:aws:cloudfront::{ACCOUNT}:distribution/E1"
        function = f"arn:aws:cloudfront::{ACCOUNT}:function/fx-web-router"
        for action, resource in (("CreateDistribution", "*"), ("CreateFunction", "*"), ("TagResource", distribution)):
            self.check(True, "ApplyRole", "cloudfront:" + action, resource, **{NEW: ME})
            self.check(False, "ApplyRole", "cloudfront:" + action, resource, **{NEW: OTHER})
        for action, resource in (("UpdateDistribution", distribution), ("UpdateFunction", function), ("PublishFunction", function)):
            self.check(True, "ApplyRole", "cloudfront:" + action, resource, **{TAG: ME})
            self.check(False, "ApplyRole", "cloudfront:" + action, resource, **{TAG: OTHER})
        # The deploy uploads each file with the tag of the owner.
        name = "arn:aws:s3:::fx-web-site/releases/x/index.html"
        for action in ("s3:PutObject", "s3:PutObjectTagging"):
            self.check(True, "ApplyRole", action, name, **{"s3:RequestObjectTag/flowaxis:repo": ME})
            for tags in ({}, {"s3:RequestObjectTag/flowaxis:repo": OTHER}):
                self.check(False, "ApplyRole", action, name, **tags)
        self.check(True, "ApplyRole", "s3:GetObject", name, **{"s3:ExistingObjectTag/flowaxis:repo": ME})
        self.check(True, "ApplyRole", "s3:ListBucket", "arn:aws:s3:::fx-web-site", **{TAG: ME})
        self.check(True, "ApplyRole", "acm:RequestCertificate", f"arn:aws:acm:us-east-1:{ACCOUNT}:certificate/1", **{NEW: ME})

    def test_a_certificate_uses_the_key_of_acm(self):
        home = "sa-east-1"
        self.template = load_access(home, WorkflowTag="v7")

        def key(region, account=ACCOUNT):
            return f"arn:aws:kms:{region}:{account}:key/1"

        def via(service, region):
            return {"kms:ViaService": f"{service}.{region}.amazonaws.com"}

        for action in ("kms:CreateGrant", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey"):
            for region in (home, "us-east-1"):
                self.check(True, "ApplyRole", action, key(region), **via("acm", region))
                self.check(False, "PlanRole", action, key(region), **via("acm", region))
                self.check(False, "ApplyRole", action, key(region))
                self.check(False, "ApplyRole", action, key(region, "999988887777"), **via("acm", region))
            self.check(False, "ApplyRole", action, key("eu-west-1"), **via("acm", "eu-west-1"))
            # The other services stay in the region of the stack.
            for service in ("lambda", "secretsmanager", "ssm", "s3"):
                self.check(False, "ApplyRole", action, key("us-east-1"), **via(service, "us-east-1"))
        for action in ("kms:Decrypt", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"):
            self.check(False, "ApplyRole", action, key("us-east-1"), **via("acm", "us-east-1"))

    def test_no_pipeline_changes_the_shared_access_control(self):
        control = self.template.resources["SiteAccessControl"]["Properties"]["OriginAccessControlConfig"]
        self.assertEqual((control["OriginAccessControlOriginType"], control["SigningBehavior"]), ("s3", "always"))
        resource = f"arn:aws:cloudfront::{ACCOUNT}:origin-access-control/E1"
        for role in ("PlanRole", "ApplyRole"):
            self.check(True, role, "cloudfront:ListOriginAccessControls", "*")
            for kind in ("OriginAccessControl", "CachePolicy", "OriginRequestPolicy", "ResponseHeadersPolicy"):
                for verb in ("Create", "Update", "Delete"):
                    self.check(False, role, f"cloudfront:{verb}{kind}", resource, **{TAG: ME})

    def test_object_lock(self):
        for action in ("PutBucketObjectLockConfiguration", "PutBucketAbac", "PutBucketVersioning", "PutLifecycleConfiguration", "DeleteBucket",
                       "DeleteBucketPolicy", "PutBucketPolicy", "TagResource"):
            self.check(True, "ApplyRole", "s3:" + action, self.BUCKET, **{TAG: ME})
            # The tag of a bucket counts only with ABAC on, which iac-opentofu turns on.
            self.check(False, "ApplyRole", "s3:" + action, self.BUCKET, **{TAG: OTHER})
            self.check(False, "PlanRole", "s3:" + action, self.BUCKET, **{TAG: ME})
        for role in ("PlanRole", "ApplyRole"):
            for owner in (ME, OTHER):
                for action in ("GetBucketObjectLockConfiguration", "GetBucketAbac", "GetLifecycleConfiguration", "GetBucketPolicy", "ListBucket"):
                    self.check(True, role, "s3:" + action, self.BUCKET, **{TAG: owner})
            for action in ("BypassGovernanceRetention", "DeleteObjectVersion", "PutObjectRetention", "PutObjectLegalHold", "PutObjectAcl"):
                self.assertFalse(decide([{"Effect": "Allow", "Action": "*", "Resource": "*"}] + self.template.statements(role), "s3:" + action,
                                        self.BUCKET + "/a", {SUB: ME, TAG: ME}), action)
        self.check(False, "ApplyRole", "s3:DeleteObject", self.BUCKET + "/a", **{TAG: OTHER})
        ceiling = [{"Effect": "Allow", "Action": "*", "Resource": "*"}] + self.template.managed(CEILING)
        self.assertFalse(decide(ceiling, "s3:BypassGovernanceRetention", self.BUCKET + "/a", {"aws:PrincipalTag/flowaxis:app": "api"}))

    def test_a_bucket_does_not_open_to_the_public(self):
        for action in ("PutBucketPublicAccessBlock", "PutBucketOwnershipControls", "PutBucketAcl"):
            self.check(False, "ApplyRole", "s3:" + action, self.BUCKET, **{TAG: ME})

    def test_roles_anywhere(self):
        for action in ("UpdateProfile", "DeleteProfile", "DisableProfile", "TagResource", "PutAttributeMapping"):
            self.check(True, "ApplyRole", "rolesanywhere:" + action, self.PROFILE, **{TAG: ME})
            self.check(False, "ApplyRole", "rolesanywhere:" + action, self.PROFILE, **{TAG: OTHER})
        self.check(True, "ApplyRole", "rolesanywhere:CreateProfile", "*", **{NEW: ME})
        self.check(False, "ApplyRole", "rolesanywhere:CreateProfile", "*", **{NEW: OTHER})
        for resource in (self.ANCHOR, self.ANCHOR.replace("trust-anchor", "crl")):
            for action in ("UpdateTrustAnchor", "DeleteTrustAnchor", "DisableTrustAnchor", "TagResource", "UntagResource", "UpdateCrl",
                           "PutNotificationSettings", "NewAction"):
                self.check(False, "ApplyRole", "rolesanywhere:" + action, resource, **{TAG: ME})
        for action in ("CreateTrustAnchor", "ImportCrl"):
            self.check(False, "ApplyRole", "rolesanywhere:" + action, "*", **{NEW: ME})
        for role in ("PlanRole", "ApplyRole"):
            self.check(True, role, "rolesanywhere:GetTrustAnchor", self.ANCHOR, **{TAG: ME})
            self.check(True, role, "rolesanywhere:ListTagsForResource", "*")
        role = IAM + "role/fx-backup-writer"
        self.check(True, "ApplyRole", "iam:PassRole", role, **{"iam:PassedToService": "rolesanywhere.amazonaws.com"})

    def test_data_that_a_whole_service_would_open(self):
        machine = f"arn:aws:states:{REGION}:{ACCOUNT}:stateMachine:fx-api"
        for action, resource in (("lambda:InvokeFunctionUrl", FUNCTION), ("lambda:GetDurableExecutionState", FUNCTION), ("logs:FilterLogEvents", self.LOGS),
                                 ("logs:GetLogEvents", self.LOGS), ("logs:StartQuery", self.LOGS), ("logs:Unmask", self.LOGS),
                                 ("states:StartExecution", machine), ("states:StartSyncExecution", machine),
                                 ("states:GetActivityTask", machine.replace("stateMachine", "activity")), ("events:PutRawEvents", BUS),
                                 ("dynamodb:ReadDataForReplication", TABLE), ("dynamodb:ExportTableToPointInTime", TABLE),
                                 ("cognito-idp:StartUserImportJob", POOL), ("sns:PublishBatch", TOPIC)):
            for role in ("PlanRole", "ApplyRole"):
                self.check(False, role, action, resource, **{TAG: ME})

    def test_other_accounts_and_private_keys(self):
        certificate = f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/1"
        for action, resource in (("acm:ExportCertificate", certificate), ("acm:RevokeMemberCertificate", certificate),
                                 ("lambda:PutResourcePolicy", FUNCTION), ("lambda:AddLayerVersionPermission", self.LAYER + ":1"),
                                 ("events:PutResourcePolicy", BUS), ("logs:PutResourcePolicy", self.LOGS), ("dynamodb:AssociateTableReplica", TABLE),
                                 ("secretsmanager:AssociateCrossAccountReplica", SECRET), ("cognito-idp:UpdateProvisionedLimit", "*")):
            self.check(False, "ApplyRole", action, resource, **{TAG: ME})

    def test_limits_that_depend_on_the_request(self):
        for action in ("CreateFunctionUrlConfig", "UpdateFunctionUrlConfig"):
            self.check(True, "ApplyRole", "lambda:" + action, FUNCTION, **{TAG: ME, "lambda:FunctionUrlAuthType": "AWS_IAM"})
            self.check(False, "ApplyRole", "lambda:" + action, FUNCTION, **{TAG: ME, "lambda:FunctionUrlAuthType": "NONE"})
            self.check(False, "ApplyRole", "lambda:" + action, FUNCTION, **{TAG: ME})
        policy = ("secretsmanager:PutResourcePolicy", SECRET)
        self.check(True, "ApplyRole", *policy, **{TAG: ME, "secretsmanager:BlockPublicPolicy": "true"})
        self.check(False, "ApplyRole", *policy, **{TAG: ME, "secretsmanager:BlockPublicPolicy": "false"})
        self.check(False, "ApplyRole", *policy, **{TAG: ME})
        for action in ("cloudwatch:PutMetricAlarm", "cloudwatch:PutCompositeAlarm"):
            self.check(True, "ApplyRole", action, self.ALARM, **{TAG: ME, "cloudwatch:AlarmActions": [TOPIC, FUNCTION]})
            self.check(True, "ApplyRole", action, self.ALARM, **{TAG: ME})
            for other in (f"arn:aws:automate:{REGION}:ec2:terminate", TOPIC.replace(ACCOUNT, "444455556666")):
                self.check(False, "ApplyRole", action, self.ALARM, **{TAG: ME, "cloudwatch:AlarmActions": [TOPIC, other]})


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
