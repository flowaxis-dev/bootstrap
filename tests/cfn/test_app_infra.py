"""Complementary infrastructure that one application may create in its own OpenTofu root module."""
import unittest

from policy import ACCOUNT, REGION, decide
from test_lambda_app import BOUNDARY, FUNCTION, KEY, RUNTIME, load, runtime_tags

OWN, REQUEST = "aws:ResourceTag/flowaxis:app", "aws:RequestTag/flowaxis:app"
OBJECT, NEW_OBJECT = "s3:ExistingObjectTag/flowaxis:app", "s3:RequestObjectTag/flowaxis:app"


def arn(service, name, region=REGION, account=ACCOUNT):
    return f"arn:aws:{service}:{region}:{account}:{name}"


PARAMETER = arn("ssm", "parameter/fx/api/Token")
STATE_PARAMETER = arn("ssm", "parameter/fx/api/Counter")

# Service: (read action or None, write action, own ARN). Every ARN contains fx-api, the own name.
NAMED = [
    ("secretsmanager:GetSecretValue", "secretsmanager:CreateSecret", arn("secretsmanager", "secret:fx-api-token-AbCdEf")),
    ("s3:GetBucketPolicy", "s3:CreateBucket", "arn:aws:s3:::fx-api-files"),
    ("dynamodb:DescribeTable", "dynamodb:CreateTable", arn("dynamodb", "table/fx-api")),
    ("dynamodb:DescribeTable", "dynamodb:UpdateTable", arn("dynamodb", "table/fx-api-orders/index/by-date")),
    ("sqs:GetQueueAttributes", "sqs:CreateQueue", arn("sqs", "fx-api-jobs")),
    ("sns:GetTopicAttributes", "sns:CreateTopic", arn("sns", "fx-api-alerts")),
    ("events:DescribeRule", "events:PutRule", arn("events", "rule/fx-api-daily")),
    ("events:ListTargetsByRule", "events:PutTargets", arn("events", "rule/fx-api-bus/fx-api-daily")),
    ("events:DescribeEventBus", "events:CreateEventBus", arn("events", "event-bus/fx-api")),
    ("scheduler:GetSchedule", "scheduler:CreateSchedule", arn("scheduler", "schedule/default/fx-api-nightly")),
    ("scheduler:GetScheduleGroup", "scheduler:CreateScheduleGroup", arn("scheduler", "schedule-group/fx-api")),
    ("states:DescribeStateMachine", "states:CreateStateMachine", arn("states", "stateMachine:fx-api-flow")),
    (None, "cloudwatch:DeleteAlarms", arn("cloudwatch", "alarm:fx-api-errors")),
    ("cloudwatch:GetDashboard", "cloudwatch:PutDashboard", arn("cloudwatch", "dashboard/fx-api", region="")),
    ("logs:DescribeMetricFilters", "logs:CreateLogGroup", arn("logs", "log-group:/aws/lambda/fx-api-worker")),
    ("logs:ListTagsForResource", "logs:PutRetentionPolicy", arn("logs", "log-group:fx-api-flow")),
    ("lambda:GetFunction", "lambda:CreateFunction", arn("lambda", "function:fx-api-worker")),
    ("lambda:GetFunction", "lambda:UpdateFunctionCode", arn("lambda", "function:fx-api:live")),
    ("lambda:GetLayerVersion", "lambda:DeleteLayerVersion", arn("lambda", "layer:fx-api:3")),
    ("lambda:ListLayerVersions", "lambda:PublishLayerVersion", arn("lambda", "layer:fx-api-deps")),
    ("iam:GetRole", "iam:TagRole", f"arn:aws:iam::{ACCOUNT}:role/fx-api-scheduler"),
    ("iam:GetPolicy", "iam:CreatePolicy", f"arn:aws:iam::{ACCOUNT}:policy/fx-api-queue-access"),
]
# Service: (read action, write action, ARN with a generated ID).
TAGGED = [
    ("acm:DescribeCertificate", "acm:DeleteCertificate", arn("acm", "certificate/1111-2222")),
    ("apigateway:GET", "apigateway:PATCH", f"arn:aws:apigateway:{REGION}::/apis/abc123"),
    ("apigateway:GET", "apigateway:POST", f"arn:aws:apigateway:{REGION}::/apis/abc123/routes"),
    ("apigateway:GET", "apigateway:DELETE", f"arn:aws:apigateway:{REGION}::/restapis/abc123"),
    ("cloudfront:GetDistribution", "cloudfront:UpdateDistribution", arn("cloudfront", "distribution/E123", region="")),
    ("cognito-idp:DescribeUserPool", "cognito-idp:UpdateUserPool", arn("cognito-idp", f"userpool/{REGION}_abc")),
    ("cognito-identity:DescribeIdentityPool", "cognito-identity:DeleteIdentityPool",
     arn("cognito-identity", f"identitypool/{REGION}:1111")),
]
CREATE = [
    ("acm:RequestCertificate", arn("acm", "certificate/*")),
    ("apigateway:POST", f"arn:aws:apigateway:{REGION}::/apis"),
    ("apigateway:POST", f"arn:aws:apigateway:{REGION}::/restapis"),
    ("cloudfront:CreateDistribution", arn("cloudfront", "distribution/*", region="")),
    ("cognito-idp:CreateUserPool", "*"),
    ("cognito-identity:CreateIdentityPool", "*"),
]
TAG = [
    ("acm:AddTagsToCertificate", "acm:RemoveTagsFromCertificate", TAGGED[0][2]),
    ("cloudfront:TagResource", "cloudfront:UntagResource", TAGGED[4][2]),
    ("cognito-idp:TagResource", "cognito-idp:UntagResource", TAGGED[5][2]),
    ("cognito-identity:TagResource", "cognito-identity:UntagResource", TAGGED[6][2]),
]


class AppInfraTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = load(ParameterNamespace="api", WritableParameter="Counter")
        # The same roles with every permission added: what is still denied does not depend on their allow lists.
        cls.widened = load(ParameterNamespace="api", WritableParameter="Counter")
        for role in ("PlanRole", "ApplyRole"):
            cls.widened.resources[role]["Properties"].setdefault("Policies", []).append(
                {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}})

    def check(self, expected, role, action, resource, context=None, template=None):
        with self.subTest(role=role, action=action, resource=resource, context=context):
            self.assertEqual((template or self.template).allowed(role, action, resource, **(context or {})), expected)

    def never(self, action, resource, context=None):
        """Denied to both roles, even when a role policy allows everything."""
        for role in ("PlanRole", "ApplyRole"):
            self.check(False, role, action, resource, context)
            self.check(False, role, action, resource, context, self.widened)

    def test_plan_reads_and_apply_writes_what_carries_the_own_name(self):
        for read, write, resource in NAMED:
            if read:
                self.check(True, "PlanRole", read, resource)
                self.check(True, "ApplyRole", read, resource)
            self.check(True, "ApplyRole", write, resource)
            self.check(False, "PlanRole", write, resource)

    def test_names_of_another_application_are_denied(self):
        for read, write, resource in NAMED:
            for name in ("fx-other", "fx-apis", "zz-api"):
                other = resource.replace("fx-api", name)
                for role in ("PlanRole", "ApplyRole"):
                    for action in filter(None, (read, write)):
                        # Any layer under the prefix was already readable, because functions use shared layers.
                        if action != "lambda:GetLayerVersion" or name == "zz-api":
                            self.check(False, role, action, other)

    def test_another_account_is_denied(self):
        for read, write, resource in NAMED:
            if ACCOUNT in resource:
                self.check(False, "ApplyRole", write, resource.replace(ACCOUNT, "444455556666"))

    def test_generated_ids_need_the_application_tag(self):
        for read, write, resource in TAGGED:
            for role, action, expected in (("PlanRole", read, True), ("PlanRole", write, False),
                                           ("ApplyRole", read, True), ("ApplyRole", write, True)):
                self.check(expected, role, action, resource, {OWN: "api"})
                self.check(False, role, action, resource, {OWN: "other"})
                self.check(False, role, action, resource)
            self.check(False, "ApplyRole", write, resource, template=self.widened)
            self.check(False, "ApplyRole", write, resource, {OWN: "other"}, self.widened)

    def test_generated_ids_are_created_only_with_the_application_tag(self):
        for action, resource in CREATE:
            self.check(True, "ApplyRole", action, resource, {REQUEST: "api"})
            self.check(False, "PlanRole", action, resource, {REQUEST: "api"})
            self.never(action, resource)
            self.never(action, resource, {REQUEST: "other"})

    def test_nobody_adopts_a_resource_or_changes_its_application_tag(self):
        for tag, untag, resource in TAG:
            new = resource.rpartition("/")[0] + "/*"
            self.check(True, "ApplyRole", tag, new, {REQUEST: "api"})
            self.check(True, "ApplyRole", tag, resource, {OWN: "api", REQUEST: "api"})
            self.check(True, "ApplyRole", untag, resource, {OWN: "api", "aws:TagKeys": ["team"]})
            self.never(tag, resource, {REQUEST: "api"})
            self.never(tag, resource, {OWN: "other", REQUEST: "api"})
            self.never(tag, resource, {OWN: "api", REQUEST: "other"})
            for key in ("flowaxis:app", "FlowAxis:App"):
                self.never(untag, resource, {OWN: "api", "aws:TagKeys": ["team", key]})

    def test_application_tag_of_an_api_is_fixed(self):
        tags = f"arn:aws:apigateway:{REGION}::/tags/arn%3Aaws%3Aapigateway%3A{REGION}%3A%3A%2Fapis%2Fabc123"
        self.check(True, "ApplyRole", "apigateway:PUT", tags, {"aws:TagKeys": ["team"]})
        self.never("apigateway:PUT", tags, {REQUEST: "api", "aws:TagKeys": ["flowaxis:app"]})
        self.never("apigateway:PUT", tags, {REQUEST: "other", "aws:TagKeys": ["flowaxis:app"]})
        self.never("apigateway:DELETE", tags, {"aws:TagKeys": ["flowaxis:app"]})

    def test_roles_are_created_only_with_the_runtime_boundary(self):
        role = f"arn:aws:iam::{ACCOUNT}:role/fx-api-scheduler"
        delivery = f"arn:aws:iam::{ACCOUNT}:policy/fx-api-delivery-boundary"
        for action in ("iam:CreateRole", "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy",
                       "iam:PutRolePermissionsBoundary"):
            self.check(True, "ApplyRole", action, role, {"iam:PermissionsBoundary": BOUNDARY})
            self.never(action, role)
            self.never(action, role, {"iam:PermissionsBoundary": delivery})
            self.never(action, role.replace("api", "other"), {"iam:PermissionsBoundary": BOUNDARY})
        self.never("iam:DeleteRolePermissionsBoundary", role, {"iam:PermissionsBoundary": BOUNDARY})

    def test_a_role_cannot_claim_another_application(self):
        role, bounded = f"arn:aws:iam::{ACCOUNT}:role/fx-api-worker", {"iam:PermissionsBoundary": BOUNDARY}
        for key, own in (("app", "api"), ("parameters", "api"), ("writable", "Counter")):
            tag = f"aws:RequestTag/flowaxis:{key}"
            for action in ("iam:CreateRole", "iam:TagRole"):
                self.check(True, "ApplyRole", action, role, {**bounded, tag: own})
                self.never(action, role, {**bounded, tag: "other"})
        # An application without parameters has no tag to compare with.
        self.check(False, "ApplyRole", "iam:TagRole", role, {"aws:RequestTag/flowaxis:parameters": "other"}, load())

    def test_the_pipeline_cannot_change_itself(self):
        context = {"iam:PermissionsBoundary": BOUNDARY}
        for name in ("fx-api-plan", "fx-api-apply", "fx-api-publish"):
            for action in ("iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:DeleteRolePolicy",
                           "iam:UpdateAssumeRolePolicy", "iam:DeleteRole", "iam:UpdateRole", "iam:TagRole",
                           "iam:PutRolePermissionsBoundary", "iam:PassRole"):
                self.never(action, f"arn:aws:iam::{ACCOUNT}:role/{name}",
                           {**context, "iam:PassedToService": "lambda.amazonaws.com"})
        policies = [r["Properties"]["ManagedPolicyName"] for r in self.template.resources.values()
                    if r["Type"] == "AWS::IAM::ManagedPolicy"]
        self.assertGreaterEqual(len(policies), 8)
        policies += ["fx-api-boundary", "fx-api-delivery-boundary", "fx-delivery-ceiling", "fx-runtime-ceiling", "fx-roles-ceiling"]
        for name in policies:
            for action in ("iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicy", "iam:TagPolicy"):
                self.never(action, f"arn:aws:iam::{ACCOUNT}:policy/{name}")
        for action in ("iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"):
            self.never(action, f"arn:aws:iam::{ACCOUNT}:policy/fx-api-invoke-live")

    def test_access_stack_oidc_provider_and_users_are_out_of_reach(self):
        provider = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
        for action in ("iam:UpdateOpenIDConnectProviderThumbprint", "iam:DeleteOpenIDConnectProvider"):
            self.never(action, provider)
        for name in ("fx-cfn-exec", "fx-mcp-proposer", "fx-workflow-executor"):
            self.never("iam:UpdateAssumeRolePolicy", f"arn:aws:iam::{ACCOUNT}:role/{name}", {"iam:PermissionsBoundary": BOUNDARY})
            self.never("iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/{name}", {"iam:PassedToService": "lambda.amazonaws.com"})
        for action in ("iam:CreateUser", "iam:CreateAccessKey", "iam:AttachUserPolicy"):
            self.never(action, f"arn:aws:iam::{ACCOUNT}:user/fx-api-user")
        self.never("cloudformation:UpdateStack", arn("cloudformation", "stack/fx-access/1"))

    def test_an_application_cannot_take_a_name_of_the_access_stack(self):
        for name in ("cfn", "cfn-exec", "tofu", "tofu-state", "artifacts", "templates", "bootstrap-x", "workflow", "mcp-proposer"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                load(App=name)
        for name in ("api", "cfnapi", "toolbox"):
            load(App=name)

    def test_roles_are_passed_only_to_the_listed_services(self):
        for service in ("lambda", "states", "scheduler", "events", "apigateway"):
            context = {"iam:PassedToService": f"{service}.amazonaws.com"}
            self.check(True, "ApplyRole", "iam:PassRole", RUNTIME, context)
            self.check(False, "PlanRole", "iam:PassRole", RUNTIME, context)
            self.check(False, "ApplyRole", "iam:PassRole", RUNTIME.replace("api", "other"), context)
        for service in ("ec2", "ecs-tasks", "cloudformation", "glue"):
            self.check(False, "ApplyRole", "iam:PassRole", RUNTIME, {"iam:PassedToService": f"{service}.amazonaws.com"})
        self.check(False, "ApplyRole", "iam:PassRole", RUNTIME)

    def test_parameters_except_the_writable_one(self):
        for role in ("PlanRole", "ApplyRole"):
            self.check(True, role, "ssm:GetParameter", PARAMETER)
            self.check(False, role, "ssm:GetParameter", PARAMETER.replace("/fx/api/", "/fx/other/"))
        for action in ("ssm:PutParameter", "ssm:DeleteParameter"):
            self.check(True, "ApplyRole", action, PARAMETER)
            self.check(False, "PlanRole", action, PARAMETER)
        for action in ("ssm:GetParameter", "ssm:GetParameters", "ssm:GetParameterHistory", "ssm:PutParameter",
                       "ssm:DeleteParameter", "ssm:DeleteParameters", "ssm:AddTagsToResource", "ssm:LabelParameterVersion"):
            self.never(action, STATE_PARAMETER)
        # A path read would return the denied parameter too.
        self.never("ssm:GetParametersByPath", arn("ssm", "parameter/fx/api/"))

    def test_without_a_namespace_there_are_no_parameters(self):
        for action in ("ssm:GetParameter", "ssm:PutParameter"):
            self.check(False, "ApplyRole", action, PARAMETER, template=load())

    def test_data_is_denied(self):
        table, queue = arn("dynamodb", "table/fx-api"), arn("sqs", "fx-api-jobs")
        for action in ("GetItem", "BatchGetItem", "PutItem", "UpdateItem", "DeleteItem", "BatchWriteItem", "Query", "Scan",
                       "PartiQLSelect", "GetRecords", "TransactGetItems"):
            self.never(f"dynamodb:{action}", table)
        for action in ("SendMessage", "ReceiveMessage", "DeleteMessage", "PurgeQueue", "StartMessageMoveTask"):
            self.never(f"sqs:{action}", queue)
        self.never("sns:Publish", arn("sns", "fx-api-alerts"))
        self.never("events:PutEvents", arn("events", "event-bus/fx-api"))
        for action in ("AdminGetUser", "AdminDeleteUser", "AdminSetUserPassword", "ListUsers", "ListUsersInGroup"):
            self.never(f"cognito-idp:{action}", TAGGED[5][2], {OWN: "api"})
        for action, resource in (("lambda:InvokeFunction", FUNCTION), ("states:StartExecution", arn("states", "stateMachine:fx-api")),
                                 ("logs:GetLogEvents", arn("logs", "log-group:/aws/lambda/api:log-stream:x"))):
            self.check(False, "PlanRole", action, resource)
            self.check(False, "ApplyRole", action, resource)

    def test_only_managed_objects(self):
        key = "arn:aws:s3:::fx-api-files/config.json"
        self.check(True, "PlanRole", "s3:GetObject", key, {OBJECT: "api"})
        self.check(True, "ApplyRole", "s3:PutObject", key, {NEW_OBJECT: "api"})
        self.check(False, "ApplyRole", "s3:PutObject", key)
        self.check(False, "PlanRole", "s3:PutObject", key, {NEW_OBJECT: "api"})
        for action in ("s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging"):
            self.never(action, key)
            self.never(action, key, {OBJECT: "other"})

    def test_buckets_never_become_public(self):
        for action in ("s3:PutBucketPublicAccessBlock", "s3:PutBucketAcl", "s3:PutBucketOwnershipControls"):
            self.never(action, "arn:aws:s3:::fx-api-files")
        self.never("s3:PutObjectAcl", "arn:aws:s3:::fx-api-files/a", {NEW_OBJECT: "api"})
        self.never("s3:PutAccountPublicAccessBlock", "*")

    def test_state_artifact_and_template_buckets_stay_closed(self):
        for name in ("tofu-state", "artifacts", "templates"):
            bucket = f"arn:aws:s3:::fx-{name}-{ACCOUNT}-{REGION}"
            for action in ("s3:DeleteBucket", "s3:PutBucketPolicy", "s3:PutLifecycleConfiguration", "s3:PutBucketVersioning"):
                self.never(action, bucket)
            for action in ("s3:GetObject", "s3:PutObject", "s3:DeleteObject"):
                self.never(action, f"{bucket}/other/x", {OBJECT: "api", NEW_OBJECT: "api"})

    def test_other_services_are_denied(self):
        for action in ("ec2:CreateVpc", "ec2:RunInstances", "rds:CreateDBInstance", "kms:CreateKey", "organizations:LeaveOrganization",
                       "aws-portal:ModifyBilling", "sts:AssumeRole", "route53:ChangeResourceRecordSets"):
            self.never(action, "*")
        self.never("kms:PutKeyPolicy", KEY)

    def test_event_sources_only_for_own_functions(self):
        mapping = arn("lambda", "event-source-mapping:1111")
        worker = arn("lambda", "function:fx-api-worker")
        for action in ("lambda:CreateEventSourceMapping", "lambda:DeleteEventSourceMapping"):
            self.check(True, "ApplyRole", action, mapping, {"lambda:FunctionArn": worker})
            self.never(action, mapping)
            self.never(action, mapping, {"lambda:FunctionArn": worker.replace("fx-api", "fx-other")})

    def test_functions_are_invoked_by_services_and_signed_urls_only(self):
        worker = arn("lambda", "function:fx-api-worker")
        for principal in ("apigateway.amazonaws.com", "events.amazonaws.com", "scheduler.amazonaws.com"):
            self.check(True, "ApplyRole", "lambda:AddPermission", worker, {"lambda:Principal": principal})
        for principal in ("*", "444455556666", "ec2.amazonaws.com"):
            self.check(False, "ApplyRole", "lambda:AddPermission", worker, {"lambda:Principal": principal})
        self.check(True, "ApplyRole", "lambda:CreateFunctionUrlConfig", worker, {"lambda:FunctionUrlAuthType": "AWS_IAM"})
        self.check(False, "ApplyRole", "lambda:CreateFunctionUrlConfig", worker, {"lambda:FunctionUrlAuthType": "NONE"})

    def test_alarms_only_notify_or_call_an_own_function(self):
        alarm, action = arn("cloudwatch", "alarm:fx-api-errors"), "cloudwatch:PutMetricAlarm"
        self.check(True, "ApplyRole", action, alarm)
        self.check(True, "ApplyRole", action, alarm, {"cloudwatch:AlarmActions": [arn("sns", "fx-api-alerts"), FUNCTION]})
        for target in (f"arn:aws:automate:{REGION}:ec2:stop", arn("lambda", "function:other")):
            self.check(False, "ApplyRole", action, alarm, {"cloudwatch:AlarmActions": [arn("sns", "fx-api-alerts"), target]})

    def test_secret_policy_must_block_public_access(self):
        secret = arn("secretsmanager", "secret:fx-api-token-AbCdEf")
        self.check(True, "ApplyRole", "secretsmanager:PutResourcePolicy", secret, {"secretsmanager:BlockPublicPolicy": "true"})
        self.check(False, "ApplyRole", "secretsmanager:PutResourcePolicy", secret, {"secretsmanager:BlockPublicPolicy": "false"})
        self.check(False, "ApplyRole", "secretsmanager:PutResourcePolicy", secret)

    def test_default_keys_only_through_the_service_of_an_own_resource(self):
        secret = arn("secretsmanager", "secret:fx-api-token-AbCdEf")
        for service, context, own in (("secretsmanager", "SecretARN", secret), ("ssm", "PARAMETER_ARN", PARAMETER)):
            through = {"kms:ViaService": f"{service}.{REGION}.amazonaws.com", f"kms:EncryptionContext:{context}": own}
            self.check(True, "PlanRole", "kms:Decrypt", KEY, through)
            self.check(True, "ApplyRole", "kms:GenerateDataKey", KEY, through)
            self.check(False, "PlanRole", "kms:GenerateDataKey", KEY, through)
            other = own.replace("fx-api", "fx-other").replace("/api/", "/other/")
            self.check(False, "ApplyRole", "kms:Decrypt", KEY, {**through, f"kms:EncryptionContext:{context}": other})
            self.check(False, "ApplyRole", "kms:Decrypt", KEY, {f"kms:EncryptionContext:{context}": own})

    def test_runtime_boundary_allows_use_and_no_change(self):
        statements, tags = self.template.managed(BOUNDARY), runtime_tags(app="api")
        for action, resource in (("dynamodb:PutItem", arn("dynamodb", "table/fx-api")), ("sqs:SendMessage", arn("sqs", "fx-api-jobs")),
                                 ("sns:Publish", arn("sns", "fx-api-alerts")), ("s3:GetObject", "arn:aws:s3:::fx-api-files/a"),
                                 ("events:PutEvents", arn("events", "event-bus/fx-api")),
                                 ("states:StartExecution", arn("states", "stateMachine:fx-api-flow")),
                                 ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:fx-api-token-AbCdEf")),
                                 ("lambda:InvokeFunction", arn("lambda", "function:fx-api-worker"))):
            with self.subTest(action=action):
                self.assertTrue(decide(statements, action, resource, tags))
                self.assertTrue(decide(statements, action, resource.replace("fx-api", "fx-other"), tags))
                self.assertFalse(decide(statements, action, resource.replace("fx-api", "zz-api"), tags))
        pool = TAGGED[5][2]
        self.assertTrue(decide(statements, "cognito-idp:AdminGetUser", pool, {**tags, OWN: "api"}))
        self.assertFalse(decide(statements, "cognito-idp:AdminGetUser", pool, tags))
        for action, resource in (("iam:CreateRole", RUNTIME), ("iam:PassRole", RUNTIME), ("dynamodb:DeleteTable", arn("dynamodb", "table/fx-api")),
                                 ("s3:PutBucketPolicy", "arn:aws:s3:::fx-api-files"), ("lambda:UpdateFunctionCode", FUNCTION),
                                 ("sts:AssumeRole", RUNTIME), ("ssm:GetParametersByPath", PARAMETER)):
            with self.subTest(action=action):
                self.assertFalse(decide(statements, action, resource, {**tags, OWN: "api"}))


if __name__ == "__main__":
    unittest.main()
