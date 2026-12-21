variables {
  binding = {
    account     = "222222222222"
    region      = "us-east-1"
    repository  = "example-org/example-api"
    environment = "prod"
    bucket      = "example-artifacts"
    prefix      = "api"
    function    = "example-api-prod"
    boundary    = "example-boundary"
  }
}

run "scoped" {
  command = plan
  assert {
    condition     = jsondecode(output.trust).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example-org/example-api:environment:prod"
    error_message = "Unexpected OIDC subject"
  }
  assert {
    condition     = jsondecode(output.policies.publish).Statement[0].Resource == "arn:aws:s3:::example-artifacts/api/prod/*" && !strcontains(output.policies.publish, "lambda:") && !strcontains(output.policies.deploy, "s3:PutObject")
    error_message = "Publication and deployment must remain separate"
  }
}

run "reject_wildcard" {
  command = plan
  variables {
    binding = {
      account     = "222222222222"
      region      = "us-east-1"
      repository  = "example-org/*"
      environment = "prod"
      bucket      = "example-artifacts"
      prefix      = "api"
      function    = "example-api-prod"
      boundary    = "example-boundary"
    }
  }
  expect_failures = [var.binding]
}
