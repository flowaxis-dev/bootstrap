terraform {
  required_version = ">= 1.11.0, < 2.0.0"
}

variable "binding" {
  description = "Synthetic, independently reviewed GitHub and AWS destination."
  type = object({
    account     = string
    region      = string
    repository  = string
    environment = string
    bucket      = string
    prefix      = string
    function    = string
    boundary    = string
  })
  validation {
    condition = (
      can(regex("^[0-9]{12}$", var.binding.account)) &&
      can(regex("^[a-z]{2}-[a-z]+-[1-9][0-9]*$", var.binding.region)) &&
      can(regex("^[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+$", var.binding.repository)) &&
      contains(["hom", "prod"], var.binding.environment) &&
      can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.binding.bucket)) &&
      can(regex("^[a-zA-Z0-9_-]+$", var.binding.prefix)) &&
      can(regex("^[a-zA-Z0-9_-]{1,64}$", var.binding.function)) &&
      can(regex("^[a-zA-Z0-9_-]+$", var.binding.boundary))
    )
    error_message = "Use one exact repository, environment and resource binding without wildcard inputs."
  }
}

locals {
  b        = var.binding
  issuer   = "token.actions.githubusercontent.com"
  object   = "arn:aws:s3:::${local.b.bucket}/${local.b.prefix}/${local.b.environment}/*"
  function = "arn:aws:lambda:${local.b.region}:${local.b.account}:function:${local.b.function}"
}

output "trust" {
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::${local.b.account}:oidc-provider/${local.issuer}" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringEquals = {
        "${local.issuer}:aud" = "sts.amazonaws.com"
        "${local.issuer}:sub" = "repo:${local.b.repository}:environment:${local.b.environment}"
      } }
    }]
  })
}

output "boundary_arn" {
  value = "arn:aws:iam::${local.b.account}:policy/${local.b.boundary}"
}

output "policies" {
  description = "Separate preview documents. Plan and apply remain ungranted."
  value = {
    publish = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = ["s3:PutObject", "s3:GetObjectVersion"], Resource = local.object }]
    })
    deploy = jsonencode({
      Version = "2012-10-17"
      Statement = [
        { Effect = "Allow", Action = ["s3:GetObjectVersion"], Resource = local.object },
        { Effect = "Allow", Action = ["lambda:GetFunctionConfiguration", "lambda:UpdateFunctionCode", "lambda:PublishVersion"], Resource = local.function },
        { Effect = "Allow", Action = ["lambda:GetAlias", "lambda:UpdateAlias"], Resource = "${local.function}:live" }
      ]
    })
  }
}
