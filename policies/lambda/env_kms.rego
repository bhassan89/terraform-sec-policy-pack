# METADATA
# title: Lambda environment variables are not encrypted with a customer managed key
# description: |
#   Environment variables are encrypted at rest with the AWS managed
#   aws/lambda key, which anyone with lambda:GetFunctionConfiguration can read
#   through. With kms_key_arn set, reading the values also needs kms:Decrypt on
#   your key. Functions without environment variables are skipped.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars-encryption.html
# custom:
#   id: TFPP-LAM-002
#   avd_id: TFPP-LAM-002
#   short_code: lambda-env-kms
#   provider: aws
#   service: lambda
#   severity: MEDIUM
#   recommended_action: Set kms_key_arn, and move real secrets to Secrets Manager or SSM Parameter Store.
#   input:
#     selector:
#       - type: json
package tfpp.lambda.env_kms

import rego.v1

import data.lib.tfpp.plan

has_variables(r) if {
	env := plan.block(r, "environment")
	count(object.get(env, "variables", {})) > 0
}

has_key(r) if plan.unknown(r, "kms_key_arn")

has_key(r) if {
	k := plan.after(r).kms_key_arn
	is_string(k)
	k != ""
}

deny contains res if {
	some r in plan.resources("aws_lambda_function")
	has_variables(r)
	not has_key(r)
	res := plan.result(rego.metadata.chain(), "environment variables set without kms_key_arn", r)
}
