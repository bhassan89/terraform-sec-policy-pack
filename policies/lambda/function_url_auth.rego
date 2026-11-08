# METADATA
# title: Lambda function URL has no authentication
# description: |
#   authorization_type = "NONE" makes the function callable by anyone who finds
#   the URL. Sometimes intended for webhooks, but then the function itself has
#   to verify signatures, and nothing limits cost from someone hammering it.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html
# custom:
#   id: TFPP-LAM-001
#   avd_id: TFPP-LAM-001
#   short_code: lambda-url-no-auth
#   provider: aws
#   service: lambda
#   severity: HIGH
#   recommended_action: Use authorization_type = "AWS_IAM", or front the function with API Gateway and an authorizer.
#   input:
#     selector:
#       - type: json
package tfpp.lambda.function_url_auth

import rego.v1

import data.lib.tfpp.plan

deny contains res if {
	some r in plan.resources("aws_lambda_function_url")
	plan.after(r).authorization_type == "NONE"
	res := plan.result(rego.metadata.chain(), "authorization_type is NONE", r)
}
