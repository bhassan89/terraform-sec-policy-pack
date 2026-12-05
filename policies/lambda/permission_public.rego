# METADATA
# title: Lambda permission lets any principal invoke without a source ARN
# description: |
#   aws_lambda_permission with principal = "*" and no source_arn adds a
#   resource policy statement that lets any AWS account invoke the function.
#   With a source_arn the statement is scoped to one caller, such as a specific
#   API Gateway stage. Function URL permissions (lambda:InvokeFunctionUrl) are
#   left to TFPP-LAM-001.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
# custom:
#   id: TFPP-LAM-004
#   avd_id: TFPP-LAM-004
#   short_code: lambda-permission-public
#   provider: aws
#   service: lambda
#   severity: HIGH
#   recommended_action: Set principal to the calling service or account and add source_arn (and source_account for S3).
#   input:
#     selector:
#       - type: json
package tfpp.lambda.permission_public

import rego.v1

import data.lib.tfpp.plan

has_source(r) if plan.known(r, "source_arn")

has_source(r) if plan.unknown(r, "source_arn")

deny contains res if {
	some r in plan.resources("aws_lambda_permission")
	plan.after(r).principal == "*"
	plan.after(r).action != "lambda:InvokeFunctionUrl"
	not has_source(r)
	res := plan.result(rego.metadata.chain(), sprintf("principal * can call %s with no source_arn", [plan.after(r).action]), r)
}
