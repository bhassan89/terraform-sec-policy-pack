# METADATA
# title: Lambda function uses a deprecated runtime
# description: |
#   Deprecated runtimes stop getting security patches. Lambda then blocks
#   creating, and later updating, functions on them. The list is as of October
#   2026 and can be replaced with data.tfpp.lambda_deprecated_runtimes.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html#runtimes-deprecated
# custom:
#   id: TFPP-LAM-003
#   avd_id: TFPP-LAM-003
#   short_code: lambda-deprecated-runtime
#   provider: aws
#   service: lambda
#   severity: MEDIUM
#   recommended_action: Move to a supported runtime, e.g. python3.13, nodejs22.x or provided.al2023.
#   input:
#     selector:
#       - type: json
package tfpp.lambda.deprecated_runtime

import rego.v1

import data.lib.tfpp.plan

default deprecated := {
	"dotnet6", "dotnet7", "dotnetcore3.1",
	"go1.x",
	"java8",
	"nodejs12.x", "nodejs14.x", "nodejs16.x", "nodejs18.x", "nodejs20.x",
	"provided",
	"python2.7", "python3.6", "python3.7", "python3.8", "python3.9",
	"ruby2.7", "ruby3.2",
}

deprecated := {x | some x in data.tfpp.lambda_deprecated_runtimes} if data.tfpp.lambda_deprecated_runtimes

deny contains res if {
	some r in plan.resources("aws_lambda_function")
	rt := plan.after(r).runtime
	rt in deprecated
	res := plan.result(rego.metadata.chain(), sprintf("runtime %s is deprecated", [rt]), r)
}
