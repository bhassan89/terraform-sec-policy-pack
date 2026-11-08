package tfpp.lambda.function_url_auth_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.lambda.function_url_auth as check

url(auth) := t.plan([t.change("aws_lambda_function_url", "u", {"authorization_type": auth})], [])

test_none if {
	t.ids(check.deny) == {"TFPP-LAM-001"} with input as url("NONE")
}

test_iam if {
	count(check.deny) == 0 with input as url("AWS_IAM")
}
