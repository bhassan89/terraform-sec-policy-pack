package tfpp.lambda.permission_public_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.lambda.permission_public as check

perm(after) := t.plan([t.change("aws_lambda_permission", "p", object.union({"action": "lambda:InvokeFunction", "source_arn": null}, after))], [])

test_any_principal_no_source if {
	some r in check.deny with input as perm({"principal": "*"})
	r.id == "TFPP-LAM-004"
	r.msg == "aws_lambda_permission.p: principal * can call lambda:InvokeFunction with no source_arn"
}

test_any_principal_with_source if {
	count(check.deny) == 0 with input as perm({"principal": "*", "source_arn": "arn:aws:execute-api:eu-west-1:111122223333:abc/*"})
}

test_source_from_other_resource if {
	inp := t.plan([t.change_unknown("aws_lambda_permission", "p", {"action": "lambda:InvokeFunction", "principal": "*"}, ["source_arn"])], [])
	count(check.deny) == 0 with input as inp
}

test_service_principal if {
	count(check.deny) == 0 with input as perm({"principal": "events.amazonaws.com"})
}

test_function_url_left_to_lam001 if {
	count(check.deny) == 0 with input as perm({"principal": "*", "action": "lambda:InvokeFunctionUrl"})
}
