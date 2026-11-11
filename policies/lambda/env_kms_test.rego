package tfpp.lambda.env_kms_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.lambda.env_kms as check

env := [{"variables": {"TABLE": "orders"}}]

fn(after) := t.plan([t.change("aws_lambda_function", "f", after)], [])

test_env_without_key if {
	t.ids(check.deny) == {"TFPP-LAM-002"} with input as fn({"environment": env, "kms_key_arn": null})
}

test_env_with_empty_key if {
	count(check.deny) == 1 with input as fn({"environment": env, "kms_key_arn": ""})
}

test_env_with_key if {
	count(check.deny) == 0 with input as fn({"environment": env, "kms_key_arn": "arn:aws:kms:eu-west-1:111122223333:key/k"})
}

# key from another resource in the same plan
test_env_with_unknown_key if {
	inp := t.plan([t.change_unknown("aws_lambda_function", "f", {"environment": env}, ["kms_key_arn"])], [])
	count(check.deny) == 0 with input as inp
}

test_no_env if {
	count(check.deny) == 0 with input as fn({"environment": [], "kms_key_arn": null})
}

test_empty_variables if {
	count(check.deny) == 0 with input as fn({"environment": [{"variables": {}}], "kms_key_arn": null})
}
