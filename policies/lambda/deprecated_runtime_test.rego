package tfpp.lambda.deprecated_runtime_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.lambda.deprecated_runtime as check

fn(rt) := t.plan([t.change("aws_lambda_function", "f", {"runtime": rt})], [])

test_supported if {
	count(check.deny) == 0 with input as fn("python3.13")
}

# container images have no runtime
test_image if {
	count(check.deny) == 0 with input as fn(null)
}

test_list_from_data if {
	count(check.deny) == 1 with input as fn("python3.13") with data.tfpp.lambda_deprecated_runtimes as ["python3.13"]
	count(check.deny) == 0 with input as fn("python3.8") with data.tfpp.lambda_deprecated_runtimes as ["python3.13"]
}
