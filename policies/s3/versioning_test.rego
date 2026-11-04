package tfpp.s3.versioning_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.s3.versioning as check

bucket := t.change("aws_s3_bucket", "b", {"bucket": "logs"})

v(status) := t.change("aws_s3_bucket_versioning", "b", {"bucket": "logs", "versioning_configuration": [{"status": status}]})

test_no_versioning_resource if {
	t.ids(check.deny) == {"TFPP-S3-003"} with input as t.plan([bucket], [])
}

test_suspended if {
	count(check.deny) == 1 with input as t.plan([bucket, v("Suspended")], [])
}

# linked by literal bucket name, no configuration refs needed
test_enabled if {
	count(check.deny) == 0 with input as t.plan([bucket, v("Enabled")], [])
}
