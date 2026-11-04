package tfpp.s3.sse_kms_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.s3.sse_kms as check

bucket := t.change("aws_s3_bucket", "b", {"bucket": "logs"})

sse(alg) := t.change_unknown(
	"aws_s3_bucket_server_side_encryption_configuration", "b",
	{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": alg}]}]},
	["bucket"],
)

refs := [t.config("aws_s3_bucket_server_side_encryption_configuration", "b", {"bucket": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]})]

test_no_config if {
	t.ids(check.deny) == {"TFPP-S3-002"} with input as t.plan([bucket], [])
}

test_aes256 if {
	some r in check.deny with input as t.plan([bucket, sse("AES256")], refs)
	r.msg == "aws_s3_bucket.b: aws_s3_bucket_server_side_encryption_configuration.b uses AES256, not aws:kms"
}

test_kms if {
	count(check.deny) == 0 with input as t.plan([bucket, sse("aws:kms")], refs)
}

test_dsse_kms if {
	count(check.deny) == 0 with input as t.plan([bucket, sse("aws:kms:dsse")], refs)
}
