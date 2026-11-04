package tfpp.s3.public_access_block_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.s3.public_access_block as check

all_on := {"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}

bucket := t.change("aws_s3_bucket", "b", {"bucket": "logs"})

pab(after) := t.change_unknown("aws_s3_bucket_public_access_block", "b", after, ["bucket"])

refs := [t.config("aws_s3_bucket_public_access_block", "b", {"bucket": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]})]

test_missing if {
	some r in check.deny with input as t.plan([bucket], [])
	r.id == "TFPP-S3-001"
	r.msg == "aws_s3_bucket.b: no aws_s3_bucket_public_access_block"
}

test_partial if {
	inp := t.plan([bucket, pab(object.union(all_on, {"block_public_policy": false, "restrict_public_buckets": false}))], refs)
	some r in check.deny with input as inp
	r.msg == "aws_s3_bucket.b: public access block aws_s3_bucket_public_access_block.b leaves block_public_policy, restrict_public_buckets off"
}

test_complete if {
	count(check.deny) == 0 with input as t.plan([bucket, pab(all_on)], refs)
}

# a block for a different bucket doesn't count
test_block_on_other_bucket if {
	other_refs := [t.config("aws_s3_bucket_public_access_block", "b", {"bucket": ["aws_s3_bucket.other.id", "aws_s3_bucket.other"]})]
	count(check.deny) == 1 with input as t.plan([bucket, pab(all_on)], other_refs)
}

test_account_level_block if {
	acct := t.change("aws_s3_account_public_access_block", "this", all_on)
	count(check.deny) == 0 with input as t.plan([bucket, acct], [])
}

test_partial_account_level_block_doesnt_count if {
	acct := t.change("aws_s3_account_public_access_block", "this", object.union(all_on, {"ignore_public_acls": false}))
	count(check.deny) == 1 with input as t.plan([bucket, acct], [])
}
