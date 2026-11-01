package tfpp.s3.policy_public_principal_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.s3.policy_public_principal as check

bp(stmts) := t.plan([t.change("aws_s3_bucket_policy", "p", {"policy": json.marshal({"Version": "2012-10-17", "Statement": stmts})})], [])

test_public_read if {
	some r in check.deny with input as bp([{"Sid": "Public", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}])
	r.id == "TFPP-S3-004"
	r.msg == "aws_s3_bucket_policy.p: statement Public allows Principal * with no condition"
}

test_aws_wildcard_no_sid if {
	some r in check.deny with input as bp([{"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "s3:*", "Resource": "*"}])
	r.msg == "aws_s3_bucket_policy.p: statement #0 allows Principal * with no condition"
}

test_with_condition if {
	count(check.deny) == 0 with input as bp([{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*", "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}])
}

test_deny_statement if {
	count(check.deny) == 0 with input as bp([{"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*"}])
}

test_unknown_policy_skipped if {
	inp := t.plan([t.change_unknown("aws_s3_bucket_policy", "p", {}, ["policy"])], [])
	count(check.deny) == 0 with input as inp
}
