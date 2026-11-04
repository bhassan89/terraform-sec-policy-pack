package tfpp.s3.public_acl_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.s3.public_acl as check

acl(a) := t.plan([t.change("aws_s3_bucket_acl", "a", {"acl": a})], [])

test_public_read if {
	t.ids(check.deny) == {"TFPP-S3-005"} with input as acl("public-read")
}

test_public_read_write if {
	count(check.deny) == 1 with input as acl("public-read-write")
}

test_authenticated_read if {
	count(check.deny) == 1 with input as acl("authenticated-read")
}

test_private if {
	count(check.deny) == 0 with input as acl("private")
}

test_grant_based_acl if {
	count(check.deny) == 0 with input as acl(null)
}
