# METADATA
# title: S3 bucket has no complete public access block
# description: |
#   The public access block is what stops a later ACL or bucket policy change
#   from making objects public. New buckets get it by default since April 2023,
#   but only when created without one; Terraform users often add a partial block
#   or none at all. All four settings must be true, unless an account-level
#   aws_s3_account_public_access_block in the same plan already sets all four.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
# custom:
#   id: TFPP-S3-001
#   avd_id: TFPP-S3-001
#   short_code: s3-public-access-block
#   provider: aws
#   service: s3
#   severity: HIGH
#   recommended_action: Add aws_s3_bucket_public_access_block with all four settings set to true.
#   input:
#     selector:
#       - type: json
package tfpp.s3.public_access_block

import rego.v1

import data.lib.tfpp.plan

settings := ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]

complete(r) if {
	every s in settings {
		plan.is_true(r, s)
	}
}

account_level_complete if {
	some r in plan.resources("aws_s3_account_public_access_block")
	complete(r)
}

deny contains res if {
	not account_level_complete
	some b in plan.resources("aws_s3_bucket")
	count(plan.linked("aws_s3_bucket_public_access_block", "bucket", b)) == 0
	res := plan.result(rego.metadata.chain(), "no aws_s3_bucket_public_access_block", b)
}

deny contains res if {
	not account_level_complete
	some b in plan.resources("aws_s3_bucket")
	some pab in plan.linked("aws_s3_bucket_public_access_block", "bucket", b)
	off := [s | some s in settings; not plan.is_true(pab, s)]
	count(off) > 0
	res := plan.result(rego.metadata.chain(), sprintf("public access block %s leaves %s off", [pab.address, concat(", ", off)]), b)
}
