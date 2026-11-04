# METADATA
# title: S3 bucket ACL grants public access
# description: |
#   The canned ACLs public-read, public-read-write and authenticated-read open
#   the bucket listing (and with write, uploads) to everyone or to any AWS
#   account. New buckets have ACLs disabled through object ownership, so a
#   public ACL in Terraform usually means that default was turned off on
#   purpose.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#canned-acl
# custom:
#   id: TFPP-S3-005
#   avd_id: TFPP-S3-005
#   short_code: s3-public-acl
#   provider: aws
#   service: s3
#   severity: HIGH
#   recommended_action: Use acl = "private", or remove aws_s3_bucket_acl and keep object ownership at BucketOwnerEnforced.
#   input:
#     selector:
#       - type: json
package tfpp.s3.public_acl

import rego.v1

import data.lib.tfpp.plan

public_acls := {"public-read", "public-read-write", "authenticated-read"}

deny contains res if {
	some r in plan.resources("aws_s3_bucket_acl")
	acl := plan.after(r).acl
	acl in public_acls
	res := plan.result(rego.metadata.chain(), sprintf("canned ACL %s", [acl]), r)
}
