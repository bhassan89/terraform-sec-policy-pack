# METADATA
# title: S3 bucket versioning is not enabled
# description: |
#   Without versioning an overwrite or delete is final. Versioning is the
#   cheapest defence against a compromised writer wiping or encrypting a
#   bucket, and a prerequisite for object lock and replication.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html
# custom:
#   id: TFPP-S3-003
#   avd_id: TFPP-S3-003
#   short_code: s3-versioning
#   provider: aws
#   service: s3
#   severity: MEDIUM
#   recommended_action: Add aws_s3_bucket_versioning with status = "Enabled".
#   input:
#     selector:
#       - type: json
package tfpp.s3.versioning

import rego.v1

import data.lib.tfpp.plan

enabled(v) if {
	some c in plan.after(v).versioning_configuration
	c.status == "Enabled"
}

deny contains res if {
	some b in plan.resources("aws_s3_bucket")
	vs := plan.linked("aws_s3_bucket_versioning", "bucket", b)
	count({v | some v in vs; enabled(v)}) == 0
	res := plan.result(rego.metadata.chain(), "versioning is not enabled", b)
}
