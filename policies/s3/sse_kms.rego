# METADATA
# title: S3 bucket default encryption is not SSE-KMS
# description: |
#   S3 encrypts new objects with SSE-S3 (AES256) by default. That protects
#   against lost disks, not against someone with s3:GetObject. SSE-KMS adds a
#   second permission check on the key, a CloudTrail record per decrypt, and a
#   way to cut off access by disabling the key.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html
# custom:
#   id: TFPP-S3-002
#   avd_id: TFPP-S3-002
#   short_code: s3-sse-kms
#   provider: aws
#   service: s3
#   severity: MEDIUM
#   recommended_action: Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm = "aws:kms" and a kms_master_key_id.
#   input:
#     selector:
#       - type: json
package tfpp.s3.sse_kms

import rego.v1

import data.lib.tfpp.plan

kms_algorithms := {"aws:kms", "aws:kms:dsse"}

sse_type := "aws_s3_bucket_server_side_encryption_configuration"

algorithms(cfg) := {a |
	some rule in plan.after(cfg).rule
	some d in rule.apply_server_side_encryption_by_default
	a := d.sse_algorithm
}

deny contains res if {
	some b in plan.resources("aws_s3_bucket")
	count(plan.linked(sse_type, "bucket", b)) == 0
	res := plan.result(rego.metadata.chain(), "no server side encryption configuration, objects get SSE-S3", b)
}

deny contains res if {
	some b in plan.resources("aws_s3_bucket")
	some cfg in plan.linked(sse_type, "bucket", b)
	algs := algorithms(cfg)
	count(algs & kms_algorithms) == 0
	res := plan.result(rego.metadata.chain(), sprintf("%s uses %s, not aws:kms", [cfg.address, concat(", ", sort(algs))]), b)
}
