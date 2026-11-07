# METADATA
# title: KMS key rotation is disabled
# description: |
#   enable_key_rotation defaults to false. Automatic rotation creates new key
#   material every year (or rotation_period_in_days) while keeping old material
#   for decrypt, which limits how much data one piece of material protects.
#   Only symmetric encryption keys support it, so asymmetric and HMAC keys are
#   skipped.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html
# custom:
#   id: TFPP-KMS-001
#   avd_id: TFPP-KMS-001
#   short_code: kms-rotation
#   provider: aws
#   service: kms
#   severity: MEDIUM
#   recommended_action: Set enable_key_rotation = true.
#   input:
#     selector:
#       - type: json
package tfpp.kms.rotation

import rego.v1

import data.lib.tfpp.plan

symmetric(r) if object.get(plan.after(r), "customer_master_key_spec", null) in {null, "SYMMETRIC_DEFAULT"}

deny contains res if {
	some r in plan.resources("aws_kms_key")
	symmetric(r)
	not plan.is_true(r, "enable_key_rotation")
	res := plan.result(rego.metadata.chain(), "enable_key_rotation is not true", r)
}
